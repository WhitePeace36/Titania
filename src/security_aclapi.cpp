/* security_aclapi.cpp: descriptor parts, descriptor -> SDDL, trustees and explicit access (split from security.cpp) */
#include "security_internal.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/guid.h"
#include "util/stack_room.h"
#include "util/str_conv.h"
#include "util/try_alloc.h"

#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

/* ------------------------------------------------------------------ descriptor parts (absolute or self-relative) */

[[gnu::noinline]] static WINAPI bool probe_sd_hdr(const SD_ *sd, BYTE *rev, WORD *ctrl, void *parts[4])
{
    BYTE hdr[4];
    if (!sd || !tt_peek_copy(hdr, sd, 4)) return false;
    WORD c = tt_rd16_le(hdr + 2);
    *rev = hdr[0];
    *ctrl = c;
    if (!parts) return true;
    if (c & 0x8000u) {
        const BYTE *b = (const BYTE *)sd;
        DWORD off[4];
        if (!tt_peek_copy(off, b + 4, 16)) return false;
        for (int i = 0; i < 4; i++) parts[i] = off[i] ? (void *)(b + off[i]) : NULL;
    } else {
        SD_ s{};
        if (!tt_peek_copy(&s, sd, sizeof s)) return false;
        parts[0] = s.Owner; parts[1] = s.Group; parts[2] = s.Sacl; parts[3] = s.Dacl;
    }
    return true;
}
void tt_sec::sd_parts(const SD_ *sd, void **owner, void **group, void **sacl, void **dacl)
{
    BYTE rev = 0; WORD ctrl = 0; void *p[4] = {};
    probe_sd_hdr(sd, &rev, &ctrl, p);
    if (owner) *owner = p[0]; if (group) *group = p[1]; if (sacl) *sacl = p[2]; if (dacl) *dacl = p[3];
}
[[gnu::noinline]] static WINAPI BOOL sd_put_acl_part(BOOL *present, BOOL pres, void **out, void *val, BOOL *defaulted, BOOL def)
{
    if (!tt_mem_writable(present, sizeof *present) || !tt_mem_writable(defaulted, sizeof *defaulted) ||
        (pres && !tt_mem_writable(out, sizeof *out))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    if (!pres) {
        if (tt_poke(present, (BOOL)FALSE) && tt_poke(defaulted, (BOOL)FALSE)) return TRUE;
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    if (tt_poke(present, (BOOL)TRUE) && tt_poke(defaulted, def) && tt_poke(out, val)) return TRUE;
    tt_set_last_error(ERROR_NOACCESS);
    return FALSE;
}
static BOOL sd_put_sid_part(void **out, void *val, BOOL *defaulted, BOOL def)
{
    if (!tt_mem_writable(out, sizeof *out) || !tt_mem_writable(defaulted, sizeof *defaulted) ||
        !tt_poke(out, val) || !tt_poke(defaulted, def)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}
static WINAPI BOOL tt_GetSecurityDescriptorDacl(SD_ *sd, BOOL *present, void **dacl, BOOL *defaulted)
{
    if (!sd || !present || !dacl || !defaulted) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    BYTE rev = 0; WORD ctrl = 0; void *parts[4] = {};
    if (!probe_sd_hdr(sd, &rev, &ctrl, parts)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (rev != 1) { tt_set_last_error(1305 /* ERROR_UNKNOWN_REVISION */); return FALSE; }
    /* absent: the pointer stays as it was, the defaulted flag is cleared (Win11 26100) */
    return sd_put_acl_part(present, (ctrl & 0x4u) != 0, dacl, parts[3], defaulted, (ctrl & 0x8u) != 0);
}
static WINAPI TT_NOSP BOOL tt_GetSecurityDescriptorSacl(SD_ *sd, BOOL *present, void **sacl, BOOL *defaulted)
{
    if (!sd || !present || !sacl || !defaulted) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    BYTE rev = 0; WORD ctrl = 0; void *parts[4] = {};
    if (!probe_sd_hdr(sd, &rev, &ctrl, parts)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (rev != 1) { tt_set_last_error(1305 /* ERROR_UNKNOWN_REVISION */); return FALSE; }
    return sd_put_acl_part(present, (ctrl & 0x10u) != 0, sacl, parts[2], defaulted, (ctrl & 0x20u) != 0);
}
static WINAPI TT_NOSP BOOL tt_GetSecurityDescriptorOwner(SD_ *sd, void **owner, BOOL *defaulted)
{
    if (!sd || !owner || !defaulted) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    BYTE rev = 0; WORD ctrl = 0; void *parts[4] = {};
    if (!probe_sd_hdr(sd, &rev, &ctrl, parts)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (rev != 1) { tt_set_last_error(1305 /* ERROR_UNKNOWN_REVISION */); return FALSE; }
    return sd_put_sid_part(owner, parts[0], defaulted, (ctrl & 1u) != 0);
}
static WINAPI TT_NOSP BOOL tt_GetSecurityDescriptorGroup(SD_ *sd, void **group, BOOL *defaulted)
{
    if (!sd || !group || !defaulted) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    BYTE rev = 0; WORD ctrl = 0; void *parts[4] = {};
    if (!probe_sd_hdr(sd, &rev, &ctrl, parts)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (rev != 1) { tt_set_last_error(1305 /* ERROR_UNKNOWN_REVISION */); return FALSE; }
    return sd_put_sid_part(group, parts[1], defaulted, (ctrl & 2u) != 0);
}
static WINAPI TT_NOSP BOOL tt_GetSecurityDescriptorControl(SD_ *sd, WORD *control, DWORD *rev)
{
    if (!sd || !control || !rev) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    BYTE r = 0; WORD c = 0;
    if (!probe_sd_hdr(sd, &r, &c, nullptr)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (r != 1) { tt_set_last_error(1305 /* ERROR_UNKNOWN_REVISION */); return FALSE; }
    if (!tt_mem_writable(control, sizeof *control) || !tt_mem_writable(rev, sizeof *rev)) {
        tt_set_last_error(ERROR_NOACCESS); return FALSE;
    }
    if (!tt_poke_copy(control, &c, sizeof c) || !tt_poke(rev, (DWORD)r)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_SetSecurityDescriptorControl(SD_ *sd, WORD mask, WORD bits)
{
    /* only the inheritance bits (and 0x40/0x80, RM bits Windows lets through) change; asking for any
     * other bit, in the mask or among the bits to set, is ERROR_INVALID_PARAMETER (bug: everything
     * but SE_SELF_RELATIVE could be changed) */
    if (!sd || ((mask | bits) & ~0x3FC0u)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    WORD cur = 0;
    if (!tt_mem_writable(sd, 4) || !tt_peek_copy(&cur, &sd->Control, sizeof cur)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    WORD next = (WORD)((cur & ~mask) | (bits & mask));
    if (!tt_poke_copy(&sd->Control, &next, sizeof next)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}
/* header, then SACL, DACL, owner, group (canonical Win11 order, 4-byte aligned); v is Titania's own copy */
static DWORD align4_sd(DWORD n) { return (n + 3u) & ~3u; }
static DWORD self_relative_size(const sd_view &v)
{
    DWORD n = 20;
    for (int i = 0; i < 4; i++) if (v.part[i]) n += align4_sd(i < 2 ? sid_len(v.part[i]) : ((const ACL_ *)v.part[i])->AclSize);
    return n;
}
static void put_self_relative(BYTE *b, const sd_view &v)
{
    memset(b, 0, 20);
    b[0] = 1; tt_wr16_le(b + 2, (WORD)(v.ctrl | 0x8000));
    static const int order[4] = { 2 /* SACL */, 3 /* DACL */, 0 /* Owner */, 1 /* Group */ };
    DWORD at = 20;
    for (int i : order) if (const BYTE *p = v.part[i]) {
        DWORD l = i < 2 ? sid_len(p) : ((const ACL_ *)p)->AclSize;
        DWORD al = align4_sd(l);
        tt_wr32_le(b + 4 + 4 * i, at); memcpy(b + at, p, l);
        if (al > l) memset(b + at + l, 0, al - l);
        at += al;
    }
}
/* MakeSelfRelativeSD / MakeAbsoluteSD copy the owner and group unchecked, 8 + 4 * SubAuthorityCount bytes each (Win11
 * 26100: a zeroed SID is 8 bytes); those bytes must be readable */
static bool sids_readable(const SD_ *sd)
{
    void *p[2]; sd_parts(sd, &p[0], &p[1], NULL, NULL);
    NTSTATUS pst = 0;
    for (void *s : p) {
        if (!s) continue;
        BYTE sc = 0;
        if (!tt_probe_read_range(s, 8, &pst) || !tt_peek_copy(&sc, (const BYTE *)s + 1, 1) ||
            !tt_probe_read_range(s, 8u + 4u * (DWORD)sc, &pst))
            return false;
    }
    return true;
}
static WINAPI BOOL tt_MakeSelfRelativeSD(SD_ *abs, void *rel, DWORD *len)
{
    if (!abs || !len) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    DWORD cap = 0;
    BYTE ahdr[4];
    if (!tt_mem_writable(len, sizeof(*len)) || !tt_peek_copy(&cap, len, sizeof cap) || !tt_peek_copy(ahdr, abs, 4)) {
        tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE;
    }
    if (tt_rd16_le(ahdr + 2) & 0x8000 /* SE_SELF_RELATIVE */) { tt_set_last_error(1361 /* ERROR_BAD_DESCRIPTOR_FORMAT */); return FALSE; }
    DWORD pneed[4] = {};
    if (sd_measure_headers(abs, 0, SD_ANY_SID, pneed)) {
        DWORD need = 20u + align4_sd(pneed[0]) + align4_sd(pneed[1]) + align4_sd(pneed[2]) + align4_sd(pneed[3]);
        if (!rel || cap < need) {
            if (!tt_poke(len, need)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
            tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE;
        }
    }
    NTSTATUS pst = 0;
    sd_snap v;
    bool bad_acl = false;
    if (!sd_copy(v, abs, &pst, &bad_acl, SD_ANY_SID)) {
        tt_set_last_error(pst ? 998 /* ERROR_NOACCESS */ : v.rev != 1 ? 1305 /* ERROR_UNKNOWN_REVISION */ : bad_acl ? ERROR_INVALID_ACL : ERROR_INVALID_SECURITY_DESCR);
        return FALSE;
    }
    if (v.ctrl & 0x8000) { tt_set_last_error(1361); return FALSE; }   /* it changed since the check above */
    DWORD n = self_relative_size(v);
    if (!rel || cap < n) {
        if (!tt_poke(len, n)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE;
    }
    if (!tt_mem_writable(rel, n)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    tt::TryBuf tmp;
    if (!tmp.resize(n)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    put_self_relative(tmp.bytes(), v);
    if (!tt_poke_copy(rel, tmp.data(), n)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    return TRUE;
}
/* MakeAbsoluteSD: a self-relative descriptor split into the header and its four parts; any buffer
 * that is too small makes all sizes report what they need */
static WINAPI BOOL tt_MakeAbsoluteSD(SD_ *rel, SD_ *abs, DWORD *abs_len, void *dacl, DWORD *dacl_len, void *sacl, DWORD *sacl_len,
                                     void *owner, DWORD *owner_len, void *group, DWORD *group_len)
{
    if (!rel || !abs_len || !dacl_len || !sacl_len || !owner_len || !group_len) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    DWORD *have[5] = { abs_len, owner_len, group_len, sacl_len, dacl_len };
    DWORD cur_have[5] = {};
    for (int i = 0; i < 5; i++) {
        if (!tt_mem_writable(have[i], sizeof(DWORD)) || !tt_peek_copy(&cur_have[i], have[i], sizeof(DWORD))) {
            tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE;
        }
    }
    BYTE rhdr[20];
    if (!tt_peek_copy(rhdr, rel, 20)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    if (rhdr[0] != 1 || !(tt_rd16_le(rhdr + 2) & 0x8000)) { tt_set_last_error(1361 /* ERROR_BAD_DESCRIPTOR_FORMAT */); return FALSE; }
    void *buf[5] = { abs, owner, group, sacl, dacl };
    DWORD pneed[4] = {};
    if (sd_measure_headers(rel, 1, SD_ANY_SID, pneed)) {
        DWORD need[5] = { (DWORD)sizeof(SD_), pneed[0], pneed[1], pneed[2], pneed[3] };
        bool fits = true;
        for (int i = 0; i < 5; i++) if (cur_have[i] < need[i] || (need[i] && !buf[i])) fits = false;
        if (!fits || !abs) {
            for (int i = 0; i < 5; i++) if (!tt_poke(have[i], need[i])) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
            tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE;
        }
    }
    NTSTATUS pst = 0;
    sd_snap v;
    bool bad_acl = false;
    if (!sd_copy(v, rel, &pst, &bad_acl, SD_ANY_SID) || !(v.ctrl & 0x8000)) {
        /* (a bad offset is a format error only when the owner and group can be read) */
        tt_set_last_error(pst || !sids_readable(rel) ? 998 /* ERROR_NOACCESS */ : bad_acl ? ERROR_INVALID_ACL : 1361 /* ERROR_BAD_DESCRIPTOR_FORMAT */);
        return FALSE;
    }
    DWORD need[5] = { (DWORD)sizeof(SD_), v.part[0] ? sid_len(v.part[0]) : 0, v.part[1] ? sid_len(v.part[1]) : 0,
                      v.part[2] ? ((const ACL_ *)v.part[2])->AclSize : 0u, v.part[3] ? ((const ACL_ *)v.part[3])->AclSize : 0u };
    bool fits = true;
    for (int i = 0; i < 5; i++) if (cur_have[i] < need[i] || (need[i] && !buf[i])) fits = false;
    if (!fits || !abs) {
        for (int i = 0; i < 5; i++) if (!tt_poke(have[i], need[i])) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE;
    }
    for (int i = 0; i < 5; i++) if (need[i] && !tt_mem_writable(buf[i], need[i])) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    for (int i = 1; i < 5; i++) {
        if (need[i] && !tt_poke_copy(buf[i], v.part[i - 1], need[i])) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    }
    SD_ out_abs{};
    out_abs.Revision = 1; out_abs.Sbz1 = v.sbz1; out_abs.Control = (WORD)(v.ctrl & ~0x8000);
    out_abs.Owner = need[1] ? owner : NULL; out_abs.Group = need[2] ? group : NULL;
    out_abs.Sacl = need[3] ? sacl : NULL; out_abs.Dacl = need[4] ? dacl : NULL;
    if (!tt_poke_copy(abs, &out_abs, sizeof out_abs)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    return TRUE;   /* the sizes stay as given: only a failure reports what is needed (Win11 26100) */
}
/* GetAclInformation: AclRevisionInformation (1) or AclSizeInformation (2). The second adds up the sizes of the ACEs as
 * they are, up to the end of the ACL (sweep182, q1440.ace.GetAclInformation.*) */
static WINAPI BOOL tt_GetAclInformation(ACL_ *acl, void *info, DWORD len, int cls)
{
    ACL_ h = {};
    const bool ok = acl_readable_ok(acl, &h);
    if (!ok && (cls != 2 || h.AclRevision < 2 || h.AclRevision > 4 || !tt_mem_readable(acl, h.AclSize))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (cls == 1) {
        if (len < 4 || !info) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
        DWORD rev = h.AclRevision;
        if (!tt_mem_writable(info, 4) || !tt_poke_copy(info, &rev, sizeof rev)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
        return TRUE;
    }
    if (cls == 2) {
        if (len < 12 || !info) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
        if (!tt_mem_writable(info, 12)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
        DWORD used = sizeof h;
        for (WORD i = 0; i < h.AceCount; i++) {
            const BYTE *p = (const BYTE *)acl + used;
            if (used >= h.AclSize || (h.AclSize - used < 4 && !tt_mem_readable(p, 4))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
            WORD sz = 0;
            if (!tt_peek_copy(&sz, p + 2, sizeof sz)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
            used += sz;
        }
        if (used > h.AclSize) used = h.AclSize;
        DWORD o[3] = { h.AceCount, used, h.AclSize - used };
        if (!tt_poke_copy(info, o, sizeof o)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
        return TRUE;
    }
    tt_set_last_error(ERROR_INVALID_PARAMETER);
    return FALSE;
}

/* ------------------------------------------------------------------ descriptor -> SDDL */

static bool sddl_put_sid(std::string &o, const void *sid)
{
    for (const wk &w : known) if (w.alias) { sid_buf b = wk_sid(w); if (sid_eq(sid, b.b)) { o += w.alias; return true; } }
    sid_buf ud = make_sid(5, { 84, 0, 0, 0, 0, 0 });
    if (sid_eq(sid, ud.b)) { o += "UD"; return true; }
    /* the computer's own administrator and guest accounts (the other domain aliases name a domain's groups) */
    for (DWORD rid : { 500u, 501u }) {
        sid_buf a = account_domain_sid(); memcpy(a.b + 8 + 4 * a.b[1], &rid, 4); a.b[1]++;
        if (sid_eq(sid, a.b)) { o += rid == 500 ? "LA" : "LG"; return true; }
    }
    char *n = sid_string(sid);
    if (!n) return false;
    o += n; free(n);
    return true;
}
static void sddl_put_rights(std::string &o, DWORD mask, bool label)
{
    if (!mask) return;
    if (label && !(mask & ~7u)) {   /* mandatory label policy */
        if (mask & 2) o += "NR";
        if (mask & 1) o += "NW";
        if (mask & 4) o += "NX";
        return;
    }
    for (auto &r : sddl_rights) if (r.v == mask && strcmp(r.n, "NR") && strcmp(r.n, "NW") && strcmp(r.n, "NX")) { o += r.n; return; }
    static const char *const bits[32] = { "CC", "DC", "LC", "SW", "RP", "WP", "DT", "LO", "CR", 0, 0, 0, 0, 0, 0, 0,
                                          "SD", "RC", "WD", "WO", 0, 0, 0, 0, 0, 0, 0, 0, "GA", "GX", "GW", "GR" };
    for (int i = 0; i < 32; i++) if ((mask & (1u << i)) && !bits[i]) { char b[16]; snprintf(b, sizeof b, "0x%x", mask); o += b; return; }
    for (int i = 0; i < 32; i++) if (mask & (1u << i)) o += bits[i];
}
/* ---- conditional ACE expressions ("artx" binary, MS-DTYP 2.4.4.17): parsed from SDDL into the
 * postfix token stream callback ACEs carry after their SID, and printed back. Tokens: integers
 * (int64 value, sign, base), UTF-16 strings, octet strings, composites, SIDs, attribute names
 * (local, @User., @Resource., @Device.), relational/member/logical operators. */
namespace cond {
struct opdef { const char *name; BYTE tok; int kind; };   /* kind: 2 binary relation, 1 unary prefix (member/exists) */
const opdef ops[] = {
    { "==", 0x80, 2 }, { "!=", 0x81, 2 }, { "<=", 0x83, 2 }, { ">=", 0x85, 2 }, { "<", 0x82, 2 }, { ">", 0x84, 2 },
    { "Not_Contains", 0x8e, 2 }, { "Contains", 0x86, 2 }, { "Not_Any_of", 0x8f, 2 }, { "Any_of", 0x88, 2 },
    { "Not_Exists", 0x8d, 1 }, { "Exists", 0x87, 1 },
    { "Not_Device_Member_of_Any", 0x93, 1 }, { "Not_Device_Member_of", 0x91, 1 }, { "Device_Member_of_Any", 0x8c, 1 }, { "Device_Member_of", 0x8a, 1 },
    { "Not_Member_of_Any", 0x92, 1 }, { "Not_Member_of", 0x90, 1 }, { "Member_of_Any", 0x8b, 1 }, { "Member_of", 0x89, 1 },
};
struct parser {
    const char *p, *e;
    std::vector<BYTE> out;
    bool fail = false;
    bool deeper() { if (tt_stack_ends(65536)) { fail = true; return false; } return true; }
    void sp() { while (p < e && (*p == ' ' || *p == '\t')) p++; }
    bool lit(const char *s) { size_t l = strlen(s); sp(); if ((size_t)(e - p) >= l && !strncmp(p, s, l)) { p += l; return true; } return false; }
    bool ilit(const char *s) { size_t l = strlen(s); sp(); if ((size_t)(e - p) >= l && !strncasecmp(p, s, l)) { p += l; return true; } return false; }
    bool word(const char *s)   /* a keyword not followed by a name character */
    {
        size_t l = strlen(s); sp();
        if ((size_t)(e - p) < l || strncasecmp(p, s, l)) return false;
        if (p + l < e && (isalnum((unsigned char)p[l]) || p[l] == '_')) return false;
        p += l; return true;
    }
    void put32(std::vector<BYTE> &v, DWORD x)
    {
        size_t need = 0;
        if (!tt::checked_add(v.size(), (size_t)4u, &need) || !tt::try_vec_grow(v, need)) { fail = true; return; }
        v.insert(v.end(), (BYTE *)&x, (BYTE *)&x + 4);
    }
    void put_utf16(std::vector<BYTE> &v, BYTE tok, const std::string &s)
    {
        tt::U16 w(s.c_str());
        if (!w.c_str()) { fail = true; return; }
        size_t n = tt_wcslen(w.c_str()), b = 0, need = 0;
        if (!tt::checked_mul(n, (size_t)2u, &b) || b > UINT32_MAX ||
            !tt::checked_add(v.size(), (size_t)5u, &need) || !tt::checked_add(need, b, &need) ||
            !tt::try_vec_grow(v, need)) {
            fail = true;
            return;
        }
        v.push_back(tok);
        DWORD len32 = (DWORD)b;
        v.insert(v.end(), (const BYTE *)&len32, (const BYTE *)&len32 + 4);
        if (b) v.insert(v.end(), (const BYTE *)w.c_str(), (const BYTE *)w.c_str() + b);
    }
    bool push_b(std::vector<BYTE> &v, BYTE b)
    {
        if (!tt::try_vec_grow(v, v.size() + 1u)) { fail = true; return false; }
        v.push_back(b);
        return true;
    }
    bool put_utf16_span(std::vector<BYTE> &v, BYTE tok, const char *q, size_t len)
    {
        std::string tmp;
        if (!tt::try_str_reserve(tmp, len)) { fail = true; return false; }
        if (len) tmp.assign(q, len);
        put_utf16(v, tok, tmp);
        return !fail;
    }
    /* one literal into v; false: not a literal */
    bool literal(std::vector<BYTE> &v)
    {
        sp();
        if (p >= e) return false;
        if (*p == '"') {
            const char *q = ++p;
            while (p < e && *p != '"') p++;
            if (p >= e) { fail = true; return false; }
            if (!put_utf16_span(v, 0x10, q, (size_t)(p - q))) return false;
            p++;
            return true;
        }
        if (*p == '#') {   /* octet string */
            const char *q = ++p;
            while (p < e && isxdigit((unsigned char)*p)) p++;
            if ((p - q) & 1) { fail = true; return false; }
            size_t nbytes = (size_t)(p - q) / 2u, need = 0;
            if (nbytes > (size_t)UINT32_MAX ||
                !tt::checked_add(v.size(), (size_t)5u, &need) ||
                !tt::checked_add(need, nbytes, &need) ||
                !tt::try_vec_grow(v, need)) {
                fail = true;
                return false;
            }
            v.push_back(0x18); put32(v, (DWORD)nbytes);
            for (const char *x = q; x < p; x += 2) { unsigned b; sscanf(x, "%2x", &b); v.push_back((BYTE)b); }
            return true;
        }
        if (word("SID")) {
            sp(); if (p >= e || *p != '(') { fail = true; return false; }
            p++; sp();
            sid_buf s;
            if (!sddl_sid(p, &s)) { fail = true; return false; }
            sp(); if (p >= e || *p != ')') { fail = true; return false; }
            p++;
            DWORD slen = sid_len(s.b);
            size_t need = 0;
            if (!tt::checked_add(v.size(), (size_t)5u, &need) ||
                !tt::checked_add(need, (size_t)slen, &need) ||
                !tt::try_vec_grow(v, need)) {
                fail = true;
                return false;
            }
            v.push_back(0x51); put32(v, slen); v.insert(v.end(), s.b, s.b + slen);
            return true;
        }
        if (*p == '{') {
            if (!deeper()) return false;
            p++;
            std::vector<BYTE> items;
            sp();
            if (p < e && *p == '}') p++;
            else for (;;) {
                if (!literal(items)) { fail = true; return false; }
                sp();
                if (p < e && *p == ',') { p++; continue; }
                if (p < e && *p == '}') { p++; break; }
                fail = true; return false;
            }
            size_t need = 0;
            if (items.size() > (size_t)UINT32_MAX ||
                !tt::checked_add(v.size(), (size_t)5u, &need) ||
                !tt::checked_add(need, items.size(), &need) ||
                !tt::try_vec_grow(v, need)) {
                fail = true;
                return false;
            }
            v.push_back(0x50); put32(v, (DWORD)items.size());
            if (!items.empty()) v.insert(v.end(), items.begin(), items.end());
            return true;
        }
        if (isdigit((unsigned char)*p) || ((*p == '-' || *p == '+') && p + 1 < e && isdigit((unsigned char)p[1]))) {
            BYTE sign = *p == '-' ? 2 : *p == '+' ? 1 : 3;
            if (sign != 3) p++;
            BYTE base = 2; int b = 10;
            if (p[0] == '0' && p + 1 < e && (p[1] == 'x' || p[1] == 'X')) { base = 3; b = 16; p += 2; }
            else if (p[0] == '0' && p + 1 < e && isdigit((unsigned char)p[1])) { base = 1; b = 8; }
            uint64_t val = 0;
            while (p < e) {
                int d = tt_hex_val((unsigned char)*p);
                if (d < 0 || d >= b) break;
                if (val > (UINT64_MAX - (uint64_t)d) / (uint64_t)b) { fail = true; return false; }   /* bug: wrapped silently */
                val = val * b + d; p++;
            }
            if (val > (sign == 2 ? (uint64_t)INT64_MAX + 1 : (uint64_t)INT64_MAX)) { fail = true; return false; }
            int64_t sv = sign == 2 ? (int64_t)(0ULL - val) : (int64_t)val;
            size_t need = 0;
            if (!tt::checked_add(v.size(), (size_t)11u, &need) || !tt::try_vec_grow(v, need)) { fail = true; return false; }
            v.push_back(0x04); v.insert(v.end(), (BYTE *)&sv, (BYTE *)&sv + 8); v.push_back(sign); v.push_back(base);
            return true;
        }
        return false;
    }
    bool attr(std::vector<BYTE> &v)
    {
        sp();
        BYTE tok = 0xf8;
        if (ilit("@User.")) tok = 0xf9; else if (ilit("@Resource.")) tok = 0xfa; else if (ilit("@Device.")) tok = 0xfb;
        else if (p < e && *p == '@') return false;
        const char *q = p;
        while (p < e && (isalnum((unsigned char)*p) || strchr("_:./%", *p))) p++;
        if (p == q) return false;
        return put_utf16_span(v, tok, q, (size_t)(p - q));
    }
    bool operand(std::vector<BYTE> &v) { return literal(v) || (!fail && attr(v)); }
    bool primary()
    {
        sp();
        if (lit("(")) { if (!deeper() || !expr()) return false; if (!lit(")")) { fail = true; return false; } return true; }
        for (const opdef &o : ops) if (o.kind == 1 && word(o.name)) {
            if (!operand(out)) { fail = true; return false; }
            return push_b(out, o.tok);
        }
        if (!attr(out)) { fail = true; return false; }
        for (const opdef &o : ops) if (o.kind == 2 && (isalpha((unsigned char)o.name[0]) ? word(o.name) : lit(o.name))) {
            if (!operand(out)) { fail = true; return false; }
            return push_b(out, o.tok);
        }
        return true;   /* a bare attribute: its truth value */
    }
    bool unary() { if (lit("!")) { if (!deeper() || !unary()) return false; return push_b(out, 0xa2); } return primary(); }
    bool and_expr() { if (!unary()) return false; while (lit("&&")) { if (!unary() || !push_b(out, 0xa0)) return false; } return true; }
    bool expr() { if (!and_expr()) return false; while (lit("||")) { if (!and_expr() || !push_b(out, 0xa1)) return false; } return !fail; }
};
/* SDDL condition "(...)" at p (up to e) -> "artx" + tokens, padded to DWORDs; p moves past it */
bool compile(const char *&p, const char *e, std::vector<BYTE> &bin)
{
    parser ps{ p, e };
    ps.sp();
    if (ps.p >= e || *ps.p != '(') return false;
    if (!ps.primary() || ps.fail) return false;
    size_t body = 0, padded = 0;
    if (!tt::checked_add((size_t)4u, ps.out.size(), &body)) return false;
    size_t pad = (4u - (body & 3u)) & 3u;
    if (!tt::checked_add(body, pad, &padded) || !tt::try_vec_grow(bin, padded)) return false;
    bin.clear();
    static const BYTE magic[4] = { 'a', 'r', 't', 'x' };
    bin.insert(bin.end(), magic, magic + 4);
    if (!ps.out.empty()) bin.insert(bin.end(), ps.out.begin(), ps.out.end());
    while (bin.size() & 3) bin.push_back(0);
    p = ps.p;
    return true;
}
static bool lit_at(const BYTE *b, size_t n, size_t &i, std::string &s)
{
    if (tt_stack_ends(65536)) return false;   /* nested composites */
    auto u32 = [&](DWORD *v) { if (n - i < 4) return false; memcpy(v, b + i, 4); i += 4; return true; };
    if (i >= n) return false;
    BYTE t = b[i++];
    DWORD l;
    if (t >= 1 && t <= 4) {
        if (n - i < 10) return false;
        int64_t v; memcpy(&v, b + i, 8); BYTE sign = b[i + 8], base = b[i + 9]; i += 10;
        char buf[48]; uint64_t mag = v < 0 ? 0ull - (uint64_t)v : (uint64_t)v;
        const char *sg = sign == 2 || v < 0 ? "-" : sign == 1 ? "+" : "";
        if (base == 3) snprintf(buf, sizeof buf, "%s0x%llx", sg, (unsigned long long)mag);
        else if (base == 1) snprintf(buf, sizeof buf, "%s0%llo", sg, (unsigned long long)mag);
        else snprintf(buf, sizeof buf, "%s%llu", sg, (unsigned long long)mag);
        s = buf; return true;
    }
    if (!u32(&l) || l > n - i) return false;   /* not i + l: it wraps on i386 (a string length of 0xFFFFFFFE) */
    const BYTE *d = b + i; i += l;
    if (t == 0x10 || (t >= 0xf8 && t <= 0xfb)) {
        if (l & 1) return false;
        size_t wc = (size_t)(l / 2) + 1u;
        std::vector<WCHAR> w;
        if (!tt::try_vec_grow(w, wc)) return false;
        w.resize(wc, 0);
        if (l) memcpy(w.data(), d, l);
        char *u = tt_w2u(w.data(), -1);
        if (!u) return false;
        size_t ulen = strlen(u), cap = 0;
        if (!tt::checked_add(ulen, (size_t)16u, &cap) || !tt::try_str_reserve(s, cap)) { free(u); return false; }
        s.clear();
        if (t == 0x10) { s.push_back('"'); s.append(u, ulen); s.push_back('"'); }
        else if (t == 0xf9) { s.append("@User.", 6); s.append(u, ulen); }
        else if (t == 0xfa) { s.append("@Resource.", 10); s.append(u, ulen); }
        else if (t == 0xfb) { s.append("@Device.", 8); s.append(u, ulen); }
        else s.append(u, ulen);
        free(u);
        return true;
    }
    if (t == 0x18) {
        size_t hex_len = 0;
        if (!tt::checked_mul((size_t)l, (size_t)2u, &hex_len) || !tt::checked_add(hex_len, (size_t)1u, &hex_len) ||
            !tt::try_str_reserve(s, hex_len))
            return false;
        s = "#"; char h[3]; for (DWORD k = 0; k < l; k++) { snprintf(h, sizeof h, "%02x", d[k]); s += h; } return true;
    }
    if (t == 0x51) {
        if (l < 8 || !sid_valid(d) || sid_len(d) > l) return false;
        std::string x;
        if (!sddl_put_sid(x, d)) return false;
        size_t cap = 0;
        if (!tt::checked_add(x.size(), (size_t)5u, &cap) || !tt::try_str_reserve(s, cap)) return false;
        s.clear(); s.append("SID(", 4); s.append(x); s.push_back(')');
        return true;
    }
    if (t == 0x50) {
        size_t end = i, save = i - l; i = save;
        s = "{";
        bool first = true;
        while (i < end) {
            std::string one;
            if (!lit_at(b, n, i, one)) return false;
            size_t need = 0;
            if (!tt::checked_add(s.size(), (size_t)(first ? 1u : 3u), &need) ||
                !tt::checked_add(need, one.size(), &need) || !tt::try_str_reserve(s, need))
                return false;
            if (!first) s.append(", ", 2);
            s.append(one);
            first = false;
        }
        size_t need = 0;
        if (!tt::checked_add(s.size(), (size_t)1u, &need) || !tt::try_str_reserve(s, need)) return false;
        s.push_back('}');
        return i == end;
    }
    return false;
}
/* tokens -> SDDL; false: malformed */
bool decompile(const BYTE *b, size_t n, std::string &out)
{
    if (n < 4 || memcmp(b, "artx", 4)) return false;
    auto build_str = [](std::initializer_list<std::string_view> parts, std::string &dst) -> bool {
        size_t need = 0;
        for (std::string_view sv : parts)
            if (!tt::checked_add(need, sv.size(), &need)) return false;
        if (!tt::try_str_reserve(dst, need)) return false;
        dst.clear();
        for (std::string_view sv : parts) dst.append(sv.data(), sv.size());
        return true;
    };
    std::vector<std::string> st;
    size_t i = 4;
    while (i < n) {
        BYTE t = b[i];
        if (t == 0) { i++; continue; }   /* padding */
        if (t >= 0x80 && t <= 0x93) {
            i++;
            const opdef *o = nullptr;
            for (const opdef &x : ops) if (x.tok == t) o = &x;
            if (!o) return false;
            if (o->kind == 2) {
                if (st.size() < 2) return false;
                std::string r = std::move(st.back()); st.pop_back();
                std::string l = std::move(st.back()), res;
                if (!build_str({ "(", l, " ", o->name, " ", r, ")" }, res)) return false;
                st.back() = std::move(res);
            } else {
                if (st.empty()) return false;
                std::string res;
                if (!build_str({ "(", o->name, " ", st.back(), ")" }, res)) return false;
                st.back() = std::move(res);
            }
            continue;
        }
        if (t == 0xa0 || t == 0xa1) {
            i++;
            if (st.size() < 2) return false;
            std::string r = std::move(st.back()); st.pop_back();
            std::string res;
            if (!build_str({ "(", st.back(), t == 0xa0 ? " && " : " || ", r, ")" }, res)) return false;
            st.back() = std::move(res);
            continue;
        }
        if (t == 0xa2) {
            i++;
            if (st.empty()) return false;
            std::string res;
            if (!build_str({ "(!", st.back(), ")" }, res)) return false;
            st.back() = std::move(res);
            continue;
        }
        std::string s;
        if (!lit_at(b, n, i, s)) return false;
        if (!tt::try_vec_grow(st, st.size() + 1u)) return false;
        st.push_back(std::move(s));
    }
    if (st.size() != 1) return false;
    if (!st[0].empty() && st[0][0] == '(') {
        out = std::move(st[0]);
        return true;
    }
    return build_str({ "(", st[0], ")" }, out);
}
}   /* namespace cond */
/* slack: what Windows' W length counts beyond the text (one per ACE; hex rights as their 10-character maximum) */
static bool sddl_put_acl(std::string &o, ULONG &slack, const ACL_ *acl, WORD ctrl, bool sacl, bool labels_only = false)
{
    if (ctrl & (sacl ? 0x2000 : 0x1000)) o += "P";
    if (ctrl & (sacl ? 0x0200 : 0x0100)) o += "AR";
    if (ctrl & (sacl ? 0x0800 : 0x0400)) o += "AI";
    if (!acl) { o += "NO_ACCESS_CONTROL"; return true; }
    std::vector<BYTE> own;
    if (!acl_copy(own, acl)) return false;
    const ACL_ *a = (const ACL_ *)own.data();
    const BYTE *next = (const BYTE *)(a + 1), *end = own.data() + a->AclSize;
    for (WORD i = 0; i < a->AceCount; i++) {
        if (end - next < 4) return false;
        const WORD size = tt_rd16_le(next + 2);
        if (size < 16 || size > end - next) return false;
        const BYTE *p = next, type = p[0], flags = p[1];
        next += size;
        bool callback = is_callback_ace_type(type);
        const char *tn = NULL;
        for (auto &t : sddl_ace_types) if (t.v == type) tn = t.n;
        if (!tn) return false;   /* resource attribute and other ACEs SDDL has no name for here */
        if (labels_only && type != 0x11) continue;
        const BYTE *sid = p + 8;
        const BYTE *guid[2] = { NULL, NULL };
        if (is_object_ace_type(type)) {
            DWORD of; memcpy(&of, p + 8, 4); sid = p + 12;
            if (of & 1) { guid[0] = sid; sid += 16; }
            if (of & 2) { guid[1] = sid; sid += 16; }
        }
        if (sid + 8 > p + size || !sid_valid(sid) || sid + sid_len(sid) > p + size) return false;
        o += "("; o += tn; o += ";";
        for (auto &f : sddl_ace_flags) if (flags & f.v) o += f.n;
        o += ";";
        DWORD mask; memcpy(&mask, p + 4, 4);
        size_t at = o.size();
        sddl_put_rights(o, mask, type == 0x11);
        if (o.compare(at, 2, "0x") == 0) slack += (ULONG)(10 - (o.size() - at));
        slack++;
        o += ";";
        for (int g = 0; g < 2; g++) {
            if (guid[g]) {
                DWORD d1; WORD d2, d3; memcpy(&d1, guid[g], 4); memcpy(&d2, guid[g] + 4, 2); memcpy(&d3, guid[g] + 6, 2);
                const BYTE *q = guid[g] + 8;
                char b[40];
                snprintf(b, sizeof b, "%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x", d1, d2, d3, q[0], q[1], q[2], q[3], q[4], q[5], q[6], q[7]);
                o += b;
            }
            o += ";";
        }
        if (!sddl_put_sid(o, sid)) return false;
        if (callback && sid + sid_len(sid) < p + size) {
            std::string c;
            if (!cond::decompile(sid + sid_len(sid), p + size - (sid + sid_len(sid)), c)) return false;
            o += ";"; o += c;
        }
        o += ")";
    }
    return true;
}
static bool sd_to_sddl(const SD_ *sd, DWORD what, std::string &o, DWORD *err, ULONG &slack)
{
    void *part[4] = {};
    BYTE rev = 0; WORD ctrl = 0;
    if (!probe_sd_hdr(sd, &rev, &ctrl, part)) { *err = ERROR_NOACCESS; return false; }
    if (rev != 1) { *err = ERROR_INVALID_SECURITY_DESCR; return false; }
    sid_buf sid;
    if ((what & 1) && part[0]) { if (!sid_copy(sid, part[0]) || !sid_valid(sid.b)) { *err = ERROR_INVALID_SID; return false; } o += "O:"; if (!sddl_put_sid(o, sid.b)) { *err = ERROR_NOT_ENOUGH_MEMORY; return false; } }
    if ((what & 2) && part[1]) { if (!sid_copy(sid, part[1]) || !sid_valid(sid.b)) { *err = ERROR_INVALID_SID; return false; } o += "G:"; if (!sddl_put_sid(o, sid.b)) { *err = ERROR_NOT_ENOUGH_MEMORY; return false; } }
    if ((what & 4) && (ctrl & 0x4)) { o += "D:"; if (!sddl_put_acl(o, slack, (const ACL_ *)part[3], ctrl, false)) { *err = ERROR_INVALID_ACL; return false; } }
    if ((what & 0x18) && (ctrl & 0x10)) {   /* the SACL, or only its labels (LABEL_SECURITY_INFORMATION) */
        o += "S:";
        if (!sddl_put_acl(o, slack, (const ACL_ *)part[2], ctrl, true, !(what & 8))) { *err = ERROR_INVALID_ACL; return false; }
    }
    return true;
}
static bool sd_to_sddl_checked(const SD_ *sd, DWORD rev, DWORD what, void *out, ULONG *len, std::string &o, ULONG &slack)
{
    if (!sd || !out) { tt_set_last_error(ERROR_INVALID_PARAMETER); return false; }
    if (rev != 1) { tt_set_last_error(1305 /* ERROR_UNKNOWN_REVISION */); return false; }
    if (!tt_mem_writable(out, sizeof(void *)) || (len && !tt_mem_writable(len, sizeof(*len)))) {
        tt_set_last_error(ERROR_NOACCESS); return false;
    }
    DWORD err = 0;
    if (!sd_to_sddl(sd, what, o, &err, slack)) { tt_set_last_error(err); return false; }
    return true;
}
static WINAPI BOOL tt_ConvertSecurityDescriptorToStringSecurityDescriptorW(const SD_ *sd, DWORD rev, DWORD what, WCHAR **out, ULONG *len)
{
    std::string o;
    ULONG slack = 0;
    if (!sd_to_sddl_checked(sd, rev, what, out, len, o, slack)) return FALSE;
    std::u16string u16 = tt_utf8_to_u16(o);
    /* sized from the reported estimate below, as Windows, so a caller copying *len characters stays inside the block */
    WCHAR *w = (WCHAR *)tt_local_alloc((u16.size() + std::max<ULONG>(slack, 1)) * 2, true);
    if (!w) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    memcpy(w, u16.c_str(), (u16.size() + 1) * sizeof(WCHAR));
    /* Windows' size estimate, not the text: no terminator, one more per ACE, hex rights at 10 characters
     * (Win11 26100: "" 0, "D:" 2, "D:P(A;OICI;FA;;;SY)(A;;0x1200a9;;;BU)" 41) */
    ULONG out_len = (ULONG)u16.size() + slack;
    if (!tt_mem_writable(out, sizeof(*out)) || (len && !tt_mem_writable(len, sizeof(*len))) ||
        (len && !tt_poke(len, out_len)) || !tt_poke(out, w)) {
        tt_heap_free(w);
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    tt_set_last_error(0);
    return TRUE;
}
static WINAPI BOOL tt_ConvertSecurityDescriptorToStringSecurityDescriptorA(const SD_ *sd, DWORD rev, DWORD what, char **out, ULONG *len)
{
    std::string o;
    ULONG slack = 0;
    if (!sd_to_sddl_checked(sd, rev, what, out, len, o, slack)) return FALSE;
    std::string acp = tt_u16_to_acp(tt_utf8_to_u16(o));
    char *a = (char *)tt_local_alloc(acp.size() + 1, false);
    if (!a) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    memcpy(a, acp.c_str(), acp.size() + 1);
    ULONG out_len = (ULONG)acp.size() + 1;
    if (!tt_mem_writable(out, sizeof(*out)) || (len && !tt_mem_writable(len, sizeof(*len))) ||
        (len && !tt_poke(len, out_len)) || !tt_poke(out, a)) {
        tt_heap_free(a);
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    tt_set_last_error(0);
    return TRUE;
}

/* ------------------------------------------------------------------ trustees and explicit access (aclapi) */

struct TRUSTEE_W_ { TRUSTEE_W_ *pMultipleTrustee; int MultipleTrusteeOperation, TrusteeForm, TrusteeType; WCHAR *ptstrName; };
struct EXPLICIT_ACCESS_W_ { DWORD grfAccessPermissions; int grfAccessMode; DWORD grfInheritance; TRUSTEE_W_ Trustee; };
TT_ASSERT64(sizeof(TRUSTEE_W_) == 32 && sizeof(EXPLICIT_ACCESS_W_) == 48, "aclapi layouts");
enum { TRUSTEE_IS_SID = 0, TRUSTEE_IS_NAME = 1 };
enum { NOT_USED_ACCESS, GRANT_ACCESS, SET_ACCESS, DENY_ACCESS, REVOKE_ACCESS, SET_AUDIT_SUCCESS, SET_AUDIT_FAILURE };

static WINAPI TT_NOSP void tt_BuildTrusteeWithSidW(TRUSTEE_W_ *t, void *sid)
{
    TRUSTEE_W_ tmp = { NULL, 0, TRUSTEE_IS_SID, 0, (WCHAR *)sid };
    if (t && tt_mem_writable(t, sizeof tmp)) tt_poke_copy(t, &tmp, sizeof tmp);
}
static WINAPI TT_NOSP void tt_BuildTrusteeWithNameW(TRUSTEE_W_ *t, WCHAR *name)
{
    TRUSTEE_W_ tmp = { NULL, 0, TRUSTEE_IS_NAME, 0, name };
    if (t && tt_mem_writable(t, sizeof tmp)) tt_poke_copy(t, &tmp, sizeof tmp);
}
static WINAPI TT_NOSP void tt_BuildExplicitAccessWithNameW(EXPLICIT_ACCESS_W_ *e, WCHAR *name, DWORD perms, int mode, DWORD inherit)
{
    EXPLICIT_ACCESS_W_ tmp = { perms, mode, inherit, { NULL, 0, TRUSTEE_IS_NAME, 0, name } };
    if (e && tt_mem_writable(e, sizeof tmp)) tt_poke_copy(e, &tmp, sizeof tmp);
}
static WINAPI TT_NOSP int tt_GetTrusteeFormW(TRUSTEE_W_ *t) { TRUSTEE_W_ tmp{}; return (t && tt_peek_copy(&tmp, t, sizeof tmp)) ? tmp.TrusteeForm : 2 /* TRUSTEE_BAD_FORM */; }
static WINAPI TT_NOSP WCHAR *tt_GetTrusteeNameW(TRUSTEE_W_ *t) { TRUSTEE_W_ tmp{}; return (t && tt_peek_copy(&tmp, t, sizeof tmp)) ? tmp.ptstrName : NULL; }
/* the A forms: TRUSTEE_A has the same layout with a char * name */
static WINAPI TT_NOSP void tt_BuildTrusteeWithSidA(TRUSTEE_W_ *t, void *sid) { tt_BuildTrusteeWithSidW(t, sid); }
static WINAPI TT_NOSP void tt_BuildTrusteeWithNameA(TRUSTEE_W_ *t, char *name) { tt_BuildTrusteeWithNameW(t, (WCHAR *)name); }
static WINAPI TT_NOSP void tt_BuildExplicitAccessWithNameA(EXPLICIT_ACCESS_W_ *e, char *name, DWORD perms, int mode, DWORD inherit) { tt_BuildExplicitAccessWithNameW(e, (WCHAR *)name, perms, mode, inherit); }
static WINAPI TT_NOSP int tt_GetTrusteeFormA(TRUSTEE_W_ *t) { return tt_GetTrusteeFormW(t); }
static WINAPI TT_NOSP char *tt_GetTrusteeNameA(TRUSTEE_W_ *t) { return (char *)tt_GetTrusteeNameW(t); }
static WINAPI TT_NOSP int tt_GetTrusteeTypeW(TRUSTEE_W_ *t) { TRUSTEE_W_ tmp{}; return (t && tt_peek_copy(&tmp, t, sizeof tmp)) ? tmp.TrusteeType : 0 /* TRUSTEE_IS_UNKNOWN */; }
static WINAPI TT_NOSP int tt_GetTrusteeTypeA(TRUSTEE_W_ *t) { return tt_GetTrusteeTypeW(t); }
/* the SID a trustee names: a SID, "CURRENT_USER", or an account name */
static bool trustee_sid(const TRUSTEE_W_ *trustee, sid_buf &out)
{
    TRUSTEE_W_ copy{};
    if (!trustee || !tt_peek_copy(&copy, trustee, sizeof copy)) return false;
    const TRUSTEE_W_ *t = &copy;
    if (!t->ptstrName) return false;
    if (t->TrusteeForm == TRUSTEE_IS_SID) return sid_copy(out, t->ptstrName);
    if (t->TrusteeForm != TRUSTEE_IS_NAME) return false;
    std::u16string name;
    if (!tt_peek_guest_wstr(t->ptstrName, name)) return false;
    static const WCHAR cu[] = { 'C','U','R','R','E','N','T','_','U','S','E','R',0 };
    if (name.size() == 12 && memcmp(name.data(), cu, 12 * sizeof(WCHAR)) == 0) { out = user_sid(); return true; }
    DWORD sl = sizeof out.b, dl = 64; WCHAR dom[64]; int use;
    return tt_LookupAccountNameW(NULL, (const WCHAR *)name.c_str(), out.b, &sl, dom, &dl, &use);
}
/* Windows' merge: REVOKE and SET drop the trustee's existing explicit ACEs; new denies go first,
 * then the kept explicit ACEs, new grants, and finally the inherited ACEs */
static WINAPI DWORD tt_GetExplicitEntriesFromAclW(ACL_ *acl, ULONG *count, EXPLICIT_ACCESS_W_ **out)
{
    if (!count || !out || !tt_mem_writable(count, sizeof(*count)) || !tt_mem_writable(out, sizeof(*out)))
        return ERROR_INVALID_PARAMETER;
    if (!tt_poke(count, (ULONG)0) || !tt_poke(out, (EXPLICIT_ACCESS_W_ *)NULL))
        return ERROR_INVALID_PARAMETER;
    if (!acl) return 0;   /* a NULL DACL: no entries */
    std::vector<BYTE> own;
    if (!acl_copy(own, acl)) return ERROR_INVALID_ACL;
    acl = (ACL_ *)own.data();
    std::vector<const BYTE *> aces;
    size_t sidbytes = 0;
    const BYTE *p = (const BYTE *)(acl + 1), *end = (const BYTE *)acl + acl->AclSize;
    for (WORD i = 0; i < acl->AceCount; i++) {
        if ((size_t)(end - p) < 8) return ERROR_INVALID_ACL;
        WORD sz; memcpy(&sz, p + 2, 2);
        if (sz < 8 || (size_t)sz > (size_t)(end - p)) return ERROR_INVALID_ACL;
        if (!(p[1] & 0x10 /* INHERITED_ACE */) && p[0] <= 3) {
            if (sz < 16 || !sid_valid(p + 8) || 8u + sid_len(p + 8) > sz) return ERROR_INVALID_ACL;
            if (!tt::try_vec_grow(aces, aces.size() + 1u)) return 8 /* ERROR_NOT_ENOUGH_MEMORY */;
            aces.push_back(p);
            sidbytes += (sid_len(p + 8) + 7) & ~7u;
        }
        p += sz;
    }
    if (aces.empty()) return 0;
    BYTE *block = (BYTE *)tt_local_alloc(sizeof(EXPLICIT_ACCESS_W_) * aces.size() + sidbytes, true);
    if (!block) return 8 /* ERROR_NOT_ENOUGH_MEMORY */;
    EXPLICIT_ACCESS_W_ *e = (EXPLICIT_ACCESS_W_ *)block;
    BYTE *sids = block + sizeof(EXPLICIT_ACCESS_W_) * aces.size();
    for (size_t i = 0; i < aces.size(); i++) {
        const BYTE *a = aces[i];
        DWORD l = sid_len(a + 8), mask;
        memcpy(&mask, a + 4, 4);
        memcpy(sids, a + 8, l);
        e[i].grfAccessPermissions = mask;
        e[i].grfAccessMode = a[0] == 0 ? GRANT_ACCESS : a[0] == 1 ? DENY_ACCESS : (a[1] & 0x40) ? SET_AUDIT_SUCCESS : SET_AUDIT_FAILURE;
        e[i].grfInheritance = a[1] & 0x1F;
        e[i].Trustee.TrusteeForm = TRUSTEE_IS_SID; e[i].Trustee.TrusteeType = 0 /* TRUSTEE_IS_UNKNOWN */;
        e[i].Trustee.ptstrName = (WCHAR *)sids;
        sids += (l + 7) & ~7u;
    }
    ULONG n_out = (ULONG)aces.size();
    if (!tt_mem_writable(count, sizeof(*count)) || !tt_mem_writable(out, sizeof(*out)) ||
        !tt_poke(count, n_out) || !tt_poke(out, e)) {
        tt_heap_free(block);
        return ERROR_INVALID_PARAMETER;
    }
    return 0;
}
static WINAPI DWORD tt_SetEntriesInAclW(ULONG n, EXPLICIT_ACCESS_W_ *entries, ACL_ *old, ACL_ **out)
{
    size_t ebytes = 0;
    if (!out || !tt_mem_writable(out, sizeof(*out)) ||
        (n && (!entries || !tt::checked_mul((size_t)n, sizeof(*entries), &ebytes) || !tt_mem_readable(entries, ebytes))))
        return ERROR_INVALID_PARAMETER;
    if (!tt_poke(out, (ACL_ *)NULL)) return ERROR_INVALID_PARAMETER;
    std::vector<BYTE> old_copy;
    if (old) {
        if (!acl_copy(old_copy, old)) return ERROR_INVALID_PARAMETER;
        old = (ACL_ *)old_copy.data();
    }
    if (!n && !old) return 0;   /* nothing at all: a NULL ACL */
    struct entry { EXPLICIT_ACCESS_W_ e; sid_buf sid; };
    std::vector<entry> own;
    if (n) {
        if (!tt::try_vec_grow(own, n)) return ERROR_NOT_ENOUGH_MEMORY;
        own.resize(n);
    }
    for (ULONG i = 0; i < n; i++) {
        EXPLICIT_ACCESS_W_ &e = own[i].e;
        if (!tt_peek_copy(&e, &entries[i], sizeof e)) return ERROR_INVALID_PARAMETER;
        /* an unknown ACCESS_MODE fails before the entry's trustee is looked up (Win11 26100) */
        if ((unsigned)e.grfAccessMode > SET_AUDIT_FAILURE) return ERROR_INVALID_PARAMETER;
        if (e.grfAccessMode == NOT_USED_ACCESS) continue;
        const TRUSTEE_W_ &t = e.Trustee;
        /* TRUSTEE_BAD_FORM, or a multiple-trustee operation on a name (a SID form ignores the field) */
        if (t.TrusteeForm == 2 || (t.TrusteeForm == TRUSTEE_IS_NAME && t.MultipleTrusteeOperation != 0)) return ERROR_INVALID_PARAMETER;
        if (!trustee_sid(&t, own[i].sid)) return 1332;   /* ERROR_NONE_MAPPED */
    }
    struct ace { const BYTE *raw; WORD raw_len; BYTE type, flags; DWORD mask; const void *sid; };
    std::vector<ace> deny, keep_deny, keep, grant, inherited;
    if (old) {
        const BYTE *p = (const BYTE *)(old + 1), *end = (const BYTE *)old + old->AclSize;
        bool seen_non_deny = false;
        for (WORD i = 0; i < old->AceCount; i++) {
            if ((size_t)(end - p) < 8) return ERROR_INVALID_PARAMETER;
            WORD sz; memcpy(&sz, p + 2, 2);
            if (sz < 8 || (size_t)sz > (size_t)(end - p)) return ERROR_INVALID_PARAMETER;
            if (is_object_ace_type(p[0]) && sz < 12) return ERROR_INVALID_PARAMETER;
            size_t at = ace_sid_at(p);
            const BYTE *sid = (at && at + 8u <= sz && sid_valid(p + at) && at + sid_len(p + at) <= sz) ? p + at : nullptr;
            ace a = { p, sz, p[0], p[1], 0, sid };
            if (a.flags & 0x10 /* INHERITED_ACE */) {
                if (!tt::try_vec_grow(inherited, inherited.size() + 1u)) return ERROR_NOT_ENOUGH_MEMORY;
                inherited.push_back(a); p += sz; continue;
            }
            DWORD mask; memcpy(&mask, p + 4, 4);
            a.mask = mask;
            bool drop = !mask;   /* an old explicit ACE that grants or denies nothing is not carried over (Win11 26100) */
            if (sid) {
                for (ULONG k = 0; k < n && !drop; k++) {
                    int mode = own[k].e.grfAccessMode;
                    if ((mode == SET_ACCESS || (mode == REVOKE_ACCESS && (a.type == 0 || a.type == 5))) && sid_eq(own[k].sid.b, sid))
                        drop = true;
                }
            }
            if (!drop) {
                if ((a.type == 1 || a.type == 6) && !seen_non_deny) {
                    if (!tt::try_vec_grow(keep_deny, keep_deny.size() + 1u)) return ERROR_NOT_ENOUGH_MEMORY;
                    keep_deny.push_back(a);
                } else {
                    seen_non_deny = true;
                    if (!tt::try_vec_grow(keep, keep.size() + 1u)) return ERROR_NOT_ENOUGH_MEMORY;
                    keep.push_back(a);
                }
            }
            p += sz;
        }
    }
    auto merge_into = [](std::initializer_list<std::vector<ace> *> lists, const ace &in) -> bool {
        for (std::vector<ace> *v : lists) {
            for (ace &x : *v) {
                if (x.type == in.type && x.flags == in.flags && x.sid && sid_eq(x.sid, in.sid)) {
                    x.mask |= in.mask;
                    x.raw = nullptr;
                    x.raw_len = 0;
                    return true;
                }
            }
        }
        return false;
    };
    for (const entry &en : own) {
        BYTE flags = (BYTE)(en.e.grfInheritance & 0x1F);
        ace a = { nullptr, 0, 0, flags, en.e.grfAccessPermissions, en.sid.b };
        switch (en.e.grfAccessMode) {
        case GRANT_ACCESS: case SET_ACCESS:
            if (!merge_into({ &grant, &keep }, a)) {
                if (!tt::try_vec_grow(grant, grant.size() + 1)) return ERROR_NOT_ENOUGH_MEMORY;
                grant.push_back(a);
            }
            break;
        case DENY_ACCESS:
            a.type = 1;
            if (!merge_into({ &deny, &keep_deny, &keep }, a)) {
                if (!tt::try_vec_grow(deny, deny.size() + 1)) return ERROR_NOT_ENOUGH_MEMORY;
                deny.push_back(a);
            }
            break;
        case SET_AUDIT_SUCCESS: case SET_AUDIT_FAILURE:
            a.type = 2;
            a.flags |= en.e.grfAccessMode == SET_AUDIT_SUCCESS ? 0x40 : 0x80;
            if (!merge_into({ &grant, &keep }, a)) {
                if (!tt::try_vec_grow(grant, grant.size() + 1)) return ERROR_NOT_ENOUGH_MEMORY;
                grant.push_back(a);
            }
            break;
        default: break;
        }
    }
    size_t size = sizeof(ACL_), total_aces = 0;
    BYTE rev = old ? old->AclRevision : 2;
    for (auto *v : { &deny, &keep_deny, &grant, &keep, &inherited }) {
        for (const ace &a : *v) {
            size += a.raw ? (size_t)a.raw_len : (size_t)(8u + sid_len(a.sid));
            total_aces++;
            if (a.raw) {
                if (is_object_ace_type(a.type) && rev < 4) rev = 4;
                else if (a.type == 4 && rev < 3) rev = 3;
            }
        }
    }
    if (size > 0xFFFCu || total_aces > 0xFFFFu) return 1344 /* ERROR_ALLOTTED_SPACE_EXCEEDED */;
    ACL_ *acl = (ACL_ *)tt_local_alloc(size, true);
    if (!acl) return ERROR_NOT_ENOUGH_MEMORY;
    if (!tt_InitializeAcl(acl, (DWORD)size, rev)) {
        DWORD err = tt_get_last_error();
        tt_heap_free(acl);
        return err ? err : ERROR_INVALID_PARAMETER;
    }
    BYTE *e = (BYTE *)(acl + 1);   /* size above is the sum of just these */
    for (auto *v : { &deny, &keep_deny, &grant, &keep, &inherited }) {
        for (const ace &a : *v) {
            WORD l = a.raw_len;
            if (a.raw) memcpy(e, a.raw, l);
            else {
                l = (WORD)(8u + sid_len(a.sid));
                e[0] = a.type; e[1] = a.flags; tt_wr16_le(e + 2, l); tt_wr32_le(e + 4, a.mask);
                memcpy(e + 8, a.sid, l - 8u);
            }
            e += l;
        }
    }
    acl->AceCount = (WORD)total_aces;
    if (!tt_poke(out, acl)) {
        tt_heap_free(acl);
        return ERROR_INVALID_PARAMETER;
    }
    return 0;
}
static WINAPI DWORD tt_BuildSecurityDescriptorW(TRUSTEE_W_ *owner, TRUSTEE_W_ *group, ULONG nacc, EXPLICIT_ACCESS_W_ *acc,
                                                 ULONG naud, EXPLICIT_ACCESS_W_ *aud, SD_ *old, ULONG *size, void **out)
{
    size_t acc_bytes = 0, aud_bytes = 0;
    if (!size || !out || !tt_mem_writable(size, sizeof(*size)) || !tt_mem_writable(out, sizeof(*out)) ||
        (nacc && (!acc || !tt::checked_mul((size_t)nacc, sizeof(*acc), &acc_bytes) || !tt_mem_readable(acc, acc_bytes))) ||
        (naud && (!aud || !tt::checked_mul((size_t)naud, sizeof(*aud), &aud_bytes) || !tt_mem_readable(aud, aud_bytes))))
        return ERROR_INVALID_PARAMETER;
    if ((owner && !tt_mem_readable(owner, sizeof(*owner))) || (group && !tt_mem_readable(group, sizeof(*group))))
        return ERROR_INVALID_PARAMETER;
    sd_snap own;
    sd_view sv = {};
    if (old) {
        BYTE ohdr[20];
        if (!tt_peek_copy(ohdr, old, 20)) return ERROR_INVALID_SECURITY_DESCR;
        if (ohdr[0] != 1 || !(tt_rd16_le(ohdr + 2) & 0x8000)) return ERROR_INVALID_SECURITY_DESCR;
        NTSTATUS pst = 0;
        bool bad_acl = false;
        if (!sd_copy(own, old, &pst, &bad_acl)) return bad_acl ? ERROR_INVALID_ACL : ERROR_INVALID_SECURITY_DESCR;
        sv = own;
        sv.ctrl = (WORD)(sv.ctrl & ~0x8000);
    }
    sid_buf ow, gr;
    if (owner) { if (!trustee_sid(owner, ow)) return 1332; sv.part[0] = ow.b; }
    if (group) { if (!trustee_sid(group, gr)) return 1332; sv.part[1] = gr.b; }
    ACL_ *dacl = NULL, *sacl = NULL;
    DWORD e = tt_SetEntriesInAclW(nacc, acc, (ACL_ *)sv.part[3], &dacl);
    if (!e && naud) e = tt_SetEntriesInAclW(naud, aud, (ACL_ *)sv.part[2], &sacl);
    if (e) { if (dacl) tt_heap_free(dacl); return e; }
    sv.part[3] = (const BYTE *)dacl; sv.ctrl |= 0x4;
    if (sacl) { sv.part[2] = (const BYTE *)sacl; sv.ctrl |= 0x10; }
    DWORD n = self_relative_size(sv);
    BYTE *b = (BYTE *)tt_local_alloc(n, false);
    if (b) put_self_relative(b, sv);
    tt_heap_free(dacl); if (sacl) tt_heap_free(sacl);
    if (!b) return ERROR_NOT_ENOUGH_MEMORY;
    if (!tt_mem_writable(size, sizeof(*size)) || !tt_mem_writable(out, sizeof(*out)) ||
        !tt_poke(size, (ULONG)n) || !tt_poke(out, (void *)b)) {
        tt_heap_free(b);
        return ERROR_INVALID_PARAMETER;
    }
    return 0;
}
static DWORD trustee_name_a2w(const void *ansi_ptr, WCHAR **out)
{
    std::string s;
    bool oom = false;
    if (!tt_peek_guest_astr((const char *)ansi_ptr, s, false, &oom))
        return oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER;
    WCHAR *w = tt_acp2w(s.c_str(), -1);
    if (!w) return ERROR_NOT_ENOUGH_MEMORY;
    *out = w;
    return 0;
}
static WINAPI DWORD tt_BuildSecurityDescriptorA(TRUSTEE_W_ *owner, TRUSTEE_W_ *group, ULONG nacc, EXPLICIT_ACCESS_W_ *acc,
                                                 ULONG naud, EXPLICIT_ACCESS_W_ *aud, SD_ *old, ULONG *size, void **out)
{
    size_t acc_bytes = 0, aud_bytes = 0;
    if (!size || !out || !tt_mem_writable(size, sizeof(*size)) || !tt_mem_writable(out, sizeof(*out)) ||
        (nacc && (!acc || !tt::checked_mul((size_t)nacc, sizeof(*acc), &acc_bytes) || !tt_mem_readable(acc, acc_bytes))) ||
        (naud && (!aud || !tt::checked_mul((size_t)naud, sizeof(*aud), &aud_bytes) || !tt_mem_readable(aud, aud_bytes))))
        return ERROR_INVALID_PARAMETER;
    if ((owner && !tt_mem_readable(owner, sizeof(*owner))) || (group && !tt_mem_readable(group, sizeof(*group))))
        return ERROR_INVALID_PARAMETER;
    std::vector<WCHAR *> names;
    auto conv = [&](TRUSTEE_W_ &t) -> DWORD {
        if (t.TrusteeForm != TRUSTEE_IS_NAME || !t.ptstrName) return 0;
        WCHAR *w = nullptr;
        if (DWORD ce = trustee_name_a2w(t.ptstrName, &w)) return ce;
        if (!tt::try_vec_grow(names, names.size() + 1)) { free(w); return ERROR_NOT_ENOUGH_MEMORY; }
        t.ptstrName = w;
        names.push_back(w);
        return 0;
    };
    TRUSTEE_W_ ow = {}, gr = {};
    if (owner) {
        if (!tt_peek_copy(&ow, owner, sizeof ow)) return ERROR_INVALID_PARAMETER;
        if (DWORD ce = conv(ow)) { for (WCHAR *x : names) free(x); return ce; }
    }
    if (group) {
        if (!tt_peek_copy(&gr, group, sizeof gr)) { for (WCHAR *x : names) free(x); return ERROR_INVALID_PARAMETER; }
        if (DWORD ce = conv(gr)) { for (WCHAR *x : names) free(x); return ce; }
    }
    std::vector<EXPLICIT_ACCESS_W_> wacc;
    std::vector<EXPLICIT_ACCESS_W_> waud;
    if (nacc) {
        if (!tt::try_vec_grow(wacc, nacc)) { for (WCHAR *x : names) free(x); return ERROR_NOT_ENOUGH_MEMORY; }
        wacc.resize(nacc);
        if (!tt_peek_copy(wacc.data(), acc, acc_bytes)) { for (WCHAR *x : names) free(x); return ERROR_INVALID_PARAMETER; }
    }
    if (naud) {
        if (!tt::try_vec_grow(waud, naud)) { for (WCHAR *x : names) free(x); return ERROR_NOT_ENOUGH_MEMORY; }
        waud.resize(naud);
        if (!tt_peek_copy(waud.data(), aud, aud_bytes)) { for (WCHAR *x : names) free(x); return ERROR_INVALID_PARAMETER; }
    }
    for (EXPLICIT_ACCESS_W_ &e : wacc) {
        if (e.grfAccessMode == NOT_USED_ACCESS) continue;
        if (DWORD ce = conv(e.Trustee)) { for (WCHAR *x : names) free(x); return ce; }
    }
    for (EXPLICIT_ACCESS_W_ &e : waud) {
        if (e.grfAccessMode == NOT_USED_ACCESS) continue;
        if (DWORD ce = conv(e.Trustee)) { for (WCHAR *x : names) free(x); return ce; }
    }
    DWORD r = tt_BuildSecurityDescriptorW(owner ? &ow : NULL, group ? &gr : NULL,
                                          nacc, nacc ? wacc.data() : NULL, naud, naud ? waud.data() : NULL, old, size, out);
    for (WCHAR *x : names) free(x);
    return r;
}

/* the A forms: names converted, SIDs passed through (TRUSTEE_A has the same layout) */
static WINAPI DWORD tt_SetEntriesInAclA(ULONG n, EXPLICIT_ACCESS_W_ *entries, ACL_ *old, ACL_ **out)
{
    size_t ebytes = 0;
    if (!out || !tt_mem_writable(out, sizeof(*out)) ||
        (n && (!entries || !tt::checked_mul((size_t)n, sizeof(*entries), &ebytes) || !tt_mem_readable(entries, ebytes))))
        return ERROR_INVALID_PARAMETER;
    std::vector<EXPLICIT_ACCESS_W_> w;
    if (n) {
        if (!tt::try_vec_grow(w, n)) return ERROR_NOT_ENOUGH_MEMORY;
        w.resize(n);
        if (!tt_peek_copy(w.data(), entries, ebytes)) return ERROR_INVALID_PARAMETER;
    }
    std::vector<WCHAR *> names;
    for (EXPLICIT_ACCESS_W_ &e : w) {
        if (e.grfAccessMode == NOT_USED_ACCESS) continue;
        if (e.Trustee.TrusteeForm == TRUSTEE_IS_NAME && e.Trustee.ptstrName) {
            WCHAR *wn = nullptr;
            if (DWORD ce = trustee_name_a2w(e.Trustee.ptstrName, &wn)) { for (WCHAR *x : names) free(x); return ce; }
            if (!tt::try_vec_grow(names, names.size() + 1)) { free(wn); for (WCHAR *x : names) free(x); return ERROR_NOT_ENOUGH_MEMORY; }
            e.Trustee.ptstrName = wn;
            names.push_back(wn);
        }
    }
    DWORD r = tt_SetEntriesInAclW(n, n ? w.data() : NULL, old, out);
    for (WCHAR *x : names) free(x);
    return r;
}
/* GetEffectiveRightsFromAcl: the rights the ACL grants a trustee, ACEs in order (a right denied
 * before it is granted stays denied). The trustee's groups count: Everyone always, the token's
 * groups for the current user. A NULL ACL grants everything. */
static WINAPI DWORD tt_GetEffectiveRightsFromAclW(ACL_ *acl, TRUSTEE_W_ *t, DWORD *mask)
{
    if (!t || !mask || !tt_mem_readable(t, sizeof(*t)) || !tt_mem_writable(mask, sizeof(*mask))) return ERROR_INVALID_PARAMETER;
    sid_buf who;
    if (!trustee_sid(t, who)) return 1332;   /* ERROR_NONE_MAPPED */
    if (!acl) { return tt_poke(mask, (DWORD)0x1FFFFFu) ? 0 : ERROR_INVALID_PARAMETER; }   /* STANDARD_RIGHTS_ALL | SPECIFIC_RIGHTS_ALL */
    std::vector<BYTE> own;
    if (!acl_copy(own, acl)) return ERROR_INVALID_ACL;
    acl = (ACL_ *)own.data();
    std::vector<sid_buf> allow_sids{ who, make_sid(1, { 0 }) }, deny_sids{ who, make_sid(1, { 0 }) };
    sid_buf me = user_sid();
    if (sid_eq(who.b, me.b)) {
        group_def g[16]; int ng = token_groups(g);
        for (int i = 0; i < ng; i++) {
            if (g[i].attrs & 0x20) continue;   /* the integrity label is no group */
            if (g[i].attrs & 4) allow_sids.push_back(g[i].sid);   /* SE_GROUP_ENABLED */
            if (g[i].attrs & 0x14) deny_sids.push_back(g[i].sid); /* enabled or deny-only */
        }
    }
    auto in = [](const std::vector<sid_buf> &v, const void *sid) { for (const sid_buf &x : v) if (sid_eq(x.b, sid)) return true; return false; };
    DWORD allowed = 0, denied = 0;
    const BYTE *p = (const BYTE *)(acl + 1), *end = (const BYTE *)acl + acl->AclSize;
    for (WORD i = 0; i < acl->AceCount; i++) {
        if ((size_t)(end - p) < 8) return ERROR_INVALID_ACL;
        WORD sz; memcpy(&sz, p + 2, 2);
        if (sz < 8 || (size_t)sz > (size_t)(end - p)) return ERROR_INVALID_ACL;
        if (!(p[1] & 0x08) && p[0] <= 1 && sz >= 16) {   /* INHERIT_ONLY_ACE: applies to children only */
            DWORD m; memcpy(&m, p + 4, 4);
            const BYTE *sid = p + 8;
            if (sid_valid(sid) && 8u + sid_len(sid) <= sz) {
                if (p[0] == 0 && in(allow_sids, sid)) allowed |= m & ~denied;
                else if (p[0] == 1 && in(deny_sids, sid)) denied |= m & ~allowed;
            }
        }
        p += sz;
    }
    return tt_poke(mask, allowed) ? 0 : ERROR_INVALID_PARAMETER;
}
static WINAPI DWORD tt_GetEffectiveRightsFromAclA(ACL_ *acl, TRUSTEE_W_ *t, DWORD *mask)
{
    if (!t || !mask || !tt_mem_writable(mask, sizeof(*mask))) return ERROR_INVALID_PARAMETER;
    TRUSTEE_W_ w{};
    if (!tt_peek_copy(&w, t, sizeof w)) return ERROR_INVALID_PARAMETER;
    WCHAR *n = nullptr;
    if (w.TrusteeForm == TRUSTEE_IS_NAME && w.ptstrName) {
        if (DWORD ce = trustee_name_a2w(w.ptstrName, &n)) return ce;
        w.ptstrName = n;
    }
    DWORD r = tt_GetEffectiveRightsFromAclW(acl, &w, mask);
    free(n);
    return r;
}
/* GetWindowsAccountDomainSid: S-1-5-21-a-b-c of an account SID */
static WINAPI BOOL tt_GetWindowsAccountDomainSid(const void *sid, void *dom, DWORD *size)
{
    sid_buf sb;
    if (!sid_copy(sb, sid)) { tt_set_last_error(ERROR_INVALID_SID); return FALSE; }
    DWORD cap = 0;
    if (!size || !tt_mem_writable(size, sizeof *size) || !tt_peek_copy(&cap, size, sizeof cap)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    const BYTE *b = sb.b;
    static const BYTE nt[6] = { 0, 0, 0, 0, 0, 5 };
    DWORD first = 0;
    if (b[1] >= 1) memcpy(&first, b + 8, 4);
    if (b[1] < 4 || memcmp(b + 2, nt, 6) || first != 21) { tt_set_last_error(1257 /* ERROR_NON_ACCOUNT_SID */); return FALSE; }
    if (cap < 24) { tt_poke(size, (DWORD)24); tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    if (!dom || !tt_mem_writable(dom, 24)) { tt_poke(size, (DWORD)24); tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    BYTE out_sid[24];
    memcpy(out_sid, b, 24);
    out_sid[1] = 4;
    if (!tt_poke_copy(dom, out_sid, 24) || !tt_poke(size, (DWORD)24)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return TRUE;
}

TT_EXPORTS("advapi32", security_aclapi, TT_X(GetSecurityDescriptorSacl), TT_X(GetSecurityDescriptorOwner), TT_X(GetSecurityDescriptorGroup),
    TT_X(GetSecurityDescriptorControl), TT_X(SetSecurityDescriptorControl), TT_X(MakeSelfRelativeSD), TT_X(BuildTrusteeWithSidW),
    TT_X(BuildTrusteeWithNameW), TT_X(BuildExplicitAccessWithNameW), TT_X(GetTrusteeFormW), TT_X(GetTrusteeNameW), TT_X(BuildTrusteeWithSidA),
    TT_X(BuildTrusteeWithNameA), TT_X(BuildExplicitAccessWithNameA), TT_X(GetTrusteeFormA), TT_X(GetTrusteeNameA), TT_X(GetTrusteeTypeW),
    TT_X(GetTrusteeTypeA), TT_X(BuildSecurityDescriptorA), TT_X(BuildSecurityDescriptorW), TT_X(GetSecurityDescriptorDacl), TT_X(GetAclInformation), TT_X(MakeAbsoluteSD),
    TT_X(GetExplicitEntriesFromAclW), { "GetExplicitEntriesFromAclA", (void *)tt_GetExplicitEntriesFromAclW },   /* SID trustees only: the same layout */
    TT_X(ConvertSecurityDescriptorToStringSecurityDescriptorW), TT_X(ConvertSecurityDescriptorToStringSecurityDescriptorA), TT_X(SetEntriesInAclW),
    TT_X(SetEntriesInAclA), TT_X(GetEffectiveRightsFromAclW), TT_X(GetEffectiveRightsFromAclA), TT_X(GetWindowsAccountDomainSid))
