/* security_sd.cpp: SDDL, account lookup, security descriptors and ACLs (split from security.cpp) */
#include "security_internal.h"
#include "util/fd_io.h"
#include "util/guid.h"
#include "util/k32_alloc.h"
#include "util/keep_errno.h"
#include "util/sd_tail.h"
#include "util/sid.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/peek_len.h"
#include "util/str_conv.h"
#include "util/try_alloc.h"
#include <fcntl.h>
#include <openssl/sha.h>

#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

/* ------------------------------------------------------------------ SDDL */


/* a number as wcstoul(base 0) reads it: 0x... hex, 0... octal, else decimal; saturates at ULONG_MAX */
static bool sddl_num(const char *&p, uint64_t *v, uint64_t max, bool octal = true)
{
    if (!isdigit((unsigned char)*p)) return false;
    int base = 10;
    if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X') && isxdigit((unsigned char)p[2])) { base = 16; p += 2; }
    else if (p[0] == '0' && octal) base = 8;   /* rights only: SID parts with a leading 0 stay decimal */
    uint64_t r = 0;
    for (;; p++) {
        int d = tt_hex_val((unsigned char)*p);
        if (d < 0 || d >= base) break;
        r = r * base + d;
        if (r > max) r = max + 1;
    }
    *v = r > max ? max : r;
    return true;
}
/* "S-R-I-S..." (numbers decimal or 0x hex) into out, which has room for max_sub sub-authorities. p moves past it. */
static bool sid_text(const char *&p, BYTE *out, int max_sub)
{
    return tt_sid_parse_prefix_a(p, out, max_sub, TT_SID_PARSE_ANY_REV | TT_SID_PARSE_SATURATE);
}
/* one SID: "S-R-I-S..." or a two-letter alias (any case). p moves past it. */
bool tt_sec::sddl_sid(const char *&p, sid_buf *out)
{
    if ((p[0] == 'S' || p[0] == 's') && p[1] == '-') return sid_text(p, out->b, 15);
    if (!isalpha((unsigned char)p[0]) || !isalpha((unsigned char)p[1])) return false;
    if (!strncasecmp(p, "UD", 2)) { *out = make_sid(5, { 84, 0, 0, 0, 0, 0 }); p += 2; return true; }   /* SDDL_USER_MODE_DRIVERS */
    for (const wk &w : known) if (w.alias && !strncasecmp(p, w.alias, 2)) { *out = wk_sid(w); p += 2; return true; }
    /* On a standalone (non-domain-joined) Windows machine, only local-machine account domain aliases
     * (LA=500, LG=501) resolve; AD domain aliases (DA, DU, DG, ...) fail with ERROR_INVALID_SID (Win11 26100). */
    for (auto &d : domain_rids) if (!strncasecmp(p, d.alias, 2)) {
        if (d.rid != 500 && d.rid != 501) return false;
        *out = account_domain_sid();
        memcpy(out->b + 8 + 4 * out->b[1], &d.rid, 4); out->b[1]++;
        p += 2;
        return true;
    }
    return false;
}
static BOOL convert_string_sid_impl(const char *s, void **out)
{
    /* Win11 26100 converts more than 15 sub-authorities into a SID that IsValidSid then rejects */
    BYTE b[8 + 4 * 255];
    sid_buf a;
    const char *p = s;
    bool ok;
    if ((s[0] == 'S' || s[0] == 's') && s[1] == '-') ok = sid_text(p, b, 255);
    else if ((ok = sddl_sid(p, &a))) memcpy(b, a.b, sid_len(a.b));
    if (!ok || *p) { tt_set_last_error(ERROR_INVALID_SID); return FALSE; }
    DWORD l = 8 + 4 * (DWORD)b[1];
    void *m = tt_local_alloc(l, false);
    if (!m) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    memcpy(m, b, l);
    if (!tt_poke(out, m)) { tt_LocalFree(m); tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    tt_set_last_error(0);
    return TRUE;
}
static WINAPI BOOL tt_ConvertStringSidToSidA(const char *s, void **out)
{
    if (!s || !out) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_mem_writable(out, sizeof *out)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    std::string copy;
    bool oom = false;
    if (!tt_peek_guest_astr(s, copy, false, &oom)) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : 998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    return convert_string_sid_impl(copy.c_str(), out);
}
static WINAPI BOOL tt_ConvertStringSidToSidW(const WCHAR *s, void **out)
{
    if (!s || !out) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_mem_writable(out, sizeof *out)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    std::u16string snap;
    bool oom = false;
    if (!tt_peek_guest_wstr(s, snap, false, &oom)) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : 998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    std::string a;
    if (!tt_u16_to_utf8(snap, a)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    return convert_string_sid_impl(a.c_str(), out);
}
bool tt_sec::is_object_ace_type(BYTE t) { return (t >= 5 && t <= 8) || t == 0xB || t == 0xC || t == 0xF || t == 0x10; }
bool tt_sec::is_callback_ace_type(BYTE t) { return t >= 9 && t <= 0x10; }
static void skip_sp(const char *&p, const char *e) { while (p < e && *p == ' ') p++; }
static bool sddl_guid(const char *p, BYTE *g)
{
    uint8_t raw[16];
    if (!tt_guid_parse_a(p, 36, &raw, TT_GUID_BARE_ONLY)) return false;
    memcpy(g, raw, 16);
    return true;
}
/* an ACL: flags (P, AR, AI, NO_ACCESS_CONTROL) then "(type;flags;rights;object;inherited object;sid)"...
 * Returns 0 or the error; *null_acl for NO_ACCESS_CONTROL (present, but no ACL). */
static DWORD sddl_acl(const char *p, const char *e, bool sacl, std::vector<BYTE> &acl, WORD *ctrl, bool *null_acl)
{
    *null_acl = false;
    skip_sp(p, e);
    while (p < e && *p != '(') {
        if (e - p >= 17 && !strncmp(p, "NO_ACCESS_CONTROL", 17)) { *null_acl = true; p += 17; }
        else if (*p == 'P') { *ctrl |= sacl ? 0x2000 : 0x1000; p++; }                         /* SE_[DS]ACL_PROTECTED */
        else if (e - p >= 2 && p[0] == 'A' && p[1] == 'R') { *ctrl |= sacl ? 0x0200 : 0x0100; p += 2; }   /* AUTO_INHERIT_REQ */
        else if (e - p >= 2 && p[0] == 'A' && p[1] == 'I') { *ctrl |= sacl ? 0x0800 : 0x0400; p += 2; }   /* AUTO_INHERITED */
        else return memchr(p, '(', (size_t)(e - p)) ? ERROR_INVALID_ACL : ERROR_INVALID_PARAMETER;
        skip_sp(p, e);
    }
    acl.assign(8, 0);
    BYTE rev = 2;
    WORD count = 0;
    while (p < e && *p == '(') {
        const char *ace_start = p + 1, *ace_end = nullptr, *first_semi = nullptr;
        int depth = 0, semi = 0;
        bool in_q = false;
        for (const char *c = ace_start; c < e; c++) {
            if (*c == '"') in_q = !in_q;
            else if (!in_q) {
                if (*c == '(') depth++;
                else if (*c == ')') {
                    if (depth == 0) { ace_end = c; break; }
                    depth--;
                } else if (depth == 0 && *c == ';') {
                    if (!first_semi) first_semi = c;
                    semi++;
                }
            }
        }
        if (!ace_end) return ERROR_INVALID_ACL;
        if (semi < 5 || semi > 6) return ERROR_INVALID_PARAMETER;
        p = ace_start;
        skip_sp(p, first_semi);
        int t = -1;
        for (auto &at : sddl_ace_types) {
            size_t l = strlen(at.n);
            if ((size_t)(first_semi - p) >= l && !strncmp(p, at.n, l)) {
                if (p + l == first_semi) { t = at.v; break; }
                if (p[l] == ' ') return ERROR_INVALID_ACL;
            }
        }
        if (t < 0) return 1804 /* ERROR_INVALID_DATATYPE */;
        if (semi == 6 && !is_callback_ace_type((BYTE)t)) return ERROR_INVALID_PARAMETER;
        p = first_semi + 1;
        BYTE flags = 0;
        skip_sp(p, ace_end);
        while (p < ace_end && *p != ';') {
            bool ok = false;
            for (auto &f : sddl_ace_flags) if (ace_end - p >= 2 && !strncmp(p, f.n, 2)) { flags |= f.v; p += 2; ok = true; break; }
            if (!ok) return ERROR_INVALID_ACL;
        }
        if (p >= ace_end) return ERROR_INVALID_ACL;
        p++;
        DWORD mask = 0;
        skip_sp(p, ace_end);
        while (p < ace_end && *p != ';') {
            uint64_t v;
            if (sddl_num(p, &v, 0xFFFFFFFFu)) { mask |= (DWORD)v; continue; }
            bool ok = false;
            for (auto &r : sddl_rights) if (ace_end - p >= 2 && !strncmp(p, r.n, 2)) { mask |= r.v; p += 2; ok = true; break; }
            if (!ok) return ERROR_INVALID_ACL;
        }
        if (p >= ace_end) return ERROR_INVALID_ACL;
        p++;
        BYTE guids[2][16]; bool has[2] = { false, false };
        for (int g = 0; g < 2; g++) {
            skip_sp(p, ace_end);
            if (p < ace_end && *p != ';') {
                if (!is_object_ace_type((BYTE)t) || ace_end - p < 36 || !sddl_guid(p, guids[g])) return ERROR_INVALID_ACL;
                has[g] = true; p += 36;
                skip_sp(p, ace_end);
            }
            if (p >= ace_end || *p != ';') return ERROR_INVALID_ACL;
            p++;
        }
        skip_sp(p, ace_end);
        sid_buf sid;
        if (!sddl_sid(p, &sid) || p > ace_end) return ERROR_INVALID_ACL;
        skip_sp(p, ace_end);
        std::vector<BYTE> condbin;   /* a conditional ACE: ";(condition)" after the SID */
        if (is_callback_ace_type((BYTE)t) && p < ace_end && *p == ';') {
            p++;
            if (!cond::compile(p, ace_end, condbin)) return ERROR_INVALID_ACL;
            skip_sp(p, ace_end);
        }
        if (p != ace_end) return ERROR_INVALID_ACL;
        p = ace_end + 1;
        size_t at = acl.size(), sl = sid_len(sid.b);
        size_t l = 8 + (is_object_ace_type((BYTE)t) ? 4 + 16 * (has[0] + has[1]) : 0) + sl + condbin.size();
        if (at + l > 0xFFFF) return ERROR_INVALID_ACL;
        acl.resize(at + l);
        BYTE *a = &acl[at];
        a[0] = (BYTE)t; a[1] = flags; tt_wr16_le(a + 2, (WORD)l); tt_wr32_le(a + 4, mask);
        BYTE *q = a + 8;
        if (is_object_ace_type((BYTE)t)) {
            DWORD of = (has[0] ? 1 : 0) | (has[1] ? 2 : 0);   /* ACE_OBJECT_TYPE_PRESENT, ACE_INHERITED_OBJECT_TYPE_PRESENT */
            memcpy(q, &of, 4); q += 4;
            for (int g = 0; g < 2; g++) if (has[g]) { memcpy(q, guids[g], 16); q += 16; }
            rev = 4;   /* ACL_REVISION_DS */
        }
        memcpy(q, sid.b, sl);
        if (!condbin.empty()) memcpy(q + sl, condbin.data(), condbin.size());
        count++;
        skip_sp(p, e);
    }
    /* Win11 LocalConvertStringAclToAcl stops on non-'(' trailing chars after >=1 parsed ACE. */
    if ((*null_acl && count) || (!count && p != e)) return ERROR_INVALID_ACL;
    acl[0] = rev; tt_wr16_le(&acl[2], (WORD)acl.size()); tt_wr16_le(&acl[4], count);
    return 0;
}
/* the whole descriptor: "O:sid", "G:sid", "D:acl", "S:acl" in any order, each at most once.
 * Emitted in canonical Win11 self-relative order: SACL -> DACL -> Owner -> Group (4-byte aligned). */
static DWORD sddl_parse(const char *s, std::vector<BYTE> &sd)
{
    sd.assign(20, 0);
    sd[0] = 1;
    WORD ctrl = 0x8000;   /* SE_SELF_RELATIVE */
    DWORD off[4] = {};    /* owner, group, SACL, DACL */
    std::vector<BYTE> parts[4];
    unsigned seen = 0;
    while (*s == ' ') s++;
    while (*s) {
        char kind = *s;
        if (s[1] != ':') return ERROR_INVALID_PARAMETER;
        s += 2;
        const char *e = strchr(s, ':');
        e = e ? e - 1 : s + strlen(s);
        if (e < s) return ERROR_INVALID_PARAMETER;
        /* the next part starts at a "X:" outside parentheses and quotes (conditions may hold ':') */
        {
            int depth = 0; bool q = false; const char *c = s, *next = nullptr;
            for (; *c; c++) {
                if (*c == '"') q = !q;
                else if (!q && *c == '(') depth++;
                else if (!q && *c == ')') depth--;
                else if (!q && !depth && *c == ':' && c > s) { next = c - 1; break; }
            }
            e = next ? next : s + strlen(s);
        }
        int slot = kind == 'O' ? 0 : kind == 'G' ? 1 : kind == 'S' ? 2 : kind == 'D' ? 3 : -1;
        if (slot < 0 || (seen & (1u << slot))) return ERROR_INVALID_PARAMETER;
        seen |= 1u << slot;
        if (slot < 2) {
            const char *p = s;
            skip_sp(p, e);
            sid_buf sid;
            if (p == e) return 1332;   /* "O:" / "G:" with no SID: ERROR_NONE_MAPPED (Win11 26100) */
            if (!sddl_sid(p, &sid) || p > e) return ERROR_INVALID_SID;
            skip_sp(p, e);
            if (p != e) return ERROR_INVALID_SID;
            parts[slot].assign(sid.b, sid.b + sid_len(sid.b));
        } else {
            std::vector<BYTE> acl;
            bool null_acl;
            if (DWORD err = sddl_acl(s, e, slot == 2, acl, &ctrl, &null_acl)) return err;
            ctrl |= slot == 2 ? 0x10 : 0x4;   /* SE_SACL_PRESENT / SE_DACL_PRESENT */
            if (!null_acl) parts[slot] = std::move(acl);
        }
        s = e;
    }
    static const int order[4] = { 2 /* SACL */, 3 /* DACL */, 0 /* Owner */, 1 /* Group */ };
    for (int slot : order) {
        if (parts[slot].empty()) continue;
        while (sd.size() & 3u) sd.push_back(0);
        off[slot] = (DWORD)sd.size();
        sd.insert(sd.end(), parts[slot].begin(), parts[slot].end());
    }
    tt_wr16_le(&sd[2], ctrl);
    memcpy(&sd[4], off, sizeof off);
    return 0;
}
static BOOL sddl_to_sd(const char *s, DWORD rev, void **out, ULONG *len)
{
    if (!s || !out) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (rev != 1) { tt_set_last_error(1305 /* ERROR_UNKNOWN_REVISION */); return FALSE; }
    std::vector<BYTE> sd;
    if (DWORD err = sddl_parse(s, sd)) { tt_set_last_error(err); return FALSE; }
    void *b = tt_local_alloc(sd.size(), false);
    if (!b) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    memcpy(b, sd.data(), sd.size());
    if (!tt_mem_writable(out, sizeof *out) || (len && !tt_mem_writable(len, sizeof *len))) {
        tt_LocalFree(b);
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_poke(out, b)) {
        tt_LocalFree(b);
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (len && !tt_poke(len, (ULONG)sd.size())) {
        tt_poke(out, (void *)nullptr);
        tt_LocalFree(b);
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt_set_last_error(0);   /* Windows' SDDL converters end with SetLastError(err), ERROR_SUCCESS included */
    return TRUE;
}
static WINAPI BOOL tt_ConvertStringSecurityDescriptorToSecurityDescriptorA(const char *s, DWORD rev, void **out, ULONG *len)
{
    if (!s || !out) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (rev != 1) { tt_set_last_error(1305 /* ERROR_UNKNOWN_REVISION */); return FALSE; }
    size_t slen = 0;
    if (!tt_peek_len(s, &slen) || !tt_mem_writable(out, sizeof *out) || (len && !tt_mem_writable(len, sizeof *len))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    std::string snap;
    if (!tt::try_str_reset_resize(snap, slen)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    if (slen && !tt_peek_copy(&snap[0], s, slen)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    std::u16string w;
    std::string u8;
    if (!tt_acp_to_u16(snap.data(), snap.size(), w) || !tt_u16_to_utf8(w, u8)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE;
    }
    return sddl_to_sd(u8.c_str(), rev, out, len);
}
static WINAPI BOOL tt_ConvertStringSecurityDescriptorToSecurityDescriptorW(const WCHAR *s, DWORD rev, void **out, ULONG *len)
{
    if (!s || !out) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (rev != 1) { tt_set_last_error(1305 /* ERROR_UNKNOWN_REVISION */); return FALSE; }
    size_t slen = 0;
    if (!tt_peek_len(s, &slen) || !tt_mem_writable(out, sizeof *out) || (len && !tt_mem_writable(len, sizeof *len))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    size_t bytes = 0;
    std::vector<WCHAR> snap;
    if (!tt::checked_mul(slen, sizeof(WCHAR), &bytes) || !tt::try_vec_grow(snap, slen)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE;
    }
    snap.resize(slen);
    if (bytes && !tt_peek_copy(snap.data(), s, bytes)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    std::string u8;
    if (!tt_u16_to_utf8(snap.data(), snap.size(), u8)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE;
    }
    return sddl_to_sd(u8.c_str(), rev, out, len);
}

/* ------------------------------------------------------------------ account lookup */

static bool is_local_sys_u8(const char *s)
{
    if (!s || !*s) return true;
    const char *p = s;
    if (p[0] == '\\' && p[1] == '\\') p += 2;
    if (!*p || !strcmp(p, ".") || !strcasecmp(p, "localhost")) return true;
    std::string comp = tt_fp::computer_name();
    return !strcasecmp(p, comp.c_str());
}
static bool probe_local_sys_w(const WCHAR *sys, bool &is_local)
{
    is_local = true;
    if (!sys) return true;
    std::u16string snap;
    if (!tt_peek_guest_wstr(sys, snap)) return false;
    if (snap.empty()) return true;
    std::string u;
    if (!tt_u16_to_utf8(snap, u)) return false;
    is_local = is_local_sys_u8(u.c_str());
    return true;
}
static bool probe_local_sys_a(const char *sys, bool &is_local)
{
    is_local = true;
    if (!sys) return true;
    std::string s;
    if (!tt_peek_guest_astr(sys, s)) return false;
    if (s.empty()) return true;
    is_local = is_local_sys_u8(s.c_str());
    return true;
}
static bool lookup_sid_u16(const void *sid_bytes, std::u16string &wn, std::u16string &wd, int &t)
{
    char user[256] = "user", host[256];
    snprintf(user, sizeof user, "%s", tt_user_name());
    snprintf(host, sizeof host, "%s", tt_fp::computer_name().c_str());   /* GetComputerName's (was the live host name, all of it) */
    const char *n = NULL, *d = NULL;
    t = 0;
    sid_buf us = user_sid(), ng = none_group_sid(), mdom = us;
    mdom.b[1] = 4;
    if (sid_eq(sid_bytes, us.b)) { n = user; d = host; t = 1; }
    else if (sid_eq(sid_bytes, mdom.b)) { n = host; d = host; t = 3 /* SidTypeDomain */; }
    else if (sid_eq(sid_bytes, ng.b)) { n = "None"; d = host; t = 2; }
    else for (const wk &w : known) { sid_buf b = wk_sid(w); if (sid_eq(sid_bytes, b.b)) { n = w.name; d = w.domain; t = w.use; break; } }
    if (!n) return false;
    wn = tt_utf8_to_u16(n, strlen(n));
    wd = tt_utf8_to_u16(d, strlen(d));
    return true;
}
static WINAPI BOOL tt_LookupAccountSidW(const WCHAR *sys, const void *sid, WCHAR *name, DWORD *nlen, WCHAR *dom, DWORD *dlen, int *use)
{
    bool local = true;
    if (!probe_local_sys_w(sys, local)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    if (!local) { tt_set_last_error(1722 /* RPC_S_SERVER_UNAVAILABLE */); return FALSE; }
    if (!sid || !nlen || !dlen) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!use) { tt_raise_av(true, nullptr); return FALSE; }
    if (!tt_mem_writable(nlen, sizeof *nlen) || !tt_mem_writable(dlen, sizeof *dlen) ||
        !tt_mem_writable(use, sizeof *use)) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    NTSTATUS pst = 0;
    sid_buf sb;
    if (!sid_copy(sb, sid, &pst)) {
        tt_set_last_error(pst ? 998 /* ERROR_NOACCESS */ : ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    bool raise_null = false;
    BOOL ret = FALSE;
    {
        std::u16string wn, wd; int t = 0;
        if (!lookup_sid_u16(sb.b, wn, wd, t)) { tt_set_last_error(1332 /* ERROR_NONE_MAPPED */); return FALSE; }
        DWORD ln = (DWORD)wn.size(), ld = (DWORD)wd.size();
        DWORD cur_n = 0, cur_d = 0;
        if (!tt_peek_copy(&cur_n, nlen, sizeof cur_n) || !tt_peek_copy(&cur_d, dlen, sizeof cur_d)) {
            tt_set_last_error(998 /* ERROR_NOACCESS */);
            return FALSE;
        }
        /* either buffer too small: both sizes are reported and nothing is written */
        if (cur_n < ln + 1 || cur_d < ld + 1) {
            if (!tt_mem_writable(nlen, sizeof *nlen) || !tt_mem_writable(dlen, sizeof *dlen) ||
                !tt_poke(nlen, ln + 1) || !tt_poke(dlen, ld + 1)) {
                tt_set_last_error(998 /* ERROR_NOACCESS */);
                return FALSE;
            }
            tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
            return FALSE;
        }
        if (!name || !dom) {
            raise_null = true;
        } else if (!tt_mem_writable(name, (size_t)(ln + 1) * sizeof(WCHAR)) ||
                   !tt_mem_writable(dom, (size_t)(ld + 1) * sizeof(WCHAR)) ||
                   !tt_mem_writable(nlen, sizeof *nlen) || !tt_mem_writable(dlen, sizeof *dlen) ||
                   !tt_mem_writable(use, sizeof *use)) {
            tt_set_last_error(998 /* ERROR_NOACCESS */);
            return FALSE;
        } else {
            if (!tt_poke_copy(name, wn.c_str(), (size_t)(ln + 1) * sizeof(WCHAR)) ||
                !tt_poke(nlen, ln) ||
                !tt_poke_copy(dom, wd.c_str(), (size_t)(ld + 1) * sizeof(WCHAR)) ||
                !tt_poke(dlen, ld) ||
                !tt_poke(use, t)) {
                tt_set_last_error(998 /* ERROR_NOACCESS */);
                return FALSE;
            }
            ret = TRUE;
        }
    }
    if (raise_null) { tt_raise_av(true, nullptr); return FALSE; }
    return ret;
}
static WINAPI BOOL tt_LookupAccountSidA(const char *sys, const void *sid, char *name, DWORD *nlen, char *dom, DWORD *dlen, int *use)
{
    bool local = true;
    if (!probe_local_sys_a(sys, local)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    if (!local) { tt_set_last_error(1722 /* RPC_S_SERVER_UNAVAILABLE */); return FALSE; }
    if (!sid || !nlen || !dlen) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!use) { tt_raise_av(true, nullptr); return FALSE; }
    if (!tt_mem_writable(nlen, sizeof *nlen) || !tt_mem_writable(dlen, sizeof *dlen) ||
        !tt_mem_writable(use, sizeof *use)) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    NTSTATUS pst = 0;
    sid_buf sb;
    if (!sid_copy(sb, sid, &pst)) {
        tt_set_last_error(pst ? 998 /* ERROR_NOACCESS */ : ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    bool raise_null = false;
    BOOL ret = FALSE;
    {
        std::u16string wn, wd; int t = 0;
        if (!lookup_sid_u16(sb.b, wn, wd, t)) { tt_set_last_error(1332 /* ERROR_NONE_MAPPED */); return FALSE; }
        char *un = tt_w2acp((const WCHAR *)wn.c_str(), -1), *ud = tt_w2acp((const WCHAR *)wd.c_str(), -1);
        if (!un || !ud) { free(un); free(ud); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        DWORD ln = (DWORD)strlen(un), ld = (DWORD)strlen(ud);
        DWORD cur_n = 0, cur_d = 0;
        if (!tt_peek_copy(&cur_n, nlen, sizeof cur_n) || !tt_peek_copy(&cur_d, dlen, sizeof cur_d)) {
            free(un); free(ud);
            tt_set_last_error(998 /* ERROR_NOACCESS */);
            return FALSE;
        }
        bool small = cur_n < ln + 1 || cur_d < ld + 1;   /* as the W one: both sizes, nothing written */
        if (small) {
            bool ok = tt_mem_writable(nlen, sizeof *nlen) && tt_mem_writable(dlen, sizeof *dlen) &&
                      tt_poke(nlen, ln + 1) && tt_poke(dlen, ld + 1);
            free(un); free(ud);
            tt_set_last_error(ok ? ERROR_INSUFFICIENT_BUFFER : 998 /* ERROR_NOACCESS */);
            return FALSE;
        }
        if (!name || !dom) {
            raise_null = true;
        } else if (!tt_mem_writable(name, ln + 1) || !tt_mem_writable(dom, ld + 1) ||
                   !tt_mem_writable(nlen, sizeof *nlen) || !tt_mem_writable(dlen, sizeof *dlen) ||
                   !tt_mem_writable(use, sizeof *use)) {
            free(un); free(ud);
            tt_set_last_error(998 /* ERROR_NOACCESS */);
            return FALSE;
        } else {
            if (!tt_poke_copy(name, un, ln + 1) || !tt_poke(nlen, ln) ||
                !tt_poke_copy(dom, ud, ld + 1) || !tt_poke(dlen, ld) ||
                !tt_poke(use, t)) {
                free(un); free(ud);
                tt_set_last_error(998 /* ERROR_NOACCESS */);
                return FALSE;
            }
            ret = TRUE;
        }
        free(un); free(ud);
    }
    if (raise_null) { tt_raise_av(true, nullptr); return FALSE; }
    return ret;
}
static bool lookup_name_u8(const char *acct_u8, bool has_acct, sid_buf &s, std::string &dom_u8, int &t)
{
    std::string host = tt_fp::computer_name();   /* the user's domain: the computer (bug: "TITANIA", LookupAccountSid said the computer) */
    dom_u8 = host; t = 1;
    if (!has_acct || !*acct_u8) {
        s = user_sid(); s.b[1] = 4; t = 3 /* SidTypeDomain */; return true;
    }
    const char *bs = strrchr(acct_u8, '\\');
    const char *name = bs ? bs + 1 : acct_u8;
    std::string dom_pref = bs ? std::string(acct_u8, (size_t)(bs - acct_u8)) : std::string();
    auto dom_ok = [&](const char *expected) {
        return !bs || dom_pref.empty() || !strcasecmp(dom_pref.c_str(), expected);
    };
    const char *u = tt_user_name();
    if (u && !strcasecmp(name, u) && dom_ok(host.c_str())) { s = user_sid(); return true; }
    if (!strcasecmp(name, host.c_str()) && dom_ok(host.c_str())) { s = user_sid(); s.b[1] = 4; t = 3; return true; }
    const char *canon = !strcasecmp(name, "LocalService") ? "LOCAL SERVICE"
                      : !strcasecmp(name, "NetworkService") ? "NETWORK SERVICE" : name;
    for (const wk &w : known) {
        if (!strcasecmp(canon, w.name)) {
            if (!bs || (!w.domain[0] ? dom_pref.empty() : !strcasecmp(dom_pref.c_str(), w.domain))) {
                s = wk_sid(w); dom_u8 = w.domain; t = w.use; return true;
            }
            break;
        }
    }
    return false;
}
WINAPI BOOL tt_sec::tt_LookupAccountNameW(const WCHAR *sys, const WCHAR *acct, void *sid, DWORD *slen, WCHAR *dom, DWORD *dlen, int *use)
{
    bool local = true;
    if (!probe_local_sys_w(sys, local)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    if (!local) { tt_set_last_error(1722 /* RPC_S_SERVER_UNAVAILABLE */); return FALSE; }
    if (!slen || !dlen) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!use) { tt_raise_av(true, nullptr); return FALSE; }
    if (!tt_mem_writable(slen, sizeof *slen) || !tt_mem_writable(dlen, sizeof *dlen) ||
        !tt_mem_writable(use, sizeof *use)) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    std::string acct_u8;
    bool has_acct = false;
    if (acct) {
        std::u16string snap;
        bool oom = false;
        if (!tt_peek_guest_wstr(acct, snap, false, &oom)) {
            tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : 998 /* ERROR_NOACCESS */);
            return FALSE;
        }
        if (!snap.empty()) {
            if (!tt_u16_to_utf8(snap, acct_u8)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            has_acct = true;
        }
    }
    sid_buf s; std::string dom_u8; int t = 1;
    if (!lookup_name_u8(acct_u8.c_str(), has_acct, s, dom_u8, t)) { tt_set_last_error(1332); return FALSE; }
    std::u16string wd = tt_utf8_to_u16(dom_u8.data(), dom_u8.size());
    DWORD l = sid_len(s.b), ld = (DWORD)wd.size();
    DWORD cur_s = 0, cur_d = 0;
    if (!tt_peek_copy(&cur_s, slen, sizeof cur_s) || !tt_peek_copy(&cur_d, dlen, sizeof cur_d)) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    if (!sid || cur_s < l || !dom || cur_d < ld + 1) {
        if (!tt_mem_writable(slen, sizeof *slen) || !tt_mem_writable(dlen, sizeof *dlen) ||
            !tt_poke(slen, l) || !tt_poke(dlen, ld + 1)) {
            tt_set_last_error(998 /* ERROR_NOACCESS */);
            return FALSE;
        }
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (!tt_mem_writable(dom, (size_t)(ld + 1) * sizeof(WCHAR)) || !tt_mem_writable(sid, l) ||
        !tt_mem_writable(dlen, sizeof *dlen) || !tt_mem_writable(use, sizeof *use)) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    if (!tt_poke_copy(dom, wd.c_str(), (size_t)(ld + 1) * sizeof(WCHAR)) ||
        !tt_poke(dlen, ld) ||
        !tt_poke_copy(sid, s.b, l) ||   /* on success cbSid stays as passed (Win11 26100), only a failure reports the size */
        !tt_poke(use, t)) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    return TRUE;
}
/* (it was unresolved: an import that returned 0 without an error) */
static WINAPI BOOL tt_LookupAccountNameA(const char *sys, const char *acct, void *sid, DWORD *slen, char *dom, DWORD *dlen, int *use)
{
    bool local = true;
    if (!probe_local_sys_a(sys, local)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    if (!local) { tt_set_last_error(1722 /* RPC_S_SERVER_UNAVAILABLE */); return FALSE; }
    if (!slen || !dlen) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!use) { tt_raise_av(true, nullptr); return FALSE; }
    if (!tt_mem_writable(slen, sizeof *slen) || !tt_mem_writable(dlen, sizeof *dlen) ||
        !tt_mem_writable(use, sizeof *use)) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    std::string acct_u8;
    bool has_acct = false;
    if (acct) {
        std::string acopy;
        bool oom = false;
        if (!tt_peek_guest_astr(acct, acopy, false, &oom)) {
            tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : 998 /* ERROR_NOACCESS */);
            return FALSE;
        }
        if (!acopy.empty()) {
            std::u16string w;
            if (!tt_acp_to_u16(acopy, w) || !tt_u16_to_utf8(w, acct_u8)) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
            has_acct = true;
        }
    }
    sid_buf sb; std::string dom_u8; int t = 1;
    if (!lookup_name_u8(acct_u8.c_str(), has_acct, sb, dom_u8, t)) { tt_set_last_error(1332); return FALSE; }
    std::u16string wd = tt_utf8_to_u16(dom_u8.data(), dom_u8.size());
    char *ud = tt_w2acp((const WCHAR *)wd.c_str(), -1);
    if (!ud) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    DWORD l = sid_len(sb.b), ld = (DWORD)strlen(ud);
    DWORD cur_s = 0, cur_d = 0;
    if (!tt_peek_copy(&cur_s, slen, sizeof cur_s) || !tt_peek_copy(&cur_d, dlen, sizeof cur_d)) {
        free(ud);
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    if (!sid || cur_s < l || !dom || cur_d < ld + 1) {
        bool ok = tt_mem_writable(slen, sizeof *slen) && tt_mem_writable(dlen, sizeof *dlen) &&
                  tt_poke(slen, l) && tt_poke(dlen, ld + 1);
        free(ud);
        tt_set_last_error(ok ? ERROR_INSUFFICIENT_BUFFER : 998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    if (!tt_mem_writable(dom, ld + 1) || !tt_mem_writable(sid, l) ||
        !tt_mem_writable(dlen, sizeof *dlen) || !tt_mem_writable(use, sizeof *use)) {
        free(ud);
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    bool ok = tt_poke_copy(dom, ud, ld + 1) && tt_poke(dlen, ld) &&
              tt_poke_copy(sid, sb.b, l) && tt_poke(use, t);   /* cbSid stays as passed on success (Win11 26100) */
    free(ud);
    if (!ok) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    return TRUE;
}

/* ------------------------------------------------------------------ security descriptors and ACLs */
/* absolute SECURITY_DESCRIPTOR (x64): Revision, Sbz1, Control, Owner, Group, Sacl, Dacl */
WINAPI TT_NOSP BOOL tt_sec::tt_InitializeSecurityDescriptor(SD_ *sd, DWORD rev)
{
    if (rev != 1) { tt_set_last_error(1305 /* ERROR_UNKNOWN_REVISION */); return FALSE; }
    SD_ z{};
    z.Revision = 1;
    if (!sd || !tt_poke_copy(sd, &z, sizeof z)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_IsValidSecurityDescriptor(const SD_ *sd)
{
    sd_snap v;
    NTSTATUS pst = 0;
    if (!sd_copy(v, sd, &pst)) { tt_set_last_error(1338 /* ERROR_INVALID_SECURITY_DESCR */); return FALSE; }
    return TRUE;
}
static WINAPI DWORD tt_GetSecurityDescriptorLength(const SD_ *sd)
{
    if (!sd) return 0;
    BYTE shdr[4];
    if (!tt_peek_copy(shdr, sd, sizeof shdr)) return 0;
    WORD ctrl = tt_rd16_le(shdr + 2);
    if (ctrl & 0x8000) {   /* SE_SELF_RELATIVE: offsets */
        BYTE rel[20];
        if (!tt_peek_copy(rel, sd, sizeof rel)) return 0;
        const BYTE *b = (const BYTE *)sd;
        uintptr_t base = (uintptr_t)b;
        DWORD off[4]; memcpy(off, rel + 4, sizeof off);
        uint64_t end = 20;
        for (int i = 0; i < 4; i++) {
            if (!off[i]) continue;
            if (base + (uintptr_t)off[i] < base) return 0;
            const BYTE *part = b + (size_t)off[i];
            size_t l;
            if (i < 2) {
                BYTE sb[8];
                if (!tt_peek_copy(sb, part, sizeof sb)) return 0;
                l = sid_len(sb);
                if (!tt_mem_readable(part, l)) return 0;
            } else {
                ACL_ ah;
                if (!tt_peek_copy(&ah, part, sizeof ah)) return 0;
                l = ah.AclSize;
                if (l && !tt_mem_readable(part, l)) return 0;
            }
            uint64_t e = (uint64_t)off[i] + l;
            if (e > UINT32_MAX) return 0;
            if (e > end) end = e;
        }
        return (DWORD)end;
    }
    SD_ hdr;
    if (!tt_peek_copy(&hdr, sd, sizeof hdr)) return 0;
    uint64_t n = sizeof(SD_);
    auto add_sid = [&](const void *p) -> bool {
        if (!p) return true;
        BYTE sb[8];
        if (!tt_peek_copy(sb, p, sizeof sb)) return false;
        size_t l = sid_len(sb);
        if (!tt_mem_readable(p, l)) return false;
        n += l;
        return true;
    };
    auto add_acl = [&](const void *p) -> bool {
        if (!p) return true;
        ACL_ ah;
        if (!tt_peek_copy(&ah, p, sizeof ah)) return false;
        WORD sz = ah.AclSize;
        if (sz && !tt_mem_readable(p, sz)) return false;
        n += sz;
        return true;
    };
    if (!add_sid(hdr.Owner) || !add_sid(hdr.Group) || !add_acl(hdr.Dacl) || !add_acl(hdr.Sacl)) return 0;
    return n > UINT32_MAX ? 0 : (DWORD)n;
}
/* the setters take absolute descriptors only (bug: a self-relative one got a pointer written into
 * its offsets; Windows fails with ERROR_INVALID_SECURITY_DESCR and leaves it alone) */
static bool sd_peek_settable(SD_ *sd, SD_ &snap)
{
    if (!sd) return false;
    BYTE hdr[4];
    if (!tt_peek_copy(hdr, sd, sizeof hdr)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return false; }
    if (hdr[0] != 1) { tt_set_last_error(1305 /* ERROR_UNKNOWN_REVISION */); return false; }
    if (tt_rd16_le(hdr + 2) & 0x8000 /* SE_SELF_RELATIVE */) { tt_set_last_error(1338 /* ERROR_INVALID_SECURITY_DESCR */); return false; }
    if (!tt_peek_copy(&snap, sd, sizeof snap) || !tt_mem_writable(sd, sizeof snap)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return false; }
    if (snap.Revision != 1) { tt_set_last_error(1305 /* ERROR_UNKNOWN_REVISION */); return false; }
    if (snap.Control & 0x8000 /* SE_SELF_RELATIVE */) { tt_set_last_error(1338 /* ERROR_INVALID_SECURITY_DESCR */); return false; }
    return true;
}
static BOOL sd_commit(SD_ *sd, const SD_ &snap)
{
    if (!tt_poke_copy(sd, &snap, sizeof snap)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_SetSecurityDescriptorDacl(SD_ *sd, BOOL present, void *dacl, BOOL defaulted)
{
    SD_ snap;
    if (!sd_peek_settable(sd, snap)) return FALSE;
    /* as RtlSetDaclSecurityDescriptor: SE_DACL_DEFAULTED only goes with a present DACL */
    snap.Control = (WORD)((snap.Control & ~0x000Cu) | (present ? 0x4 : 0) | (present && defaulted ? 0x8 : 0));
    snap.Dacl = present ? dacl : NULL;
    return sd_commit(sd, snap);
}
static WINAPI TT_NOSP BOOL tt_SetSecurityDescriptorOwner(SD_ *sd, void *owner, BOOL def) { SD_ snap; if (!sd_peek_settable(sd, snap)) return FALSE; snap.Owner = owner; snap.Control = (WORD)((snap.Control & ~1u) | (def ? 1 : 0)); return sd_commit(sd, snap); }
static WINAPI TT_NOSP BOOL tt_SetSecurityDescriptorGroup(SD_ *sd, void *grp, BOOL def) { SD_ snap; if (!sd_peek_settable(sd, snap)) return FALSE; snap.Group = grp; snap.Control = (WORD)((snap.Control & ~2u) | (def ? 2 : 0)); return sd_commit(sd, snap); }
static WINAPI TT_NOSP BOOL tt_SetSecurityDescriptorSacl(SD_ *sd, BOOL present, void *sacl, BOOL def) { SD_ snap; if (!sd_peek_settable(sd, snap)) return FALSE; snap.Sacl = present ? sacl : NULL; snap.Control = (WORD)((snap.Control & ~0x30u) | (present ? 0x10 : 0) | (present && def ? 0x20 : 0)); return sd_commit(sd, snap); }
WINAPI TT_NOSP BOOL tt_sec::tt_InitializeAcl(ACL_ *acl, DWORD len, DWORD rev)
{
    if (len < sizeof(ACL_)) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    if (!acl) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (len > 0xFFFF || rev < 2 || rev > 4) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    ACL_ a = { (BYTE)rev, 0, (WORD)(len & ~3u), 0, 0 };
    if (!tt_poke_copy(acl, &a, sizeof a)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return TRUE;
}
BYTE *tt_sec::acl_end(ACL_ *acl, const ACL_ &h)
{
    if (h.AclSize < sizeof(ACL_)) return nullptr;
    BYTE *p = (BYTE *)(acl + 1), *limit = (BYTE *)acl + h.AclSize;
    for (WORD i = 0; i < h.AceCount; i++) {
        if ((size_t)(limit - p) < 4) return nullptr;
        WORD sz; tt_read_once(sz, p + 2);
        if (sz < 4 || (size_t)sz > (size_t)(limit - p)) return nullptr;
        p += sz;
    }
    return p;
}
BYTE *tt_sec::acl_end(ACL_ *acl, ACL_ *hdr)
{
    if (!acl || !tt_mem_readable(acl, sizeof(ACL_))) return nullptr;
    tt_read_once(*hdr, acl);
    if (hdr->AclSize < sizeof(ACL_) || !tt_mem_readable(acl, hdr->AclSize)) return nullptr;
    return acl_end(acl, *hdr);
}
/* an access allowed ACE that Windows' AddAccessAllowedAce refuses the list for: its size runs past the ACL, is no multiple of 4
 * or has no room for a SID with a sub-authority (sweep182, q1440.ace.AddAccessAllowedAce.*; other ACE types are not recorded) */
static bool has_cut_ace(const ACL_ *acl, const ACL_ &h)
{
    const BYTE *p = (const BYTE *)(acl + 1), *limit = (const BYTE *)acl + h.AclSize;
    for (WORD i = 0, sz; i < h.AceCount; i++, p += sz) {
        if (limit - p < 4) return true;
        tt_read_once(sz, p + 2);
        if (p[0] == 0 && (sz > limit - p || (sz & 3) || sz < 16 || (sz == 16 && p[9]))) return true;
        if (sz < 4 || sz > limit - p) return false;
    }
    return false;
}
BOOL tt_sec::add_ace(ACL_ *acl, BYTE type, BYTE flags, DWORD mask, const void *sid, DWORD rev, bool whole)
{
    sid_buf sb;
    if (!sid_copy(sb, sid)) { tt_set_last_error(1337 /* ERROR_INVALID_SID */); return FALSE; }
    DWORD slen = sid_len(sb.b);
    if (rev > 4) { tt_set_last_error(1306 /* ERROR_REVISION_MISMATCH */); return FALSE; }
    ACL_ hdr;
    if (!acl || !tt_peek_copy(&hdr, acl, sizeof hdr)) { tt_set_last_error(1336 /* ERROR_INVALID_ACL */); return FALSE; }
    if (hdr.AclRevision < 2 || hdr.AclRevision > 4 || hdr.AclSize < sizeof(ACL_) || !tt_mem_writable(acl, hdr.AclSize)) {
        tt_set_last_error(1336 /* ERROR_INVALID_ACL */); return FALSE;
    }
    std::vector<BYTE> snap;
    if (!tt::try_vec_grow(snap, hdr.AclSize)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    snap.resize(hdr.AclSize);
    if (!tt_peek_copy(snap.data(), acl, hdr.AclSize)) { tt_set_last_error(1336 /* ERROR_INVALID_ACL */); return FALSE; }
    ACL_ *sacl = (ACL_ *)snap.data();
    if (whole && has_cut_ace(sacl, hdr)) { tt_set_last_error(1336 /* ERROR_INVALID_ACL */); return FALSE; }
    BYTE *e = acl_end(sacl, hdr);
    if (!e) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (hdr.AceCount == 0xFFFF) { tt_set_last_error(1344 /* ERROR_ALLOTTED_SPACE_EXCEEDED */); return FALSE; }
    DWORD l = 8u + slen;
    size_t off = (size_t)(e - snap.data());
    if (l > (size_t)hdr.AclSize - off) { tt_set_last_error(1344 /* ERROR_ALLOTTED_SPACE_EXCEEDED */); return FALSE; }
    BYTE ace[8 + sizeof(sb.b)];
    ace[0] = type; ace[1] = flags; WORD wl = (WORD)l; memcpy(ace + 2, &wl, 2); memcpy(ace + 4, &mask, 4); memcpy(ace + 8, sb.b, slen);
    ACL_ nh = hdr;
    /* a higher ACE revision raises the ACL's, as Windows' RtlAdd*Ace do (bug: it stayed) */
    if (rev > nh.AclRevision && rev <= 4) nh.AclRevision = (BYTE)rev;
    nh.AceCount = (WORD)(nh.AceCount + 1u);
    if (!tt_poke_copy((BYTE *)acl + off, ace, l) || !tt_poke_copy(acl, &nh, sizeof nh)) {
        tt_set_last_error(1336 /* ERROR_INVALID_ACL */);
        return FALSE;
    }
    return TRUE;
}
static WINAPI BOOL tt_AddAccessAllowedAce(ACL_ *acl, DWORD rev, DWORD mask, void *sid) { return add_ace(acl, 0, 0, mask, sid, rev, true); }
/* the Ex forms take the inheritance flags only (VALID_INHERIT_FLAGS 0x1F): others ERROR_INVALID_FLAGS, after the SID
 * and revision checks, before the ACL is touched (Win11; bug: 0xC0 was stored) */
static BOOL add_ace_ex(ACL_ *acl, BYTE type, DWORD flags, DWORD mask, void *sid, DWORD rev)
{
    sid_buf sb;
    if ((flags & ~0x1Fu) && sid_copy(sb, sid) && rev <= 4) { tt_set_last_error(1004 /* ERROR_INVALID_FLAGS */); return FALSE; }
    return add_ace(acl, type, (BYTE)flags, mask, sid, rev);
}
static WINAPI BOOL tt_AddAccessAllowedAceEx(ACL_ *acl, DWORD rev, DWORD flags, DWORD mask, void *sid) { return add_ace_ex(acl, 0, flags, mask, sid, rev); }
static WINAPI BOOL tt_AddAccessDeniedAce(ACL_ *acl, DWORD rev, DWORD mask, void *sid) { return add_ace(acl, 1, 0, mask, sid, rev); }
static WINAPI BOOL tt_AddAccessDeniedAceEx(ACL_ *acl, DWORD rev, DWORD flags, DWORD mask, void *sid) { return add_ace_ex(acl, 1, flags, mask, sid, rev); }
/* SYSTEM_AUDIT_ACE: SUCCESSFUL_ACCESS_ACE_FLAG / FAILED_ACCESS_ACE_FLAG say which accesses are audited */
static WINAPI BOOL tt_AddAuditAccessAceEx(ACL_ *acl, DWORD rev, DWORD flags, DWORD mask, void *sid, BOOL success, BOOL failure)
{ return add_ace(acl, 2, (BYTE)((flags & 0x1F) | (success ? 0x40 : 0) | (failure ? 0x80 : 0)), mask, sid, rev); }
static WINAPI BOOL tt_AddAuditAccessAce(ACL_ *acl, DWORD rev, DWORD mask, void *sid, BOOL success, BOOL failure)
{ return tt_AddAuditAccessAceEx(acl, rev, 0, mask, sid, success, failure); }
/* the policy is NO_WRITE_UP | NO_READ_UP | NO_EXECUTE_UP only (bug: anything was added) */
static WINAPI BOOL tt_AddMandatoryAce(ACL_ *acl, DWORD rev, DWORD flags, DWORD policy, void *sid)
{
    if (!acl) { tt_set_last_error(1336 /* ERROR_INVALID_ACL */); return FALSE; }
    sid_buf sb;
    if (!sid_copy(sb, sid)) { tt_set_last_error(1337 /* ERROR_INVALID_SID */); return FALSE; }
    if ((policy & ~7u) || memcmp(sb.b + 2, "\0\0\0\0\0\x10", 6) != 0 || sb.b[1] != 1) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return add_ace(acl, 0x11, (BYTE)flags, policy, sb.b, rev);
}
/* looks at no size: an ACE is there when it starts inside the ACL; the pointer says where the walk ended even when it
 * does not (sweep182, q1440.ace.GetAce.*) */
static WINAPI TT_NOSP BOOL tt_GetAce(ACL_ *acl, DWORD i, void **ace)
{
    ACL_ hdr;
    if (!acl || !tt_peek_copy(&hdr, acl, sizeof hdr)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_mem_readable(acl, hdr.AclSize) || i >= hdr.AceCount) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    BYTE *p = (BYTE *)(acl + 1), *limit = (BYTE *)acl + hdr.AclSize;
    for (; i && p < limit; i--) {
        BYTE h4[4];
        if (!tt_peek_copy(h4, p, sizeof h4)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        p += tt_rd16_le(h4 + 2);
    }
    if (!ace || !tt_poke(ace, (void *)p)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (p >= limit) tt_set_last_error(ERROR_INVALID_PARAMETER);
    return p < limit;
}
/* DeleteAce (RtlDeleteAce): the ACEs after it move up, the freed bytes are zeroed. clr.dll (the .NET
 * Framework 4) imports it and calls it at every start. */
static WINAPI BOOL tt_DeleteAce(ACL_ *acl, DWORD i)
{
    ACL_ hdr;
    if (!acl || !tt_peek_copy(&hdr, acl, sizeof hdr)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (hdr.AclSize < sizeof(ACL_) || !tt_mem_writable(acl, hdr.AclSize) || i >= hdr.AceCount) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::vector<BYTE> snap;
    if (!tt::try_vec_grow(snap, hdr.AclSize)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    snap.resize(hdr.AclSize);
    if (!tt_peek_copy(snap.data(), acl, hdr.AclSize)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    BYTE *base = snap.data() + sizeof(ACL_), *end = snap.data() + hdr.AclSize, *p = base, *at = nullptr;
    WORD at_sz = 0;
    for (DWORD k = 0; k < hdr.AceCount; k++) {
        if ((size_t)(end - p) < 4) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        WORD sz = tt_rd16_le(p + 2);
        if (sz < 4 || (size_t)sz > (size_t)(end - p)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        if (k == i) { at = p; at_sz = sz; }
        p += sz;
    }
    if (!at || !at_sz) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    memmove(at, at + at_sz, (size_t)(p - (at + at_sz)));
    memset(p - at_sz, 0, at_sz);
    ((ACL_ *)snap.data())->AceCount = (WORD)(hdr.AceCount - 1u);
    if (!tt_poke_copy(acl, snap.data(), (size_t)(p - snap.data()))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return TRUE;
}
/* AddAce (RtlAddAce): copies a list of ready-made ACEs in before index `start` (past the end:
 * appended). Object ACE types (5-8, 0xB, 0xC, 0xF, 0x10) need ACL_REVISION_DS, compound ACEs (4)
 * revision 3; the ACL's revision is raised to the one given. */
static WINAPI BOOL tt_AddAce(ACL_ *acl, DWORD rev, DWORD start, void *list, DWORD list_len)
{
    ACL_ hdr;
    if (!acl || !tt_peek_copy(&hdr, acl, sizeof hdr) || rev < 2u || rev > 4u || !list) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (hdr.AclSize < sizeof(ACL_) || !tt_mem_writable(acl, hdr.AclSize) || hdr.AclRevision < 2 || hdr.AclRevision > 4) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (list_len > (DWORD)(hdr.AclSize - sizeof(ACL_))) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    std::vector<BYTE> lsnap;
    if (list_len) {
        if (!tt::try_vec_grow(lsnap, list_len)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        lsnap.resize(list_len);
        if (!tt_peek_copy(lsnap.data(), list, list_len)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    }
    BYTE *p = lsnap.data(), *lend = lsnap.data() + list_len;
    DWORD add = 0;
    while (p < lend) {
        if ((size_t)(lend - p) < 4) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        WORD sz = tt_rd16_le(p + 2);
        if (sz < 4 || (sz & 3) || (size_t)sz > (size_t)(lend - p)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        BYTE type = p[0];
        if ((is_object_ace_type(type) && rev < 4) || (type == 4 && rev < 3)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        p += sz;
        if (++add > 0xFFFFu - hdr.AceCount) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    }
    if (p != lend) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::vector<BYTE> snap;
    if (!tt::try_vec_grow(snap, hdr.AclSize)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    snap.resize(hdr.AclSize);
    if (!tt_peek_copy(snap.data(), acl, hdr.AclSize)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    BYTE *end = snap.data() + sizeof(ACL_), *limit = snap.data() + hdr.AclSize, *at = nullptr;
    for (DWORD i = 0; i < hdr.AceCount; i++) {
        if (i == start) at = end;
        if ((size_t)(limit - end) < 4) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        WORD sz = tt_rd16_le(end + 2);
        if (sz < 4 || (size_t)sz > (size_t)(limit - end)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        end += sz;
    }
    if (!at) at = end;
    if (list_len > (size_t)hdr.AclSize - (size_t)(end - snap.data())) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    memmove(at + list_len, at, (size_t)(end - at));
    if (list_len) memcpy(at, lsnap.data(), list_len);
    ((ACL_ *)snap.data())->AceCount = (WORD)(hdr.AceCount + add);
    if (hdr.AclRevision < rev) ((ACL_ *)snap.data())->AclRevision = (BYTE)rev;
    if (!tt_poke_copy(acl, snap.data(), (size_t)((end + list_len) - snap.data()))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_IsValidAcl(const ACL_ *acl)
{
    if (acl_readable_ok(acl)) return TRUE;
    tt_set_last_error(1336 /* ERROR_INVALID_ACL */);
    return FALSE;
}
/* the security of a registry key as Windows reports it for HKLM\SOFTWARE (user == false): owned by Administrators,
 * group SYSTEM, a DACL with SYSTEM and Administrators full control and Users read access; installers check these
 * (MicrosoftEdgeUpdate.exe rolled its install back when the key's owner was the user and its DACL NULL). In the
 * user's hive (HKCU\Software): owned by the user (Administrators for an elevated caller, as the keys it makes), full control for the user, SYSTEM and Administrators, read access
 * for RESTRICTED (sandboxed processes' restricting SID). Self-relative, only the parts asked for. */
std::vector<BYTE> tt_key_security(DWORD what, bool user)
{
    sid_buf admins = make_sid(5, { 32, 544 }), system = make_sid(5, { 18 }), users = make_sid(5, { 32, 545 });
    sid_buf me = user_sid(), restricted = make_sid(5, { 12 });
    std::vector<BYTE> acl;
    if (what & 4) {
        struct ace_def { const sid_buf *sid; DWORD mask; };
        const ace_def mach[] = { { &system, 0xF003F /* KEY_ALL_ACCESS */ }, { &admins, 0xF003F }, { &users, 0x20019 /* KEY_READ */ } };
        const ace_def usr[] = { { &me, 0xF003F }, { &system, 0xF003F }, { &admins, 0xF003F }, { &restricted, 0x20019 } };
        const ace_def *aces = user ? usr : mach;
        int n = user ? 4 : 3;
        acl.assign(8, 0);
        for (int i = 0; i < n; i++) {
            const ace_def &a = aces[i];
            DWORD l = 8 + sid_len(a.sid->b);
            size_t at = acl.size(); acl.resize(at + l);
            acl[at] = 0; acl[at + 1] = 2 /* CONTAINER_INHERIT_ACE */; tt_wr16_le(&acl[at + 2], (WORD)l); tt_wr32_le(&acl[at + 4], a.mask);
            memcpy(&acl[at + 8], a.sid->b, sid_len(a.sid->b));
        }
        acl[0] = 2; tt_wr16_le(&acl[2], (WORD)acl.size()); tt_wr16_le(&acl[4], (WORD)n);
    }
    std::vector<BYTE> sd(20, 0);
    sd[0] = 1;
    WORD control = 0x8000 | ((what & 4) ? 0x4 : 0);   /* SE_SELF_RELATIVE, SE_DACL_PRESENT */
    tt_wr16_le(&sd[2], control);
    auto put = [&](int slot, const BYTE *p, size_t n) { tt_wr32_le(&sd[4 + 4 * slot], (DWORD)sd.size()); sd.insert(sd.end(), p, p + n); };
    if (what & 1) {
        sid_buf o = admins;
        if (user) {
            TokRef t((HANDLE)(LONG_PTR)-6);
            bool elev = false;
            if (t) { tt::ScopedLock l(t->lock); elev = t->elevated; }
            o = elev ? admins : me;
        }
        put(0, o.b, sid_len(o.b));
    }
    if (what & 2) put(1, system.b, sid_len(system.b));
    if (what & 4) put(3, acl.data(), acl.size());
    return sd;
}
/* ---- the security of files and kernel objects
 * Files keep the descriptor programs set (SetFileSecurity, SetNamedSecurityInfo, SetSecurityInfo,
 * SetKernelObjectSecurity) in the "user.wine.sd" extended attribute in Wine's layout (see
 * parse_wine_sd), so prefixes moved between Wine and Titania keep it. A file system without
 * user xattrs keeps nothing and the call still succeeds; every other failure is the call's (write_sd).
 * Parts never set read as the defaults: the user owns everything, the group is the user's
 * primary group, and a NULL DACL (no restriction; Titania does not enforce file ACLs). Reading or
 * writing the SACL needs SeSecurityPrivilege enabled, as on Windows. Other kernel objects report
 * the defaults. */
/* an ACL whose ACEs fit in it: each at least an ACE header and a mask (8 bytes), a multiple of 4,
 * object forms at least 12, and for every type that carries a SID (ace_sid_at) the SID inside the
 * ACE. The inheritance and copy code (ace_put, mapped_acl, inherit_aces) reads exactly that. Bug:
 * only types 0-3, 5-8 and 0x11 were looked into, so a callback ACE with a bad SID or a 4-byte ACE
 * of another type corrupted the heap there (from a program's descriptor or a stored xattr). */
bool tt_sec::acl_ok(const ACL_ *acl, ACL_ h)
{
    if (h.AclRevision < 2 || h.AclRevision > 4 || h.AclSize < sizeof(ACL_)) return false;
    const BYTE *p = (const BYTE *)(acl + 1), *end = (const BYTE *)acl + h.AclSize;
    for (WORD i = 0; i < h.AceCount; i++) {
        if (end - p < 8) return false;
        WORD l; memcpy(&l, p + 2, 2);
        if (l < 8 || (l & 3) || l > end - p) return false;
        BYTE type = p[0];
        if (type == 4 /* ACCESS_ALLOWED_COMPOUND_ACE_TYPE */) {
            /* Compound ACE requires ACL_REVISION3+ and two valid SIDs (server + client) starting at offset 12. */
            if (h.AclRevision < 3 || l < 28 || !sid_valid(p + 12)) return false;
            size_t s1 = sid_len(p + 12);
            if (12u + s1 + 8u > l || !sid_valid(p + 12 + s1) || 12u + s1 + sid_len(p + 12 + s1) > l) return false;
        }
        if (is_object_ace_type(type) && (h.AclRevision < 4 || l < 12)) return false;
        size_t at = ace_sid_at(p);
        if (at && (at + 8 > l || !sid_valid(p + at) || at + sid_len(p + at) > l)) return false;
        p += l;
    }
    return true;
}
bool tt_sec::view_sd(const SD_ *sd, size_t len, sd_view &v, bool *bad_acl, bool check_sids)
{
    if (bad_acl) *bad_acl = false;
    if (!sd) return false;
    if (len != (size_t)-1) {
        if (len < 20) return false;
        if (sd->Revision != 1 || !(sd->Control & 0x8000)) return false;
        const BYTE *base = (const BYTE *)sd;
        for (int i = 0; i < 4; i++) {
            DWORD off = 0;
            memcpy(&off, base + 4 + 4 * i, 4);
            if (!off) continue;
            if (off < 20 || (off & 3) || (size_t)off > len || len - (size_t)off < 8) return false;
            const BYTE *q = base + off;
            size_t l = 0;
            if (i < 2) {
                if (!sid_valid(q)) return false;
                l = sid_len(q);
            } else {
                WORD acl_sz = 0;
                memcpy(&acl_sz, q + 2, 2);
                l = acl_sz;
            }
            if (l < 8 || l > len - (size_t)off) return false;
        }
    } else {
        if (sd->Revision != 1) return false;
        if (sd->Control & 0x8000) {
            const BYTE *base = (const BYTE *)sd;
            for (int i = 0; i < 4; i++) {
                DWORD off = 0;
                memcpy(&off, base + 4 + 4 * i, 4);
                if (off && (off < 20 || (off & 3))) return false;
            }
        }
    }
    void *p[4]; sd_parts(sd, &p[0], &p[1], &p[2], &p[3]);
    for (int i = 0; i < 4; i++) v.part[i] = (const BYTE *)p[i];
    v.ctrl = sd->Control;
    if (!(v.ctrl & 0x4)) v.part[3] = NULL;
    if (!(v.ctrl & 0x10)) v.part[2] = NULL;
    for (int i = 0; i < 2 && check_sids; i++) if (v.part[i] && !sid_valid(v.part[i])) return false;
    for (int i = 2; i < 4; i++) if (v.part[i] && !acl_ok((const ACL_ *)v.part[i])) { if (bad_acl) *bad_acl = true; return false; }
    return true;
}
/* control bits that belong to each part */
/* the SECURITY_INFORMATION bit of each part (owner, group, SACL, DACL) */
DWORD tt_sec::info_bit(int i) { static const DWORD b[4] = { 1, 2, 8, 4 }; return b[i]; }
/* self-relative: header, owner, group, SACL, DACL; only the parts in `what` */
std::vector<BYTE> tt_sec::build_sd(const sd_view &v, DWORD what)
{
    std::vector<BYTE> sd(20, 0);
    sd[0] = 1;
    WORD ctrl = 0x8000;
    for (int i = 0; i < 4; i++) {
        if (!(what & info_bit(i))) continue;
        ctrl |= v.ctrl & part_ctrl[i];
        const BYTE *p = v.part[i];
        if (!p) continue;
        size_t l = i < 2 ? sid_len(p) : ((const ACL_ *)p)->AclSize;
        tt_wr32_le(&sd[4 + 4 * i], (DWORD)sd.size());
        sd.insert(sd.end(), p, p + l);
    }
    tt_wr16_le(&sd[2], ctrl);
    return sd;
}
/* Wine's "user.wine.sd" (server/file.c set_xattr_sd/get_xattr_sd): the bytes { 1, 0 }, then
 * struct security_descriptor { DWORD control, owner_len, group_len, sacl_len, dacl_len }, then the
 * owner, group, SACL and DACL back to back. The attribute is untrusted input: every length and
 * every part is checked before use. Returns the descriptor self-relative, or empty. */
std::vector<BYTE> tt_sec::parse_wine_sd(const BYTE *b, size_t n, bool *dyn)
{
    if (n < 22 || b[0] != 1 || b[1] != 0) return {};
    DWORD hdr[5]; memcpy(hdr, b + 2, sizeof hdr);
    uint64_t total = 22;
    for (int i = 1; i < 5; i++) total += hdr[i];
    if (total > n) return {};
    sd_view v = { { NULL, NULL, NULL, NULL }, (WORD)(hdr[0] & ~0x8000u) };
    size_t at = 22;
    for (int i = 0; i < 4; i++) {   /* the header's order is owner, group, SACL, DACL, as sd_view's */
        DWORD l = hdr[1 + i];
        const BYTE *q = b + at;
        at += l;
        if (!l) continue;
        if (i < 2) { if (l < 8 || !sid_valid(q) || sid_len(q) > l) return {}; }
        else if (l < sizeof(ACL_) || ((const ACL_ *)q)->AclSize > l || !acl_ok((const ACL_ *)q)) return {};
        v.part[i] = q;
    }
    if (!(v.ctrl & 0x10)) v.part[2] = NULL;
    if (!(v.ctrl & 0x4)) v.part[3] = NULL;
    if (dyn) *dyn = (hdr[0] & 0x10000u /* TT_SD_DYNAMIC */) && (v.ctrl & 0x4);
    return build_sd(v, 0xF);
}
static std::vector<BYTE> wine_sd_bytes(const sd_view &v, bool dyn)
{
    std::vector<BYTE> out(22, 0);
    out[0] = 1;
    DWORD hdr[5] = { (DWORD)(v.ctrl & ~0x8000u) | (dyn ? 0x10000u /* TT_SD_DYNAMIC: Titania's own bit above Windows' 16 */ : 0) };
    for (int i = 0; i < 4; i++) {
        const BYTE *p = v.part[i];
        if (!p) continue;
        size_t l = i < 2 ? sid_len(p) : ((const ACL_ *)p)->AclSize;
        hdr[1 + i] = (DWORD)l;
        out.insert(out.end(), p, p + l);
    }
    memcpy(&out[2], hdr, sizeof hdr);
    return out;
}
/* ---- descriptors of new objects and inheritance (SeAssignSecurity)
 * An object made with a descriptor gets the creator's owner and group (else the token's), the
 * creator's DACL when it is present and not defaulted (generic rights mapped to the object's
 * rights), else the ACEs it inherits from its parent, else the token's default DACL. Inheritance
 * as Windows computes it: a non-container child takes the OBJECT_INHERIT ACEs as effective ACEs;
 * a container takes CONTAINER_INHERIT ACEs as effective and still inheritable ones (only effective
 * with NO_PROPAGATE_INHERIT), OBJECT_INHERIT-only ACEs as inherit-only ones; an ACE for CREATOR
 * OWNER / CREATOR GROUP or with generic rights is split into an effective ACE (the owner/group SID,
 * mapped rights) and an inherit-only ACE that keeps passing the original on. Inherited ACEs carry
 * INHERITED_ACE and follow the explicit ones.
 * Files, directories and keys keep their inherited part live: a DACL a program set through
 * SetSecurityInfo/SetNamedSecurityInfo (TT_SD_DYNAMIC in the stored control) or one never set
 * at all is its explicit ACEs plus what the parent passes on now, so a change to a directory's
 * DACL reaches its children as SetNamedSecurityInfo's propagation does on Windows. A DACL set
 * through SetFileSecurity/SetKernelObjectSecurity, protected, or given at creation stays as it was
 * set. Above the topmost stored descriptor a drive looks like a Windows user profile: SYSTEM,
 * Administrators and the user with full control, inherited by everything below. */
#define TT_SD_DYNAMIC 0x10000u
/* the generic mapping of a kernel object type */
const GENERIC_MAPPING_ *tt_sec::object_mapping(const tt_object *o)
{
    static const GENERIC_MAPPING_ event = { 0x20001, 0x20002, 0x120000, 0x1F0003 }, mutant = { 0x20001, 0x20000, 0x120000, 0x1F0001 },
        sem = { 0x20001, 0x20002, 0x120000, 0x1F0003 }, timer = { 0x20001, 0x20002, 0x120000, 0x1F0003 },
        section = { 0x20005, 0x20002, 0x20008, 0xF001F }, process = { 0x20410, 0x20BEA, 0x121001, 0x1FFFFF },
        thread = { 0x20048, 0x20437, 0x121800, 0x1FFFFF }, job = { 0x20004, 0x2000B, 0x120000, 0x1F003F },
        token = { 0x2001A, 0x201E0, 0x20005, 0xF01FF }, keyed = { 0x20001, 0x20002, 0x20000, 0xF0003 },
        dir = { 0x20003, 0x2000C, 0x20003, 0xF000F }, symlink = { 0x20001, 0x20002, 0x20001, 0xF0003 },
        generic = { 0x20000, 0x20000, 0x20000, 0x1F0000 };
    if (!o) return &generic;
    switch (o->type) {
    case TT_OBJ_FILE: return &file_mapping;
    case TT_OBJ_EVENT: return &event;
    case TT_OBJ_MUTEX: return &mutant;
    case TT_OBJ_SEMAPHORE: return &sem;
    case TT_OBJ_TIMER: return &timer;
    case TT_OBJ_IOCP: return &event;
    case TT_OBJ_MAPPING: return &section;
    case TT_OBJ_PROCESS: return &process;
    case TT_OBJ_THREAD: return &thread;
    case TT_OBJ_KEY: return &key_mapping;
    case TT_OBJ_CUSTOM:
        if (o->u.custom.kind == 'K') return &token;
        if (o->u.custom.kind == 'J') return &job;
        if (o->u.custom.kind == 0x4E544B45) return &keyed;
        if (o->u.custom.kind == 0x4E544449 /* DIR_KIND */ || o->u.custom.kind == 0x504E53 /* PNS_KIND */) return &dir;
        if (o->u.custom.kind == 0x4E54534C /* SYMLINK_KIND */) return &symlink;
        if (o->u.custom.kind == 0x48545450 /* TT_HTTP_QUEUE_KIND */) return &file_mapping;
        return &generic;
    default: return &generic;
    }
}
/* where an ACE keeps its SID (0: a type without one) */
size_t tt_sec::ace_sid_at(const BYTE *ace)
{
    BYTE t = ace[0];
    if (t <= 3 || t == 9 || t == 0xA || t == 0xD || t == 0xE || (t >= 0x11 && t <= 0x14)) return 8;
    if (is_object_ace_type(t)) {   /* object ACEs: flags, then the GUIDs they announce */
        DWORD of; memcpy(&of, ace + 8, 4);
        return 12 + ((of & 1) ? 16 : 0) + ((of & 2) ? 16 : 0);
    }
    return 0;
}
/* an ACE like `ace` with other flags, mask and (sid: non-NULL) SID */
/* an ACL or ACE that would pass 64 KB while ACLs are built (inheritance doubles generic and
 * CREATOR OWNER ACEs; substituted SIDs lengthen ACEs): set instead of truncating the size (bug:
 * AclSize wrapped and walkers read past the block). Cleared and checked by the callers. */
__thread bool tt_sec::acl_overflow;
void tt_sec::ace_put(std::vector<BYTE> &out, WORD &n, const BYTE *ace, BYTE flags, DWORD mask, const BYTE *sid)
{
    WORD len = tt_rd16_le(ace + 2);
    size_t at = ace_sid_at(ace);
    if (!at || !sid) { size_t o = out.size(); out.insert(out.end(), ace, ace + len); out[o + 1] = flags; tt_wr32_le(&out[o + 4], mask); n++; return; }
    const BYTE *old = ace + at;
    const size_t old_len = sid_len(old), new_len = sid_len(sid);
    if (at + old_len > len) { size_t o = out.size(); out.insert(out.end(), ace, ace + len); out[o + 1] = flags; n++; return; }   /* acl_ok keeps this out */
    size_t tail = len - at - old_len;   /* callback ACEs: application data after the SID */
    size_t nl = (at + new_len + tail + 3) & ~(size_t)3;
    if (nl > 0xFFFF) { acl_overflow = true; return; }
    size_t o = out.size();
    out.resize(o + nl, 0);
    memcpy(&out[o], ace, at);
    out[o + 1] = flags; tt_wr16_le(&out[o + 2], (WORD)nl); tt_wr32_le(&out[o + 4], mask);
    memcpy(&out[o + at], sid, new_len);
    if (tail) memcpy(out.data() + o + at + new_len, old + old_len, tail);
    n++;
}
std::vector<BYTE> tt_sec::make_acl(const std::vector<BYTE> &aces, WORD n, BYTE rev)
{
    if (aces.size() > 0xFFFF - 8) { acl_overflow = true; return std::vector<BYTE>(8, 0); }   /* an empty ACL, never used: the caller fails */
    std::vector<BYTE> acl(8, 0);
    acl.insert(acl.end(), aces.begin(), aces.end());
    acl[0] = rev; tt_wr16_le(&acl[2], (WORD)acl.size()); tt_wr16_le(&acl[4], n);
    return acl;
}
BYTE tt_sec::acl_rev(const ACL_ *a) { return a && a->AclRevision > 2 ? a->AclRevision : 2; }
/* ACL copy with generic rights mapped in the ACEs that apply to the object (inherit-only ones keep
 * them for their children); drop_inherited: without the INHERITED_ACE ones; clear_inherited: those
 * become explicit */
std::vector<BYTE> tt_sec::mapped_acl(const ACL_ *acl, const GENERIC_MAPPING_ *map, bool drop_inherited, bool clear_inherited)
{
    std::vector<BYTE> aces; WORD n = 0;
    if (acl && acl->AclSize >= sizeof(ACL_)) {
        const BYTE *p = (const BYTE *)(acl + 1), *lim = (const BYTE *)acl + acl->AclSize;
        for (WORD i = 0; i < acl->AceCount; i++) {
            if ((size_t)(lim - p) < 4u) break;
            WORD ace_sz = tt_rd16_le(p + 2);
            if (ace_sz < 8u || (size_t)ace_sz > (size_t)(lim - p)) break;
            BYTE f = p[1];
            if (!((f & 0x10) && drop_inherited)) {
                if (clear_inherited) f &= ~0x10;
                DWORD m = tt_rd32_le(p + 4);
                if (!(f & 0x08) && ace_sid_at(p) && p[0] != 0x11) m = map_generic(m, map) | (m & 0x0FFFFFFF);
                ace_put(aces, n, p, f, m, nullptr);
            }
            p += ace_sz;
        }
    }
    return make_acl(aces, n, acl_rev(acl));
}
/* the ACEs a child inherits from its parent's ACL */
void tt_sec::inherit_aces(const ACL_ *parent, bool container, const BYTE *owner, const BYTE *group, const GENERIC_MAPPING_ *map,
                         std::vector<BYTE> &out, WORD &n)
{
    if (!parent || parent->AclSize < sizeof(ACL_)) return;
    sid_buf co = make_sid(3, { 0 }), cg = make_sid(3, { 1 });
    const BYTE *p = (const BYTE *)(parent + 1), *lim = (const BYTE *)parent + parent->AclSize;
    for (WORD i = 0; i < parent->AceCount; i++) {
        if ((size_t)(lim - p) < 4u) break;
        WORD ace_sz = tt_rd16_le(p + 2);
        if (ace_sz < 8u || (size_t)ace_sz > (size_t)(lim - p)) break;
        BYTE f = p[1];
        size_t at = ace_sid_at(p);
        if (!(f & 0x03 /* OBJECT_INHERIT | CONTAINER_INHERIT */) || !at || at + 8u > ace_sz) { p += ace_sz; continue; }
        BYTE keep = f & 0xC0;   /* SUCCESSFUL_ACCESS / FAILED_ACCESS of audit ACEs */
        const BYTE *sid = p + at;
        if (!sid_valid(sid) || at + sid_len(sid) > ace_sz) { p += ace_sz; continue; }
        bool creator = sid_eq(sid, co.b) || sid_eq(sid, cg.b);
        const BYTE *sub = sid_eq(sid, co.b) ? owner : sid_eq(sid, cg.b) ? group : sid;
        if (!sub) sub = sid;
        DWORD mask = tt_rd32_le(p + 4), mapped = p[0] == 0x11 ? mask : map_generic(mask, map) | (mask & 0x0FFFFFFF);
        if (!container) {
            if (f & 0x01) ace_put(out, n, p, keep | 0x10, mapped, sub);
            p += ace_sz;
            continue;
        }
        if (!(f & 0x02)) {   /* OBJECT_INHERIT only: inherit-only on a container, for its objects */
            if (!(f & 0x04 /* NO_PROPAGATE */)) ace_put(out, n, p, (f & (0x01 | 0xC0)) | 0x08 | 0x10, mask, nullptr);
            p += ace_sz;
            continue;
        }
        if (f & 0x04) { ace_put(out, n, p, keep | 0x10, mapped, sub); p += ace_sz; continue; }
        if (creator || (mask & 0xF0000000)) {
            ace_put(out, n, p, keep | 0x10, mapped, sub);
            ace_put(out, n, p, (f & (0x03 | 0xC0)) | 0x08 | 0x10, mask, nullptr);
        } else ace_put(out, n, p, (f & (0x03 | 0xC0)) | 0x10, mask, nullptr);
        p += ace_sz;
    }
}
/* the token's default DACL with the object's rights */
eff_dacl tt_sec::default_dacl(const GENERIC_MAPPING_ *map)
{
    TokRef t((HANDLE)(LONG_PTR)-6);
    std::vector<BYTE> d = token_default_dacl(t.t);
    eff_dacl e;
    if (d.empty()) { e.null = true; return e; }
    e.acl = mapped_acl((const ACL_ *)d.data(), map);
    return e;
}
/* the DACL of an object from what it has stored and (when that is not final) its parent's */
bool tt_sec::dacl_final(const BYTE *dacl, bool present, WORD ctrl, bool dyn) { return present && (!dacl || !dyn || (ctrl & 0x1000)); }
eff_dacl tt_sec::compose_dacl(const BYTE *dacl, bool present, WORD ctrl, bool dyn, const eff_dacl *parent, bool container,
                             const BYTE *owner, const BYTE *group, const GENERIC_MAPPING_ *map)
{
    eff_dacl e;
    if (dacl_final(dacl, present, ctrl, dyn)) {
        e.ctrl = ctrl & 0x1400;
        if (!dacl) e.null = true; else e.acl.assign(dacl, dacl + ((const ACL_ *)dacl)->AclSize);
        return e;
    }
    std::vector<BYTE> aces; WORD n = 0;
    if (present && dacl) {   /* the explicit part of a DACL set with SetSecurityInfo */
        const ACL_ *a = (const ACL_ *)dacl;
        if (a->AclSize >= sizeof(ACL_)) {
            const BYTE *p = (const BYTE *)(a + 1), *lim = (const BYTE *)a + a->AclSize;
            for (WORD i = 0; i < a->AceCount; i++) {
                if ((size_t)(lim - p) < 4u) break;
                WORD ace_sz = tt_rd16_le(p + 2);
                if (ace_sz < 8u || (size_t)ace_sz > (size_t)(lim - p)) break;
                if (!(p[1] & 0x10)) ace_put(aces, n, p, p[1], tt_rd32_le(p + 4), nullptr);
                p += ace_sz;
            }
        }
    }
    WORD explicit_n = n;
    if (parent && !parent->null && !parent->acl.empty()) inherit_aces((const ACL_ *)parent->acl.data(), container, owner, group, map, aces, n);
    if (!present && n == explicit_n) return default_dacl(map);   /* nothing inherited: the creator's default */
    e.acl = make_acl(aces, n, present ? acl_rev((const ACL_ *)dacl) : 2);
    e.ctrl = 0x0400 /* SE_DACL_AUTO_INHERITED */;
    return e;
}
/* the top of every drive: what a Windows user profile directory has */
eff_dacl tt_sec::profile_root(void)
{
    sid_buf sids[3] = { make_sid(5, { 18 }), make_sid(5, { 32, 544 }), user_sid() };
    std::vector<BYTE> aces; WORD n = 0;
    for (const sid_buf &s : sids) {
        BYTE ace[8 + 68] = { 0, 0x03 /* OBJECT_INHERIT | CONTAINER_INHERIT */ };
        DWORD l = sid_len(s.b), m = 0x1F01FF;
        tt_wr16_le(ace + 2, (WORD)(8 + l)); tt_wr32_le(ace + 4, m); memcpy(ace + 8, s.b, l);
        ace_put(aces, n, ace, 0x03, m, nullptr);
    }
    eff_dacl e; e.acl = make_acl(aces, n); e.ctrl = 0x1000;
    return e;
}
/* A file system keeps about 4 KB (ext4) or 16 KB (btrfs) in an attribute, none more than 64 KB. A longer descriptor is the file
 * <prefix>/security/<its SHA-256>, never changed, and the attribute is LONG_SD and the hash (bug: ERROR_DISK_FULL). So it goes
 * wherever the attribute goes (rename, second name, copy, ReplaceFile) and one is stored for all files with the same list. It
 * stays when the last of them is gone, as in NTFS' $Secure. Not found (deleted by hand, another user's or prefix's file): the
 * file is one without a descriptor, as it is to a Titania that does not know LONG_SD. */
static const BYTE LONG_SD[4] = { 'T', 'S', 'D', 1 };
constexpr size_t LONG_SD_REF = sizeof LONG_SD + SHA256_DIGEST_LENGTH;
static std::string long_sd_path(const BYTE *ref)
{
    std::string p = std::string(tt_prefix ? tt_prefix : "") + "/security/";
    for (size_t i = sizeof LONG_SD; i < LONG_SD_REF; i++) { char h[3]; snprintf(h, sizeof h, "%02x", ref[i]); p += h; }
    return p;
}
static std::vector<BYTE> long_sd_get(const BYTE *ref)
{
    std::vector<BYTE> b;
    tt_read_regular_file(long_sd_path(ref).c_str(), b, TT_SD_MAX);
    return b;
}
static bool long_sd_put(const std::vector<BYTE> &b, BYTE *ref)
{
    if (!tt_prefix) return false;
    memcpy(ref, LONG_SD, sizeof LONG_SD);
    SHA256(b.data(), b.size(), ref + sizeof LONG_SD);
    if (long_sd_get(ref) == b) return true;
    mkdir((std::string(tt_prefix) + "/security").c_str(), 0700);
    return tt_write_file_atomic(long_sd_path(ref).c_str(), b.data(), b.size(), 0600);
}
/* the attribute as it is; empty: none, errno says why */
static std::vector<BYTE> sd_attr(int fd, const char *upath)
{
    auto get = [&](BYTE *b, size_t n) { return fd >= 0 ? fgetxattr(fd, SD_XATTR, b, n) : getxattr(upath, SD_XATTR, b, n); };
    BYTE small[512];
    ssize_t n = get(small, sizeof small);
    if (n > 0) return { small, small + n };
    if (n < 0 && errno == ERANGE) {
        std::vector<BYTE> b(65536 /* XATTR_SIZE_MAX */);
        if ((n = get(b.data(), b.size())) > 0) { b.resize((size_t)n); return b; }
    }
    if (!n) errno = ENODATA;
    return {};
}
/* 0 or the errno; then the older one stays */
static int put_sd_attr(int fd, const char *upath, const std::vector<BYTE> &b)
{
    auto put = [&](const BYTE *p, size_t n) { return (fd >= 0 ? fsetxattr(fd, SD_XATTR, p, n, 0) : setxattr(upath, SD_XATTR, p, n, 0)) ? errno : 0; };
    BYTE ref[LONG_SD_REF];
    int e = put(b.data(), b.size());
    return (e == ENOSPC || e == E2BIG || e == ERANGE || e == EDQUOT || e == EFBIG /* ntfs3 */) && b.size() > sizeof ref && long_sd_put(b, ref) ? put(ref, sizeof ref) : e;
}
stored_t tt_sec::stored_sd(int fd, const char *upath)
{
    stored_t r;
    std::vector<BYTE> b = sd_attr(fd, upath);
    const bool ref = b.size() == LONG_SD_REF && !memcmp(b.data(), LONG_SD, sizeof LONG_SD);
    if (ref) b = long_sd_get(b.data());
    r.sd = parse_wine_sd(b.data(), b.size(), &r.dyn);
    if (ref && r.sd.empty()) {
        static int warned;
        if (!warned++) tt_log("security: the access list of a file is not in %s/security: treated as a file without one\n", tt_prefix);
    }
    return r;
}
static bool sd_drive_root(const char *upath)
{
    if (!upath || !*upath) return false;
    if (!strcmp(upath, "/")) return true;
    static char *real_prefix;
    if (tt_prefix && !__atomic_load_n(&real_prefix, __ATOMIC_ACQUIRE)) {
        char *r = realpath(tt_prefix, nullptr);
        if (!r) r = strdup(tt_prefix);
        char *exp = nullptr;
        if (!__atomic_compare_exchange_n(&real_prefix, &exp, r, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) free(r);
    }
    size_t plen = strlen(upath);
    while (plen > 1 && upath[plen - 1] == '/') plen--;
    for (const char *pre : { (const char *)tt_prefix, (const char *)real_prefix }) {
        if (!pre || !*pre) continue;
        size_t l = strlen(pre);
        if (plen < l || memcmp(upath, pre, l) != 0 || (plen > l && upath[l] != '/')) continue;
        size_t rlen = plen - l;
        const char *rest = upath + l;
        if (!rlen || (rlen == 8 && !memcmp(rest, "/drive_c", 8))) return true;
        if (rlen == 14 && !memcmp(rest, "/dosdevices/", 12) && rest[12] && rest[13] == ':') return true;
    }
    return false;
}
/* writes a file's descriptor in Wine's layout; 0 or the error, then the older one stays. What cannot have one keeps none and it
 * is 0: a file system without such attributes, a device (bug: also a file that is not the user's or on a read-only mount) */
uint64_t tt_sec::sd_gen;   /* bumped by every descriptor this process stores (the directory DACL cache below) */
DWORD tt_sec::write_sd(int fd, const char *upath, const sd_view &v, bool dyn)
{
    tt::KeepErrno ke;
    int owned_fd = -1;
    struct close_guard { int &fd; ~close_guard() { if (fd >= 0) close(fd); } } cg{ owned_fd };
    if (fd < 0) {
        if (!upath || !*upath) return ERROR_INVALID_PARAMETER;
        do { owned_fd = open(upath, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK); } while (owned_fd < 0 && errno == EINTR);
        if (owned_fd < 0 && errno == ELOOP && sd_drive_root(upath)) {
            do { owned_fd = open(upath, O_RDONLY | O_CLOEXEC | O_NONBLOCK); } while (owned_fd < 0 && errno == EINTR);
        }
        if (owned_fd < 0) {
            int oe = errno;
            struct stat lst{};
            if (oe != ELOOP && !lstat(upath, &lst) && !S_ISREG(lst.st_mode) && !S_ISDIR(lst.st_mode) && !S_ISLNK(lst.st_mode))
                return 0;
            if (oe == ELOOP) return ERROR_ACCESS_DENIED;
            if (oe == EROFS) return 19 /* ERROR_WRITE_PROTECT */;
            return tt_errno_to_win(oe);
        }
        fd = owned_fd;
    }
    std::vector<BYTE> out = wine_sd_bytes(v, dyn);
    /* cached directory DACLs are stale once the descriptor changed, so on every way out (bug: counted before the
     * write, a reader in between kept the old DACL as the current one for a second) */
    struct after_write { ~after_write() { __atomic_add_fetch(&sd_gen, 1, __ATOMIC_ACQ_REL); } } bump;
    int e = put_sd_attr(fd, nullptr, out);
    struct stat st;
    if ((e == EACCES || e == EPERM) && !fstat(fd, &st)) {
        if (!S_ISREG(st.st_mode) && !S_ISDIR(st.st_mode)) return 0;
        /* user.* xattrs need write permission, which a read-only file (FILE_ATTRIBUTE_READONLY drops the w bits) or a directory
         * made with a descriptor that lets nobody write lacks; on Windows neither stops WRITE_DAC. The owner lends itself u+w. */
        if (e == EACCES && st.st_uid == geteuid() && !(st.st_mode & S_IWUSR)) {
            mode_t m = st.st_mode & 07777;
            if (!fchmod(fd, m | S_IWUSR)) {
                e = put_sd_attr(fd, nullptr, out);
                fchmod(fd, m);
            }
        }
        /* Linux looks at the w bits first (bug: error 5 for such a file on FAT) */
        if (e && sd_attr(fd, nullptr).empty() && errno == ENOTSUP) e = ENOTSUP;
    }
    switch (e) {
    case E2BIG: case ERANGE: return 112 /* ERROR_DISK_FULL */;
    case EROFS: return 19 /* ERROR_WRITE_PROTECT */;
    case ENOTSUP: {
        static int warned;
        if (!warned++) tt_log("security: cannot keep a file's security descriptor (%s); it is not stored\n", strerror(e));
        return 0;
    }
    }
    return tt_errno_to_win(e);
}
int tt_sd_file_copy(int from, int to)
{
    std::vector<BYTE> b = sd_attr(from, nullptr);
    int e = !b.empty() ? put_sd_attr(to, nullptr, b) : errno != ENODATA ? errno : fremovexattr(to, SD_XATTR) && errno != ENODATA ? errno : 0;
    return e == ENOTSUP ? 0 : e;
}
/* the final descriptor from its parts: only those in `what`. LABEL_SECURITY_INFORMATION (0x10)
 * without the SACL: a SACL of only the mandatory label ACEs, or none; `label` gives the label of a
 * token (its creator's integrity, NO_WRITE_UP) */
std::vector<BYTE> tt_sec::finish_sd(sd_view v, DWORD what, const sid_buf *label, bool sacl_autoinh)
{
    std::vector<BYTE> lab;
    const bool use_default = label && !(v.ctrl & 0x10);
    if ((what & 0x10) && (!(what & 8) || use_default)) {
        bool had = !use_default && (v.ctrl & 0x10) && v.part[2];   /* a SACL without labels reads as present and empty */
        const WORD sacl_flags = v.ctrl & (0x0800u | 0x2000u);   /* preserve SE_SACL_AUTO_INHERITED / SE_SACL_PROTECTED */
        lab.assign(8, 0);
        WORD n = 0;
        auto add = [&](const BYTE *ace, size_t l) { lab.insert(lab.end(), ace, ace + l); n++; };
        if (use_default) {
            BYTE ace[8 + 68] = { 0x11 /* SYSTEM_MANDATORY_LABEL_ACE_TYPE */, 0 };
            DWORD sl = sid_len(label->b), mask = 1 /* SYSTEM_MANDATORY_LABEL_NO_WRITE_UP */;
            tt_wr16_le(ace + 2, (WORD)(8 + sl)); tt_wr32_le(ace + 4, mask); memcpy(ace + 8, label->b, sl);
            add(ace, 8 + sl);
        } else if (const ACL_ *sacl = (const ACL_ *)v.part[2]; sacl && sacl->AclSize >= sizeof(ACL_)) {
            const BYTE *p = (const BYTE *)(sacl + 1), *lim = (const BYTE *)sacl + sacl->AclSize;
            for (WORD i = 0; i < sacl->AceCount; i++) {
                if ((size_t)(lim - p) < 4u) break;
                WORD ace_sz = tt_rd16_le(p + 2);
                if (ace_sz < 4u || (size_t)ace_sz > (size_t)(lim - p)) break;
                if (p[0] == 0x11) add(p, ace_sz);
                p += ace_sz;
            }
        }
        lab[0] = had || (v.part[2] && !use_default) ? acl_rev((const ACL_ *)v.part[2]) : 2; tt_wr16_le(&lab[2], (WORD)lab.size()); tt_wr16_le(&lab[4], n);
        v.ctrl &= (WORD)~part_ctrl[2];
        if (n || had) { v.part[2] = lab.data(); v.ctrl |= use_default ? (sacl_autoinh ? 0x810u : 0x10u) : (WORD)(0x10u | sacl_flags); } else v.part[2] = NULL;
        what |= 8;
    }
    return build_sd(v, what);
}

TT_EXPORTS("advapi32", security_sd, TT_X(ConvertStringSidToSidW), TT_X(ConvertStringSidToSidA), TT_X(LookupAccountSidW), TT_X(LookupAccountSidA),
    TT_X(LookupAccountNameW), TT_X(LookupAccountNameA), TT_X(InitializeSecurityDescriptor), TT_X(IsValidSecurityDescriptor), TT_X(GetSecurityDescriptorLength),
    TT_X(SetSecurityDescriptorDacl), TT_X(SetSecurityDescriptorOwner), TT_X(SetSecurityDescriptorGroup), TT_X(SetSecurityDescriptorSacl),
    TT_X(InitializeAcl), TT_X(AddAccessAllowedAce), TT_X(AddAccessAllowedAceEx), TT_X(AddAccessDeniedAce), TT_X(AddAccessDeniedAceEx),
    TT_X(AddAuditAccessAce), TT_X(AddAuditAccessAceEx), TT_X(AddMandatoryAce), TT_X(AddAce), TT_X(DeleteAce), TT_X(GetAce), TT_X(IsValidAcl),
    TT_X(ConvertStringSecurityDescriptorToSecurityDescriptorW), TT_X(ConvertStringSecurityDescriptorToSecurityDescriptorA))
