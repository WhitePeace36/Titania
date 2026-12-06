/*
 * ntdll_sec_ext.cpp: ntdll Rtl* security exports (SIDs, LUIDs, ACLs, ACEs, security descriptors,
 * auto-inherit / multi-inheritance security objects, default named-pipe ACL, service/capability SIDs,
 * and RtlImpersonateSelf). Shares layouts and helpers from security_internal.h.
 */
#include "security_internal.h"
#include "nls.h"
#include <openssl/sha.h>

namespace {

constexpr NTSTATUS ST_SUCCESS                = 0;
constexpr NTSTATUS ST_ACCESS_VIOLATION       = (NTSTATUS)0xC0000005;
constexpr NTSTATUS ST_INVALID_PARAMETER      = (NTSTATUS)0xC000000D;
constexpr NTSTATUS ST_NO_MEMORY              = (NTSTATUS)0xC0000017;
constexpr NTSTATUS ST_BUFFER_TOO_SMALL       = (NTSTATUS)0xC0000023;
constexpr NTSTATUS ST_REVISION_MISMATCH      = (NTSTATUS)0xC0000059;
constexpr NTSTATUS ST_UNKNOWN_REVISION       = (NTSTATUS)0xC0000058;
constexpr NTSTATUS ST_BAD_DESCRIPTOR_FORMAT  = (NTSTATUS)0xC00000E7;
constexpr NTSTATUS ST_INVALID_ACL            = (NTSTATUS)0xC0000077;
constexpr NTSTATUS ST_INVALID_SID            = (NTSTATUS)0xC0000078;
constexpr NTSTATUS ST_INVALID_SECURITY_DESCR = (NTSTATUS)0xC0000079;
constexpr NTSTATUS ST_ALLOTTED_SPACE_EXCEEDED = (NTSTATUS)0xC0000099;
constexpr NTSTATUS ST_BUFFER_OVERFLOW        = (NTSTATUS)0x80000005;
constexpr NTSTATUS ST_BAD_IMPERSONATION_LEVEL = (NTSTATUS)0xC00000A5;

constexpr WORD SE_SELF_RELATIVE_       = 0x8000;
constexpr WORD SE_OWNER_DEFAULTED_     = 0x0001;
constexpr WORD SE_GROUP_DEFAULTED_     = 0x0002;
constexpr WORD SE_DACL_PRESENT_        = 0x0004;
constexpr WORD SE_DACL_DEFAULTED_      = 0x0008;
constexpr WORD SE_SACL_PRESENT_        = 0x0010;
constexpr WORD SE_SACL_DEFAULTED_      = 0x0020;
constexpr WORD SE_DACL_AUTO_INHERITED_ = 0x0400;
constexpr WORD SE_SACL_AUTO_INHERITED_ = 0x0800;
constexpr WORD SE_DACL_PROTECTED_      = 0x1000;
constexpr WORD SE_SACL_PROTECTED_      = 0x2000;

struct SD_REL_ {
    BYTE Revision, Sbz1;
    WORD Control;
    DWORD Owner, Group, Sacl, Dacl;
};

struct ACE_HDR_ {
    BYTE AceType;
    BYTE AceFlags;
    WORD AceSize;
};

struct LUID_ATTR_ {
    LUID_ Luid;
    DWORD Attributes;
};

static inline WCHAR upcase_w(WCHAR c)
{
    if (c < 0x80) return (c >= 'a' && c <= 'z') ? (WCHAR)(c - 32) : c;
    if (c >= 0xD800 && c <= 0xDFFF) return c;
    WCHAR r = c;
    tt_nls_case(nullptr, true, &c, 1, &r, 1);
    return r;
}

static bool probe_acl_write(ACL_ *acl, NTSTATUS *st)
{
    if (!acl) { *st = ST_INVALID_ACL; return false; }
    if (!tt_probe_write_range(acl, sizeof(ACL_), st)) return false;
    if (acl->AclSize < sizeof(ACL_)) { *st = ST_INVALID_ACL; return false; }
    if (!tt_probe_write_range(acl, acl->AclSize, st)) return false;
    return true;
}

/* Insert a standard (non-object) ACE into an ACL with NTSTATUS return */
static NTSTATUS rtl_add_std_ace(ACL_ *acl, DWORD rev, DWORD flags, DWORD mask, const void *sid, BYTE type)
{
    NTSTATUS st = ST_SUCCESS;
    if (!sid) return ST_INVALID_SID;
    if (!probe_sid_read(sid, &st)) return st;
    if (!sid_valid(sid)) return ST_INVALID_SID;
    if (!probe_acl_write(acl, &st)) return st;
    if (acl->AclRevision < 2 || acl->AclRevision > 4 || rev < 2 || rev > 4) return ST_REVISION_MISMATCH;
    if (flags & ~0xDFu) return ST_INVALID_PARAMETER;
    BYTE *e = acl_end(acl);
    if (!e) return ST_INVALID_ACL;
    if (acl->AceCount == 0xFFFFu) return ST_ALLOTTED_SPACE_EXCEEDED;
    DWORD slen = sid_len(sid);
    DWORD ace_len = 8u + slen;
    size_t used = (size_t)(e - (BYTE *)acl);
    if (ace_len > (size_t)acl->AclSize - used) return ST_ALLOTTED_SPACE_EXCEEDED;
    e[0] = type;
    e[1] = (BYTE)flags;
    WORD wl = (WORD)ace_len;
    memcpy(e + 2, &wl, 2);
    memcpy(e + 4, &mask, 4);
    memcpy(e + 8, sid, slen);
    if (rev > acl->AclRevision) acl->AclRevision = (BYTE)rev;
    acl->AceCount++;
    return ST_SUCCESS;
}

/* Insert an object ACE (type 5 = allowed, 6 = denied, 7 = audit) into an ACL */
static NTSTATUS rtl_add_obj_ace(ACL_ *acl, DWORD rev, DWORD flags, DWORD mask,
                                const GUID *obj_type, const GUID *inh_type,
                                const void *sid, BYTE type)
{
    NTSTATUS st = ST_SUCCESS;
    if (!sid) return ST_INVALID_SID;
    if (!probe_sid_read(sid, &st)) return st;
    if (!sid_valid(sid)) return ST_INVALID_SID;
    if (obj_type && !tt_probe_read_range(obj_type, sizeof(GUID), &st)) return st;
    if (inh_type && !tt_probe_read_range(inh_type, sizeof(GUID), &st)) return st;
    if (!probe_acl_write(acl, &st)) return st;
    if (acl->AclRevision < 2 || acl->AclRevision > 4 || rev < 4 || rev > 4) return ST_REVISION_MISMATCH;
    if (flags & ~0xDFu) return ST_INVALID_PARAMETER;
    BYTE *e = acl_end(acl);
    if (!e) return ST_INVALID_ACL;
    if (acl->AceCount == 0xFFFFu) return ST_ALLOTTED_SPACE_EXCEEDED;
    DWORD slen = sid_len(sid);
    DWORD obj_flags = 0;
    DWORD extra = 0;
    if (obj_type) { obj_flags |= 1u; extra += sizeof(GUID); }
    if (inh_type) { obj_flags |= 2u; extra += sizeof(GUID); }
    /* If neither GUID is present, Windows stores a regular non-object ACE (type - 5) */
    if (!obj_flags) {
        BYTE plain_type = (type == 5) ? 0 : (type == 6) ? 1 : 2;
        return rtl_add_std_ace(acl, rev, flags, mask, sid, plain_type);
    }
    DWORD ace_len = 12u + extra + slen;
    size_t used = (size_t)(e - (BYTE *)acl);
    if (ace_len > (size_t)acl->AclSize - used) return ST_ALLOTTED_SPACE_EXCEEDED;
    e[0] = type;
    e[1] = (BYTE)flags;
    WORD wl = (WORD)ace_len;
    memcpy(e + 2, &wl, 2);
    memcpy(e + 4, &mask, 4);
    memcpy(e + 8, &obj_flags, 4);
    BYTE *p = e + 12;
    if (obj_type) { memcpy(p, obj_type, sizeof(GUID)); p += sizeof(GUID); }
    if (inh_type) { memcpy(p, inh_type, sizeof(GUID)); p += sizeof(GUID); }
    memcpy(p, sid, slen);
    if (rev > acl->AclRevision) acl->AclRevision = (BYTE)rev;
    acl->AceCount++;
    return ST_SUCCESS;
}

static NTSTATUS sd_check_settable(SD_ *sd)
{
    NTSTATUS st = ST_SUCCESS;
    if (!sd) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(sd, sizeof(SD_), &st)) return st;
    if (sd->Revision != 1) return ST_UNKNOWN_REVISION;
    if (sd->Control & SE_SELF_RELATIVE_) return ST_INVALID_SECURITY_DESCR;
    return ST_SUCCESS;
}

static NTSTATUS sd_check_readable(const SD_ *sd)
{
    NTSTATUS st = ST_SUCCESS;
    if (!sd) return ST_INVALID_PARAMETER;
    if (!tt_probe_read_range(sd, sizeof(SD_REL_), &st)) return st;
    if (sd->Revision != 1) return ST_UNKNOWN_REVISION;
    if (!(sd->Control & SE_SELF_RELATIVE_) && !tt_probe_read_range(sd, sizeof(SD_), &st)) return st;
    return ST_SUCCESS;
}

static bool valid_sd_inner(const SD_ *sd)
{
    NTSTATUS st = ST_SUCCESS;
    if (!sd) return false;
    if (!probe_sd_read(sd, &st)) return false;
    if (sd->Revision != 1) return false;
    void *o = nullptr, *g = nullptr, *s = nullptr, *d = nullptr;
    sd_parts(sd, &o, &g, &s, &d);
    if (o && !sid_valid(o)) return false;
    if (g && !sid_valid(g)) return false;
    if (s && !acl_ok((const ACL_ *)s)) return false;
    if (d && !acl_ok((const ACL_ *)d)) return false;
    return true;
}

static NTSTATUS make_self_relative_impl(const SD_ *abs, SD_ *rel, ULONG *len)
{
    NTSTATUS st = ST_SUCCESS;
    if (!len) return ST_INVALID_PARAMETER;
    ULONG cap = 0;
    if (!tt_probe_read_val(len, &cap, &st)) return st;
    if (!tt_probe_write_range(len, sizeof(*len), &st)) return st;
    if (!abs || !valid_sd_inner(abs)) return ST_INVALID_SECURITY_DESCR;
    void *o = nullptr, *g = nullptr, *s = nullptr, *d = nullptr;
    sd_parts(abs, &o, &g, &s, &d);
    auto align4 = [](ULONG n) -> ULONG { return (n + 3u) & ~3u; };
    ULONG ol = o ? align4(sid_len(o)) : 0;
    ULONG gl = g ? align4(sid_len(g)) : 0;
    ULONG sl = s ? align4(((const ACL_ *)s)->AclSize) : 0;
    ULONG dl = d ? align4(((const ACL_ *)d)->AclSize) : 0;
    ULONG need = (ULONG)sizeof(SD_REL_) + ol + gl + sl + dl;
    if (!tt_probe_write_val(len, need, &st)) return st;
    if (!rel || cap < need) return ST_BUFFER_TOO_SMALL;
    if (!tt_probe_write_range(rel, need, &st)) return st;
    /* Copy into temporary buffer first so rel == abs works safely */
    std::vector<BYTE> tmp(need, 0);
    SD_REL_ *r = (SD_REL_ *)tmp.data();
    r->Revision = 1;
    r->Sbz1 = abs->Sbz1;
    r->Control = (WORD)(abs->Control | SE_SELF_RELATIVE_);
    ULONG off = (ULONG)sizeof(SD_REL_);
    if (o) { r->Owner = off; memcpy(tmp.data() + off, o, sid_len(o)); off += ol; }
    if (g) { r->Group = off; memcpy(tmp.data() + off, g, sid_len(g)); off += gl; }
    if (s) { r->Sacl  = off; memcpy(tmp.data() + off, s, ((const ACL_ *)s)->AclSize); off += sl; }
    if (d) { r->Dacl  = off; memcpy(tmp.data() + off, d, ((const ACL_ *)d)->AclSize); off += dl; }
    memcpy(rel, tmp.data(), need);
    return ST_SUCCESS;
}

} // namespace

/* ================================================================== SIDs */

static WINAPI DWORD tt_RtlLengthRequiredSid(DWORD subauth_count)
{
    return 8u + subauth_count * sizeof(DWORD);
}

static WINAPI DWORD tt_RtlLengthSid(const void *sid)
{
    NTSTATUS st = ST_SUCCESS;
    if (!sid || !tt_probe_read_range(sid, 2, &st)) return 0;
    return 8u + (DWORD)((const BYTE *)sid)[1] * 4u;
}

static WINAPI BOOLEAN tt_RtlValidSid(const void *sid)
{
    NTSTATUS st = ST_SUCCESS;
    if (!sid || !probe_sid_read(sid, &st)) return FALSE;
    return sid_valid(sid) ? TRUE : FALSE;
}

static WINAPI NTSTATUS tt_RtlInitializeSid(void *sid, const BYTE *auth, BYTE count)
{
    NTSTATUS st = ST_SUCCESS;
    if (count > 15) return ST_INVALID_SID;
    if (!sid || !auth) return ST_INVALID_PARAMETER;
    DWORD need = 8u + (DWORD)count * 4u;
    if (!tt_probe_write_range(sid, need, &st)) return st;
    if (!tt_probe_read_range(auth, 6, &st)) return st;
    BYTE *b = (BYTE *)sid;
    b[0] = 1;
    b[1] = count;
    memcpy(b + 2, auth, 6);
    if (count) memset(b + 8, 0, (size_t)count * 4u);
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlAllocateAndInitializeSid(const BYTE *auth, BYTE count,
    DWORD s0, DWORD s1, DWORD s2, DWORD s3, DWORD s4, DWORD s5, DWORD s6, DWORD s7, void **out)
{
    NTSTATUS st = ST_SUCCESS;
    if (!out) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_val(out, (void *)nullptr, &st)) return st;
    if (count > 8) return ST_INVALID_SID;
    if (!auth) return ST_INVALID_PARAMETER;
    if (!tt_probe_read_range(auth, 6, &st)) return st;
    DWORD need = 8u + (DWORD)count * 4u;
    BYTE *b = (BYTE *)tt_heap_alloc(need, true);
    if (!b) return ST_NO_MEMORY;
    b[0] = 1;
    b[1] = count;
    memcpy(b + 2, auth, 6);
    DWORD subs[8] = { s0, s1, s2, s3, s4, s5, s6, s7 };
    if (count) memcpy(b + 8, subs, (size_t)count * 4u);
    *out = b;
    return ST_SUCCESS;
}

static WINAPI void *tt_RtlFreeSid(void *sid)
{
    if (sid) tt_heap_free(sid);
    return nullptr;
}

static WINAPI BOOLEAN tt_RtlEqualSid(const void *s1, const void *s2)
{
    NTSTATUS st = ST_SUCCESS;
    if (!s1 || !s2) return FALSE;
    if (!probe_sid_read(s1, &st) || !probe_sid_read(s2, &st)) return FALSE;
    return sid_eq(s1, s2) ? TRUE : FALSE;
}

static WINAPI BOOLEAN tt_RtlEqualPrefixSid(const void *s1, const void *s2)
{
    NTSTATUS st = ST_SUCCESS;
    if (!s1 || !s2) return FALSE;
    if (!probe_sid_read(s1, &st) || !probe_sid_read(s2, &st)) return FALSE;
    if (!sid_valid(s1) || !sid_valid(s2)) return FALSE;
    const BYTE *a = (const BYTE *)s1, *b = (const BYTE *)s2;
    if (a[0] != b[0] || a[1] != b[1]) return FALSE;
    if (a[1] == 0) return FALSE;
    if (memcmp(a + 2, b + 2, 6) != 0) return FALSE;
    if (a[1] > 1 && memcmp(a + 8, b + 8, (size_t)(a[1] - 1) * 4u) != 0) return FALSE;
    return TRUE;
}

static WINAPI NTSTATUS tt_RtlCopySid(DWORD len, void *dst, const void *src)
{
    NTSTATUS st = ST_SUCCESS;
    if (!src) return ST_INVALID_SID;
    if (!probe_sid_read(src, &st)) return st;
    if (!sid_valid(src)) return ST_INVALID_SID;
    DWORD need = sid_len(src);
    if (len < need) return ST_BUFFER_TOO_SMALL;
    if (!dst) return ST_ACCESS_VIOLATION;
    if (!tt_probe_write_range(dst, need, &st)) return st;
    memcpy(dst, src, need);
    return ST_SUCCESS;
}

static WINAPI void *tt_RtlIdentifierAuthoritySid(void *sid)
{
    if (!sid) return nullptr;
    return (BYTE *)sid + 2;
}

static WINAPI BYTE *tt_RtlSubAuthorityCountSid(void *sid)
{
    if (!sid) return nullptr;
    return (BYTE *)sid + 1;
}

static WINAPI DWORD *tt_RtlSubAuthoritySid(void *sid, DWORD n)
{
    if (!sid) return nullptr;
    return (DWORD *)((BYTE *)sid + 8 + (size_t)n * 4u);
}

static WINAPI NTSTATUS tt_RtlConvertSidToUnicodeString(UNICODE_STRING *str, const void *sid, BOOLEAN alloc)
{
    NTSTATUS st = ST_SUCCESS;
    if (!str || !sid) return ST_INVALID_PARAMETER;
    UNICODE_STRING cur = {};
    if (!tt_probe_read_val(str, &cur, &st)) return st;
    if (!tt_probe_write_range(str, sizeof(*str), &st)) return st;
    if (!probe_sid_read(sid, &st)) return st;
    if (!sid_valid(sid)) return ST_INVALID_SID;
    char *s = sid_string(sid);
    if (!s) return ST_INVALID_SID;
    size_t n = strlen(s);
    DWORD bytes_no_nul = (DWORD)(n * sizeof(WCHAR));
    DWORD bytes_with_nul = (DWORD)((n + 1) * sizeof(WCHAR));
    if (bytes_with_nul > 0xFFFEu) { free(s); return ST_BUFFER_OVERFLOW; }
    if (alloc) {
        WCHAR *buf = (WCHAR *)tt_heap_alloc(bytes_with_nul, false);
        if (!buf) { free(s); return ST_NO_MEMORY; }
        for (size_t i = 0; i <= n; i++) buf[i] = (WCHAR)(unsigned char)s[i];
        cur.Length = (USHORT)bytes_no_nul;
        cur.MaximumLength = (USHORT)bytes_with_nul;
        cur.Buffer = buf;
        memcpy(str, &cur, sizeof(cur));
    } else {
        cur.Length = (USHORT)bytes_no_nul;
        str->Length = cur.Length;
        if (cur.MaximumLength < bytes_no_nul) { free(s); return ST_BUFFER_OVERFLOW; }
        if (!cur.Buffer) { free(s); return ST_ACCESS_VIOLATION; }
        DWORD copy_bytes = cur.MaximumLength >= bytes_with_nul ? bytes_with_nul : bytes_no_nul;
        if (!tt_probe_write_range(cur.Buffer, copy_bytes, &st)) { free(s); return st; }
        for (size_t i = 0; i < n; i++) cur.Buffer[i] = (WCHAR)(unsigned char)s[i];
        if (cur.MaximumLength >= bytes_with_nul) cur.Buffer[n] = 0;
    }
    free(s);
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlCreateServiceSid(const UNICODE_STRING *name, void *sid, DWORD *len)
{
    NTSTATUS st = ST_SUCCESS;
    if (!name || !len) return ST_INVALID_PARAMETER;
    UNICODE_STRING u = {};
    if (!tt_probe_read_val(name, &u, &st)) return st;
    DWORD cap = 0;
    if (!tt_probe_read_val(len, &cap, &st)) return st;
    if (!tt_probe_write_range(len, sizeof(*len), &st)) return st;
    if (u.Length && (!u.Buffer || !tt_probe_read_range(u.Buffer, u.Length, &st))) return st ? st : ST_INVALID_PARAMETER;
    constexpr DWORD kSubCount = 1 + 5; /* SECURITY_SERVICE_ID_BASE_RID (80) + 5 DWORDs of SHA-1 */
    DWORD need = 8u + kSubCount * 4u;
    if (cap < need) {
        if (!tt_probe_write_val(len, need, &st)) return st;
        return ST_BUFFER_TOO_SMALL;
    }
    if (!sid) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(sid, need, &st)) return st;
    size_t wc = u.Length / 2;
    std::vector<WCHAR> up(wc);
    for (size_t i = 0; i < wc; i++) up[i] = upcase_w(u.Buffer[i]);
    BYTE hash[20];
    SHA1((const unsigned char *)up.data(), wc * sizeof(WCHAR), hash);
    BYTE *b = (BYTE *)sid;
    b[0] = 1;
    b[1] = (BYTE)kSubCount;
    b[2] = 0; b[3] = 0; b[4] = 0; b[5] = 0; b[6] = 0; b[7] = 5; /* SECURITY_NT_AUTHORITY */
    DWORD base_rid = 80; /* SECURITY_SERVICE_ID_BASE_RID */
    memcpy(b + 8, &base_rid, 4);
    memcpy(b + 12, hash, 20);
    if (!tt_probe_write_val(len, need, &st)) return st;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlDeriveCapabilitySidsFromName(const UNICODE_STRING *cap_name, void *cap_group_sid, void *cap_sid)
{
    NTSTATUS st = ST_SUCCESS;
    if (!cap_name || !cap_group_sid || !cap_sid) return ST_INVALID_PARAMETER;
    UNICODE_STRING u = {};
    if (!tt_probe_read_val(cap_name, &u, &st)) return st;
    if (u.Length && (!u.Buffer || !tt_probe_read_range(u.Buffer, u.Length, &st))) return st ? st : ST_INVALID_PARAMETER;
    constexpr DWORD kGroupLen = 8u + 9u * 4u; /* S-1-5-32-<8 DWORDs> */
    constexpr DWORD kCapLen   = 8u + 10u * 4u; /* S-1-15-3-1024-<8 DWORDs> */
    if (!tt_probe_write_range(cap_group_sid, kGroupLen, &st)) return st;
    if (!tt_probe_write_range(cap_sid, kCapLen, &st)) return st;
    size_t wc = u.Length / 2;
    std::vector<WCHAR> up(wc);
    for (size_t i = 0; i < wc; i++) up[i] = upcase_w(u.Buffer[i]);
    BYTE hash[32];
    SHA256((const unsigned char *)up.data(), wc * sizeof(WCHAR), hash);
    /* Capability SID: S-1-15-3-1024-<hash[0..7]> */
    BYTE *cs = (BYTE *)cap_sid;
    cs[0] = 1; cs[1] = 10;
    cs[2] = 0; cs[3] = 0; cs[4] = 0; cs[5] = 0; cs[6] = 0; cs[7] = 15; /* SECURITY_APP_PACKAGE_AUTHORITY */
    DWORD c0 = 3, c1 = 1024;
    memcpy(cs + 8, &c0, 4);
    memcpy(cs + 12, &c1, 4);
    memcpy(cs + 16, hash, 32);
    /* Capability group SID: S-1-5-32-<hash[0..7]> */
    BYTE *gs = (BYTE *)cap_group_sid;
    gs[0] = 1; gs[1] = 9;
    gs[2] = 0; gs[3] = 0; gs[4] = 0; gs[5] = 0; gs[6] = 0; gs[7] = 5; /* SECURITY_NT_AUTHORITY */
    DWORD g0 = 32; /* SECURITY_BUILTIN_DOMAIN_RID */
    memcpy(gs + 8, &g0, 4);
    memcpy(gs + 12, hash, 32);
    return ST_SUCCESS;
}

/* ================================================================== LUIDs & access masks */

static WINAPI void tt_RtlCopyLuid(LUID_ *dst, const LUID_ *src)
{
    NTSTATUS st = ST_SUCCESS;
    if (!dst || !src) return;
    LUID_ v = {};
    if (!tt_probe_read_val(src, &v, &st)) return;
    if (!tt_probe_write_val(dst, v, &st)) return;
}

static WINAPI BOOLEAN tt_RtlEqualLuid(const LUID_ *a, const LUID_ *b)
{
    NTSTATUS st = ST_SUCCESS;
    if (!a || !b) return FALSE;
    LUID_ va = {}, vb = {};
    if (!tt_probe_read_val(a, &va, &st) || !tt_probe_read_val(b, &vb, &st)) return FALSE;
    return (va.lo == vb.lo && va.hi == vb.hi) ? TRUE : FALSE;
}

static WINAPI void tt_RtlCopyLuidAndAttributesArray(ULONG count, const LUID_ATTR_ *src, LUID_ATTR_ *dst)
{
    NTSTATUS st = ST_SUCCESS;
    if (!count || !src || !dst) return;
    if ((size_t)count > SIZE_MAX / sizeof(LUID_ATTR_)) return;
    size_t bytes = (size_t)count * sizeof(LUID_ATTR_);
    if (!tt_probe_read_range(src, bytes, &st)) return;
    if (!tt_probe_write_range(dst, bytes, &st)) return;
    memmove(dst, src, bytes);
}

static WINAPI BOOLEAN tt_RtlAreAllAccessesGranted(DWORD granted, DWORD desired)
{
    return (granted & desired) == desired ? TRUE : FALSE;
}

static WINAPI BOOLEAN tt_RtlAreAnyAccessesGranted(DWORD granted, DWORD desired)
{
    return (granted & desired) != 0 ? TRUE : FALSE;
}

static WINAPI void tt_RtlMapGenericMask(DWORD *mask, const GENERIC_MAPPING_ *map)
{
    NTSTATUS st = ST_SUCCESS;
    if (!mask || !map) return;
    DWORD m = 0;
    GENERIC_MAPPING_ g = {};
    if (!tt_probe_read_val(mask, &m, &st) || !tt_probe_read_val(map, &g, &st)) return;
    DWORD r = map_generic(m, &g);
    tt_probe_write_val(mask, r, &st);
}

/* ================================================================== ACLs & ACEs */

static WINAPI NTSTATUS tt_RtlCreateAcl(ACL_ *acl, DWORD len, DWORD rev)
{
    NTSTATUS st = ST_SUCCESS;
    if (!acl) return ST_INVALID_PARAMETER;
    if (rev < 2 || rev > 4) return ST_UNKNOWN_REVISION;
    if (len < sizeof(ACL_)) return ST_BUFFER_TOO_SMALL;
    if (len > 0xFFFCu) return ST_INVALID_PARAMETER;
    len &= ~3u;
    if (!tt_probe_write_range(acl, len, &st)) return st;
    memset(acl, 0, sizeof(ACL_));
    acl->AclRevision = (BYTE)rev;
    acl->AclSize = (WORD)len;
    return ST_SUCCESS;
}

static WINAPI BOOLEAN tt_RtlValidAcl(const ACL_ *acl)
{
    NTSTATUS st = ST_SUCCESS;
    if (!acl || !probe_acl_read(acl, &st)) return FALSE;
    return acl_ok(acl) ? TRUE : FALSE;
}

static WINAPI BOOLEAN tt_RtlFirstFreeAce(ACL_ *acl, void **ace)
{
    NTSTATUS st = ST_SUCCESS;
    if (!ace || !tt_probe_write_val(ace, (void *)nullptr, &st)) return FALSE;
    if (!acl || !probe_acl_read(acl, &st)) return FALSE;
    BYTE *e = acl_end(acl);
    if (!e) return FALSE;
    size_t used = (size_t)(e - (BYTE *)acl);
    *ace = (used < acl->AclSize) ? (void *)e : nullptr;
    return TRUE;
}

static WINAPI NTSTATUS tt_RtlAddAce(ACL_ *acl, DWORD rev, DWORD start, const void *list, DWORD list_len)
{
    NTSTATUS st = ST_SUCCESS;
    if (!probe_acl_write(acl, &st)) return st;
    if (acl->AclRevision < 2 || acl->AclRevision > 4 || rev < 2 || rev > 4) return ST_REVISION_MISMATCH;
    if (!list && list_len) return ST_INVALID_PARAMETER;
    if (list_len && !tt_probe_read_range(list, list_len, &st)) return st;
    /* Validate source ACE list and count entries */
    DWORD off = 0, add_cnt = 0;
    const BYTE *src = (const BYTE *)list;
    while (off < list_len) {
        if (list_len - off < sizeof(ACE_HDR_)) return ST_INVALID_PARAMETER;
        WORD sz = 0;
        memcpy(&sz, src + off + 2, 2);
        if (sz < sizeof(ACE_HDR_) || (sz & 3u) || sz > list_len - off) return ST_INVALID_PARAMETER;
        off += sz;
        add_cnt++;
    }
    BYTE *base = (BYTE *)acl, *p = base + sizeof(ACL_), *lim = base + acl->AclSize;
    BYTE *ins = nullptr;
    for (WORD i = 0; i < acl->AceCount; i++) {
        if (i == start) ins = p;
        if (p + sizeof(ACE_HDR_) > lim) return ST_INVALID_ACL;
        WORD sz = 0;
        memcpy(&sz, p + 2, 2);
        if (sz < sizeof(ACE_HDR_) || p + sz > lim) return ST_INVALID_ACL;
        p += sz;
    }
    if (!ins) ins = p;
    if (list_len > acl->AclSize || (size_t)(p - base) > (size_t)acl->AclSize - list_len) return ST_BUFFER_TOO_SMALL;
    if ((DWORD)acl->AceCount + add_cnt > 0xFFFFu) return ST_ALLOTTED_SPACE_EXCEEDED;
    if (list_len) {
        memmove(ins + list_len, ins, (size_t)(p - ins));
        memcpy(ins, src, list_len);
    }
    acl->AceCount = (WORD)(acl->AceCount + add_cnt);
    if (rev > acl->AclRevision) acl->AclRevision = (BYTE)rev;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlDeleteAce(ACL_ *acl, DWORD idx)
{
    NTSTATUS st = ST_SUCCESS;
    if (!probe_acl_write(acl, &st)) return st;
    if (!acl_ok(acl)) return ST_INVALID_ACL;
    if (idx >= acl->AceCount) return ST_INVALID_PARAMETER;
    BYTE *base = (BYTE *)acl, *p = base + sizeof(ACL_), *lim = base + acl->AclSize;
    BYTE *target = nullptr;
    WORD target_sz = 0;
    for (WORD i = 0; i < acl->AceCount; i++) {
        WORD sz = 0;
        memcpy(&sz, p + 2, 2);
        if (i == idx) { target = p; target_sz = sz; }
        p += sz;
        if (p > lim) return ST_INVALID_ACL;
    }
    if (!target) return ST_INVALID_PARAMETER;
    size_t tail = (size_t)(p - (target + target_sz));
    if (tail) memmove(target, target + target_sz, tail);
    memset(p - target_sz, 0, target_sz);
    acl->AceCount--;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlGetAce(ACL_ *acl, DWORD idx, void **ace)
{
    NTSTATUS st = ST_SUCCESS;
    if (!ace) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_val(ace, (void *)nullptr, &st)) return st;
    if (!acl || !probe_acl_read(acl, &st)) return st ? st : ST_INVALID_PARAMETER;
    if (!acl_ok(acl) || idx >= acl->AceCount) return ST_INVALID_PARAMETER;
    BYTE *p = (BYTE *)acl + sizeof(ACL_);
    for (DWORD i = 0; i < idx; i++) {
        WORD sz = 0;
        memcpy(&sz, p + 2, 2);
        p += sz;
    }
    *ace = p;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlQueryInformationAcl(ACL_ *acl, void *info, DWORD len, DWORD cls)
{
    NTSTATUS st = ST_SUCCESS;
    if (!acl || !info) return ST_INVALID_PARAMETER;
    if (!probe_acl_read(acl, &st)) return st;
    if (!acl_ok(acl)) return ST_INVALID_ACL;
    if (cls == 1 /* AclRevisionInformation */) {
        if (len < sizeof(DWORD)) return ST_BUFFER_TOO_SMALL;
        DWORD rev = acl->AclRevision;
        if (!tt_probe_write_val((DWORD *)info, rev, &st)) return st;
        return ST_SUCCESS;
    }
    if (cls == 2 /* AclSizeInformation */) {
        if (len < 3 * sizeof(DWORD)) return ST_BUFFER_TOO_SMALL;
        BYTE *e = acl_end(acl);
        if (!e) return ST_INVALID_ACL;
        DWORD out[3];
        out[0] = acl->AceCount;
        out[1] = (DWORD)(e - (BYTE *)acl);
        out[2] = acl->AclSize >= out[1] ? acl->AclSize - out[1] : 0;
        if (!tt_probe_write_range(info, sizeof(out), &st)) return st;
        memcpy(info, out, sizeof(out));
        return ST_SUCCESS;
    }
    return ST_INVALID_PARAMETER;
}

static WINAPI NTSTATUS tt_RtlAddAccessAllowedAce(ACL_ *acl, DWORD rev, DWORD mask, const void *sid)
{
    return rtl_add_std_ace(acl, rev, 0, mask, sid, 0);
}
static WINAPI NTSTATUS tt_RtlAddAccessAllowedAceEx(ACL_ *acl, DWORD rev, DWORD flags, DWORD mask, const void *sid)
{
    return rtl_add_std_ace(acl, rev, flags, mask, sid, 0);
}
static WINAPI NTSTATUS tt_RtlAddAccessAllowedObjectAce(ACL_ *acl, DWORD rev, DWORD flags, DWORD mask,
    const GUID *obj_type, const GUID *inh_type, const void *sid)
{
    return rtl_add_obj_ace(acl, rev, flags, mask, obj_type, inh_type, sid, 5);
}
static WINAPI NTSTATUS tt_RtlAddAccessDeniedAce(ACL_ *acl, DWORD rev, DWORD mask, const void *sid)
{
    return rtl_add_std_ace(acl, rev, 0, mask, sid, 1);
}
static WINAPI NTSTATUS tt_RtlAddAccessDeniedAceEx(ACL_ *acl, DWORD rev, DWORD flags, DWORD mask, const void *sid)
{
    return rtl_add_std_ace(acl, rev, flags, mask, sid, 1);
}
static WINAPI NTSTATUS tt_RtlAddAccessDeniedObjectAce(ACL_ *acl, DWORD rev, DWORD flags, DWORD mask,
    const GUID *obj_type, const GUID *inh_type, const void *sid)
{
    return rtl_add_obj_ace(acl, rev, flags, mask, obj_type, inh_type, sid, 6);
}
static WINAPI NTSTATUS tt_RtlAddAuditAccessAceEx(ACL_ *acl, DWORD rev, DWORD flags, DWORD mask,
    const void *sid, BOOLEAN success, BOOLEAN failure)
{
    DWORD f = (flags & ~0xC0u) | (success ? 0x40u : 0u) | (failure ? 0x80u : 0u);
    return rtl_add_std_ace(acl, rev, f, mask, sid, 2);
}
static WINAPI NTSTATUS tt_RtlAddAuditAccessAce(ACL_ *acl, DWORD rev, DWORD mask,
    const void *sid, BOOLEAN success, BOOLEAN failure)
{
    return tt_RtlAddAuditAccessAceEx(acl, rev, 0, mask, sid, success, failure);
}
static WINAPI NTSTATUS tt_RtlAddAuditAccessObjectAce(ACL_ *acl, DWORD rev, DWORD flags, DWORD mask,
    const GUID *obj_type, const GUID *inh_type, const void *sid, BOOLEAN success, BOOLEAN failure)
{
    DWORD f = (flags & ~0xC0u) | (success ? 0x40u : 0u) | (failure ? 0x80u : 0u);
    return rtl_add_obj_ace(acl, rev, f, mask, obj_type, inh_type, sid, 7);
}
static WINAPI NTSTATUS tt_RtlAddMandatoryAce(ACL_ *acl, DWORD rev, DWORD flags, DWORD policy, DWORD ace_type, const void *sid)
{
    if (ace_type != 0x11 /* SYSTEM_MANDATORY_LABEL_ACE_TYPE */) return ST_INVALID_PARAMETER;
    if (policy & ~7u /* SYSTEM_MANDATORY_LABEL_VALID_MASK */) return ST_INVALID_PARAMETER;
    return rtl_add_std_ace(acl, rev, flags, policy, sid, 0x11);
}

static WINAPI NTSTATUS tt_RtlDefaultNpAcl(ACL_ **out)
{
    NTSTATUS st = ST_SUCCESS;
    if (!out) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_val(out, (ACL_ *)nullptr, &st)) return st;
    sid_buf s_sys   = make_sid(5, { 18 });        /* LocalSystem */
    sid_buf s_adm   = make_sid(5, { 32, 544 });   /* BUILTIN\Administrators */
    sid_buf s_usr   = user_sid();                 /* Current user */
    sid_buf s_world = make_sid(1, { 0 });         /* Everyone */
    DWORD sz = (DWORD)(sizeof(ACL_)
        + (8u + sid_len(s_sys.b))
        + (8u + sid_len(s_adm.b))
        + (8u + sid_len(s_usr.b))
        + (8u + sid_len(s_world.b)));
    ACL_ *acl = (ACL_ *)tt_heap_alloc(sz, true);
    if (!acl) return ST_NO_MEMORY;
    acl->AclRevision = 2;
    acl->AclSize = (WORD)sz;
    add_ace(acl, 0, 0, 0x10000000u /* GENERIC_ALL */, s_sys.b, 2);
    add_ace(acl, 0, 0, 0x10000000u /* GENERIC_ALL */, s_adm.b, 2);
    add_ace(acl, 0, 0, 0x10000000u /* GENERIC_ALL */, s_usr.b, 2);
    add_ace(acl, 0, 0, 0x80000000u /* GENERIC_READ */, s_world.b, 2);
    *out = acl;
    return ST_SUCCESS;
}

/* ================================================================== Security Descriptors */

static WINAPI NTSTATUS tt_RtlCreateSecurityDescriptor(SD_ *sd, DWORD rev)
{
    NTSTATUS st = ST_SUCCESS;
    if (!sd) return ST_INVALID_PARAMETER;
    if (rev != 1) return ST_UNKNOWN_REVISION;
    if (!tt_probe_write_range(sd, sizeof(SD_), &st)) return st;
    memset(sd, 0, sizeof(SD_));
    sd->Revision = 1;
    return ST_SUCCESS;
}

static WINAPI BOOLEAN tt_RtlValidSecurityDescriptor(const SD_ *sd)
{
    return valid_sd_inner(sd) ? TRUE : FALSE;
}

static WINAPI BOOLEAN tt_RtlValidRelativeSecurityDescriptor(const SD_ *sd, ULONG len, DWORD info)
{
    NTSTATUS st = ST_SUCCESS;
    if (!sd || len < sizeof(SD_REL_)) return FALSE;
    if (!tt_probe_read_range(sd, len, &st)) return FALSE;
    const SD_REL_ *r = (const SD_REL_ *)sd;
    if (r->Revision != 1 || !(r->Control & SE_SELF_RELATIVE_)) return FALSE;
    if ((info & 1u /* OWNER_SECURITY_INFORMATION */) && !r->Owner) return FALSE;
    if ((info & 2u /* GROUP_SECURITY_INFORMATION */) && !r->Group) return FALSE;
    auto check_sid = [&](DWORD off) -> bool {
        if (!off) return true;
        if (off < sizeof(SD_REL_) || (off & 3u) || off > len || 8u > len - off) return false;
        const BYTE *b = (const BYTE *)r + off;
        if (b[0] != 1 || b[1] > 15) return false;
        DWORD sl = 8u + (DWORD)b[1] * 4u;
        return sl <= len - off;
    };
    auto check_acl = [&](DWORD off) -> bool {
        if (!off) return true;
        if (off < sizeof(SD_REL_) || (off & 3u) || off > len || sizeof(ACL_) > len - off) return false;
        const ACL_ *a = (const ACL_ *)((const BYTE *)r + off);
        if (a->AclSize < sizeof(ACL_) || a->AclSize > len - off) return false;
        return acl_ok(a);
    };
    if (!check_sid(r->Owner) || !check_sid(r->Group)) return FALSE;
    if ((r->Control & SE_SACL_PRESENT_) && !check_acl(r->Sacl)) return FALSE;
    if ((r->Control & SE_DACL_PRESENT_) && !check_acl(r->Dacl)) return FALSE;
    return TRUE;
}

static WINAPI ULONG tt_RtlLengthSecurityDescriptor(const SD_ *sd)
{
    if (!valid_sd_inner(sd)) return 0;
    void *o = nullptr, *g = nullptr, *s = nullptr, *d = nullptr;
    sd_parts(sd, &o, &g, &s, &d);
    ULONG sz = (sd->Control & SE_SELF_RELATIVE_) ? (ULONG)sizeof(SD_REL_) : (ULONG)sizeof(SD_);
    if (o) sz += (sid_len(o) + 3u) & ~3u;
    if (g) sz += (sid_len(g) + 3u) & ~3u;
    if (s) sz += (((const ACL_ *)s)->AclSize + 3u) & ~3u;
    if (d) sz += (((const ACL_ *)d)->AclSize + 3u) & ~3u;
    return sz;
}

static WINAPI NTSTATUS tt_RtlCopySecurityDescriptor(const SD_ *src, SD_ *dst)
{
    NTSTATUS st = ST_SUCCESS;
    if (!src || !dst) return ST_INVALID_PARAMETER;
    if (!valid_sd_inner(src)) return ST_UNKNOWN_REVISION;
    if (src->Control & SE_SELF_RELATIVE_) {
        ULONG total = tt_RtlLengthSecurityDescriptor(src);
        if (!total) return ST_INVALID_SECURITY_DESCR;
        if (!tt_probe_write_range(dst, total, &st)) return st;
        void *o = nullptr, *g = nullptr, *s = nullptr, *d = nullptr;
        sd_parts(src, &o, &g, &s, &d);
        auto align4 = [](ULONG n) -> ULONG { return (n + 3u) & ~3u; };
        BYTE *tmp = (BYTE *)calloc(1, total);
        if (!tmp) return ST_NO_MEMORY;
        SD_REL_ *dr = (SD_REL_ *)tmp;
        dr->Revision = 1;
        dr->Sbz1 = src->Sbz1;
        dr->Control = (WORD)(src->Control | SE_SELF_RELATIVE_);
        ULONG off = (ULONG)sizeof(SD_REL_);
        if (o) { ULONG n = sid_len(o); dr->Owner = off; memcpy(tmp + off, o, n); off += align4(n); }
        if (g) { ULONG n = sid_len(g); dr->Group = off; memcpy(tmp + off, g, n); off += align4(n); }
        if (s) { ULONG n = ((const ACL_ *)s)->AclSize; dr->Sacl = off; memcpy(tmp + off, s, n); off += align4(n); }
        if (d) { ULONG n = ((const ACL_ *)d)->AclSize; dr->Dacl = off; memcpy(tmp + off, d, n); off += align4(n); }
        memcpy(dst, tmp, total);
        free(tmp);
        return ST_SUCCESS;
    }
    if (!tt_probe_write_range(dst, sizeof(SD_), &st)) return st;
    SD_ out = *src;
    out.Owner = out.Group = out.Sacl = out.Dacl = nullptr;
    auto dup_bytes = [](const void *p, size_t n) -> void * {
        void *c = tt_heap_alloc(n, false);
        if (c) memcpy(c, p, n);
        return c;
    };
    if (src->Owner && !(out.Owner = dup_bytes(src->Owner, sid_len(src->Owner)))) goto oom;
    if (src->Group && !(out.Group = dup_bytes(src->Group, sid_len(src->Group)))) goto oom;
    if ((src->Control & SE_SACL_PRESENT_) && src->Sacl && !(out.Sacl = dup_bytes(src->Sacl, ((const ACL_ *)src->Sacl)->AclSize))) goto oom;
    if ((src->Control & SE_DACL_PRESENT_) && src->Dacl && !(out.Dacl = dup_bytes(src->Dacl, ((const ACL_ *)src->Dacl)->AclSize))) goto oom;
    *dst = out;
    return ST_SUCCESS;
oom:
    if (out.Owner) tt_heap_free(out.Owner);
    if (out.Group) tt_heap_free(out.Group);
    if (out.Sacl)  tt_heap_free(out.Sacl);
    if (out.Dacl)  tt_heap_free(out.Dacl);
    return ST_NO_MEMORY;
}

static WINAPI NTSTATUS tt_RtlGetControlSecurityDescriptor(const SD_ *sd, WORD *ctrl, DWORD *rev)
{
    NTSTATUS st = sd_check_readable(sd);
    if (st) return st;
    if (!ctrl || !rev) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_val(ctrl, sd->Control, &st)) return st;
    if (!tt_probe_write_val(rev, (DWORD)sd->Revision, &st)) return st;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlSetControlSecurityDescriptor(SD_ *sd, WORD mask, WORD bits)
{
    NTSTATUS st = ST_SUCCESS;
    if (!sd) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(sd, sizeof(SD_REL_), &st)) return st;
    if (sd->Revision != 1) return ST_UNKNOWN_REVISION;
    constexpr WORD kAllowed = 0x3F00u; /* SE_DACL/SACL_AUTO_INHERIT_REQ | AUTO_INHERITED | PROTECTED */
    if ((mask & ~kAllowed) || (bits & ~mask)) return ST_INVALID_PARAMETER;
    sd->Control = (WORD)((sd->Control & ~mask) | (bits & mask));
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlGetDaclSecurityDescriptor(const SD_ *sd, BOOLEAN *present, ACL_ **dacl, BOOLEAN *defaulted)
{
    NTSTATUS st = sd_check_readable(sd);
    if (st) return st;
    if (!present) return ST_INVALID_PARAMETER;
    BOOLEAN p = (sd->Control & SE_DACL_PRESENT_) ? TRUE : FALSE;
    if (!tt_probe_write_val(present, p, &st)) return st;
    if (p) {
        void *o = nullptr, *g = nullptr, *s = nullptr, *d = nullptr;
        sd_parts(sd, &o, &g, &s, &d);
        if (dacl && !tt_probe_write_val(dacl, (ACL_ *)d, &st)) return st;
        if (defaulted && !tt_probe_write_val(defaulted, (BOOLEAN)((sd->Control & SE_DACL_DEFAULTED_) ? TRUE : FALSE), &st)) return st;
    }
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlSetDaclSecurityDescriptor(SD_ *sd, BOOLEAN present, ACL_ *dacl, BOOLEAN defaulted)
{
    NTSTATUS st = sd_check_settable(sd);
    if (st) return st;
    if (present && dacl) {
        if (!probe_acl_read(dacl, &st)) return st;
        if (!acl_ok(dacl)) return ST_INVALID_ACL;
    }
    sd->Dacl = present ? dacl : nullptr;
    sd->Control = (WORD)((sd->Control & ~(SE_DACL_PRESENT_ | SE_DACL_DEFAULTED_))
                         | (present ? SE_DACL_PRESENT_ : 0)
                         | ((present && defaulted) ? SE_DACL_DEFAULTED_ : 0));
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlGetSaclSecurityDescriptor(const SD_ *sd, BOOLEAN *present, ACL_ **sacl, BOOLEAN *defaulted)
{
    NTSTATUS st = sd_check_readable(sd);
    if (st) return st;
    if (!present) return ST_INVALID_PARAMETER;
    BOOLEAN p = (sd->Control & SE_SACL_PRESENT_) ? TRUE : FALSE;
    if (!tt_probe_write_val(present, p, &st)) return st;
    if (p) {
        void *o = nullptr, *g = nullptr, *s = nullptr, *d = nullptr;
        sd_parts(sd, &o, &g, &s, &d);
        if (sacl && !tt_probe_write_val(sacl, (ACL_ *)s, &st)) return st;
        if (defaulted && !tt_probe_write_val(defaulted, (BOOLEAN)((sd->Control & SE_SACL_DEFAULTED_) ? TRUE : FALSE), &st)) return st;
    }
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlSetSaclSecurityDescriptor(SD_ *sd, BOOLEAN present, ACL_ *sacl, BOOLEAN defaulted)
{
    NTSTATUS st = sd_check_settable(sd);
    if (st) return st;
    if (present && sacl) {
        if (!probe_acl_read(sacl, &st)) return st;
        if (!acl_ok(sacl)) return ST_INVALID_ACL;
    }
    sd->Sacl = present ? sacl : nullptr;
    sd->Control = (WORD)((sd->Control & ~(SE_SACL_PRESENT_ | SE_SACL_DEFAULTED_))
                         | (present ? SE_SACL_PRESENT_ : 0)
                         | ((present && defaulted) ? SE_SACL_DEFAULTED_ : 0));
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlGetOwnerSecurityDescriptor(const SD_ *sd, void **owner, BOOLEAN *defaulted)
{
    NTSTATUS st = sd_check_readable(sd);
    if (st) return st;
    if (!owner || !defaulted) return ST_INVALID_PARAMETER;
    void *o = nullptr, *g = nullptr, *s = nullptr, *d = nullptr;
    sd_parts(sd, &o, &g, &s, &d);
    if (!tt_probe_write_val(owner, o, &st)) return st;
    if (!tt_probe_write_val(defaulted, (BOOLEAN)((sd->Control & SE_OWNER_DEFAULTED_) ? TRUE : FALSE), &st)) return st;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlSetOwnerSecurityDescriptor(SD_ *sd, void *owner, BOOLEAN defaulted)
{
    NTSTATUS st = sd_check_settable(sd);
    if (st) return st;
    if (owner) {
        if (!probe_sid_read(owner, &st)) return st;
        if (!sid_valid(owner)) return ST_INVALID_SID;
    }
    sd->Owner = owner;
    sd->Control = (WORD)((sd->Control & ~SE_OWNER_DEFAULTED_) | (defaulted ? SE_OWNER_DEFAULTED_ : 0));
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlGetGroupSecurityDescriptor(const SD_ *sd, void **group, BOOLEAN *defaulted)
{
    NTSTATUS st = sd_check_readable(sd);
    if (st) return st;
    if (!group || !defaulted) return ST_INVALID_PARAMETER;
    void *o = nullptr, *g = nullptr, *s = nullptr, *d = nullptr;
    sd_parts(sd, &o, &g, &s, &d);
    if (!tt_probe_write_val(group, g, &st)) return st;
    if (!tt_probe_write_val(defaulted, (BOOLEAN)((sd->Control & SE_GROUP_DEFAULTED_) ? TRUE : FALSE), &st)) return st;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlSetGroupSecurityDescriptor(SD_ *sd, void *group, BOOLEAN defaulted)
{
    NTSTATUS st = sd_check_settable(sd);
    if (st) return st;
    if (group) {
        if (!probe_sid_read(group, &st)) return st;
        if (!sid_valid(group)) return ST_INVALID_SID;
    }
    sd->Group = group;
    sd->Control = (WORD)((sd->Control & ~SE_GROUP_DEFAULTED_) | (defaulted ? SE_GROUP_DEFAULTED_ : 0));
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlAbsoluteToSelfRelativeSD(const SD_ *abs, SD_ *rel, ULONG *len)
{
    if (!abs) return ST_INVALID_PARAMETER;
    NTSTATUS st = sd_check_readable(abs);
    if (st) return st;
    if (abs->Control & SE_SELF_RELATIVE_) return ST_BAD_DESCRIPTOR_FORMAT;
    return make_self_relative_impl(abs, rel, len);
}

static WINAPI NTSTATUS tt_RtlMakeSelfRelativeSD(const SD_ *abs, SD_ *rel, DWORD *len)
{
    return make_self_relative_impl(abs, rel, len);
}

static WINAPI NTSTATUS tt_RtlSelfRelativeToAbsoluteSD(const SD_ *rel, SD_ *abs, DWORD *abs_len,
    ACL_ *dacl, DWORD *dacl_len, ACL_ *sacl, DWORD *sacl_len,
    void *owner, DWORD *owner_len, void *group, DWORD *group_len)
{
    NTSTATUS st = ST_SUCCESS;
    if (!rel || !abs_len || !dacl_len || !sacl_len || !owner_len || !group_len) return ST_INVALID_PARAMETER;
    if (!valid_sd_inner(rel)) return ST_INVALID_SECURITY_DESCR;
    if (!(rel->Control & SE_SELF_RELATIVE_)) return ST_BAD_DESCRIPTOR_FORMAT;
    DWORD al = 0, dl = 0, sl = 0, ol = 0, gl = 0;
    if (!tt_probe_read_val(abs_len, &al, &st) || !tt_probe_read_val(dacl_len, &dl, &st) ||
        !tt_probe_read_val(sacl_len, &sl, &st) || !tt_probe_read_val(owner_len, &ol, &st) ||
        !tt_probe_read_val(group_len, &gl, &st)) return st;
    if (!tt_probe_write_range(abs_len, sizeof(DWORD), &st) || !tt_probe_write_range(dacl_len, sizeof(DWORD), &st) ||
        !tt_probe_write_range(sacl_len, sizeof(DWORD), &st) || !tt_probe_write_range(owner_len, sizeof(DWORD), &st) ||
        !tt_probe_write_range(group_len, sizeof(DWORD), &st)) return st;
    void *o = nullptr, *g = nullptr, *s = nullptr, *d = nullptr;
    sd_parts(rel, &o, &g, &s, &d);
    DWORD need_a = (DWORD)sizeof(SD_);
    DWORD need_d = d ? ((const ACL_ *)d)->AclSize : 0;
    DWORD need_s = s ? ((const ACL_ *)s)->AclSize : 0;
    DWORD need_o = o ? sid_len(o) : 0;
    DWORD need_g = g ? sid_len(g) : 0;
    bool small = (al < need_a || !abs) || (need_d && (dl < need_d || !dacl)) ||
                 (need_s && (sl < need_s || !sacl)) || (need_o && (ol < need_o || !owner)) ||
                 (need_g && (gl < need_g || !group));
    if (!tt_probe_write_val(abs_len, need_a, &st) || !tt_probe_write_val(dacl_len, need_d, &st) ||
        !tt_probe_write_val(sacl_len, need_s, &st) || !tt_probe_write_val(owner_len, need_o, &st) ||
        !tt_probe_write_val(group_len, need_g, &st)) return st;
    if (small) return ST_BUFFER_TOO_SMALL;
    if (!tt_probe_write_range(abs, need_a, &st)) return st;
    if (need_d && !tt_probe_write_range(dacl, need_d, &st)) return st;
    if (need_s && !tt_probe_write_range(sacl, need_s, &st)) return st;
    if (need_o && !tt_probe_write_range(owner, need_o, &st)) return st;
    if (need_g && !tt_probe_write_range(group, need_g, &st)) return st;
    memset(abs, 0, sizeof(SD_));
    abs->Revision = 1;
    abs->Sbz1 = rel->Sbz1;
    abs->Control = (WORD)(rel->Control & ~SE_SELF_RELATIVE_);
    if (need_o) { memcpy(owner, o, need_o); abs->Owner = owner; }
    if (need_g) { memcpy(group, g, need_g); abs->Group = group; }
    if (need_s) { memcpy(sacl, s, need_s); abs->Sacl = sacl; }
    if (need_d) { memcpy(dacl, d, need_d); abs->Dacl = dacl; }
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlConvertToAutoInheritSecurityObject(SD_ *parent, SD_ *current,
    void **new_sd, GUID *obj_type, BOOLEAN is_dir, GENERIC_MAPPING_ *map)
{
    (void)obj_type;
    NTSTATUS st = ST_SUCCESS;
    if (!current || !new_sd || !map) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_val(new_sd, (void *)nullptr, &st)) return st;
    if (!valid_sd_inner(current)) return ST_INVALID_SECURITY_DESCR;
    if (parent && !valid_sd_inner(parent)) return ST_INVALID_SECURITY_DESCR;
    GENERIC_MAPPING_ gm = {};
    if (!tt_probe_read_val(map, &gm, &st)) return st;
    void *co = nullptr, *cg = nullptr, *cs = nullptr, *cd = nullptr;
    sd_parts(current, &co, &cg, &cs, &cd);
    eff_dacl par_eff;
    const eff_dacl *par_ptr = nullptr;
    if (parent) {
        void *po = nullptr, *pg = nullptr, *ps = nullptr, *pd = nullptr;
        sd_parts(parent, &po, &pg, &ps, &pd);
        if (parent->Control & SE_DACL_PRESENT_) {
            if (!pd) par_eff.null = true;
            else par_eff.acl.assign((const BYTE *)pd, (const BYTE *)pd + ((const ACL_ *)pd)->AclSize);
            par_eff.ctrl = parent->Control;
            par_ptr = &par_eff;
        }
    }
    bool has_dacl = (current->Control & SE_DACL_PRESENT_) != 0;
    eff_dacl out_dacl = compose_dacl((const BYTE *)cd, has_dacl,
        (WORD)(current->Control | SE_DACL_AUTO_INHERITED_), false,
        par_ptr, is_dir != 0, (const BYTE *)co, (const BYTE *)cg, &gm);
    sd_view v = {};
    v.part[0] = (const BYTE *)co;
    v.part[1] = (const BYTE *)cg;
    v.part[2] = (const BYTE *)cs;
    v.part[3] = (has_dacl && !out_dacl.null && !out_dacl.acl.empty()) ? out_dacl.acl.data() : nullptr;
    v.ctrl = (WORD)((current->Control & ~SE_SELF_RELATIVE_) | SE_DACL_AUTO_INHERITED_);
    if (current->Control & SE_SACL_PRESENT_) v.ctrl |= SE_SACL_AUTO_INHERITED_;
    std::vector<BYTE> blob = build_sd(v, 0xFu);
    void *buf = tt_heap_alloc(blob.size(), false);
    if (!buf) return ST_NO_MEMORY;
    memcpy(buf, blob.data(), blob.size());
    *new_sd = buf;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlNewSecurityObjectWithMultipleInheritance(SD_ *parent, SD_ *creator,
    void **new_sd, GUID **obj_types, ULONG ntypes, BOOLEAN is_dir, ULONG flags, HANDLE tok, GENERIC_MAPPING_ *map)
{
    GUID *first_type = nullptr;
    if (obj_types && ntypes > 0) {
        NTSTATUS st = ST_SUCCESS;
        if (!tt_probe_read_val(obj_types, &first_type, &st)) return st;
    }
    return tt_RtlNewSecurityObjectEx(parent, creator, new_sd, first_type, is_dir, flags, tok, map);
}

static WINAPI NTSTATUS tt_RtlImpersonateSelf(DWORD level)
{
    if (level > 3 /* SecurityDelegation */) return ST_BAD_IMPERSONATION_LEVEL;
    token *src = process_token();
    if (!src) return ST_NO_MEMORY;
    token *imp = token_copy(src, imp_kind((int)level));
    token_unref(src);
    if (!imp) return ST_NO_MEMORY;
    set_thread_token(tt_current(), imp);
    return ST_SUCCESS;
}

TT_EXPORTS("ntdll", ntdll_sec_ext,
    TT_X(RtlLengthRequiredSid), TT_X(RtlLengthSid), TT_X(RtlValidSid), TT_X(RtlInitializeSid),
    TT_X(RtlAllocateAndInitializeSid), TT_X(RtlFreeSid), TT_X(RtlEqualSid), TT_X(RtlEqualPrefixSid),
    TT_X(RtlCopySid), TT_X(RtlIdentifierAuthoritySid), TT_X(RtlSubAuthorityCountSid), TT_X(RtlSubAuthoritySid),
    TT_X(RtlConvertSidToUnicodeString), TT_X(RtlCreateServiceSid), TT_X(RtlDeriveCapabilitySidsFromName),
    TT_X(RtlCopyLuid), TT_X(RtlEqualLuid), TT_X(RtlCopyLuidAndAttributesArray),
    TT_X(RtlAreAllAccessesGranted), TT_X(RtlAreAnyAccessesGranted), TT_X(RtlMapGenericMask),
    TT_X(RtlCreateAcl), TT_X(RtlValidAcl), TT_X(RtlFirstFreeAce),
    TT_X(RtlAddAce), TT_X(RtlDeleteAce), TT_X(RtlGetAce), TT_X(RtlQueryInformationAcl),
    TT_X(RtlAddAccessAllowedAce), TT_X(RtlAddAccessAllowedAceEx), TT_X(RtlAddAccessAllowedObjectAce),
    TT_X(RtlAddAccessDeniedAce), TT_X(RtlAddAccessDeniedAceEx), TT_X(RtlAddAccessDeniedObjectAce),
    TT_X(RtlAddAuditAccessAce), TT_X(RtlAddAuditAccessAceEx), TT_X(RtlAddAuditAccessObjectAce),
    TT_X(RtlAddMandatoryAce), TT_X(RtlDefaultNpAcl),
    TT_X(RtlCreateSecurityDescriptor), TT_X(RtlValidSecurityDescriptor), TT_X(RtlValidRelativeSecurityDescriptor),
    TT_X(RtlLengthSecurityDescriptor), TT_X(RtlCopySecurityDescriptor),
    TT_X(RtlGetControlSecurityDescriptor), TT_X(RtlSetControlSecurityDescriptor),
    TT_X(RtlGetDaclSecurityDescriptor), TT_X(RtlSetDaclSecurityDescriptor),
    TT_X(RtlGetSaclSecurityDescriptor), TT_X(RtlSetSaclSecurityDescriptor),
    TT_X(RtlGetOwnerSecurityDescriptor), TT_X(RtlSetOwnerSecurityDescriptor),
    TT_X(RtlGetGroupSecurityDescriptor), TT_X(RtlSetGroupSecurityDescriptor),
    TT_X(RtlAbsoluteToSelfRelativeSD), TT_X(RtlMakeSelfRelativeSD), TT_X(RtlSelfRelativeToAbsoluteSD),
    TT_X(RtlConvertToAutoInheritSecurityObject), TT_X(RtlNewSecurityObjectWithMultipleInheritance),
    TT_X(RtlImpersonateSelf))
