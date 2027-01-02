/*
 * ntdll_sec_ext.cpp: ntdll Rtl* security exports (SIDs, LUIDs, ACLs, ACEs, security descriptors,
 * auto-inherit / multi-inheritance security objects, default named-pipe ACL, service/capability SIDs,
 * and RtlImpersonateSelf). Shares layouts and helpers from security_internal.h.
 */
#include "security_internal.h"
#include "nls.h"
#include "util/guest_copy.h"
#include "util/try_alloc.h"
#include <openssl/sha.h>
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

extern bool tt_caller_is_system_service(void);   /* security_objects.cpp */

namespace {

constexpr NTSTATUS ST_SUCCESS                = 0;
constexpr NTSTATUS ST_UNSUCCESSFUL           = (NTSTATUS)0xC0000001;
constexpr NTSTATUS ST_INVALID_INFO_CLASS     = (NTSTATUS)0xC0000003;
constexpr NTSTATUS ST_ACCESS_VIOLATION       = (NTSTATUS)0xC0000005;
constexpr NTSTATUS ST_INVALID_HANDLE         = (NTSTATUS)0xC0000008;
constexpr NTSTATUS ST_INVALID_PARAMETER      = (NTSTATUS)0xC000000D;
constexpr NTSTATUS ST_NO_MEMORY              = (NTSTATUS)0xC0000017;
constexpr NTSTATUS ST_ACCESS_DENIED          = (NTSTATUS)0xC0000022;
constexpr NTSTATUS ST_BUFFER_TOO_SMALL       = (NTSTATUS)0xC0000023;
constexpr NTSTATUS ST_UNKNOWN_REVISION       = (NTSTATUS)0xC0000058;
constexpr NTSTATUS ST_REVISION_MISMATCH      = (NTSTATUS)0xC0000059;
constexpr NTSTATUS ST_INVALID_OWNER          = (NTSTATUS)0xC000005A;
constexpr NTSTATUS ST_INVALID_PRIMARY_GROUP  = (NTSTATUS)0xC000005B;
constexpr NTSTATUS ST_PRIVILEGE_NOT_HELD     = (NTSTATUS)0xC0000061;
constexpr NTSTATUS ST_INVALID_ACL            = (NTSTATUS)0xC0000077;
constexpr NTSTATUS ST_INVALID_SID            = (NTSTATUS)0xC0000078;
constexpr NTSTATUS ST_INVALID_SECURITY_DESCR = (NTSTATUS)0xC0000079;
constexpr NTSTATUS ST_NO_TOKEN               = (NTSTATUS)0xC000007C;
constexpr NTSTATUS ST_ALLOTTED_SPACE_EXCEEDED = (NTSTATUS)0xC0000099;
constexpr NTSTATUS ST_BUFFER_OVERFLOW        = (NTSTATUS)0x80000005;
constexpr NTSTATUS ST_BAD_IMPERSONATION_LEVEL = (NTSTATUS)0xC00000A5;
constexpr NTSTATUS ST_BAD_DESCRIPTOR_FORMAT  = (NTSTATUS)0xC00000E7;

constexpr WORD SE_RM_CONTROL_VALID_    = 0x4000;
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
static_assert(sizeof(LUID_ATTR_) == 12, "LUID_AND_ATTRIBUTES layout");

struct SID_ATTR_ {
    void *Sid;
    DWORD Attributes;
};
static_assert(sizeof(SID_ATTR_) == (TT_64 ? 16 : 8), "SID_AND_ATTRIBUTES layout");

struct RTL_ACE_DATA_ {
    BYTE AceType;
    BYTE InheritFlags;
    BYTE AceFlags;
    BYTE Pad;
    DWORD Mask;
    void **Sid;
};
static_assert(sizeof(RTL_ACE_DATA_) == (TT_64 ? 16 : 12), "RTL_ACE_DATA layout");
static_assert(offsetof(RTL_ACE_DATA_, Mask) == 4 && offsetof(RTL_ACE_DATA_, Sid) == 8, "RTL_ACE_DATA offsets");

struct PRIV_SET_1_ {
    DWORD PrivilegeCount;
    DWORD Control;
    LUID_ATTR_ Privilege[1];
};
static_assert(sizeof(PRIV_SET_1_) == 20, "PRIVILEGE_SET(1) layout");

static inline WCHAR upcase_w(WCHAR c)
{
    return tt_upcase16(c);
}

[[gnu::noinline]] static WINAPI TT_NOSP bool probe_acl_snap(const ACL_ *acl, bool write, ACL_ *hdr_out, NTSTATUS *st)
{
    if (!acl) { *st = ST_INVALID_ACL; return false; }
    if (write ? !tt_probe_write_range((void *)acl, sizeof(ACL_), st)
              : !tt_probe_read_range(acl, sizeof(ACL_), st))
        return false;
    ACL_ hdr = {};
    if (!tt_peek_copy(&hdr, acl, sizeof(hdr))) { *st = ST_ACCESS_VIOLATION; return false; }
    if (hdr.AclSize < sizeof(ACL_)) { *st = ST_INVALID_ACL; return false; }
    if (write ? !tt_probe_write_range((void *)acl, hdr.AclSize, st)
              : !tt_probe_read_range(acl, hdr.AclSize, st))
        return false;
    *hdr_out = hdr;
    return true;
}

static BYTE *acl_end_snap(ACL_ *acl, const ACL_ &hdr, bool *fault = nullptr)
{
    if (fault) *fault = false;
    if (hdr.AclRevision < 2 || hdr.AclRevision > 4 || hdr.AclSize < sizeof(ACL_)) return nullptr;
    BYTE *p = (BYTE *)acl + sizeof(ACL_), *lim = (BYTE *)acl + hdr.AclSize;
    for (WORD i = 0; i < hdr.AceCount; i++) {
        if ((size_t)(lim - p) < sizeof(ACE_HDR_)) return nullptr;
        WORD sz = 0;
        if (!tt_peek_u16(p + 2, &sz)) { if (fault) *fault = true; return nullptr; }
        if (sz < sizeof(ACE_HDR_) || (size_t)(lim - p) < sz) return nullptr;
        p += sz;
    }
    return p;
}

static WINAPI __attribute__((noinline)) bool acl_snap_ok(const ACL_ *acl, const ACL_ &h, NTSTATUS *st)
{
    if (h.AclSize < sizeof(ACL_)) { if (st) *st = ST_INVALID_ACL; return false; }
    std::vector<BYTE> asnap;
    if (!tt::try_vec_grow(asnap, h.AclSize)) { if (st) *st = ST_NO_MEMORY; return false; }
    asnap.resize(h.AclSize);
    if (!tt_peek_copy(asnap.data(), acl, h.AclSize)) { if (st) *st = ST_ACCESS_VIOLATION; return false; }
    if (!acl_ok((const ACL_ *)asnap.data(), h)) { if (st) *st = ST_INVALID_ACL; return false; }
    return true;
}

static bool snap_sid_read(const void *sid, sid_buf &out, DWORD *len_out, NTSTATUS *st)
{
    if (!sid) { *st = ST_INVALID_SID; return false; }
    if (!sid_copy(out, sid, st)) { if (!*st) *st = ST_INVALID_SID; return false; }
    *len_out = sid_len(out.b);
    return true;
}

/* Insert a standard (non-object) ACE into an ACL with NTSTATUS return */
static WINAPI NTSTATUS rtl_add_std_ace(ACL_ *acl, DWORD rev, DWORD flags, DWORD mask, const void *sid, BYTE type)
{
    NTSTATUS st = ST_SUCCESS;
    sid_buf sid_local;
    DWORD slen = 0;
    if (!snap_sid_read(sid, sid_local, &slen, &st)) return st;
    ACL_ hdr = {};
    if (!probe_acl_snap(acl, true, &hdr, &st)) return st;
    if (hdr.AclRevision < 2 || hdr.AclRevision > 4 || rev < 2 || rev > 4) return ST_REVISION_MISMATCH;
    if (flags & ~0xDFu) return ST_INVALID_PARAMETER;
    bool fault = false;
    BYTE *e = acl_end_snap(acl, hdr, &fault);
    if (!e) return fault ? ST_ACCESS_VIOLATION : ST_INVALID_ACL;
    if (hdr.AceCount == 0xFFFFu) return ST_ALLOTTED_SPACE_EXCEEDED;
    DWORD ace_len = 8u + slen;
    size_t used = (size_t)(e - (BYTE *)acl);
    if (ace_len > (size_t)hdr.AclSize - used) return ST_ALLOTTED_SPACE_EXCEEDED;
    BYTE ace[128] = {};
    ace[0] = type;
    ace[1] = (BYTE)flags;
    WORD wl = (WORD)ace_len;
    memcpy(ace + 2, &wl, 2);
    memcpy(ace + 4, &mask, 4);
    memcpy(ace + 8, sid_local.b, slen);
    if (!tt_poke_copy(e, ace, ace_len)) return ST_ACCESS_VIOLATION;
    if (rev > hdr.AclRevision) hdr.AclRevision = (BYTE)rev;
    hdr.AceCount = (WORD)(hdr.AceCount + 1);
    if (!tt_poke_copy(acl, &hdr, sizeof(hdr))) return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}

/* Insert an object ACE (type 5 = allowed, 6 = denied, 7 = audit) into an ACL */
static WINAPI NTSTATUS rtl_add_obj_ace(ACL_ *acl, DWORD rev, DWORD flags, DWORD mask,
                                const GUID *obj_type, const GUID *inh_type,
                                const void *sid, BYTE type)
{
    NTSTATUS st = ST_SUCCESS;
    sid_buf sid_local;
    DWORD slen = 0;
    if (!snap_sid_read(sid, sid_local, &slen, &st)) return st;
    GUID ot_local = {}, it_local = {};
    if (obj_type && (!tt_probe_read_range(obj_type, sizeof(GUID), &st) || !tt_peek_copy(&ot_local, obj_type, sizeof(GUID))))
        return st ? st : ST_ACCESS_VIOLATION;
    if (inh_type && (!tt_probe_read_range(inh_type, sizeof(GUID), &st) || !tt_peek_copy(&it_local, inh_type, sizeof(GUID))))
        return st ? st : ST_ACCESS_VIOLATION;
    ACL_ hdr = {};
    if (!probe_acl_snap(acl, true, &hdr, &st)) return st;
    if (hdr.AclRevision < 2 || hdr.AclRevision > 4 || rev < 4 || rev > 4) return ST_REVISION_MISMATCH;
    if (flags & ~0xDFu) return ST_INVALID_PARAMETER;
    bool fault = false;
    BYTE *e = acl_end_snap(acl, hdr, &fault);
    if (!e) return fault ? ST_ACCESS_VIOLATION : ST_INVALID_ACL;
    if (hdr.AceCount == 0xFFFFu) return ST_ALLOTTED_SPACE_EXCEEDED;
    DWORD obj_flags = 0;
    DWORD extra = 0;
    if (obj_type) { obj_flags |= 1u; extra += sizeof(GUID); }
    if (inh_type) { obj_flags |= 2u; extra += sizeof(GUID); }
    /* If neither GUID is present, Windows stores a regular non-object ACE (type - 5) */
    if (!obj_flags) {
        BYTE plain_type = (type == 5) ? 0 : (type == 6) ? 1 : 2;
        return rtl_add_std_ace(acl, rev, flags, mask, sid_local.b, plain_type);
    }
    DWORD ace_len = 12u + extra + slen;
    size_t used = (size_t)(e - (BYTE *)acl);
    if (ace_len > (size_t)hdr.AclSize - used) return ST_ALLOTTED_SPACE_EXCEEDED;
    BYTE ace[128] = {};
    ace[0] = type;
    ace[1] = (BYTE)flags;
    WORD wl = (WORD)ace_len;
    memcpy(ace + 2, &wl, 2);
    memcpy(ace + 4, &mask, 4);
    memcpy(ace + 8, &obj_flags, 4);
    BYTE *p = ace + 12;
    if (obj_type) { memcpy(p, &ot_local, sizeof(GUID)); p += sizeof(GUID); }
    if (inh_type) { memcpy(p, &it_local, sizeof(GUID)); p += sizeof(GUID); }
    memcpy(p, sid_local.b, slen);
    if (!tt_poke_copy(e, ace, ace_len)) return ST_ACCESS_VIOLATION;
    if (rev > hdr.AclRevision) hdr.AclRevision = (BYTE)rev;
    hdr.AceCount = (WORD)(hdr.AceCount + 1);
    if (!tt_poke_copy(acl, &hdr, sizeof(hdr))) return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}

static NTSTATUS sd_check_settable(SD_ *sd, SD_ *snap_out = nullptr)
{
    NTSTATUS st = ST_SUCCESS;
    if (!sd) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(sd, sizeof(SD_), &st)) return st;
    SD_ cur = {};
    if (!tt_peek_copy(&cur, sd, sizeof(cur))) return ST_ACCESS_VIOLATION;
    if (cur.Revision != 1) return ST_UNKNOWN_REVISION;
    if (cur.Control & SE_SELF_RELATIVE_) return ST_INVALID_SECURITY_DESCR;
    if (snap_out) *snap_out = cur;
    return ST_SUCCESS;
}

static NTSTATUS sd_check_readable(const SD_ *sd, SD_ *snap_out = nullptr)
{
    NTSTATUS st = ST_SUCCESS;
    if (!sd) return ST_INVALID_PARAMETER;
    if (!tt_probe_read_range(sd, sizeof(SD_REL_), &st)) return st;
    SD_REL_ rel = {};
    if (!tt_peek_copy(&rel, sd, sizeof(rel))) return ST_ACCESS_VIOLATION;
    if (rel.Revision != 1) return ST_UNKNOWN_REVISION;
    if (rel.Control & SE_SELF_RELATIVE_) {
        if (snap_out) {
            memset(snap_out, 0, sizeof(*snap_out));
            memcpy(snap_out, &rel, sizeof(rel));
        }
        return ST_SUCCESS;
    }
    if (!tt_probe_read_range(sd, sizeof(SD_), &st)) return st;
    if (snap_out && !tt_peek_copy(snap_out, sd, sizeof(SD_))) return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}

static void sd_parts_from_snap(const SD_ *sd, const SD_ &snap, void **o, void **g, void **s, void **d)
{
    if (snap.Control & SE_SELF_RELATIVE_) {
        SD_REL_ r = {};
        memcpy(&r, &snap, sizeof(r));
        const BYTE *b = (const BYTE *)sd;
        *o = r.Owner ? (void *)(b + r.Owner) : nullptr;
        *g = r.Group ? (void *)(b + r.Group) : nullptr;
        *s = (r.Control & SE_SACL_PRESENT_) && r.Sacl ? (void *)(b + r.Sacl) : nullptr;
        *d = (r.Control & SE_DACL_PRESENT_) && r.Dacl ? (void *)(b + r.Dacl) : nullptr;
    } else {
        *o = snap.Owner;
        *g = snap.Group;
        *s = (snap.Control & SE_SACL_PRESENT_) ? snap.Sacl : nullptr;
        *d = (snap.Control & SE_DACL_PRESENT_) ? snap.Dacl : nullptr;
    }
}

/* a private copy of a valid descriptor; false: it is not valid */
static bool snap_sd(const SD_ *sd, sd_snap &v)
{
    NTSTATUS st = ST_SUCCESS;
    return sd_copy(v, sd, &st, nullptr, SD_ANY_PART);
}
static ULONG part_size(const sd_view &v, int i)
{
    const BYTE *p = v.part[i];
    return !p ? 0 : i < 2 ? sid_len(p) : ((const ACL_ *)p)->AclSize;
}
static ULONG align4(ULONG n) { return (n + 3u) & ~3u; }
static ULONG parts_size(const sd_view &v)
{
    ULONG n = 0;
    for (int i = 0; i < 4; i++) n += align4(part_size(v, i));
    return n;
}
/* sizeof(SD_REL_) + parts_size bytes: the header, then SACL, DACL, owner, group (canonical Win11 order) padded to 4 bytes */
static NTSTATUS put_relative(SD_ *dst, const sd_snap &v)
{
    const ULONG total = (ULONG)sizeof(SD_REL_) + parts_size(v);
    std::vector<BYTE> out;
    if (!tt::try_vec_grow(out, total)) return ST_NO_MEMORY;
    out.assign(total, 0);
    SD_REL_ r = {};
    r.Revision = 1;
    r.Sbz1 = v.sbz1;
    r.Control = (WORD)(v.ctrl | SE_SELF_RELATIVE_);
    DWORD *const off[4] = { &r.Owner, &r.Group, &r.Sacl, &r.Dacl };
    static const int order[4] = { 2 /* SACL */, 3 /* DACL */, 0 /* Owner */, 1 /* Group */ };
    ULONG at = (ULONG)sizeof r;
    for (int i : order) {
        const ULONG n = part_size(v, i);
        if (!n) continue;
        *off[i] = at;
        memcpy(out.data() + at, v.part[i], n);
        at += align4(n);
    }
    memcpy(out.data(), &r, sizeof r);
    return tt_poke_copy(dst, out.data(), total) ? ST_SUCCESS : ST_ACCESS_VIOLATION;
}

static NTSTATUS make_self_relative_impl(const SD_ *abs, SD_ *rel, ULONG *len, unsigned any)
{
    NTSTATUS st = ST_SUCCESS;
    if (!len) return ST_INVALID_PARAMETER;
    ULONG cap = 0;
    if (!tt_probe_read_val(len, &cap, &st)) return st;
    if (!tt_probe_write_range(len, sizeof(*len), &st)) return st;
    DWORD pneed[4] = {};
    if (sd_measure_headers(abs, (any & SD_UNCHECKED) ? -1 : 0, any, pneed)) {
        ULONG need = (ULONG)sizeof(SD_REL_) + align4(pneed[0]) + align4(pneed[1]) + align4(pneed[2]) + align4(pneed[3]);
        if (!rel || cap < need) {
            if (!tt_probe_write_val(len, need, &st)) return st;
            return ST_BUFFER_TOO_SMALL;
        }
    }
    sd_snap v;
    if (!sd_copy(v, abs, &st, nullptr, any)) {
        if (any == SD_UNCHECKED && abs && v.bad) (void)*(const volatile BYTE *)v.bad;   /* raises C0000005 as Windows does (sweep164) */
        return ST_INVALID_SECURITY_DESCR;
    }
    ULONG need = (ULONG)sizeof(SD_REL_) + parts_size(v);
    if (!rel || cap < need) {
        if (!tt_probe_write_val(len, need, &st)) return st;
        return ST_BUFFER_TOO_SMALL;
    }
    if (!tt_probe_write_range(rel, need, &st)) return st;
    return put_relative(rel, v);   /* (rel may be abs: v is a copy) */
}

} // namespace

/* ================================================================== SIDs */

static WINAPI DWORD tt_RtlLengthRequiredSid(DWORD subauth_count)
{
    return 8u + subauth_count * sizeof(DWORD);
}

static WINAPI TT_NOSP DWORD tt_RtlLengthSid(const void *sid)
{
    NTSTATUS st = ST_SUCCESS;
    BYTE hdr[2] = {};
    if (!sid || !tt_probe_read_range(sid, 2, &st) || !tt_peek_copy(hdr, sid, 2)) return 0;
    return 8u + (DWORD)hdr[1] * 4u;
}

static WINAPI TT_NOSP BOOLEAN tt_RtlValidSid(const void *sid)
{
    NTSTATUS st = ST_SUCCESS;
    /* Win11 26100: RtlValidSid validates low nibble (Revision & 0xF) == 1 and SubAuthorityCount <= 15,
     * while RtlConvertSidToUnicodeString/sid_copy still require exact Revision == 1. */
    if (!sid || !tt_probe_read_range(sid, 2, &st)) return FALSE;
    BYTE hdr[2] = {};
    if (!tt_peek_copy(hdr, sid, 2)) return FALSE;
    if ((hdr[0] & 0x0Fu) != 1u || hdr[1] > 15u) return FALSE;
    if (!tt_probe_read_range(sid, 8u + 4u * (size_t)hdr[1], &st)) return FALSE;
    return TRUE;
}

static WINAPI TT_NOSP NTSTATUS tt_RtlInitializeSid(void *sid, const BYTE *auth, BYTE count)
{
    NTSTATUS st = ST_SUCCESS;
    if (count > 15) return ST_INVALID_PARAMETER;
    if (!sid || !auth) return ST_INVALID_PARAMETER;
    DWORD need = 8u + (DWORD)count * 4u;
    if (!tt_probe_write_range(sid, need, &st)) return st;
    if (!tt_probe_read_range(auth, 6, &st)) return st;
    BYTE out[68] = {};
    out[0] = 1;
    out[1] = count;
    if (!tt_peek_copy(out + 2, auth, 6)) return ST_ACCESS_VIOLATION;
    if (!tt_poke_copy(sid, out, need)) return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}

static WINAPI TT_NOSP NTSTATUS tt_RtlAllocateAndInitializeSid(const BYTE *auth, BYTE count,
    DWORD s0, DWORD s1, DWORD s2, DWORD s3, DWORD s4, DWORD s5, DWORD s6, DWORD s7, void **out)
{
    NTSTATUS st = ST_SUCCESS;
    if (!out) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(out, sizeof(*out), &st) || !tt_poke(out, (void *)nullptr)) return st ? st : ST_ACCESS_VIOLATION;
    if (count > 8) return ST_INVALID_SID;
    if (!auth) return ST_INVALID_PARAMETER;
    if (!tt_probe_read_range(auth, 6, &st)) return st;
    BYTE ab[6] = {};
    if (!tt_peek_copy(ab, auth, 6)) return ST_ACCESS_VIOLATION;
    DWORD need = 8u + (DWORD)count * 4u;
    BYTE *b = (BYTE *)tt_heap_alloc(need, true);
    if (!b) return ST_NO_MEMORY;
    b[0] = 1;
    b[1] = count;
    memcpy(b + 2, ab, 6);
    DWORD subs[8] = { s0, s1, s2, s3, s4, s5, s6, s7 };
    if (count) memcpy(b + 8, subs, (size_t)count * 4u);
    if (!tt_poke(out, (void *)b)) { tt_heap_free(b); return ST_ACCESS_VIOLATION; }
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
    sid_buf a, b;
    if (!sid_copy(a, s1, &st) || !sid_copy(b, s2, &st)) return FALSE;
    return sid_eq(a.b, b.b) ? TRUE : FALSE;
}

static WINAPI BOOLEAN tt_RtlEqualPrefixSid(const void *s1, const void *s2)
{
    NTSTATUS st = ST_SUCCESS;
    if (!s1 || !s2) return FALSE;
    sid_buf a, b;
    if (!sid_copy(a, s1, &st) || !sid_copy(b, s2, &st)) return FALSE;
    if (a.b[0] != b.b[0] || a.b[1] != b.b[1]) return FALSE;
    if (a.b[1] == 0 || a.b[1] > 15) return FALSE;
    if (memcmp(a.b + 2, b.b + 2, 6) != 0) return FALSE;
    if (a.b[1] > 1 && memcmp(a.b + 8, b.b + 8, (size_t)(a.b[1] - 1) * 4u) != 0) return FALSE;
    return TRUE;
}

static WINAPI NTSTATUS tt_RtlCopySid(DWORD len, void *dst, const void *src)
{
    NTSTATUS st = ST_SUCCESS;
    sid_buf sb;
    DWORD need = 0;
    if (!snap_sid_read(src, sb, &need, &st)) return st;
    if (len < need) return ST_BUFFER_TOO_SMALL;
    if (!dst) return ST_ACCESS_VIOLATION;
    if (!tt_probe_write_range(dst, need, &st)) return st;
    if (!tt_poke_copy(dst, sb.b, need)) return ST_ACCESS_VIOLATION;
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
    sid_buf sb;
    if (!sid_copy(sb, sid, &st)) return st ? st : ST_INVALID_SID;
    char *s = sid_string(sb.b);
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
        if (!tt_poke_copy(str, &cur, sizeof(cur))) { tt_heap_free(buf); free(s); return ST_ACCESS_VIOLATION; }
    } else {
        cur.Length = (USHORT)bytes_no_nul;
        if (!tt_poke_copy(&str->Length, &cur.Length, sizeof(cur.Length))) { free(s); return ST_ACCESS_VIOLATION; }
        if (cur.MaximumLength < bytes_no_nul) { free(s); return ST_BUFFER_OVERFLOW; }
        if (!cur.Buffer) { free(s); return ST_ACCESS_VIOLATION; }
        DWORD copy_bytes = cur.MaximumLength >= bytes_with_nul ? bytes_with_nul : bytes_no_nul;
        if (!tt_probe_write_range(cur.Buffer, copy_bytes, &st)) { free(s); return st; }
        WCHAR wbuf[256];
        std::vector<WCHAR> wvec;
        WCHAR *wp = wbuf;
        if (n + 1 > sizeof(wbuf) / sizeof(wbuf[0])) {
            if (!tt::try_vec_grow(wvec, n + 1)) { free(s); return ST_NO_MEMORY; }
            wvec.resize(n + 1);
            wp = wvec.data();
        }
        for (size_t i = 0; i < n; i++) wp[i] = (WCHAR)(unsigned char)s[i];
        wp[n] = 0;
        if (!tt_poke_copy(cur.Buffer, wp, copy_bytes)) { free(s); return ST_ACCESS_VIOLATION; }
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
    std::vector<WCHAR> up;
    if (wc) {
        if (!tt::try_vec_grow(up, wc)) return ST_NO_MEMORY;
        up.resize(wc);
        if (!tt_peek_copy(up.data(), u.Buffer, wc * sizeof(WCHAR))) return ST_ACCESS_VIOLATION;
        for (size_t i = 0; i < wc; i++) up[i] = upcase_w(up[i]);
    }
    BYTE hash[20];
    SHA1((const unsigned char *)up.data(), wc * sizeof(WCHAR), hash);
    BYTE out_b[32] = {};
    out_b[0] = 1;
    out_b[1] = (BYTE)kSubCount;
    out_b[7] = 5; /* SECURITY_NT_AUTHORITY */
    DWORD base_rid = 80; /* SECURITY_SERVICE_ID_BASE_RID */
    memcpy(out_b + 8, &base_rid, 4);
    memcpy(out_b + 12, hash, 20);
    if (!tt_poke_copy(sid, out_b, need) || !tt_poke(len, need)) return ST_ACCESS_VIOLATION;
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
    std::vector<WCHAR> up;
    if (wc) {
        if (!tt::try_vec_grow(up, wc)) return ST_NO_MEMORY;
        up.resize(wc);
        if (!tt_peek_copy(up.data(), u.Buffer, wc * sizeof(WCHAR))) return ST_ACCESS_VIOLATION;
        for (size_t i = 0; i < wc; i++) up[i] = upcase_w(up[i]);
    }
    BYTE hash[32];
    SHA256((const unsigned char *)up.data(), wc * sizeof(WCHAR), hash);
    /* Capability SID: S-1-15-3-1024-<hash[0..7]> */
    BYTE cs[kCapLen] = {};
    cs[0] = 1; cs[1] = 10; cs[7] = 15; /* SECURITY_APP_PACKAGE_AUTHORITY */
    DWORD c0 = 3, c1 = 1024;
    memcpy(cs + 8, &c0, 4);
    memcpy(cs + 12, &c1, 4);
    memcpy(cs + 16, hash, 32);
    /* Capability group SID: S-1-5-32-<hash[0..7]> */
    BYTE gs[kGroupLen] = {};
    gs[0] = 1; gs[1] = 9; gs[7] = 5; /* SECURITY_NT_AUTHORITY */
    DWORD g0 = 32; /* SECURITY_BUILTIN_DOMAIN_RID */
    memcpy(gs + 8, &g0, 4);
    memcpy(gs + 12, hash, 32);
    if (!tt_poke_copy(cap_sid, cs, kCapLen) || !tt_poke_copy(cap_group_sid, gs, kGroupLen)) return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}

/* ================================================================== LUIDs & access masks */

static WINAPI TT_NOSP void tt_RtlCopyLuid(LUID_ *dst, const LUID_ *src)
{
    NTSTATUS st = ST_SUCCESS;
    if (!dst || !src) return;
    LUID_ v = {};
    if (!tt_probe_read_val(src, &v, &st)) return;
    if (!tt_probe_write_val(dst, v, &st)) return;
}

static WINAPI TT_NOSP BOOLEAN tt_RtlEqualLuid(const LUID_ *a, const LUID_ *b)
{
    NTSTATUS st = ST_SUCCESS;
    if (!a || !b) return FALSE;
    LUID_ va = {}, vb = {};
    if (!tt_probe_read_val(a, &va, &st) || !tt_probe_read_val(b, &vb, &st)) return FALSE;
    return (va.lo == vb.lo && va.hi == vb.hi) ? TRUE : FALSE;
}

static WINAPI TT_NOSP void tt_RtlCopyLuidAndAttributesArray(ULONG count, const LUID_ATTR_ *src, LUID_ATTR_ *dst)
{
    NTSTATUS st = ST_SUCCESS;
    if (!count || !src || !dst) return;
    if ((size_t)count > SIZE_MAX / sizeof(LUID_ATTR_)) return;
    size_t bytes = (size_t)count * sizeof(LUID_ATTR_);
    if (!tt_probe_read_range(src, bytes, &st)) return;
    if (!tt_probe_write_range(dst, bytes, &st)) return;
    BYTE chunk[4096];
    const BYTE *sp = (const BYTE *)src;
    BYTE *dp = (BYTE *)dst;
    if (dp <= sp || (uintptr_t)(dp - sp) >= bytes) {
        for (size_t off = 0; off < bytes; ) {
            size_t n = (bytes - off) < sizeof(chunk) ? (bytes - off) : sizeof(chunk);
            if (!tt_peek_copy(chunk, sp + off, n) || !tt_poke_copy(dp + off, chunk, n)) return;
            off += n;
        }
    } else {
        for (size_t rem = bytes; rem > 0; ) {
            size_t n = rem < sizeof(chunk) ? rem : sizeof(chunk);
            rem -= n;
            if (!tt_peek_copy(chunk, sp + rem, n) || !tt_poke_copy(dp + rem, chunk, n)) return;
        }
    }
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

static WINAPI TT_NOSP NTSTATUS tt_RtlCreateAcl(ACL_ *acl, DWORD len, DWORD rev)
{
    NTSTATUS st = ST_SUCCESS;
    if (!acl) return ST_INVALID_PARAMETER;
    if (rev < 2 || rev > 4) return ST_UNKNOWN_REVISION;
    if (len < sizeof(ACL_)) return ST_BUFFER_TOO_SMALL;
    if (len > 0xFFFCu) return ST_INVALID_PARAMETER;
    len &= ~3u;
    if (!tt_probe_write_range(acl, len, &st)) return st;
    ACL_ a = {};
    a.AclRevision = (BYTE)rev;
    a.AclSize = (WORD)len;
    if (!tt_poke_copy(acl, &a, sizeof(a))) return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}

static WINAPI TT_NOSP BOOLEAN tt_RtlValidAcl(const ACL_ *acl)
{
    NTSTATUS st = ST_SUCCESS;
    ACL_ h;
    return probe_acl_snap(acl, false, &h, &st) && acl_snap_ok(acl, h, &st) ? TRUE : FALSE;
}

static WINAPI TT_NOSP BOOLEAN tt_RtlFirstFreeAce(ACL_ *acl, void **ace)
{
    NTSTATUS st = ST_SUCCESS;
    if (!ace || !tt_probe_write_val(ace, (void *)nullptr, &st)) return FALSE;
    if (!acl || !tt_probe_read_range(acl, sizeof(ACL_), &st)) return FALSE;
    ACL_ hdr = {};
    if (!tt_peek_copy(&hdr, acl, sizeof(hdr))) return FALSE;
    if (hdr.AclRevision < 2 || hdr.AclRevision > 4) return FALSE;
    if (hdr.AclSize < sizeof(ACL_)) return hdr.AceCount == 0 ? TRUE : FALSE;
    if (!tt_probe_read_range(acl, hdr.AclSize, &st)) return FALSE;
    BYTE *p = (BYTE *)acl + sizeof(ACL_), *lim = (BYTE *)acl + hdr.AclSize;
    for (WORD i = 0; i < hdr.AceCount; i++) {
        if ((size_t)(lim - p) < sizeof(ACE_HDR_)) return FALSE;
        WORD sz = 0;
        if (!tt_peek_u16(p + 2, &sz)) return FALSE;
        if (sz == 0) break; /* Win11: AceSize==0 stops advancing; break avoids O(AceCount) spin */
        if (sz < sizeof(ACE_HDR_) || (size_t)(lim - p) < sz) return FALSE;
        p += sz;
    }
    void *out = (p <= lim) ? (void *)p : nullptr;
    return tt_poke(ace, out) ? TRUE : FALSE;
}

static WINAPI NTSTATUS tt_RtlAddAce(ACL_ *acl, DWORD rev, DWORD start, const void *list, DWORD list_len)
{
    NTSTATUS st = ST_SUCCESS;
    ACL_ hdr = {};
    if (!probe_acl_snap(acl, true, &hdr, &st)) return st;
    if (hdr.AclRevision < 2 || hdr.AclRevision > 4 || rev < 2 || rev > 4) return ST_REVISION_MISMATCH;
    if (!list && list_len) return ST_INVALID_PARAMETER;
    if (list_len && !tt_probe_read_range(list, list_len, &st)) return st;
    if (list_len > hdr.AclSize) return ST_BUFFER_TOO_SMALL;
    /* Snapshot source ACE list so guest cannot TOCTOU sizes between validation and copy */
    std::unique_ptr<BYTE[]> src_copy;
    if (list_len) {
        src_copy.reset(new (std::nothrow) BYTE[list_len]);
        if (!src_copy) return ST_NO_MEMORY;
        if (!tt_peek_copy(src_copy.get(), list, list_len)) return ST_ACCESS_VIOLATION;
    }
    DWORD off = 0, add_cnt = 0;
    const BYTE *src = src_copy.get();
    while (off < list_len) {
        if (list_len - off < sizeof(ACE_HDR_)) return ST_INVALID_PARAMETER;
        WORD sz = 0;
        tt_read_once(sz, src + off + 2);
        if (sz < sizeof(ACE_HDR_) || (sz & 3u) || sz > list_len - off) return ST_INVALID_PARAMETER;
        off += sz;
        add_cnt++;
    }
    std::vector<BYTE> acl_snap;
    if (!tt::try_vec_grow(acl_snap, hdr.AclSize)) return ST_NO_MEMORY;
    acl_snap.resize(hdr.AclSize);
    if (!tt_peek_copy(acl_snap.data(), acl, hdr.AclSize)) return ST_ACCESS_VIOLATION;
    BYTE *base = acl_snap.data(), *p = base + sizeof(ACL_), *lim = base + hdr.AclSize;
    BYTE *ins = nullptr;
    for (WORD i = 0; i < hdr.AceCount; i++) {
        if (i == start) ins = p;
        if ((size_t)(lim - p) < sizeof(ACE_HDR_)) return ST_INVALID_ACL;
        WORD sz = tt_rd16_le(p + 2);
        if (sz < sizeof(ACE_HDR_) || (size_t)(lim - p) < sz) return ST_INVALID_ACL;
        p += sz;
    }
    if (!ins) ins = p;
    if ((size_t)(p - base) > (size_t)hdr.AclSize - list_len) return ST_BUFFER_TOO_SMALL;
    if ((DWORD)hdr.AceCount + add_cnt > 0xFFFFu) return ST_ALLOTTED_SPACE_EXCEEDED;
    if (list_len) {
        memmove(ins + list_len, ins, (size_t)(p - ins));
        memcpy(ins, src, list_len);
    }
    hdr.AceCount = (WORD)(hdr.AceCount + add_cnt);
    if (rev > hdr.AclRevision) hdr.AclRevision = (BYTE)rev;
    memcpy(base, &hdr, sizeof(hdr));
    if (!tt_poke_copy(acl, acl_snap.data(), hdr.AclSize)) return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlDeleteAce(ACL_ *acl, DWORD idx)
{
    NTSTATUS st = ST_SUCCESS;
    ACL_ hdr = {};
    if (!probe_acl_snap(acl, true, &hdr, &st)) return st;
    if (hdr.AclRevision < 2 || hdr.AclRevision > 4) return ST_INVALID_ACL;
    std::vector<BYTE> acl_snap;
    if (!tt::try_vec_grow(acl_snap, hdr.AclSize)) return ST_NO_MEMORY;
    acl_snap.resize(hdr.AclSize);
    if (!tt_peek_copy(acl_snap.data(), acl, hdr.AclSize)) return ST_ACCESS_VIOLATION;
    BYTE *base = acl_snap.data(), *p = base + sizeof(ACL_), *lim = base + hdr.AclSize;
    BYTE *target = nullptr;
    WORD target_sz = 0;
    for (WORD i = 0; i < hdr.AceCount; i++) {
        if ((size_t)(lim - p) < sizeof(ACE_HDR_)) return ST_INVALID_ACL;
        WORD sz = tt_rd16_le(p + 2);
        if (sz < sizeof(ACE_HDR_) || (size_t)(lim - p) < sz) return ST_INVALID_ACL;
        if (i == idx) { target = p; target_sz = sz; }
        p += sz;
    }
    if (idx >= hdr.AceCount || !target) return ST_INVALID_PARAMETER;
    size_t tail = (size_t)(p - (target + target_sz));
    if (tail) memmove(target, target + target_sz, tail);
    memset(p - target_sz, 0, target_sz);
    hdr.AceCount = (WORD)(hdr.AceCount - 1);
    memcpy(base, &hdr, sizeof(hdr));
    if (!tt_poke_copy(acl, acl_snap.data(), hdr.AclSize)) return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}

static WINAPI TT_NOSP NTSTATUS tt_RtlGetAce(ACL_ *acl, DWORD idx, void **ace)
{
    NTSTATUS st = ST_SUCCESS;
    if (!ace) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(ace, sizeof(*ace), &st) || !tt_poke(ace, (void *)nullptr)) return st ? st : ST_ACCESS_VIOLATION;
    ACL_ hdr = {};
    if (!acl || !probe_acl_snap(acl, false, &hdr, &st))
        return (st && st != ST_INVALID_ACL) ? st : ST_INVALID_PARAMETER;
    if (hdr.AclRevision < 2 || hdr.AclRevision > 4) return ST_INVALID_PARAMETER;
    BYTE *p = (BYTE *)acl + sizeof(ACL_), *lim = (BYTE *)acl + hdr.AclSize;
    BYTE *target = nullptr;
    for (WORD i = 0; i < hdr.AceCount; i++) {
        if ((size_t)(lim - p) < sizeof(ACE_HDR_)) return ST_INVALID_PARAMETER;
        WORD sz = 0;
        if (!tt_peek_u16(p + 2, &sz)) return ST_ACCESS_VIOLATION;
        if (sz < sizeof(ACE_HDR_) || (size_t)(lim - p) < sz) return ST_INVALID_PARAMETER;
        if (i == idx) target = p;
        p += sz;
    }
    if (!target) return ST_INVALID_PARAMETER;
    if (!tt_poke(ace, (void *)target)) return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}

static WINAPI TT_NOSP NTSTATUS tt_RtlQueryInformationAcl(ACL_ *acl, void *info, DWORD len, DWORD cls)
{
    NTSTATUS st = ST_SUCCESS;
    if (!acl || !info) return ST_INVALID_PARAMETER;
    ACL_ hdr = {};
    if (!probe_acl_snap(acl, false, &hdr, &st)) return st;
    bool fault = false;
    BYTE *e = acl_end_snap(acl, hdr, &fault);
    if (!e) return fault ? ST_ACCESS_VIOLATION : ST_INVALID_ACL;
    if (cls == 1 /* AclRevisionInformation */) {
        if (len < sizeof(DWORD)) return ST_BUFFER_TOO_SMALL;
        DWORD rev = hdr.AclRevision;
        if (!tt_probe_write_range(info, sizeof(DWORD), &st) || !tt_poke((DWORD *)info, rev)) return st ? st : ST_ACCESS_VIOLATION;
        return ST_SUCCESS;
    }
    if (cls == 2 /* AclSizeInformation */) {
        if (len < 3 * sizeof(DWORD)) return ST_BUFFER_TOO_SMALL;
        DWORD out[3];
        out[0] = hdr.AceCount;
        out[1] = (DWORD)(e - (BYTE *)acl);
        out[2] = hdr.AclSize >= out[1] ? hdr.AclSize - out[1] : 0;
        if (!tt_probe_write_range(info, sizeof(out), &st) || !tt_poke_copy(info, out, sizeof(out)))
            return st ? st : ST_ACCESS_VIOLATION;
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
    if (!tt_poke(out, acl)) { tt_heap_free(acl); return ST_ACCESS_VIOLATION; }
    return ST_SUCCESS;
}

/* ================================================================== Security Descriptors */

static WINAPI TT_NOSP NTSTATUS tt_RtlCreateSecurityDescriptor(SD_ *sd, DWORD rev)
{
    NTSTATUS st = ST_SUCCESS;
    if (!sd) return ST_INVALID_PARAMETER;
    if (rev != 1) return ST_UNKNOWN_REVISION;
    if (!tt_probe_write_range(sd, sizeof(SD_), &st)) return st;
    SD_ out = {};
    out.Revision = 1;
    if (!tt_poke_copy(sd, &out, sizeof(out))) return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}

static WINAPI BOOLEAN tt_RtlValidSecurityDescriptor(const SD_ *sd)
{
    NTSTATUS st = ST_SUCCESS;
    sd_snap v;
    return sd_copy(v, sd, &st, nullptr, SD_ANY_OFFSET) ? TRUE : FALSE;
}

static inline __attribute__((always_inline)) bool rel_sd_check_sid(const SD_ *sd, ULONG len, DWORD off)
{
    if (!off) return true;
    if (off < sizeof(SD_REL_) || (off & 3u) || off > len || 8u > len - off) return false;
    BYTE b[2] = {};
    if (!tt_peek_copy(b, (const BYTE *)sd + off, 2)) return false;
    if (b[0] != 1 || b[1] > 15) return false;
    DWORD sl = 8u + (DWORD)b[1] * 4u;
    return sl <= len - off;
}

static WINAPI TT_NOSP __attribute__((noinline)) bool rel_sd_check_acl(const SD_ *sd, ULONG len, DWORD off, NTSTATUS *st)
{
    if (!off) return true;
    if (off < sizeof(SD_REL_) || (off & 3u) || off > len || sizeof(ACL_) > len - off) return false;
    const ACL_ *a = (const ACL_ *)((const BYTE *)sd + off);
    ACL_ h = {};
    if (!tt_peek_copy(&h, a, sizeof(h))) return false;
    if (h.AclSize < sizeof(ACL_) || h.AclSize > len - off) return false;
    return acl_snap_ok(a, h, st);
}

static WINAPI TT_NOSP BOOLEAN tt_RtlValidRelativeSecurityDescriptor(const SD_ *sd, ULONG len, DWORD info)
{
    NTSTATUS st = ST_SUCCESS;
    if (!sd || len < sizeof(SD_REL_)) return FALSE;
    if (!tt_probe_read_range(sd, len, &st)) return FALSE;
    SD_REL_ own = {};
    if (!tt_peek_copy(&own, sd, sizeof(own))) return FALSE;
    const SD_REL_ *r = &own;
    if (r->Revision != 1 || !(r->Control & SE_SELF_RELATIVE_)) return FALSE;
    if ((info & 1u /* OWNER_SECURITY_INFORMATION */) && !r->Owner) return FALSE;
    if ((info & 2u /* GROUP_SECURITY_INFORMATION */) && !r->Group) return FALSE;
    if (!rel_sd_check_sid(sd, len, r->Owner) || !rel_sd_check_sid(sd, len, r->Group)) return FALSE;
    if ((r->Control & SE_SACL_PRESENT_) && !rel_sd_check_acl(sd, len, r->Sacl, &st)) return FALSE;
    if ((r->Control & SE_DACL_PRESENT_) && !rel_sd_check_acl(sd, len, r->Dacl, &st)) return FALSE;
    return TRUE;
}

static WINAPI ULONG tt_RtlLengthSecurityDescriptor(const SD_ *sd)
{
    sd_snap v;
    if (!snap_sd(sd, v)) return 0;
    return ((v.ctrl & SE_SELF_RELATIVE_) ? (ULONG)sizeof(SD_REL_) : (ULONG)sizeof(SD_)) + parts_size(v);
}

static WINAPI NTSTATUS tt_RtlCopySecurityDescriptor(const SD_ *src, SD_ *dst)
{
    NTSTATUS st = ST_SUCCESS;
    if (!src || !dst) return ST_INVALID_PARAMETER;
    sd_snap v;
    if (!snap_sd(src, v)) return ST_UNKNOWN_REVISION;
    if (v.ctrl & SE_SELF_RELATIVE_) {
        if (!tt_probe_write_range(dst, sizeof(SD_REL_) + parts_size(v), &st)) return st;
        return put_relative(dst, v);
    }
    if (!tt_probe_write_range(dst, sizeof(SD_), &st)) return st;
    void *part[4] = {};
    for (int i = 0; i < 4; i++) {
        const ULONG n = part_size(v, i);
        if (!n || (i == 2 && !(v.ctrl & SE_SACL_PRESENT_)) || (i == 3 && !(v.ctrl & SE_DACL_PRESENT_))) continue;
        if (!(part[i] = tt_heap_alloc(n, false))) {
            for (void *p : part) if (p) tt_heap_free(p);
            return ST_NO_MEMORY;
        }
        memcpy(part[i], v.part[i], n);
    }
    SD_ out_sd = { v.rev, v.sbz1, v.ctrl, part[0], part[1], part[2], part[3] };
    if (!tt_poke_copy(dst, &out_sd, sizeof(out_sd))) {
        for (void *p : part) if (p) tt_heap_free(p);
        return ST_ACCESS_VIOLATION;
    }
    return ST_SUCCESS;
}

static WINAPI TT_NOSP NTSTATUS tt_RtlGetControlSecurityDescriptor(const SD_ *sd, WORD *ctrl, DWORD *rev)
{
    if (!sd) return ST_INVALID_PARAMETER;
    SD_ cur = {};
    NTSTATUS st = sd_check_readable(sd, &cur);
    if (st) return st;
    if (!ctrl || !rev) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(ctrl, sizeof(*ctrl), &st) || !tt_poke_copy(ctrl, &cur.Control, sizeof(cur.Control)))
        return st ? st : ST_ACCESS_VIOLATION;
    DWORD r = cur.Revision;
    if (!tt_probe_write_range(rev, sizeof(*rev), &st) || !tt_poke(rev, r))
        return st ? st : ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}

static WINAPI TT_NOSP NTSTATUS tt_RtlSetControlSecurityDescriptor(SD_ *sd, WORD mask, WORD bits)
{
    NTSTATUS st = ST_SUCCESS;
    if (!sd) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(sd, sizeof(SD_REL_), &st)) return st;
    SD_REL_ cur = {};
    if (!tt_peek_copy(&cur, sd, sizeof(cur))) return ST_ACCESS_VIOLATION;
    if (cur.Revision != 1) return ST_UNKNOWN_REVISION;
    constexpr WORD kAllowed = 0x3F00u; /* SE_DACL/SACL_AUTO_INHERIT_REQ | AUTO_INHERITED | PROTECTED */
    if ((mask & ~kAllowed) || (bits & ~mask)) return ST_INVALID_PARAMETER;
    WORD nc = (WORD)((cur.Control & ~mask) | (bits & mask));
    if (!tt_poke_copy(&sd->Control, &nc, sizeof(nc))) return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}

static WINAPI TT_NOSP NTSTATUS tt_RtlGetDaclSecurityDescriptor(const SD_ *sd, BOOLEAN *present, ACL_ **dacl, BOOLEAN *defaulted)
{
    if (!sd) return ST_INVALID_PARAMETER;
    SD_ cur = {};
    NTSTATUS st = sd_check_readable(sd, &cur);
    if (st) return st;
    if (!present) return ST_INVALID_PARAMETER;
    BOOLEAN p = (cur.Control & SE_DACL_PRESENT_) ? TRUE : FALSE;
    if (!tt_probe_write_range(present, sizeof(*present), &st) || !tt_poke_copy(present, &p, sizeof(p)))
        return st ? st : ST_ACCESS_VIOLATION;
    if (p) {
        void *o = nullptr, *g = nullptr, *s = nullptr, *d = nullptr;
        sd_parts_from_snap(sd, cur, &o, &g, &s, &d);
        if (dacl && (!tt_probe_write_range(dacl, sizeof(*dacl), &st) || !tt_poke(dacl, (ACL_ *)d)))
            return st ? st : ST_ACCESS_VIOLATION;
        BOOLEAN def = (cur.Control & SE_DACL_DEFAULTED_) ? TRUE : FALSE;
        if (defaulted && (!tt_probe_write_range(defaulted, sizeof(*defaulted), &st) || !tt_poke_copy(defaulted, &def, sizeof(def))))
            return st ? st : ST_ACCESS_VIOLATION;
    }
    return ST_SUCCESS;
}

static WINAPI TT_NOSP NTSTATUS tt_RtlSetDaclSecurityDescriptor(SD_ *sd, BOOLEAN present, ACL_ *dacl, BOOLEAN defaulted)
{
    if (!sd) return ST_INVALID_PARAMETER;
    SD_ cur = {};
    NTSTATUS st = sd_check_settable(sd, &cur);
    if (st) return st;
    if (present && dacl) {
        ACL_ h;
        if (!probe_acl_snap(dacl, false, &h, &st) || !acl_snap_ok(dacl, h, &st)) return st;
    }
    cur.Dacl = present ? dacl : nullptr;
    cur.Control = (WORD)((cur.Control & ~(SE_DACL_PRESENT_ | SE_DACL_DEFAULTED_))
                         | (present ? SE_DACL_PRESENT_ : 0)
                         | ((present && defaulted) ? SE_DACL_DEFAULTED_ : 0));
    if (!tt_poke_copy(sd, &cur, sizeof(cur))) return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}

static WINAPI TT_NOSP NTSTATUS tt_RtlGetSaclSecurityDescriptor(const SD_ *sd, BOOLEAN *present, ACL_ **sacl, BOOLEAN *defaulted)
{
    if (!sd) return ST_INVALID_PARAMETER;
    SD_ cur = {};
    NTSTATUS st = sd_check_readable(sd, &cur);
    if (st) return st;
    if (!present) return ST_INVALID_PARAMETER;
    BOOLEAN p = (cur.Control & SE_SACL_PRESENT_) ? TRUE : FALSE;
    if (!tt_probe_write_range(present, sizeof(*present), &st) || !tt_poke_copy(present, &p, sizeof(p)))
        return st ? st : ST_ACCESS_VIOLATION;
    if (p) {
        void *o = nullptr, *g = nullptr, *s = nullptr, *d = nullptr;
        sd_parts_from_snap(sd, cur, &o, &g, &s, &d);
        if (sacl && (!tt_probe_write_range(sacl, sizeof(*sacl), &st) || !tt_poke(sacl, (ACL_ *)s)))
            return st ? st : ST_ACCESS_VIOLATION;
        BOOLEAN def = (cur.Control & SE_SACL_DEFAULTED_) ? TRUE : FALSE;
        if (defaulted && (!tt_probe_write_range(defaulted, sizeof(*defaulted), &st) || !tt_poke_copy(defaulted, &def, sizeof(def))))
            return st ? st : ST_ACCESS_VIOLATION;
    }
    return ST_SUCCESS;
}

static WINAPI TT_NOSP NTSTATUS tt_RtlSetSaclSecurityDescriptor(SD_ *sd, BOOLEAN present, ACL_ *sacl, BOOLEAN defaulted)
{
    if (!sd) return ST_INVALID_PARAMETER;
    SD_ cur = {};
    NTSTATUS st = sd_check_settable(sd, &cur);
    if (st) return st;
    if (present && sacl) {
        ACL_ h;
        if (!probe_acl_snap(sacl, false, &h, &st) || !acl_snap_ok(sacl, h, &st)) return st;
    }
    cur.Sacl = present ? sacl : nullptr;
    cur.Control = (WORD)((cur.Control & ~(SE_SACL_PRESENT_ | SE_SACL_DEFAULTED_))
                         | (present ? SE_SACL_PRESENT_ : 0)
                         | ((present && defaulted) ? SE_SACL_DEFAULTED_ : 0));
    if (!tt_poke_copy(sd, &cur, sizeof(cur))) return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}

static WINAPI TT_NOSP NTSTATUS tt_RtlGetOwnerSecurityDescriptor(const SD_ *sd, void **owner, BOOLEAN *defaulted)
{
    if (!sd) return ST_INVALID_PARAMETER;
    SD_ cur = {};
    NTSTATUS st = sd_check_readable(sd, &cur);
    if (st) return st;
    if (!owner || !defaulted) return ST_INVALID_PARAMETER;
    void *o = nullptr, *g = nullptr, *s = nullptr, *d = nullptr;
    sd_parts_from_snap(sd, cur, &o, &g, &s, &d);
    if (!tt_probe_write_range(owner, sizeof(*owner), &st) || !tt_poke(owner, o))
        return st ? st : ST_ACCESS_VIOLATION;
    BOOLEAN def = (cur.Control & SE_OWNER_DEFAULTED_) ? TRUE : FALSE;
    if (!tt_probe_write_range(defaulted, sizeof(*defaulted), &st) || !tt_poke_copy(defaulted, &def, sizeof(def)))
        return st ? st : ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlSetOwnerSecurityDescriptor(SD_ *sd, void *owner, BOOLEAN defaulted)
{
    if (!sd) return ST_INVALID_PARAMETER;
    SD_ cur = {};
    NTSTATUS st = sd_check_settable(sd, &cur);
    if (st) return st;
    if (owner) {
        sid_buf sb;
        if (!sid_copy(sb, owner, &st)) return st ? st : ST_INVALID_SID;
    }
    cur.Owner = owner;
    cur.Control = (WORD)((cur.Control & ~SE_OWNER_DEFAULTED_) | (defaulted ? SE_OWNER_DEFAULTED_ : 0));
    if (!tt_poke_copy(sd, &cur, sizeof(cur))) return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}

static WINAPI TT_NOSP NTSTATUS tt_RtlGetGroupSecurityDescriptor(const SD_ *sd, void **group, BOOLEAN *defaulted)
{
    if (!sd) return ST_INVALID_PARAMETER;
    SD_ cur = {};
    NTSTATUS st = sd_check_readable(sd, &cur);
    if (st) return st;
    if (!group || !defaulted) return ST_INVALID_PARAMETER;
    void *o = nullptr, *g = nullptr, *s = nullptr, *d = nullptr;
    sd_parts_from_snap(sd, cur, &o, &g, &s, &d);
    if (!tt_probe_write_range(group, sizeof(*group), &st) || !tt_poke(group, g))
        return st ? st : ST_ACCESS_VIOLATION;
    BOOLEAN def = (cur.Control & SE_GROUP_DEFAULTED_) ? TRUE : FALSE;
    if (!tt_probe_write_range(defaulted, sizeof(*defaulted), &st) || !tt_poke_copy(defaulted, &def, sizeof(def)))
        return st ? st : ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlSetGroupSecurityDescriptor(SD_ *sd, void *group, BOOLEAN defaulted)
{
    if (!sd) return ST_INVALID_PARAMETER;
    SD_ cur = {};
    NTSTATUS st = sd_check_settable(sd, &cur);
    if (st) return st;
    if (group) {
        sid_buf sb;
        if (!sid_copy(sb, group, &st)) return st ? st : ST_INVALID_SID;
    }
    cur.Group = group;
    cur.Control = (WORD)((cur.Control & ~SE_GROUP_DEFAULTED_) | (defaulted ? SE_GROUP_DEFAULTED_ : 0));
    if (!tt_poke_copy(sd, &cur, sizeof(cur))) return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlAbsoluteToSelfRelativeSD(const SD_ *abs, SD_ *rel, ULONG *len)
{
    if (!abs) return ST_INVALID_PARAMETER;
    SD_ cur = {};
    NTSTATUS st = sd_check_readable(abs, &cur);
    if (st) return st;
    if (cur.Control & SE_SELF_RELATIVE_) return ST_BAD_DESCRIPTOR_FORMAT;
    return make_self_relative_impl(abs, rel, len, SD_ANY_PART);
}

static WINAPI NTSTATUS tt_RtlMakeSelfRelativeSD(const SD_ *abs, SD_ *rel, DWORD *len)
{
    return make_self_relative_impl(abs, rel, len, SD_UNCHECKED);
}

static WINAPI NTSTATUS tt_RtlSelfRelativeToAbsoluteSD(const SD_ *rel, SD_ *abs, DWORD *abs_len,
    ACL_ *dacl, DWORD *dacl_len, ACL_ *sacl, DWORD *sacl_len,
    void *owner, DWORD *owner_len, void *group, DWORD *group_len)
{
    NTSTATUS st = ST_SUCCESS;
    if (!rel || !abs_len || !dacl_len || !sacl_len || !owner_len || !group_len) return ST_INVALID_PARAMETER;
    DWORD pneed[4] = {};
    if (sd_measure_headers(rel, 1, SD_ANY_PART, pneed)) {
        DWORD al = 0, dl = 0, sl = 0, ol = 0, gl = 0;
        if (!tt_probe_read_val(abs_len, &al, &st) || !tt_probe_read_val(dacl_len, &dl, &st) ||
            !tt_probe_read_val(sacl_len, &sl, &st) || !tt_probe_read_val(owner_len, &ol, &st) ||
            !tt_probe_read_val(group_len, &gl, &st)) return st;
        if (!tt_probe_write_range(abs_len, sizeof(DWORD), &st) || !tt_probe_write_range(dacl_len, sizeof(DWORD), &st) ||
            !tt_probe_write_range(sacl_len, sizeof(DWORD), &st) || !tt_probe_write_range(owner_len, sizeof(DWORD), &st) ||
            !tt_probe_write_range(group_len, sizeof(DWORD), &st)) return st;
        DWORD need_a = (DWORD)sizeof(SD_);
        bool small = (al < need_a || !abs) || (pneed[3] && (dl < pneed[3] || !dacl)) ||
                     (pneed[2] && (sl < pneed[2] || !sacl)) || (pneed[0] && (ol < pneed[0] || !owner)) ||
                     (pneed[1] && (gl < pneed[1] || !group));
        if (small) {
            if (!tt_probe_write_val(abs_len, need_a, &st) || !tt_probe_write_val(dacl_len, pneed[3], &st) ||
                !tt_probe_write_val(sacl_len, pneed[2], &st) || !tt_probe_write_val(owner_len, pneed[0], &st) ||
                !tt_probe_write_val(group_len, pneed[1], &st)) return st;
            return ST_BUFFER_TOO_SMALL;
        }
    }
    sd_snap v;
    if (!snap_sd(rel, v)) return ST_INVALID_SECURITY_DESCR;
    if (!(v.ctrl & SE_SELF_RELATIVE_)) return ST_BAD_DESCRIPTOR_FORMAT;
    DWORD al = 0, dl = 0, sl = 0, ol = 0, gl = 0;
    if (!tt_probe_read_val(abs_len, &al, &st) || !tt_probe_read_val(dacl_len, &dl, &st) ||
        !tt_probe_read_val(sacl_len, &sl, &st) || !tt_probe_read_val(owner_len, &ol, &st) ||
        !tt_probe_read_val(group_len, &gl, &st)) return st;
    if (!tt_probe_write_range(abs_len, sizeof(DWORD), &st) || !tt_probe_write_range(dacl_len, sizeof(DWORD), &st) ||
        !tt_probe_write_range(sacl_len, sizeof(DWORD), &st) || !tt_probe_write_range(owner_len, sizeof(DWORD), &st) ||
        !tt_probe_write_range(group_len, sizeof(DWORD), &st)) return st;
    DWORD need_a = (DWORD)sizeof(SD_);
    DWORD need_o = part_size(v, 0), need_g = part_size(v, 1), need_s = part_size(v, 2), need_d = part_size(v, 3);
    bool small = (al < need_a || !abs) || (need_d && (dl < need_d || !dacl)) ||
                 (need_s && (sl < need_s || !sacl)) || (need_o && (ol < need_o || !owner)) ||
                 (need_g && (gl < need_g || !group));
    if (small) {   /* only then are the sizes written: a success leaves them as given (Win11 26100) */
        if (!tt_probe_write_val(abs_len, need_a, &st) || !tt_probe_write_val(dacl_len, need_d, &st) ||
            !tt_probe_write_val(sacl_len, need_s, &st) || !tt_probe_write_val(owner_len, need_o, &st) ||
            !tt_probe_write_val(group_len, need_g, &st)) return st;
        return ST_BUFFER_TOO_SMALL;
    }
    if (!tt_probe_write_range(abs, need_a, &st)) return st;
    if (need_d && !tt_probe_write_range(dacl, need_d, &st)) return st;
    if (need_s && !tt_probe_write_range(sacl, need_s, &st)) return st;
    if (need_o && !tt_probe_write_range(owner, need_o, &st)) return st;
    if (need_g && !tt_probe_write_range(group, need_g, &st)) return st;
    SD_ out_abs = {};
    out_abs.Revision = 1;
    out_abs.Sbz1 = v.sbz1;
    out_abs.Control = (WORD)(v.ctrl & ~SE_SELF_RELATIVE_);
    if (need_o) { if (!tt_poke_copy(owner, v.part[0], need_o)) return ST_ACCESS_VIOLATION; out_abs.Owner = owner; }
    if (need_g) { if (!tt_poke_copy(group, v.part[1], need_g)) return ST_ACCESS_VIOLATION; out_abs.Group = group; }
    if (need_s) { if (!tt_poke_copy(sacl, v.part[2], need_s)) return ST_ACCESS_VIOLATION; out_abs.Sacl = sacl; }
    if (need_d) { if (!tt_poke_copy(dacl, v.part[3], need_d)) return ST_ACCESS_VIOLATION; out_abs.Dacl = dacl; }
    if (!tt_poke_copy(abs, &out_abs, sizeof(out_abs))) return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlConvertToAutoInheritSecurityObject(SD_ *parent, SD_ *current,
    void **new_sd, GUID *obj_type, BOOLEAN is_dir, GENERIC_MAPPING_ *map)
{
    (void)obj_type;
    NTSTATUS st = ST_SUCCESS;
    if (!current || !new_sd || !map) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_val(new_sd, (void *)nullptr, &st)) return st;
    sd_snap cur, par;
    if (!snap_sd(current, cur)) return ST_INVALID_SECURITY_DESCR;
    if (parent && !snap_sd(parent, par)) return ST_INVALID_SECURITY_DESCR;
    GENERIC_MAPPING_ gm = {};
    if (!tt_probe_read_val(map, &gm, &st)) return st;
    eff_dacl par_eff;
    const eff_dacl *par_ptr = nullptr;
    if (parent && (par.ctrl & SE_DACL_PRESENT_)) {
        if (!par.part[3]) par_eff.null = true;
        else par_eff.acl.assign(par.part[3], par.part[3] + part_size(par, 3));
        par_eff.ctrl = par.ctrl;
        par_ptr = &par_eff;
    }
    bool has_dacl = (cur.ctrl & SE_DACL_PRESENT_) != 0;
    eff_dacl out_dacl = compose_dacl(cur.part[3], has_dacl,
        (WORD)(cur.ctrl | SE_DACL_AUTO_INHERITED_), false,
        par_ptr, is_dir != 0, cur.part[0], cur.part[1], &gm);
    sd_view v = {};
    v.part[0] = cur.part[0];
    v.part[1] = cur.part[1];
    v.part[2] = cur.part[2];
    v.part[3] = (has_dacl && !out_dacl.null && !out_dacl.acl.empty()) ? out_dacl.acl.data() : nullptr;
    v.ctrl = (WORD)((cur.ctrl & ~SE_SELF_RELATIVE_) | SE_DACL_AUTO_INHERITED_);
    if (cur.ctrl & SE_SACL_PRESENT_) v.ctrl |= SE_SACL_AUTO_INHERITED_;
    std::vector<BYTE> blob = build_sd(v, 0xFu);
    void *buf = tt_heap_alloc(blob.size(), false);
    if (!buf) return ST_NO_MEMORY;
    memcpy(buf, blob.data(), blob.size());
    if (!tt_poke(new_sd, buf)) { tt_heap_free(buf); return ST_ACCESS_VIOLATION; }
    return ST_SUCCESS;
}

static WINAPI TT_NOSP NTSTATUS tt_RtlNewSecurityObjectWithMultipleInheritance(SD_ *parent, SD_ *creator,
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
    token_of_user(imp, false);   /* TKS-2: RtlImpersonateSelf(Ex) gives SeDebugPrivilege no more than golden */
    set_thread_token(tt_current(), imp);
    return ST_SUCCESS;
}

/* ================================================================== Wave 5: Remaining Rtl* Security/SD/ACL exports (15) */

static WINAPI NTSTATUS tt_RtlAddCompoundAce(ACL_ *acl, ULONG ace_rev, UCHAR compound_type,
    DWORD mask, const void *server_sid, const void *client_sid)
{
    NTSTATUS st = ST_SUCCESS;
    sid_buf s1_local, s2_local;
    DWORD s1 = 0, s2 = 0;
    if (!snap_sid_read(server_sid, s1_local, &s1, &st)) return st;
    if (!snap_sid_read(client_sid, s2_local, &s2, &st)) return st;
    ACL_ hdr = {};
    if (!probe_acl_snap(acl, true, &hdr, &st)) return st;
    if (compound_type != 1 /* COMPOUND_ACE_IMPERSONATION */) return ST_INVALID_PARAMETER;
    if (hdr.AclRevision < 2 || hdr.AclRevision > 4 || ace_rev < 3 || ace_rev > 4) return ST_REVISION_MISMATCH;
    bool fault = false;
    BYTE *e = acl_end_snap(acl, hdr, &fault);
    if (!e) return fault ? ST_ACCESS_VIOLATION : ST_INVALID_ACL;
    if (hdr.AceCount == 0xFFFFu) return ST_ALLOTTED_SPACE_EXCEEDED;
    DWORD ace_len = 12u + s1 + s2;
    size_t used = (size_t)(e - (BYTE *)acl);
    if (ace_len > 0xFFFFu || ace_len > (size_t)hdr.AclSize - used) return ST_ALLOTTED_SPACE_EXCEEDED;
    BYTE ace[160] = {};
    ace[0] = 4; /* ACCESS_ALLOWED_COMPOUND_ACE_TYPE */
    ace[1] = 0;
    WORD wl = (WORD)ace_len;
    WORD ct = (WORD)compound_type;
    WORD rz = 0;
    memcpy(ace + 2, &wl, 2);
    memcpy(ace + 4, &mask, 4);
    memcpy(ace + 8, &ct, 2);
    memcpy(ace + 10, &rz, 2);
    memcpy(ace + 12, s1_local.b, s1);
    memcpy(ace + 12 + s1, s2_local.b, s2);
    if (!tt_poke_copy(e, ace, ace_len)) return ST_ACCESS_VIOLATION;
    if (ace_rev > hdr.AclRevision) hdr.AclRevision = (BYTE)ace_rev;
    hdr.AceCount = (WORD)(hdr.AceCount + 1);
    if (!tt_poke_copy(acl, &hdr, sizeof(hdr))) return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlCopySidAndAttributesArray(ULONG count, const SID_ATTR_ *src,
    ULONG target_size, SID_ATTR_ *dst, void *target_area, void **rem_area, ULONG *rem_size)
{
    NTSTATUS st = ST_SUCCESS;
    if (!rem_area || !rem_size) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(rem_area, sizeof(*rem_area), &st) ||
        !tt_probe_write_range(rem_size, sizeof(*rem_size), &st)) return st;
    if (count == 0) {
        if (!tt_poke(rem_area, target_area) || !tt_poke(rem_size, target_size)) return ST_ACCESS_VIOLATION;
        return ST_SUCCESS;
    }
    if (!src || !dst) return ST_INVALID_PARAMETER;
    size_t arr_bytes = 0;
    if (!tt::checked_mul((size_t)count, sizeof(SID_ATTR_), &arr_bytes))
        return ST_INVALID_PARAMETER;
    if (!tt_probe_read_range(src, arr_bytes, &st)) return st;
    if (!tt_probe_write_range(dst, arr_bytes, &st)) return st;
    if (!tt::try_alloc_probe(arr_bytes)) return ST_NO_MEMORY;
    std::vector<SID_ATTR_> snap;
    snap.resize(count);
    if (!tt_peek_copy(snap.data(), src, arr_bytes)) return ST_ACCESS_VIOLATION;
    uint64_t total = 0;
    /* Each valid SID is >= 8 bytes, so at most target_size/8 entries fit before BUFFER_TOO_SMALL. */
    size_t max_sids = (size_t)count;
    size_t fit_cap = (size_t)(target_size / 8u) + 1u;
    if (max_sids > fit_cap) max_sids = fit_cap;
    size_t sids_bytes = 0;
    if (!tt::checked_mul(max_sids, sizeof(sid_buf), &sids_bytes) || !tt::try_alloc_probe(sids_bytes))
        return ST_NO_MEMORY;
    std::vector<sid_buf> sids;
    sids.reserve(max_sids);
    for (ULONG i = 0; i < count; i++) {
        sid_buf sb;
        DWORD sl = 0;
        if (!snap_sid_read(snap[i].Sid, sb, &sl, &st)) return st;
        total += sl;
        if (total > target_size) return ST_BUFFER_TOO_SMALL;
        sids.push_back(sb);
    }
    if (total > 0) {
        if (!target_area) return ST_INVALID_PARAMETER;
        if (!tt_probe_write_range(target_area, (size_t)total, &st)) return st;
    }
    BYTE *cur = (BYTE *)target_area;
    for (ULONG i = 0; i < count; i++) {
        const DWORD sl = sid_len(sids[i].b);
        if (!tt_poke_copy(cur, sids[i].b, sl)) return ST_ACCESS_VIOLATION;
        SID_ATTR_ ent = { cur, snap[i].Attributes };
        if (!tt_poke_copy(dst + i, &ent, sizeof(ent))) return ST_ACCESS_VIOLATION;
        cur += sl;
    }
    if (!tt_poke(rem_area, (void *)cur) || !tt_poke(rem_size, (ULONG)(target_size - (ULONG)total)))
        return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}

static NTSTATUS create_and_set_sd_impl(const RTL_ACE_DATA_ *ace_data, ULONG ace_count,
    void *owner_sid, void *group_sid, void **out_sd)
{
    NTSTATUS st = ST_SUCCESS;
    sid_buf owner, group, asid;
    if (owner_sid && !sid_copy(owner, owner_sid, &st)) return st ? st : ST_INVALID_SID;
    if (group_sid && !sid_copy(group, group_sid, &st)) return st ? st : ST_INVALID_SID;
    std::vector<BYTE> dacl_aces, sacl_aces;
    WORD dacl_cnt = 0, sacl_cnt = 0;
    if (ace_count > 0) {
        if (!ace_data) return ST_INVALID_PARAMETER;
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)ace_count, sizeof(RTL_ACE_DATA_), &bytes))
            return ST_INVALID_PARAMETER;
        if (!tt_probe_read_range(ace_data, bytes, &st)) return st;
        if (!tt::try_alloc_probe(bytes)) return ST_NO_MEMORY;
        std::vector<RTL_ACE_DATA_> snap;
        snap.resize(ace_count);
        if (!tt_peek_copy(snap.data(), ace_data, bytes)) return ST_ACCESS_VIOLATION;
        for (ULONG i = 0; i < ace_count; i++) {
            const RTL_ACE_DATA_ &ad = snap[i];
            if (!ad.Sid) return ST_INVALID_SID;
            void *sid = nullptr;
            if (!tt_probe_read_val(ad.Sid, &sid, &st)) return st;
            DWORD sl = 0;
            if (!snap_sid_read(sid, asid, &sl, &st)) return st;
            DWORD ace_len = 8u + sl;
            BYTE flags = (BYTE)(ad.InheritFlags | ad.AceFlags);
            std::vector<BYTE> *dst_vec = nullptr;
            WORD *dst_cnt = nullptr;
            if (ad.AceType == 0 /* ACCESS_ALLOWED */ || ad.AceType == 1 /* ACCESS_DENIED */) {
                dst_vec = &dacl_aces; dst_cnt = &dacl_cnt;
            } else if (ad.AceType == 2 /* SYSTEM_AUDIT */ || ad.AceType == 3 /* SYSTEM_ALARM */ ||
                       ad.AceType == 0x11 /* SYSTEM_MANDATORY_LABEL */) {
                dst_vec = &sacl_aces; dst_cnt = &sacl_cnt;
            } else {
                return ST_INVALID_PARAMETER;
            }
            if (sizeof(ACL_) + dst_vec->size() + ace_len > 0xFFF8u) return ST_ALLOTTED_SPACE_EXCEEDED;
            size_t pos = dst_vec->size();
            size_t need = pos + ace_len;
            if (need > dst_vec->capacity()) {
                size_t cap = dst_vec->capacity() ? dst_vec->capacity() * 2u : 256u;
                if (cap < need) cap = need;
                if (cap > 0xFFF8u) cap = 0xFFF8u;
                if (!tt::try_alloc_probe(cap)) {
                    cap = need;
                    if (!tt::try_alloc_probe(cap)) return ST_NO_MEMORY;
                }
                dst_vec->reserve(cap);
            }
            dst_vec->resize(need);
            BYTE *e = dst_vec->data() + pos;
            e[0] = ad.AceType;
            e[1] = flags;
            WORD wl = (WORD)ace_len;
            memcpy(e + 2, &wl, 2);
            memcpy(e + 4, &ad.Mask, 4);
            memcpy(e + 8, asid.b, sl);
            (*dst_cnt)++;
        }
    }
    std::vector<BYTE> dacl_buf, sacl_buf;
    sd_view v = {};
    v.part[0] = owner_sid ? owner.b : nullptr;
    v.part[1] = group_sid ? group.b : nullptr;
    if (dacl_cnt > 0) {
        dacl_buf = make_acl(dacl_aces, dacl_cnt, 2);
        v.part[3] = dacl_buf.data();
        v.ctrl |= SE_DACL_PRESENT_;
    }
    if (sacl_cnt > 0) {
        sacl_buf = make_acl(sacl_aces, sacl_cnt, 2);
        v.part[2] = sacl_buf.data();
        v.ctrl |= SE_SACL_PRESENT_;
    }
    std::vector<BYTE> blob = build_sd(v, 0xFu);
    void *out = tt_heap_alloc(blob.size(), false);
    if (!out) return ST_NO_MEMORY;
    memcpy(out, blob.data(), blob.size());
    *out_sd = out;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlCreateAndSetSD(const RTL_ACE_DATA_ *ace_data, ULONG ace_count,
    void *owner_sid, void *group_sid, void **new_sd)
{
    NTSTATUS st = ST_SUCCESS;
    if (!new_sd) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_val(new_sd, (void *)nullptr, &st)) return st;
    void *built = nullptr;
    st = create_and_set_sd_impl(ace_data, ace_count, owner_sid, group_sid, &built);
    if (st != ST_SUCCESS) return st;
    if (!tt_poke(new_sd, built)) { tt_heap_free(built); return ST_ACCESS_VIOLATION; }
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlCreateUserSecurityObject(const RTL_ACE_DATA_ *ace_data, ULONG ace_count,
    void *owner_sid, void *group_sid, BOOLEAN is_dir, GENERIC_MAPPING_ *map, void **new_sd)
{
    NTSTATUS st = ST_SUCCESS;
    if (!new_sd || !map) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_val(new_sd, (void *)nullptr, &st)) return st;
    GENERIC_MAPPING_ gm = {};
    if (!tt_probe_read_val(map, &gm, &st)) return st;
    void *creator_sd = nullptr;
    st = create_and_set_sd_impl(ace_data, ace_count, owner_sid, group_sid, &creator_sd);
    if (st != ST_SUCCESS) return st;
    /* SEF_AVOID_PRIVILEGE_CHECK (0x08) | SEF_AVOID_OWNER_CHECK (0x10) allows service/system SIDs */
    void *result = nullptr;
    st = tt_RtlNewSecurityObjectEx(nullptr, (SD_ *)creator_sd, &result, nullptr, is_dir, 0x18u, nullptr, &gm);
    tt_heap_free(creator_sd);
    if (st == ST_SUCCESS && !tt_poke(new_sd, result)) { tt_heap_free(result); return ST_ACCESS_VIOLATION; }
    return st;
}

static WINAPI TT_NOSP BOOLEAN tt_RtlGetSecurityDescriptorRMControl(const SD_ *sd, BYTE *rm_ctrl)
{
    NTSTATUS st = ST_SUCCESS;
    SD_REL_ r = {};
    if (!sd || !tt_probe_read_range(sd, sizeof(r), &st) || !tt_peek_copy(&r, sd, sizeof(r))) return FALSE;
    if (r.Revision != 1) return FALSE;
    if (!(r.Control & SE_RM_CONTROL_VALID_)) return FALSE;
    if (rm_ctrl && (!tt_probe_write_range(rm_ctrl, sizeof(*rm_ctrl), &st) || !tt_poke_copy(rm_ctrl, &r.Sbz1, sizeof(r.Sbz1))))
        return FALSE;
    return TRUE;
}

static WINAPI TT_NOSP void tt_RtlSetSecurityDescriptorRMControl(SD_ *sd, const BYTE *rm_ctrl)
{
    NTSTATUS st = ST_SUCCESS;
    SD_REL_ r = {};
    if (!sd || !tt_probe_write_range(sd, sizeof(r), &st) || !tt_peek_copy(&r, sd, sizeof(r))) return;
    if (r.Revision != 1) return;
    if (!rm_ctrl) {
        r.Control = (WORD)(r.Control & ~SE_RM_CONTROL_VALID_);
        r.Sbz1 = 0;
        (void)tt_poke_copy(sd, &r, 4);
        return;
    }
    BYTE val = 0;
    if (!tt_probe_read_range(rm_ctrl, sizeof(val), &st) || !tt_peek_u8(rm_ctrl, &val)) return;
    r.Control = (WORD)(r.Control | SE_RM_CONTROL_VALID_);
    r.Sbz1 = val;
    (void)tt_poke_copy(sd, &r, 4);
}

/* recorded on Windows 11 26100 (CONST-59): these have a status, every other value comes back as it is */
static WINAPI NTSTATUS tt_RtlMapSecurityErrorToNtStatus(LONG sec_err)
{
    static constexpr DWORD from_80090300[] = {
        0xC000009A, 0xC0000008, 0xC00000BB, 0xC00000BE, 0xC00000E5, 0xC00000FE, 0xC0000061, 0xC00000FE,
        0xC000000D, 0xC000000D, 0xC00000BB, 0xC000010D, 0xC000006D, 0xC000005F, 0xC000005F, 0xC0000022,
        0xC0000022, 0xC000005E,
    };
    const DWORD i = (DWORD)sec_err - 0x80090300u;
    if (i < sizeof from_80090300 / sizeof *from_80090300) return (NTSTATUS)from_80090300[i];
    switch ((DWORD)sec_err) {
    case 0x80090316u: return (NTSTATUS)0xC00000FE;   /* SEC_E_BAD_PKGID */
    case 0x80090324u: return (NTSTATUS)0xC0000133;   /* SEC_E_TIME_SKEW */
    case 0x80090331u: return (NTSTATUS)0xC00000BB;   /* SEC_E_ALGORITHM_MISMATCH */
    case 0x8009035Du: return (NTSTATUS)0xC000000D;   /* SEC_E_INVALID_PARAMETER */
    default:          return (NTSTATUS)sec_err;
    }
}

static WINAPI NTSTATUS tt_RtlNewInstanceSecurityObject(BOOLEAN parent_changed, BOOLEAN creator_changed,
    const LUID_ *old_mod, LUID_ *new_mod, SD_ *parent, SD_ *creator,
    void **new_sd, BOOLEAN is_dir, HANDLE tok, GENERIC_MAPPING_ *map)
{
    NTSTATUS st = ST_SUCCESS;
    if (!new_sd || !new_mod || !map) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_val(new_sd, (void *)nullptr, &st)) return st;
    if (!tt_probe_write_range(new_mod, sizeof(*new_mod), &st)) return st;
    LUID_ old_val = {};
    if (old_mod && !tt_probe_read_val(old_mod, &old_val, &st)) return st;
    GENERIC_MAPPING_ gm = {};
    if (!tt_probe_read_val(map, &gm, &st)) return st;
    if (parent && !probe_sd_read(parent, &st)) return st;
    if (creator && !probe_sd_read(creator, &st)) return st;

    TokRef t(tok ? tok : (HANDLE)(LONG_PTR)-6, 0x8);
    if (!t) return tok ? ST_INVALID_HANDLE : ST_NO_TOKEN;
    LUID_ cur_mod = {};
    {
        tt::ScopedLock lk(t->lock);
        cur_mod = t->modified;
    }
    if (!tt_poke_copy(new_mod, &cur_mod, sizeof(cur_mod))) return ST_ACCESS_VIOLATION;

    if (!parent_changed && !creator_changed && old_mod &&
        old_val.lo == cur_mod.lo && old_val.hi == cur_mod.hi) {
        return ST_SUCCESS;
    }
    void *result = nullptr;
    st = tt_RtlNewSecurityObject(parent, creator, &result, is_dir, tok, &gm);
    if (st == ST_SUCCESS && !tt_poke(new_sd, result)) { tt_heap_free(result); return ST_ACCESS_VIOLATION; }
    return st;
}

static WINAPI NTSTATUS tt_RtlNewSecurityGrantedAccess(DWORD desired, void *privs_buf, ULONG *privs_len,
    HANDLE tok, const GENERIC_MAPPING_ *map, DWORD *remaining)
{
    NTSTATUS st = ST_SUCCESS;
    if (!map || !remaining) return ST_INVALID_PARAMETER;
    GENERIC_MAPPING_ gm = {};
    if (!tt_probe_read_val(map, &gm, &st)) return st;
    if (!tt_probe_write_range(remaining, sizeof(*remaining), &st)) return st;
    ULONG cap = 0;
    if (privs_len) {
        if (!tt_probe_read_val(privs_len, &cap, &st)) return st;
        if (!tt_probe_write_range(privs_len, sizeof(*privs_len), &st)) return st;
    }
    DWORD d = map_generic(desired, &gm);
    DWORD granted = 0;
    if (d & 0x02000000u /* MAXIMUM_ALLOWED */)
        d = (d & ~0x02000000u) | map_generic(0x10000000u /* GENERIC_ALL */, &gm);
    if (d & 0x01000000u /* ACCESS_SYSTEM_SECURITY */) {
        TokRef t(tok ? tok : (HANDLE)(LONG_PTR)-6, 0x8);
        if (!t) return tok ? ST_INVALID_HANDLE : ST_NO_TOKEN;
        if (!token_priv_enabled(t.t, 8 /* SeSecurityPrivilege */)) return ST_PRIVILEGE_NOT_HELD;
        if (privs_len) {
            constexpr ULONG kNeed = (ULONG)sizeof(PRIV_SET_1_);
            if (!tt_poke(privs_len, kNeed)) return ST_ACCESS_VIOLATION;
            if (!privs_buf || cap < kNeed) return ST_BUFFER_TOO_SMALL;
            PRIV_SET_1_ ps = {};
            ps.PrivilegeCount = 1;
            ps.Control = 0;
            ps.Privilege[0].Luid = { 8, 0 };
            ps.Privilege[0].Attributes = 2; /* SE_PRIVILEGE_ENABLED */
            if (!tt_probe_write_range(privs_buf, sizeof(ps), &st) || !tt_poke_copy(privs_buf, &ps, sizeof(ps)))
                return st ? st : ST_ACCESS_VIOLATION;
        }
        granted |= 0x01000000u;
    } else if (privs_len) {
        if (!tt_poke(privs_len, (ULONG)0)) return ST_ACCESS_VIOLATION;
    }
    granted |= (d & (0x001F0000u /* STANDARD_RIGHTS_ALL */ | gm.GenericAll));
    if (!tt_poke(remaining, granted)) return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlQuerySecurityObject(const SD_ *obj_sd, DWORD info,
    SD_ *out_sd, ULONG out_len, ULONG *ret_len)
{
    NTSTATUS st = ST_SUCCESS;
    if (!ret_len) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(ret_len, sizeof(*ret_len), &st) || !tt_poke(ret_len, (ULONG)0))
        return st ? st : ST_ACCESS_VIOLATION;
    if (!obj_sd) return ST_INVALID_SECURITY_DESCR;
    sd_snap v;
    if (!sd_copy(v, obj_sd, &st)) return st ? st : ST_INVALID_SECURITY_DESCR;
    std::vector<BYTE> blob = finish_sd(v, info & 0x1Fu, nullptr);
    if ((v.ctrl & SE_RM_CONTROL_VALID_) && blob.size() >= sizeof(SD_REL_)) {
        SD_REL_ *r = (SD_REL_ *)blob.data();
        r->Sbz1 = v.sbz1;
        r->Control = (WORD)(r->Control | SE_RM_CONTROL_VALID_);
    }
    ULONG need = (ULONG)blob.size();
    if (!tt_poke(ret_len, need)) return ST_ACCESS_VIOLATION;
    if (!out_sd || out_len < need) return ST_BUFFER_TOO_SMALL;
    if (!tt_probe_write_range(out_sd, need, &st) || !tt_poke_copy(out_sd, blob.data(), need))
        return st ? st : ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlSelfRelativeToAbsoluteSD2(SD_ *sd, ULONG *buf_size)
{
    NTSTATUS st = ST_SUCCESS;
    if (!sd || !buf_size) return ST_INVALID_PARAMETER;
    uint32_t cap = 0;
    if (!tt_probe_write_range(buf_size, sizeof(*buf_size), &st) || !tt_peek_u32(buf_size, &cap))
        return st ? st : ST_ACCESS_VIOLATION;
    if (!tt_probe_read_range(sd, sizeof(SD_REL_), &st)) return st;
    SD_REL_ r = {};
    if (!tt_peek_copy(&r, sd, sizeof(r))) return ST_ACCESS_VIOLATION;
    if (r.Revision != 1) return ST_UNKNOWN_REVISION;
    if (!(r.Control & SE_SELF_RELATIVE_)) return ST_BAD_DESCRIPTOR_FORMAT;

    /* Only inspect present parts; validate offset alignment/bounds and probe BEFORE dereferencing */
    const BYTE *base = (const BYTE *)sd;
    DWORD o_off = r.Owner;
    DWORD g_off = r.Group;
    DWORD s_off = (r.Control & SE_SACL_PRESENT_) ? r.Sacl : 0u;
    DWORD d_off = (r.Control & SE_DACL_PRESENT_) ? r.Dacl : 0u;

    ULONG min_off = ~0u, max_end = 0;
    auto check_sid_part = [&](DWORD off) -> NTSTATUS {
        if (!off) return ST_SUCCESS;
        if (off < sizeof(SD_REL_) || (off & 3u)) return ST_INVALID_SECURITY_DESCR;
        const BYTE *p = base + off;
        sid_buf sb;
        if (!sid_copy(sb, p, &st)) return st ? st : ST_INVALID_SECURITY_DESCR;
        ULONG sz = sid_len(sb.b), end = 0;
        if (!tt::checked_add((ULONG)off, sz, &end)) return ST_INVALID_SECURITY_DESCR;
        if (off < min_off) min_off = off;
        if (end > max_end) max_end = end;
        return ST_SUCCESS;
    };
    auto check_acl_part = [&](DWORD off) -> NTSTATUS {
        if (!off) return ST_SUCCESS;
        if (off < sizeof(SD_REL_) || (off & 3u)) return ST_INVALID_SECURITY_DESCR;
        const BYTE *p = base + off;
        ACL_ h;
        if (!probe_acl_snap((const ACL_ *)p, false, &h, &st) || !acl_snap_ok((const ACL_ *)p, h, &st))
            return st == ST_INVALID_ACL ? ST_INVALID_SECURITY_DESCR : st;
        ULONG sz = h.AclSize, end = 0;
        if (!tt::checked_add((ULONG)off, sz, &end)) return ST_INVALID_SECURITY_DESCR;
        if (off < min_off) min_off = off;
        if (end > max_end) max_end = end;
        return ST_SUCCESS;
    };
    if ((st = check_sid_part(o_off)) != ST_SUCCESS) return st;
    if ((st = check_sid_part(g_off)) != ST_SUCCESS) return st;
    if ((st = check_acl_part(s_off)) != ST_SUCCESS) return st;
    if ((st = check_acl_part(d_off)) != ST_SUCCESS) return st;

    /* the offset of an ACL that is not present must be a valid one too */
    for (DWORD off : { r.Sacl, r.Dacl }) if (off && (off < sizeof(SD_REL_) || (off & 3u))) return ST_INVALID_SECURITY_DESCR;

    constexpr ULONG kDelta = (ULONG)(sizeof(SD_) - sizeof(SD_REL_));
    ULONG need = (ULONG)sizeof(SD_);
    if (max_end > 0) {
        if (!tt::checked_add(max_end, kDelta, &need)) return ST_INVALID_SECURITY_DESCR;
        if (need < sizeof(SD_)) need = (ULONG)sizeof(SD_);
    }
    if (cap < need) {
        if (!tt_poke(buf_size, need)) return ST_ACCESS_VIOLATION;
        return ST_BUFFER_TOO_SMALL;
    }
    if (!tt_probe_write_range(sd, need, &st)) return st;
    if (kDelta > 0 && max_end > min_off) {
        size_t move_len = (size_t)(max_end - min_off);
        std::vector<BYTE> payload;
        if (!tt::try_vec_grow(payload, move_len)) return ST_NO_MEMORY;
        payload.resize(move_len);
        if (!tt_peek_copy(payload.data(), (const BYTE *)sd + min_off, move_len)) return ST_ACCESS_VIOLATION;
        if (!tt_poke_copy((BYTE *)sd + min_off + kDelta, payload.data(), move_len)) return ST_ACCESS_VIOLATION;
    }
    SD_ out_sd = {};
    out_sd.Revision = r.Revision;
    out_sd.Sbz1 = r.Sbz1;
    out_sd.Control = (WORD)(r.Control & ~SE_SELF_RELATIVE_);
    if (o_off) out_sd.Owner = (BYTE *)sd + o_off + kDelta;
    if (g_off) out_sd.Group = (BYTE *)sd + g_off + kDelta;
    if (s_off) out_sd.Sacl  = (BYTE *)sd + s_off + kDelta;
    if (d_off) out_sd.Dacl  = (BYTE *)sd + d_off + kDelta;
    if (!tt_poke_copy(sd, &out_sd, sizeof(out_sd))) return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}

static WINAPI TT_NOSP NTSTATUS tt_RtlSetAttributesSecurityDescriptor(SD_ *sd, WORD control, ULONG *rev)
{
    NTSTATUS st = ST_SUCCESS;
    if (rev && (!tt_probe_write_range(rev, sizeof(*rev), &st) || !tt_poke(rev, (ULONG)1)))
        return st ? st : ST_ACCESS_VIOLATION;
    if (!sd) return ST_INVALID_PARAMETER;
    SD_REL_ r = {};
    if (!tt_probe_write_range(sd, sizeof(r), &st) || !tt_peek_copy(&r, sd, sizeof(r)))
        return st ? st : ST_ACCESS_VIOLATION;
    if (r.Revision != 1) return ST_UNKNOWN_REVISION;
    /* Preserve structural bits (SELF_RELATIVE, RM_CONTROL_VALID, DACL_PRESENT, SACL_PRESENT) */
    constexpr WORD kPreserve = SE_SELF_RELATIVE_ | SE_RM_CONTROL_VALID_ | SE_DACL_PRESENT_ | SE_SACL_PRESENT_;
    constexpr WORD kAttrMask = (WORD)~kPreserve;
    WORD nc = (WORD)((r.Control & kPreserve) | (control & kAttrMask));
    if (!tt_poke_copy(&sd->Control, &nc, sizeof(nc))) return ST_ACCESS_VIOLATION;
    if (rev && !tt_poke(rev, (ULONG)r.Revision)) return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}

static WINAPI TT_NOSP NTSTATUS tt_RtlSetInformationAcl(ACL_ *acl, const void *info, ULONG len, ULONG cls)
{
    NTSTATUS st = ST_SUCCESS;
    ACL_ hdr = {};
    if (!probe_acl_snap(acl, true, &hdr, &st)) return st;
    bool fault = false;
    if (!acl_end_snap(acl, hdr, &fault)) return fault ? ST_ACCESS_VIOLATION : ST_INVALID_ACL;
    if (cls != 1 /* AclRevisionInformation */) return ST_INVALID_INFO_CLASS;
    if (len < sizeof(ULONG)) return ST_BUFFER_TOO_SMALL;
    if (!info) return ST_INVALID_PARAMETER;
    uint32_t new_rev = 0;
    if (!tt_probe_read_range(info, sizeof(ULONG), &st) || !tt_peek_u32(info, &new_rev))
        return st ? st : ST_ACCESS_VIOLATION;
    if (new_rev < 2 || new_rev > 4 || new_rev < hdr.AclRevision) return ST_REVISION_MISMATCH;
    hdr.AclRevision = (BYTE)new_rev;
    if (!tt_poke_copy(acl, &hdr, sizeof(hdr))) return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}

constexpr ULONG SEF_DACL_AUTO_INHERIT_     = 0x0001u;
constexpr ULONG SEF_SACL_AUTO_INHERIT_     = 0x0002u;
constexpr ULONG SEF_AVOID_PRIVILEGE_CHECK_ = 0x0008u;
constexpr ULONG SEF_AVOID_OWNER_CHECK_     = 0x0010u;

static bool rtl_owner_allowed(const void *sid, token *tok)
{
    if (!tok) {
        if (sid_eq(sid, make_sid(5, { 18 }).b) && tt_caller_is_system_service()) return true;
        TokRef t((HANDLE)(LONG_PTR)-6);
        if (!t) return false;
        sid_buf u = token_user_sid(t.t), ba = make_sid(5, { 32, 544 });
        if (sid_eq(sid, u.b) || (sid_eq(sid, ba.b) && token_has_sid(t.t, ba.b, false))) return true;
        return token_priv_enabled(t.t, 18 /* SeRestorePrivilege */);
    }
    if (sid_eq(sid, make_sid(5, { 18 }).b)) {
        tt::ScopedLock l(tok->lock);
        if (tok->acct == TOK_ACCT_SYSTEM) return true;
    }
    sid_buf u = token_user_sid(tok), ba = make_sid(5, { 32, 544 });
    if (sid_eq(sid, u.b) || (sid_eq(sid, ba.b) && token_has_sid(tok, ba.b, false))) return true;
    return token_priv_enabled(tok, 18 /* SeRestorePrivilege */);
}

static bool rtl_sacl_label_needs_relabel(const ACL_ *sacl, DWORD limit_il)
{
    if (!sacl || sacl->AclSize < sizeof(ACL_)) return false;
    const BYTE *p = (const BYTE *)(sacl + 1);
    const BYTE *lim = (const BYTE *)sacl + sacl->AclSize;
    for (WORD i = 0; i < sacl->AceCount; i++) {
        if ((size_t)(lim - p) < sizeof(ACE_HDR_)) break;
        const WORD ace_sz = tt_rd16_le(p + 2);
        if (ace_sz < sizeof(ACE_HDR_) || (size_t)(lim - p) < ace_sz) break;
        if (p[0] == 0x11 && ace_sz >= 20u /* ACE_HDR_(4) + Mask(4) + S-1-16-X SID(12) */) {
            const BYTE *sid = p + 8;
            if (sid[0] == 1 && sid[1] == 1 && memcmp(sid + 2, "\0\0\0\0\0\x10", 6) == 0 &&
                tt_rd32_le(sid + 8) > limit_il)
                return true;
        }
        p += ace_sz;
    }
    return false;
}

static WINAPI NTSTATUS tt_RtlSetSecurityObjectEx(DWORD info, const SD_ *mod_sd, void **obj_sd_ptr,
    ULONG flags, const GENERIC_MAPPING_ *map, HANDLE tok)
{
    NTSTATUS st = ST_SUCCESS;
    if (!obj_sd_ptr || !mod_sd) return ST_INVALID_PARAMETER;
    void *old_sd = nullptr;
    if (!tt_probe_read_val(obj_sd_ptr, &old_sd, &st)) return st;
    if (!tt_probe_write_range(obj_sd_ptr, sizeof(*obj_sd_ptr), &st)) return st;
    if (!old_sd) return ST_INVALID_SECURITY_DESCR;
    GENERIC_MAPPING_ gm = file_mapping;
    if (map) {
        if (!tt_probe_read_val(map, &gm, &st)) return st;
    }
    TokRef t(tok ? tok : (HANDLE)(LONG_PTR)-6, 0x8);
    if (tok && !t) return token_err_to_nt_ext(tok, t.err ? t.err : ERROR_INVALID_HANDLE);
    sd_snap cur, in;
    if (!sd_copy(cur, (const SD_ *)old_sd, &st)) return st ? st : ST_INVALID_SECURITY_DESCR;
    const WORD old_ctrl = cur.ctrl;
    bool bad_acl = false;
    if (!sd_copy(in, mod_sd, &st, &bad_acl)) return st ? st : bad_acl ? ST_INVALID_ACL : ST_INVALID_SECURITY_DESCR;
    DWORD what = info & 0x1Fu;
    if ((what & 1u) && !in.part[0]) return ST_INVALID_OWNER;
    if ((what & 2u) && !in.part[1]) return ST_INVALID_PRIMARY_GROUP;
    if (!(flags & SEF_AVOID_PRIVILEGE_CHECK_)) {
        if ((what & 8u) && !(t && token_priv_enabled(t.t, 8 /* SeSecurityPrivilege */)))
            return ST_PRIVILEGE_NOT_HELD;
        if ((what & 0x18u) && (in.ctrl & SE_SACL_PRESENT_)) {
            DWORD lim = t ? token_effective_il(t.t) : 12288u;
            if (!tok) lim = std::max(lim, 12288u);
            if (rtl_sacl_label_needs_relabel((const ACL_ *)in.part[2], lim) &&
                !(t && token_priv_enabled(t.t, 32 /* SeRelabelPrivilege */)))
                return ST_PRIVILEGE_NOT_HELD;
        }
    }
    if ((what & 1u) && !(flags & SEF_AVOID_OWNER_CHECK_) &&
        !(cur.part[0] && sid_eq(in.part[0], cur.part[0])) &&
        !(tok ? (t && rtl_owner_allowed(in.part[0], t.t)) : rtl_owner_allowed(in.part[0], nullptr)))
        return ST_INVALID_OWNER;
    std::vector<BYTE> mapped_sacl, mapped_dacl;
    if (what & 1u) {
        cur.part[0] = in.part[0];
        cur.ctrl = (WORD)((cur.ctrl & ~SE_OWNER_DEFAULTED_) | (in.ctrl & SE_OWNER_DEFAULTED_));
    }
    if (what & 2u) {
        cur.part[1] = in.part[1];
        cur.ctrl = (WORD)((cur.ctrl & ~SE_GROUP_DEFAULTED_) | (in.ctrl & SE_GROUP_DEFAULTED_));
    }
    if (what & 8u) {
        if (in.part[2]) {
            mapped_sacl = mapped_acl((const ACL_ *)in.part[2], &gm);
            cur.part[2] = mapped_sacl.data();
        } else {
            cur.part[2] = nullptr;
        }
        cur.ctrl = (WORD)((cur.ctrl & ~part_ctrl[2]) | (in.ctrl & part_ctrl[2]));
        if ((flags & SEF_SACL_AUTO_INHERIT_) && in.part[2]) cur.ctrl |= SE_SACL_AUTO_INHERITED_;
        if (info & 0x40000000u /* PROTECTED_SACL_SECURITY_INFORMATION */) cur.ctrl |= SE_SACL_PROTECTED_;
        else if (info & 0x10000000u /* UNPROTECTED_SACL_SECURITY_INFORMATION */) cur.ctrl &= (WORD)~SE_SACL_PROTECTED_;
    } else if (what & 16u) {
        /* LABEL_SECURITY_INFORMATION alone: replace only 0x11 mandatory label ACEs, preserving audit ACEs */
        acl_overflow = false;
        mapped_sacl = merge_labels((cur.ctrl & SE_SACL_PRESENT_) ? (const ACL_ *)cur.part[2] : nullptr,
                                   (in.ctrl & SE_SACL_PRESENT_) ? (const ACL_ *)in.part[2] : nullptr);
        if (acl_overflow) return ST_INVALID_ACL;
        cur.part[2] = mapped_sacl.data();
        cur.ctrl |= SE_SACL_PRESENT_;
    }
    if (what & 4u) {
        bool dacl_autoinh = (flags & SEF_DACL_AUTO_INHERIT_) != 0;
        bool dacl_prot = (info & 0x80000000u) != 0 ||
                         ((in.ctrl & SE_DACL_PROTECTED_) != 0 && !(info & 0x20000000u));
        if (in.part[3]) {
            mapped_dacl = mapped_acl((const ACL_ *)in.part[3], &gm, dacl_autoinh && !dacl_prot, dacl_autoinh && dacl_prot);
            cur.part[3] = mapped_dacl.data();
        } else {
            cur.part[3] = nullptr;
        }
        cur.ctrl = (WORD)((cur.ctrl & ~part_ctrl[3]) | (in.ctrl & part_ctrl[3]));
        if (dacl_autoinh && in.part[3]) cur.ctrl |= SE_DACL_AUTO_INHERITED_;
        if (info & 0x80000000u /* PROTECTED_DACL_SECURITY_INFORMATION */) cur.ctrl |= SE_DACL_PROTECTED_;
        else if (info & 0x20000000u /* UNPROTECTED_DACL_SECURITY_INFORMATION */) cur.ctrl &= (WORD)~SE_DACL_PROTECTED_;
    }
    std::vector<BYTE> blob = build_sd(cur, 0xFu);
    if ((old_ctrl & SE_RM_CONTROL_VALID_) && blob.size() >= sizeof(SD_REL_)) {
        SD_REL_ *r = (SD_REL_ *)blob.data();
        r->Sbz1 = cur.sbz1;
        r->Control = (WORD)(r->Control | SE_RM_CONTROL_VALID_);
    }
    void *n = tt_heap_alloc(blob.size(), false);
    if (!n) return ST_NO_MEMORY;
    memcpy(n, blob.data(), blob.size());
    if (!tt_poke(obj_sd_ptr, n)) { tt_heap_free(n); return ST_ACCESS_VIOLATION; }
    tt_heap_free(old_sd);
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlSetSecurityObject(DWORD info, const SD_ *mod_sd, void **obj_sd_ptr,
    const GENERIC_MAPPING_ *map, HANDLE tok)
{
    return tt_RtlSetSecurityObjectEx(info, mod_sd, obj_sd_ptr, 0, map, tok);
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
    TT_X(RtlImpersonateSelf),
    TT_X(RtlAddCompoundAce), TT_X(RtlCopySidAndAttributesArray), TT_X(RtlCreateAndSetSD),
    TT_X(RtlCreateUserSecurityObject), TT_X(RtlGetSecurityDescriptorRMControl), TT_X(RtlSetSecurityDescriptorRMControl),
    TT_X(RtlMapSecurityErrorToNtStatus), TT_X(RtlNewInstanceSecurityObject), TT_X(RtlNewSecurityGrantedAccess),
    TT_X(RtlQuerySecurityObject), TT_X(RtlSelfRelativeToAbsoluteSD2), TT_X(RtlSetAttributesSecurityDescriptor),
    TT_X(RtlSetInformationAcl), TT_X(RtlSetSecurityObject), TT_X(RtlSetSecurityObjectEx))
