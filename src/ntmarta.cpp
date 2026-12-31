/*
 * ntmarta.dll — Windows NT MARTA (Multiple Access Control Provider) runtime.
 * Implements all MARTA rewrite, conversion, lookup, inheritance, tree-reset,
 * and access-provider entry points on top of Titania's advapi32 security runtime
 * (50 exports, exact Win11 26100 i386/x64 ABI parity).
 */
#include "titania.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/guid.h"
#include "util/k32_alloc.h"
#include "util/sid.h"
#include "com.h"

#include <cstdlib>
#include <cstring>
#include <new>

namespace {

constexpr DWORD ERR_SUCCESS_            = 0;
constexpr DWORD ERR_INVALID_HANDLE_     = 6;
constexpr DWORD ERR_NOT_ENOUGH_MEMORY_  = 8;
constexpr DWORD ERR_INVALID_PARAMETER_  = 87;
constexpr DWORD ERR_CALL_NOT_IMPL_      = 120;
constexpr DWORD ERR_INSUFFICIENT_BUF_   = 122;
constexpr DWORD ERR_INVALID_ACL_        = 1336;
constexpr DWORD ERR_INVALID_SD_         = 1338;

constexpr DWORD OWNER_SI_               = 0x00000001u;
constexpr DWORD GROUP_SI_               = 0x00000002u;
constexpr DWORD DACL_SI_                = 0x00000004u;
constexpr DWORD SACL_SI_                = 0x00000008u;
constexpr DWORD PROTECTED_DACL_SI_      = 0x80000000u;
constexpr DWORD PROTECTED_SACL_SI_      = 0x40000000u;
constexpr DWORD UNPROTECTED_DACL_SI_    = 0x20000000u;
constexpr DWORD UNPROTECTED_SACL_SI_    = 0x10000000u;

constexpr WORD SE_DACL_PROTECTED_       = 0x1000u;
constexpr WORD SE_SACL_PROTECTED_       = 0x2000u;

struct TRUSTEE_W_M_ {
    TRUSTEE_W_M_ *pMultipleTrustee;
    int MultipleTrusteeOperation;
    int TrusteeForm;
    int TrusteeType;
    WCHAR *ptstrName;
};

struct EXPLICIT_ACCESS_W_M_ {
    DWORD grfAccessPermissions;
    int grfAccessMode;
    DWORD grfInheritance;
    TRUSTEE_W_M_ Trustee;
};

struct ACTRL_ACCESS_ENTRY_W_M_ {
    TRUSTEE_W_M_ Trustee;
    ULONG fAccessFlags;
    DWORD Access;
    DWORD ProvSpecificAccess;
    DWORD Inheritance;
    WCHAR *lpInheritProperty;
};

struct ACTRL_ACCESS_ENTRY_LIST_W_M_ {
    ULONG cEntries;
    ACTRL_ACCESS_ENTRY_W_M_ *pAccessList;
};

struct ACTRL_PROPERTY_ENTRY_W_M_ {
    WCHAR *lpProperty;
    ACTRL_ACCESS_ENTRY_LIST_W_M_ *pAccessEntryList;
    ULONG fListFlags;
};

struct ACTRL_ALIST_W_M_ {
    ULONG cEntries;
    ACTRL_PROPERTY_ENTRY_W_M_ *pPropertyAccessList;
};

struct ACTRL_OVERLAPPED_M_ {
    void *Provider;
    ULONG Reserved2;
    HANDLE hEvent;
};

#define ADV_FN(name, ...) \
    ({ static void *tt_cached_slot_; (__VA_ARGS__)tt_cached_builtin(&tt_cached_slot_, "advapi32", "" name); })

static bool probe_sd_parts(void *sd, DWORD &si, void *&owner, void *&group, void *&dacl, void *&sacl, DWORD &err_out)
{
    owner = group = dacl = sacl = nullptr;
    err_out = ERR_SUCCESS_;
    if (!sd) { err_out = ERR_INVALID_PARAMETER_; return false; }
    auto is_valid = ADV_FN("IsValidSecurityDescriptor", BOOL (WINAPI *)(void *));
    if (!is_valid || !is_valid(sd)) { err_out = ERR_INVALID_SD_; return false; }

    auto get_owner = ADV_FN("GetSecurityDescriptorOwner", BOOL (WINAPI *)(void *, void **, BOOL *));
    auto get_group = ADV_FN("GetSecurityDescriptorGroup", BOOL (WINAPI *)(void *, void **, BOOL *));
    auto get_dacl  = ADV_FN("GetSecurityDescriptorDacl", BOOL (WINAPI *)(void *, BOOL *, void **, BOOL *));
    auto get_sacl  = ADV_FN("GetSecurityDescriptorSacl", BOOL (WINAPI *)(void *, BOOL *, void **, BOOL *));
    auto get_ctrl  = ADV_FN("GetSecurityDescriptorControl", BOOL (WINAPI *)(void *, WORD *, DWORD *));

    BOOL def = FALSE, pres = FALSE;
    if ((si & OWNER_SI_) && get_owner) get_owner(sd, &owner, &def);
    if ((si & GROUP_SI_) && get_group) get_group(sd, &group, &def);
    if ((si & DACL_SI_) && get_dacl) {
        get_dacl(sd, &pres, &dacl, &def);
        if (!pres) dacl = nullptr;
    }
    if ((si & SACL_SI_) && get_sacl) {
        get_sacl(sd, &pres, &sacl, &def);
        if (!pres) sacl = nullptr;
    }
    if (get_ctrl) {
        WORD ctrl = 0; DWORD rev = 0;
        if (get_ctrl(sd, &ctrl, &rev)) {
            if ((si & DACL_SI_) && !(si & (PROTECTED_DACL_SI_ | UNPROTECTED_DACL_SI_)) && (ctrl & SE_DACL_PROTECTED_))
                si |= PROTECTED_DACL_SI_;
            if ((si & SACL_SI_) && !(si & (PROTECTED_SACL_SI_ | UNPROTECTED_SACL_SI_)) && (ctrl & SE_SACL_PROTECTED_))
                si |= PROTECTED_SACL_SI_;
        }
    }
    return true;
}

static DWORD alist_to_dacl_sd(void *al, bool is_sacl, void **sd_out, void **acl_out)
{
    *sd_out = nullptr;
    *acl_out = nullptr;
    if (!al) return ERR_INVALID_PARAMETER_;
    auto conv = ADV_FN("ConvertAccessToSecurityDescriptorW", DWORD (WINAPI *)(void *, void *, const WCHAR *, const WCHAR *, void **));
    if (!conv) return ERR_CALL_NOT_IMPL_;
    void *sd = nullptr;
    DWORD err = conv(is_sacl ? nullptr : al, is_sacl ? al : nullptr, nullptr, nullptr, &sd);
    if (err != ERR_SUCCESS_) return err;
    if (!sd) return ERR_INVALID_PARAMETER_;
    BOOL pres = FALSE, def = FALSE;
    void *acl = nullptr;
    if (is_sacl) {
        auto gs = ADV_FN("GetSecurityDescriptorSacl", BOOL (WINAPI *)(void *, BOOL *, void **, BOOL *));
        if (gs) gs(sd, &pres, &acl, &def);
    } else {
        auto gd = ADV_FN("GetSecurityDescriptorDacl", BOOL (WINAPI *)(void *, BOOL *, void **, BOOL *));
        if (gd) gd(sd, &pres, &acl, &def);
    }
    *sd_out = sd;
    *acl_out = pres ? acl : nullptr;
    return ERR_SUCCESS_;
}

static void record_ov(void *ov)
{
    if (!ov || !tt_mem_writable(ov, sizeof(ACTRL_OVERLAPPED_M_))) return;
    ACTRL_OVERLAPPED_M_ tmp = {};
    memcpy(&tmp, ov, sizeof(tmp));
    if (tmp.hEvent) {
        static void *se_slot_; auto se = (BOOL (WINAPI *)(HANDLE))tt_cached_builtin(&se_slot_, "kernel32", "SetEvent");
        if (se) se(tmp.hEvent);
    }
}

/* ---- Direct forwards to advapi32 security APIs ---- */

static WINAPI DWORD tt_ntmarta_GetExplicitEntriesFromAclW(void *acl, ULONG *cnt, void **entries)
{
    auto fn = ADV_FN("GetExplicitEntriesFromAclW", DWORD (WINAPI *)(void *, ULONG *, void **));
    return fn ? fn(acl, cnt, entries) : ERR_CALL_NOT_IMPL_;
}
static WINAPI DWORD tt_ntmarta_SetEntriesInAclW(ULONG cnt, void *entries, void *old_acl, void **new_acl)
{
    auto fn = ADV_FN("SetEntriesInAclW", DWORD (WINAPI *)(ULONG, void *, void *, void **));
    return fn ? fn(cnt, entries, old_acl, new_acl) : ERR_CALL_NOT_IMPL_;
}
static WINAPI DWORD tt_ntmarta_GetSecurityInfo(HANDLE h, int type, DWORD si, void **o, void **g, void **d, void **s, void **sd)
{
    auto fn = ADV_FN("GetSecurityInfo", DWORD (WINAPI *)(HANDLE, int, DWORD, void **, void **, void **, void **, void **));
    return fn ? fn(h, type, si, o, g, d, s, sd) : ERR_CALL_NOT_IMPL_;
}
static WINAPI DWORD tt_ntmarta_SetSecurityInfo(HANDLE h, int type, DWORD si, void *o, void *g, void *d, void *s)
{
    auto fn = ADV_FN("SetSecurityInfo", DWORD (WINAPI *)(HANDLE, int, DWORD, void *, void *, void *, void *));
    return fn ? fn(h, type, si, o, g, d, s) : ERR_CALL_NOT_IMPL_;
}
static WINAPI DWORD tt_ntmarta_GetNamedSecurityInfoW(const WCHAR *name, int type, DWORD si, void **o, void **g, void **d, void **s, void **sd)
{
    auto fn = ADV_FN("GetNamedSecurityInfoW", DWORD (WINAPI *)(const WCHAR *, int, DWORD, void **, void **, void **, void **, void **));
    return fn ? fn(name, type, si, o, g, d, s, sd) : ERR_CALL_NOT_IMPL_;
}
static WINAPI DWORD tt_ntmarta_SetNamedSecurityInfoW(WCHAR *name, int type, DWORD si, void *o, void *g, void *d, void *s)
{
    auto fn = ADV_FN("SetNamedSecurityInfoW", DWORD (WINAPI *)(WCHAR *, int, DWORD, void *, void *, void *, void *));
    return fn ? fn(name, type, si, o, g, d, s) : ERR_CALL_NOT_IMPL_;
}

/* ---- AccRewrite* helpers delegating to advapi32 ---- */

static WINAPI DWORD tt_AccRewriteGetExplicitEntriesFromAcl(void *acl, ULONG *cnt, void **entries)
{ return tt_ntmarta_GetExplicitEntriesFromAclW(acl, cnt, entries); }
static WINAPI DWORD tt_AccRewriteSetEntriesInAcl(ULONG cnt, void *entries, void *old_acl, void **new_acl)
{ return tt_ntmarta_SetEntriesInAclW(cnt, entries, old_acl, new_acl); }
static WINAPI DWORD tt_AccRewriteGetHandleRights(HANDLE h, int type, DWORD si, void **o, void **g, void **d, void **s, void **sd)
{ return tt_ntmarta_GetSecurityInfo(h, type, si, o, g, d, s, sd); }
static void mark_auto_inherit_req(void *sd, DWORD si)
{
    if (!sd || !tt_mem_writable(sd, 4)) return;
    WORD ctrl = 0;
    memcpy(&ctrl, (const BYTE *)sd + 2, sizeof ctrl);
    WORD nctrl = ctrl;
    if ((si & DACL_SI_) && !(si & PROTECTED_DACL_SI_) &&
        ((si & UNPROTECTED_DACL_SI_) || !(ctrl & SE_DACL_PROTECTED_)))
        nctrl |= 0x0100u /* SE_DACL_AUTO_INHERIT_REQ */;
    if ((si & SACL_SI_) && !(si & PROTECTED_SACL_SI_) &&
        ((si & UNPROTECTED_SACL_SI_) || !(ctrl & SE_SACL_PROTECTED_)))
        nctrl |= 0x0200u /* SE_SACL_AUTO_INHERIT_REQ */;
    if (nctrl != ctrl) memcpy((BYTE *)sd + 2, &nctrl, sizeof nctrl);
}

static WINAPI DWORD tt_AccRewriteSetHandleRights(HANDLE h, int type, DWORD si, void *sd)
{
    if (type <= 0 || type > 11) return ERR_INVALID_PARAMETER_;
    if (!h) { tt_set_last_error(ERR_INVALID_HANDLE_); return ERR_INVALID_HANDLE_; }
    void *o = nullptr, *g = nullptr, *d = nullptr, *s = nullptr;
    DWORD err = ERR_SUCCESS_;
    DWORD eff_si = si;
    if (!probe_sd_parts(sd, eff_si, o, g, d, s, err)) return err;
    /* Win11 26100: SE_FILE_OBJECT rejects self-relative SDs with ERROR_INVALID_SECURITY_DESCR (1338). */
    if (type == 1 /* SE_FILE_OBJECT */) {
        WORD ctrl = 0;
        memcpy(&ctrl, (const BYTE *)sd + 2, sizeof ctrl);
        if (ctrl & 0x8000u /* SE_SELF_RELATIVE */) return ERR_INVALID_SD_;
    }
    mark_auto_inherit_req(sd, si);
    return tt_ntmarta_SetSecurityInfo(h, type, eff_si, o, g, d, s);
}
static WINAPI DWORD tt_AccRewriteGetNamedRights(const WCHAR *name, int type, DWORD si, void **o, void **g, void **d, void **s, void **sd)
{ return tt_ntmarta_GetNamedSecurityInfoW(name, type, si, o, g, d, s, sd); }
static WINAPI DWORD tt_AccRewriteSetNamedRights(WCHAR *name, int type, DWORD si, void *sd, BOOL skip_inherit)
{
    if (!name || !tt_mem_readable(name, sizeof(WCHAR))) return ERR_INVALID_PARAMETER_;
    void *o = nullptr, *g = nullptr, *d = nullptr, *s = nullptr;
    DWORD err = ERR_SUCCESS_;
    DWORD eff_si = si;
    if (!probe_sd_parts(sd, eff_si, o, g, d, s, err)) return err;
    if (!skip_inherit) mark_auto_inherit_req(sd, si);
    return tt_ntmarta_SetNamedSecurityInfoW(name, type, eff_si, o, g, d, s);
}

/* ---- MARTA conversion / lookup / provider entry points ---- */

static WINAPI DWORD tt_GetMartaExtensionInterface(void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return ERR_INVALID_PARAMETER_;
    *out = nullptr;
    return ERR_CALL_NOT_IMPL_;
}

static DWORD map_generic_for_object(DWORD mask, int type)
{
    DWORD out = mask & ~0xF0000000u;
    if (type == 1 /* SE_FILE_OBJECT */) {
        if (mask & 0x80000000u) out |= 0x00120089u; /* FILE_GENERIC_READ */
        if (mask & 0x40000000u) out |= 0x00120116u; /* FILE_GENERIC_WRITE */
        if (mask & 0x20000000u) out |= 0x001200A0u; /* FILE_GENERIC_EXECUTE */
        if (mask & 0x10000000u) out |= 0x001F01FFu; /* FILE_ALL_ACCESS */
    } else if (type == 4 /* SE_REGISTRY_KEY */ || type == 12 || type == 13) {
        if (mask & 0x80000000u) out |= 0x00020019u; /* KEY_READ */
        if (mask & 0x40000000u) out |= 0x00020006u; /* KEY_WRITE */
        if (mask & 0x20000000u) out |= 0x00020019u; /* KEY_EXECUTE */
        if (mask & 0x10000000u) out |= 0x000F003Fu; /* KEY_ALL_ACCESS */
    } else {
        if (mask & 0xE0000000u) out |= 0x00020000u; /* STANDARD_RIGHTS_READ/WRITE/EXECUTE */
        if (mask & 0x10000000u) out |= 0x001F0000u; /* STANDARD_RIGHTS_ALL */
    }
    return out;
}

static WINAPI DWORD tt_AccConvertAccessMaskToActrlAccess(DWORD mask, int type, BOOL is_audit, void *unused)
{
    (void)is_audit; (void)unused;
    if (!mask) return 0;
    DWORD mapped = map_generic_for_object(mask, type);
    /* Win11 26100: returns standard ACTRL rights directly in EAX/RAX without writing arg 4. */
    DWORD ar = (mapped & 0x001F0000u) << 11;
    if (mapped & 0x01000000u /* ACCESS_SYSTEM_SECURITY */) ar |= 0x04000000u /* ACTRL_SYSTEM_ACCESS */;
    return ar;
}

static WINAPI DWORD tt_AccConvertAccessToSecurityDescriptor(void *access, void *audit, const WCHAR *o, const WCHAR *g, void **sd)
{
    auto fn = ADV_FN("ConvertAccessToSecurityDescriptorW", DWORD (WINAPI *)(void *, void *, const WCHAR *, const WCHAR *, void **));
    return fn ? fn(access, audit, o, g, sd) : ERR_CALL_NOT_IMPL_;
}

/* Win11 26100 ntmarta!AccConvertAccessToSD (@36 = 9 args). */
static WINAPI DWORD tt_AccConvertAccessToSD(int type, DWORD si, void *access, void *audit,
                                            const WCHAR *owner, const WCHAR *group,
                                            DWORD flags, void **sd, ULONG *sd_len)
{
    if (type < 0 || type > 10 || !sd || !sd_len) return ERR_INVALID_PARAMETER_;
    if (!tt_probe_out_ptr(sd) || !tt_probe_write_obj(sd_len)) return ERR_INVALID_PARAMETER_;
    if (((si & DACL_SI_) && !access) || ((si & SACL_SI_) && !audit) ||
        ((si & GROUP_SI_) && !group) || ((si & OWNER_SI_) && !owner))
        return ERR_INVALID_PARAMETER_;

    void *sr_sd = nullptr;
    DWORD err = tt_AccConvertAccessToSecurityDescriptor(access, audit, owner, group, &sr_sd);
    if (err != ERR_SUCCESS_) return err;
    if (!sr_sd) return ERR_INVALID_PARAMETER_;

    auto get_ctrl  = ADV_FN("GetSecurityDescriptorControl", BOOL (WINAPI *)(void *, WORD *, DWORD *));
    auto get_owner = ADV_FN("GetSecurityDescriptorOwner", BOOL (WINAPI *)(void *, void **, BOOL *));
    auto get_group = ADV_FN("GetSecurityDescriptorGroup", BOOL (WINAPI *)(void *, void **, BOOL *));
    auto get_dacl  = ADV_FN("GetSecurityDescriptorDacl", BOOL (WINAPI *)(void *, BOOL *, void **, BOOL *));
    auto get_sacl  = ADV_FN("GetSecurityDescriptorSacl", BOOL (WINAPI *)(void *, BOOL *, void **, BOOL *));
    auto get_len   = ADV_FN("GetSecurityDescriptorLength", DWORD (WINAPI *)(void *));

    WORD ctrl = 0;
    DWORD rev = 0;
    if (get_ctrl) get_ctrl(sr_sd, &ctrl, &rev);
    if ((ctrl & 0x0004u /* SE_DACL_PRESENT */) && !(ctrl & SE_DACL_PROTECTED_))
        ctrl |= 0x0100u /* SE_DACL_AUTO_INHERIT_REQ */;
    if ((ctrl & 0x0010u /* SE_SACL_PRESENT */) && !(ctrl & SE_SACL_PROTECTED_))
        ctrl |= 0x0200u /* SE_SACL_AUTO_INHERIT_REQ */;

    if (flags & 1u) {
        memcpy((BYTE *)sr_sd + 2, &ctrl, sizeof ctrl);
        *sd = sr_sd;
        *sd_len = get_len ? get_len(sr_sd) : 0;
        return ERR_SUCCESS_;
    }

    void *o = nullptr, *g = nullptr, *d = nullptr, *s = nullptr;
    BOOL def = FALSE, dpres = FALSE, spres = FALSE;
    if (get_owner) get_owner(sr_sd, &o, &def);
    if (get_group) get_group(sr_sd, &g, &def);
    if (get_dacl)  { get_dacl(sr_sd, &dpres, &d, &def); if (!dpres) d = nullptr; }
    if (get_sacl)  { get_sacl(sr_sd, &spres, &s, &def); if (!spres) s = nullptr; }

    auto acl_len = [](const void *a) -> size_t {
        if (!a) return 0;
        WORD sz = 0;
        memcpy(&sz, (const BYTE *)a + 2, sizeof sz);
        return sz;
    };
    auto align4 = [](size_t v) -> size_t { return (v + 3u) & ~(size_t)3u; };

    size_t osz = o ? tt_sid_byte_len(o) : 0;
    size_t gsz = g ? tt_sid_byte_len(g) : 0;
    size_t ssz = acl_len(s);
    size_t dsz = acl_len(d);
    constexpr size_t hdr_sz = TT_64 ? 40u : 20u;
    size_t total = hdr_sz + align4(osz) + align4(gsz) + align4(ssz) + align4(dsz);

    BYTE *out = (BYTE *)tt_LocalAlloc(0x40 /* LPTR */, total);
    if (!out) {
        tt_LocalFree(sr_sd);
        return 8u /* ERROR_NOT_ENOUGH_MEMORY */;
    }
    out[0] = 1;
    out[1] = 0;
    WORD abs_ctrl = (WORD)(ctrl & ~0x8000u);
    memcpy(out + 2, &abs_ctrl, sizeof abs_ctrl);

    constexpr size_t ptr_off = TT_64 ? 8u : 4u;
    constexpr size_t ptr_sz = sizeof(void *);
    size_t cur = hdr_sz;
    auto put_part = [&](const void *src, size_t len, size_t slot) {
        if (!src || !len) return;
        memcpy(out + cur, src, len);
        void *p = out + cur;
        memcpy(out + ptr_off + slot * ptr_sz, &p, ptr_sz);
        cur += align4(len);
    };
    put_part(o, osz, 0);
    put_part(g, gsz, 1);
    put_part(s, ssz, 2);
    put_part(d, dsz, 3);

    tt_LocalFree(sr_sd);
    *sd = out;
    *sd_len = (ULONG)total;
    return ERR_SUCCESS_;
}

static DWORD acl_to_access_impl(void *acl, void **access)
{
    if (!access || !tt_probe_out_ptr(access)) return ERR_INVALID_PARAMETER_;
    *access = nullptr;
    if (acl) {
        auto valid_acl = ADV_FN("IsValidAcl", BOOL (WINAPI *)(void *));
        if (!valid_acl || !valid_acl(acl)) return ERR_INVALID_ACL_;
    }
    auto init_sd  = ADV_FN("InitializeSecurityDescriptor", BOOL (WINAPI *)(void *, DWORD));
    auto set_dacl = ADV_FN("SetSecurityDescriptorDacl", BOOL (WINAPI *)(void *, BOOL, void *, BOOL));
    auto sd2acc   = ADV_FN("ConvertSecurityDescriptorToAccessW", DWORD (WINAPI *)(HANDLE, int, void *, void **, void **, void **, void **));
    if (!init_sd || !set_dacl || !sd2acc) return ERR_CALL_NOT_IMPL_;
    BYTE sd_buf[64] = {};
    if (!init_sd(sd_buf, 1) || !set_dacl(sd_buf, TRUE, acl, FALSE)) return ERR_INVALID_ACL_;
    return sd2acc(nullptr, 1 /* SE_FILE_OBJECT */, sd_buf, access, nullptr, nullptr, nullptr);
}

static WINAPI DWORD tt_AccConvertAclToAccess(void *acl, void *p2, void **access)
{
    if (!access || !tt_probe_out_ptr(access)) return ERR_INVALID_PARAMETER_;
    *access = nullptr;
    if (!p2) return ERR_INVALID_PARAMETER_;
    return acl_to_access_impl(acl, access);
}

static WINAPI DWORD tt_AccConvertSDToAccess(int type, void *sd, void **access, void **audit, void **o, void **g)
{
    auto fn = ADV_FN("ConvertSecurityDescriptorToAccessW", DWORD (WINAPI *)(HANDLE, int, void *, void **, void **, void **, void **));
    return fn ? fn(nullptr, type, sd, access, audit, o, g) : ERR_CALL_NOT_IMPL_;
}

static WINAPI DWORD tt_AccFreeIndexArray(void *arr, ULONG cnt, void *unused)
{
    (void)cnt; (void)unused;
    if (arr) tt_LocalFree(arr);
    return ERR_SUCCESS_;
}

template <typename T>
struct HeapBuf {
    T *p = nullptr;
    ~HeapBuf() { free(p); }
    bool alloc(size_t count)
    {
        free(p);
        p = nullptr;
        size_t bytes = 0;
        if (!count) return true;
        if (!tt::checked_mul(count, sizeof(T), &bytes)) return false;
        p = static_cast<T *>(calloc(1, bytes));
        return p != nullptr;
    }
    HeapBuf() = default;
    HeapBuf(const HeapBuf &) = delete;
    HeapBuf &operator=(const HeapBuf &) = delete;
};

static bool sid_bytes_equal(const void *a, const void *b)
{
    if (!a || !b || !tt_sid_valid(a) || !tt_sid_valid(b)) return false;
    DWORD la = tt_sid_byte_len(a), lb = tt_sid_byte_len(b);
    return la == lb && memcmp(a, b, la) == 0;
}

static bool resolve_trustee_to_sid(const void *trustee, HeapBuf<BYTE> &out_sid)
{
    if (!trustee) return false;
    TRUSTEE_W_M_ tr = {};
    if (!tt_peek_copy(&tr, trustee, sizeof(tr))) return false;
    if (tr.TrusteeForm == 0 /* TRUSTEE_IS_SID */) {
        if (!tr.ptstrName) return false;
        BYTE hdr[8] = {};
        if (!tt_peek_copy(hdr, tr.ptstrName, sizeof(hdr))) return false;
        if (hdr[0] != 1 || hdr[1] > 15) return false;
        size_t slen = 8u + (size_t)hdr[1] * 4u;
        if (!out_sid.alloc(slen)) return false;
        if (!tt_peek_copy(out_sid.p, tr.ptstrName, slen)) return false;
        if (out_sid.p[0] != 1 || out_sid.p[1] != hdr[1]) return false;
        return tt_sid_valid(out_sid.p);
    }
    if (tr.TrusteeForm == 1 /* TRUSTEE_IS_NAME */) {
        if (!tr.ptstrName) return false;
        auto fn = ADV_FN("LookupAccountNameW", BOOL (WINAPI *)(const WCHAR *, const WCHAR *, void *, DWORD *, WCHAR *, DWORD *, int *));
        if (!fn) return false;
        DWORD slen = 0, dlen = 0;
        int use = 0;
        fn(nullptr, tr.ptstrName, nullptr, &slen, nullptr, &dlen, &use);
        if (!slen || !out_sid.alloc(slen)) return false;
        HeapBuf<WCHAR> dom;
        if (!dom.alloc(dlen ? (size_t)dlen + 1 : 1)) return false;
        DWORD dl = dlen ? dlen + 1 : 1;
        return fn(nullptr, tr.ptstrName, out_sid.p, &slen, dom.p, &dl, &use) != FALSE;
    }
    return false;
}

static WINAPI DWORD tt_AccGetAccessForTrustee(void *al, void *trustee, void *p3, void *p4, DWORD *allowed, DWORD *denied)
{
    (void)p3; (void)p4;
    if (!al || !trustee || (!allowed && !denied)) return ERR_INVALID_PARAMETER_;
    if (allowed && !tt_probe_write_obj(allowed)) return ERR_INVALID_PARAMETER_;
    if (denied && !tt_probe_write_obj(denied)) return ERR_INVALID_PARAMETER_;
    void *sd = nullptr, *dacl = nullptr;
    DWORD err = alist_to_dacl_sd(al, false, &sd, &dacl);
    if (err != ERR_SUCCESS_) return err;
    auto eff_fn = ADV_FN("GetEffectiveRightsFromAclW", DWORD (WINAPI *)(void *, void *, DWORD *));
    DWORD allow_m = 0;
    err = eff_fn ? eff_fn(dacl, trustee, &allow_m) : ERR_CALL_NOT_IMPL_;
    if (err != ERR_SUCCESS_) {
        tt_LocalFree(sd);
        return err;
    }
    DWORD deny_m = 0;
    if (denied && dacl) {
        HeapBuf<BYTE> target_sid;
        if (resolve_trustee_to_sid(trustee, target_sid)) {
            static const BYTE kEveryoneSid[12] = { 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0 };
            ULONG ecnt = 0;
            void *raw_ents = nullptr;
            if (tt_ntmarta_GetExplicitEntriesFromAclW(dacl, &ecnt, &raw_ents) == ERR_SUCCESS_ && raw_ents) {
                auto *ents = static_cast<const EXPLICIT_ACCESS_W_M_ *>(raw_ents);
                DWORD seen_allow = 0;
                for (ULONG i = 0; i < ecnt; i++) {
                    if (ents[i].grfInheritance & 0x08u /* INHERIT_ONLY_ACE */) continue;
                    HeapBuf<BYTE> esid;
                    if (!resolve_trustee_to_sid(&ents[i].Trustee, esid)) continue;
                    if (!sid_bytes_equal(esid.p, target_sid.p) && !sid_bytes_equal(esid.p, kEveryoneSid)) continue;
                    if (ents[i].grfAccessMode == 3 /* DENY_ACCESS */)
                        deny_m |= ents[i].grfAccessPermissions & ~seen_allow;
                    else if (ents[i].grfAccessMode == 1 /* GRANT_ACCESS */ || ents[i].grfAccessMode == 2 /* SET_ACCESS */)
                        seen_allow |= ents[i].grfAccessPermissions & ~deny_m;
                }
                tt_LocalFree(raw_ents);
            }
        }
    }
    tt_LocalFree(sd);
    if (allowed) *allowed = allow_m;
    if (denied) *denied = deny_m;
    return ERR_SUCCESS_;
}

static WINAPI DWORD tt_AccGetExplicitEntries(void *al, void *p2, void *p3, void *p4, ULONG *cnt, void **entries)
{
    (void)p2; (void)p3; (void)p4;
    if (!al || !cnt || !entries || !tt_probe_write_obj(cnt) || !tt_probe_out_ptr(entries))
        return ERR_INVALID_PARAMETER_;
    *cnt = 0;
    *entries = nullptr;
    void *sd = nullptr, *dacl = nullptr;
    DWORD err = alist_to_dacl_sd(al, false, &sd, &dacl);
    if (err != ERR_SUCCESS_) return err;
    err = tt_ntmarta_GetExplicitEntriesFromAclW(dacl, cnt, entries);
    tt_LocalFree(sd);
    return err;
}

static WINAPI DWORD tt_AccGetInheritanceSource(
    WCHAR *name, int type, DWORD si, BOOL container, GUID **guids, DWORD guid_cnt, void *acl, void *pfn, void *gm, void *out)
{
    auto fn = ADV_FN("GetInheritanceSourceW", DWORD (WINAPI *)(WCHAR *, int, DWORD, BOOL, GUID **, DWORD, void *, void *, void *, void *));
    return fn ? fn(name, type, si, container, guids, guid_cnt, acl, pfn, gm, out) : ERR_CALL_NOT_IMPL_;
}

static WINAPI DWORD tt_AccLookupAccountName(const WCHAR *sys, const WCHAR *name, void *sid, DWORD *slen, int *use)
{
    if (!name || !slen || !use || !tt_probe_write_obj(slen) || !tt_probe_write_obj(use))
        return ERR_INVALID_PARAMETER_;
    auto fn = ADV_FN("LookupAccountNameW", BOOL (WINAPI *)(const WCHAR *, const WCHAR *, void *, DWORD *, WCHAR *, DWORD *, int *));
    if (!fn) return ERR_CALL_NOT_IMPL_;
    size_t dom_cap = 64;
    HeapBuf<WCHAR> dom;
    if (!dom.alloc(dom_cap)) return ERR_NOT_ENOUGH_MEMORY_;
    DWORD in_slen = *slen;
    for (int attempt = 0; attempt < 2; attempt++) {
        DWORD dlen = (DWORD)dom_cap;
        *slen = in_slen;
        if (fn(sys, name, sid, slen, dom.p, &dlen, use)) return ERR_SUCCESS_;
        DWORD gle = tt_get_last_error();
        if (gle == ERR_INSUFFICIENT_BUF_ && dlen > dom_cap) {
            if (!dom.alloc(dlen)) return ERR_NOT_ENOUGH_MEMORY_;
            dom_cap = dlen;
            continue;
        }
        return gle ? gle : ERR_INVALID_PARAMETER_;
    }
    return ERR_INSUFFICIENT_BUF_;
}

static WINAPI DWORD tt_AccLookupAccountSid(const WCHAR *sys, void *sid, void *p3, void *p4)
{
    WCHAR **out_name = reinterpret_cast<WCHAR **>(p3);
    int *out_use = reinterpret_cast<int *>(p4);
    if (!sid || !out_name || !tt_probe_out_ptr(reinterpret_cast<void **>(out_name)))
        return ERR_INVALID_PARAMETER_;
    if (out_use && !tt_probe_write_obj(out_use)) return ERR_INVALID_PARAMETER_;
    *out_name = nullptr;
    auto fn = ADV_FN("LookupAccountSidW", BOOL (WINAPI *)(const WCHAR *, void *, WCHAR *, DWORD *, WCHAR *, DWORD *, int *));
    if (!fn) return ERR_CALL_NOT_IMPL_;

    DWORD nlen = 0, dlen = 0;
    int use = 0;
    fn(sys, sid, nullptr, &nlen, nullptr, &dlen, &use);
    DWORD gle = tt_get_last_error();
    if (gle != ERR_INSUFFICIENT_BUF_ || nlen == 0) return gle ? gle : ERR_INVALID_PARAMETER_;

    HeapBuf<WCHAR> nbuf, dbuf;
    if (!nbuf.alloc((size_t)nlen + 1) || !dbuf.alloc((size_t)dlen + 1)) return ERR_NOT_ENOUGH_MEMORY_;
    DWORD nl = nlen, dl = dlen;
    if (!fn(sys, sid, nbuf.p, &nl, dbuf.p, &dl, &use)) {
        gle = tt_get_last_error();
        return gle ? gle : ERR_INVALID_PARAMETER_;
    }
    size_t total_chars = (dl > 0 ? (size_t)dl + 1 : 0) + (size_t)nl + 1;
    size_t total_bytes = 0;
    if (!tt::checked_mul(total_chars, sizeof(WCHAR), &total_bytes)) return ERR_NOT_ENOUGH_MEMORY_;
    WCHAR *res = static_cast<WCHAR *>(tt_LocalAlloc(0x40 /* LPTR */, total_bytes));
    if (!res) return ERR_NOT_ENOUGH_MEMORY_;
    size_t pos = 0;
    if (dl > 0) {
        memcpy(res, dbuf.p, (size_t)dl * sizeof(WCHAR));
        pos = dl;
        res[pos++] = u'\\';
    }
    memcpy(res + pos, nbuf.p, (size_t)nl * sizeof(WCHAR));
    res[pos + nl] = 0;
    *out_name = res;
    if (out_use) *out_use = use;
    return ERR_SUCCESS_;
}

static WINAPI DWORD tt_AccLookupAccountTrustee(const WCHAR *sys, void *trustee, void **out)
{
    if (!out || !tt_probe_out_ptr(out)) return ERR_INVALID_PARAMETER_;
    *out = nullptr;
    if (!trustee || !tt_mem_readable(trustee, sizeof(TRUSTEE_W_M_))) return ERR_INVALID_PARAMETER_;
    TRUSTEE_W_M_ src = {};
    memcpy(&src, trustee, sizeof(src));

    if (src.TrusteeForm == 1 /* TRUSTEE_IS_NAME */) {
        if (!src.ptstrName) return ERR_INVALID_PARAMETER_;
        DWORD slen = 0;
        int use = 0;
        DWORD err = tt_AccLookupAccountName(sys, src.ptstrName, nullptr, &slen, &use);
        if (err != ERR_INSUFFICIENT_BUF_ || slen == 0) return err ? err : ERR_INVALID_PARAMETER_;
        BYTE *mem = static_cast<BYTE *>(tt_LocalAlloc(0x40, sizeof(TRUSTEE_W_M_) + slen));
        if (!mem) return ERR_NOT_ENOUGH_MEMORY_;
        void *sid_dst = mem + sizeof(TRUSTEE_W_M_);
        err = tt_AccLookupAccountName(sys, src.ptstrName, sid_dst, &slen, &use);
        if (err != ERR_SUCCESS_) { tt_LocalFree(mem); return err; }
        auto *tr = reinterpret_cast<TRUSTEE_W_M_ *>(mem);
        tr->TrusteeForm = 0 /* TRUSTEE_IS_SID */;
        tr->TrusteeType = use;
        tr->ptstrName = reinterpret_cast<WCHAR *>(sid_dst);
        *out = tr;
        return ERR_SUCCESS_;
    }
    if (src.TrusteeForm == 0 /* TRUSTEE_IS_SID */) {
        if (!src.ptstrName) return ERR_INVALID_PARAMETER_;
        WCHAR *name = nullptr;
        int use = 0;
        DWORD err = tt_AccLookupAccountSid(sys, src.ptstrName, &name, &use);
        if (err != ERR_SUCCESS_) return err;
        size_t nlen = name ? tt_wcslen(name) : 0;
        BYTE *mem = static_cast<BYTE *>(tt_LocalAlloc(0x40, sizeof(TRUSTEE_W_M_) + (nlen + 1) * sizeof(WCHAR)));
        if (!mem) { tt_LocalFree(name); return ERR_NOT_ENOUGH_MEMORY_; }
        WCHAR *ndst = reinterpret_cast<WCHAR *>(mem + sizeof(TRUSTEE_W_M_));
        if (nlen) memcpy(ndst, name, nlen * sizeof(WCHAR));
        ndst[nlen] = 0;
        tt_LocalFree(name);
        auto *tr = reinterpret_cast<TRUSTEE_W_M_ *>(mem);
        tr->TrusteeForm = 1 /* TRUSTEE_IS_NAME */;
        tr->TrusteeType = use;
        tr->ptstrName = ndst;
        *out = tr;
        return ERR_SUCCESS_;
    }
    return ERR_INVALID_PARAMETER_;
}

static WINAPI DWORD tt_AccSetEntriesInAList(ULONG cnt, void *entries, ULONG merge, const WCHAR *prop, void *al,
                                            void *p6, void *p7, void **out)
{
    (void)prop; (void)p6; (void)p7;
    if (!out || !tt_probe_out_ptr(out)) return ERR_INVALID_PARAMETER_;
    *out = nullptr;
    size_t ent_bytes = 0;
    if (cnt && (!entries || !tt::checked_mul((size_t)cnt, sizeof(ACTRL_ACCESS_ENTRY_W_M_), &ent_bytes) ||
                !tt_mem_readable(entries, ent_bytes)))
        return ERR_INVALID_PARAMETER_;

    void *old_sd = nullptr, *old_dacl = nullptr;
    if (al) {
        DWORD err = alist_to_dacl_sd(al, false, &old_sd, &old_dacl);
        if (err != ERR_SUCCESS_) return err;
    }

    HeapBuf<EXPLICIT_ACCESS_W_M_> eas;
    if (cnt && !eas.alloc(cnt)) {
        if (old_sd) tt_LocalFree(old_sd);
        return ERR_NOT_ENOUGH_MEMORY_;
    }
    for (ULONG i = 0; i < cnt; i++) {
        ACTRL_ACCESS_ENTRY_W_M_ e = {};
        memcpy(&e, static_cast<const ACTRL_ACCESS_ENTRY_W_M_ *>(entries) + i, sizeof(e));
        EXPLICIT_ACCESS_W_M_ &ea = eas.p[i];
        ea.grfAccessPermissions = e.Access;
        ea.grfInheritance = e.Inheritance;
        ea.Trustee = e.Trustee;
        if (e.fAccessFlags & 2 /* ACTRL_ACCESS_DENIED */) ea.grfAccessMode = 3 /* DENY_ACCESS */;
        else ea.grfAccessMode = (merge == 2 /* SET_ACCESS */) ? 2 : 1 /* GRANT_ACCESS */;
    }

    void *new_dacl = nullptr;
    DWORD err = tt_ntmarta_SetEntriesInAclW(cnt, cnt ? eas.p : nullptr, old_dacl, &new_dacl);
    if (old_sd) tt_LocalFree(old_sd);
    if (err != ERR_SUCCESS_) return err;

    err = acl_to_access_impl(new_dacl, out);
    if (new_dacl) tt_LocalFree(new_dacl);
    return err;
}

static WINAPI DWORD tt_AccTreeResetNamedSecurityInfo(
    WCHAR *name, int type, DWORD si, void *o, void *g, void *d, void *s, BOOL keep, void *fn, int prog, void *args)
{
    auto wfn = ADV_FN("TreeResetNamedSecurityInfoW", DWORD (WINAPI *)(WCHAR *, int, DWORD, void *, void *, void *, void *, BOOL, void *, int, void *));
    return wfn ? wfn(name, type, si, o, g, d, s, keep, fn, prog, args) : ERR_CALL_NOT_IMPL_;
}

static WINAPI DWORD tt_AccProvCancelOperation(void *ov)
{
    if (!ov || !tt_mem_readable(ov, sizeof(ACTRL_OVERLAPPED_M_))) return ERR_INVALID_PARAMETER_;
    return ERR_SUCCESS_;
}

static WINAPI void tt_AccProvGetCapabilities(ULONG cls, ULONG *caps)
{
    (void)cls;
    if (caps && tt_probe_write_obj(caps)) *caps = 0x1u;
}

static WINAPI DWORD tt_AccProvGetOperationResults(void *ov, void *p2, DWORD *res)
{
    (void)p2;
    if (!ov || !res || !tt_mem_readable(ov, sizeof(ACTRL_OVERLAPPED_M_)) || !tt_probe_write_obj(res))
        return ERR_INVALID_PARAMETER_;
    *res = ERR_SUCCESS_;
    return ERR_SUCCESS_;
}

static DWORD prov_access_info_from_dacl(void *dacl, ULONG *m, void **a, ULONG *c)
{
    if (m && !tt_probe_write_obj(m)) return ERR_INVALID_PARAMETER_;
    if (c && !tt_probe_write_obj(c)) return ERR_INVALID_PARAMETER_;
    if (a && !tt_probe_out_ptr(a)) return ERR_INVALID_PARAMETER_;
    ULONG cnt = 0;
    void *ents = nullptr;
    DWORD err = tt_ntmarta_GetExplicitEntriesFromAclW(dacl, &cnt, &ents);
    if (err != ERR_SUCCESS_) return err;
    if (m) *m = 0x001F01FFu;
    if (c) *c = cnt;
    if (a) *a = ents;
    else if (ents) tt_LocalFree(ents);
    return ERR_SUCCESS_;
}

static WINAPI DWORD tt_AccProvGetAccessInfoPerObjectType(const WCHAR *o, int t, const WCHAR *p, ULONG *m, void **a, ULONG *c,
                                                         void *p7, void *p8)
{
    (void)p; (void)p7; (void)p8;
    if (!o) return ERR_INVALID_PARAMETER_;
    void *dacl = nullptr, *sd = nullptr;
    DWORD err = tt_ntmarta_GetNamedSecurityInfoW(o, t, DACL_SI_, nullptr, nullptr, &dacl, nullptr, &sd);
    if (err != ERR_SUCCESS_) return err;
    err = prov_access_info_from_dacl(dacl, m, a, c);
    if (sd) tt_LocalFree(sd);
    return err;
}

static WINAPI DWORD tt_AccProvHandleGetAccessInfoPerObjectType(HANDLE h, int t, const WCHAR *p, ULONG *m, void **a, ULONG *c,
                                                               void *p7, void *p8)
{
    (void)p; (void)p7; (void)p8;
    if (!h) return ERR_INVALID_HANDLE_;
    void *dacl = nullptr, *sd = nullptr;
    DWORD err = tt_ntmarta_GetSecurityInfo(h, t, DACL_SI_, nullptr, nullptr, &dacl, nullptr, &sd);
    if (err != ERR_SUCCESS_) return err;
    err = prov_access_info_from_dacl(dacl, m, a, c);
    if (sd) tt_LocalFree(sd);
    return err;
}

static WINAPI DWORD tt_AccProvGetAllRights(const WCHAR *o, int t, const WCHAR *p, void **a, void **au, void **ow, void **gr)
{
    if (!o) return ERR_INVALID_PARAMETER_;
    DWORD si = (a ? DACL_SI_ : 0u) | (au ? SACL_SI_ : 0u) | (ow ? OWNER_SI_ : 0u) | (gr ? GROUP_SI_ : 0u);
    if (!si) si = DACL_SI_;
    auto fn = ADV_FN("GetNamedSecurityInfoExW", DWORD (WINAPI *)(const WCHAR *, int, DWORD, const WCHAR *, const WCHAR *, void **, void **, void **, void **));
    return fn ? fn(o, t, si, nullptr, p, a, au, ow, gr) : ERR_CALL_NOT_IMPL_;
}

static WINAPI DWORD tt_AccProvHandleGetAllRights(HANDLE h, int t, const WCHAR *p, void **a, void **au, void **ow, void **gr)
{
    if (!h) return ERR_INVALID_HANDLE_;
    DWORD si = (a ? DACL_SI_ : 0u) | (au ? SACL_SI_ : 0u) | (ow ? OWNER_SI_ : 0u) | (gr ? GROUP_SI_ : 0u);
    if (!si) si = DACL_SI_;
    auto fn = ADV_FN("GetSecurityInfoExW", DWORD (WINAPI *)(HANDLE, int, DWORD, const WCHAR *, const WCHAR *, void **, void **, void **, void **));
    return fn ? fn(h, t, si, nullptr, p, a, au, ow, gr) : ERR_CALL_NOT_IMPL_;
}

static WINAPI DWORD tt_AccProvGetTrusteesAccess(const WCHAR *o, int t, void *tr, DWORD *m)
{
    if (!o || !tr || !m || !tt_probe_write_obj(m)) return ERR_INVALID_PARAMETER_;
    void *dacl = nullptr, *sd = nullptr;
    DWORD err = tt_ntmarta_GetNamedSecurityInfoW(o, t, DACL_SI_, nullptr, nullptr, &dacl, nullptr, &sd);
    if (err != ERR_SUCCESS_) return err;
    auto eff = ADV_FN("GetEffectiveRightsFromAclW", DWORD (WINAPI *)(void *, void *, DWORD *));
    err = eff ? eff(dacl, tr, m) : ERR_CALL_NOT_IMPL_;
    if (sd) tt_LocalFree(sd);
    return err;
}

static WINAPI DWORD tt_AccProvHandleGetTrusteesAccess(HANDLE h, int t, void *tr, DWORD *m)
{
    if (!h) return ERR_INVALID_HANDLE_;
    if (!tr || !m || !tt_probe_write_obj(m)) return ERR_INVALID_PARAMETER_;
    void *dacl = nullptr, *sd = nullptr;
    DWORD err = tt_ntmarta_GetSecurityInfo(h, t, DACL_SI_, nullptr, nullptr, &dacl, nullptr, &sd);
    if (err != ERR_SUCCESS_) return err;
    auto eff = ADV_FN("GetEffectiveRightsFromAclW", DWORD (WINAPI *)(void *, void *, DWORD *));
    err = eff ? eff(dacl, tr, m) : ERR_CALL_NOT_IMPL_;
    if (sd) tt_LocalFree(sd);
    return err;
}

static DWORD merge_alist_onto_acl(void *existing_acl, void *al, bool is_sacl, void **new_acl_out)
{
    *new_acl_out = nullptr;
    void *tmp_sd = nullptr, *tmp_acl = nullptr;
    DWORD err = alist_to_dacl_sd(al, is_sacl, &tmp_sd, &tmp_acl);
    if (err != ERR_SUCCESS_) return err;
    ULONG ecnt = 0;
    void *ents = nullptr;
    err = tt_ntmarta_GetExplicitEntriesFromAclW(tmp_acl, &ecnt, &ents);
    tt_LocalFree(tmp_sd);
    if (err != ERR_SUCCESS_) return err;
    err = tt_ntmarta_SetEntriesInAclW(ecnt, ents, existing_acl, new_acl_out);
    if (ents) tt_LocalFree(ents);
    return err;
}

static DWORD merge_and_set_rights(HANDLE h, const WCHAR *name, int t, void *a, void *au, void *ov)
{
    DWORD si = (a ? DACL_SI_ : 0u) | (au ? SACL_SI_ : 0u);
    if (!si) return ERR_INVALID_PARAMETER_;
    if (ov && !tt_mem_writable(ov, sizeof(ACTRL_OVERLAPPED_M_))) return ERR_INVALID_PARAMETER_;

    void *old_dacl = nullptr, *old_sacl = nullptr, *old_sd = nullptr;
    DWORD err = name
        ? tt_ntmarta_GetNamedSecurityInfoW(name, t, si, nullptr, nullptr, a ? &old_dacl : nullptr, au ? &old_sacl : nullptr, &old_sd)
        : tt_ntmarta_GetSecurityInfo(h, t, si, nullptr, nullptr, a ? &old_dacl : nullptr, au ? &old_sacl : nullptr, &old_sd);
    if (err != ERR_SUCCESS_) return err;

    void *new_dacl = nullptr, *new_sacl = nullptr;
    if (a) err = merge_alist_onto_acl(old_dacl, a, false, &new_dacl);
    if (err == ERR_SUCCESS_ && au) err = merge_alist_onto_acl(old_sacl, au, true, &new_sacl);
    if (old_sd) tt_LocalFree(old_sd);
    if (err != ERR_SUCCESS_) {
        if (new_dacl) tt_LocalFree(new_dacl);
        if (new_sacl) tt_LocalFree(new_sacl);
        return err;
    }

    err = name
        ? tt_ntmarta_SetNamedSecurityInfoW(const_cast<WCHAR *>(name), t, si, nullptr, nullptr, new_dacl, new_sacl)
        : tt_ntmarta_SetSecurityInfo(h, t, si, nullptr, nullptr, new_dacl, new_sacl);
    if (new_dacl) tt_LocalFree(new_dacl);
    if (new_sacl) tt_LocalFree(new_sacl);
    if (err == ERR_SUCCESS_) record_ov(ov);
    return err;
}

static WINAPI DWORD tt_AccProvGrantAccessRights(const WCHAR *o, int t, void *a, void *au, void *ov)
{
    if (!o) return ERR_INVALID_PARAMETER_;
    return merge_and_set_rights(nullptr, o, t, a, au, ov);
}

static WINAPI DWORD tt_AccProvHandleGrantAccessRights(HANDLE h, int t, void *a, void *au, void *ov)
{
    if (!h) return ERR_INVALID_HANDLE_;
    return merge_and_set_rights(h, nullptr, t, a, au, ov);
}

static DWORD check_audited_from_sacl(void *sacl, void *tr, DWORD m, BOOL *s, BOOL *f)
{
    if (!tr || !s || !f || !tt_probe_write_obj(s) || !tt_probe_write_obj(f)) return ERR_INVALID_PARAMETER_;
    *s = FALSE;
    *f = FALSE;
    auto fn = ADV_FN("GetAuditedPermissionsFromAclW", DWORD (WINAPI *)(void *, void *, DWORD *, DWORD *));
    if (!fn) return ERR_CALL_NOT_IMPL_;
    DWORD succ = 0, fail = 0;
    DWORD err = fn(sacl, tr, &succ, &fail);
    if (err != ERR_SUCCESS_) return err;
    *s = (succ & m) != 0 ? TRUE : FALSE;
    *f = (fail & m) != 0 ? TRUE : FALSE;
    return ERR_SUCCESS_;
}

static WINAPI DWORD tt_AccProvIsAccessAudited(const WCHAR *o, int t, const WCHAR *p, void *tr, DWORD m, BOOL *s, BOOL *f)
{
    (void)p;
    if (!o) return ERR_INVALID_PARAMETER_;
    void *sacl = nullptr, *sd = nullptr;
    DWORD err = tt_ntmarta_GetNamedSecurityInfoW(o, t, SACL_SI_, nullptr, nullptr, nullptr, &sacl, &sd);
    if (err != ERR_SUCCESS_) return err;
    err = check_audited_from_sacl(sacl, tr, m, s, f);
    if (sd) tt_LocalFree(sd);
    return err;
}

static WINAPI DWORD tt_AccProvHandleIsAccessAudited(HANDLE h, int t, const WCHAR *p, void *tr, DWORD m, BOOL *s, BOOL *f)
{
    (void)p;
    if (!h) return ERR_INVALID_HANDLE_;
    void *sacl = nullptr, *sd = nullptr;
    DWORD err = tt_ntmarta_GetSecurityInfo(h, t, SACL_SI_, nullptr, nullptr, nullptr, &sacl, &sd);
    if (err != ERR_SUCCESS_) return err;
    err = check_audited_from_sacl(sacl, tr, m, s, f);
    if (sd) tt_LocalFree(sd);
    return err;
}

static WINAPI DWORD tt_AccProvIsObjectAccessible(const WCHAR *o, int t)
{
    if (!o) return ERR_INVALID_PARAMETER_;
    void *sd = nullptr;
    DWORD err = tt_ntmarta_GetNamedSecurityInfoW(o, t, OWNER_SI_, nullptr, nullptr, nullptr, nullptr, &sd);
    if (sd) tt_LocalFree(sd);
    return err;
}

static WINAPI DWORD tt_AccProvHandleIsObjectAccessible(HANDLE h, int t)
{
    if (!h) return ERR_INVALID_HANDLE_;
    void *sd = nullptr;
    DWORD err = tt_ntmarta_GetSecurityInfo(h, t, OWNER_SI_, nullptr, nullptr, nullptr, nullptr, &sd);
    if (sd) tt_LocalFree(sd);
    return err;
}

static DWORD revoke_rights_impl(HANDLE h, const WCHAR *name, int t, bool audit, ULONG c, void *tr, void *ov)
{
    if (ov && !tt_mem_writable(ov, sizeof(ACTRL_OVERLAPPED_M_))) return ERR_INVALID_PARAMETER_;
    size_t tr_bytes = 0;
    if (c && (!tr || !tt::checked_mul((size_t)c, sizeof(TRUSTEE_W_M_), &tr_bytes) ||
              !tt_mem_readable(tr, tr_bytes)))
        return ERR_INVALID_PARAMETER_;
    DWORD si = audit ? SACL_SI_ : DACL_SI_;
    void *old_acl = nullptr, *sd = nullptr;
    DWORD err = name
        ? tt_ntmarta_GetNamedSecurityInfoW(name, t, si, nullptr, nullptr, audit ? nullptr : &old_acl, audit ? &old_acl : nullptr, &sd)
        : tt_ntmarta_GetSecurityInfo(h, t, si, nullptr, nullptr, audit ? nullptr : &old_acl, audit ? &old_acl : nullptr, &sd);
    if (err != ERR_SUCCESS_) return err;

    HeapBuf<EXPLICIT_ACCESS_W_M_> eas;
    if (c && !eas.alloc(c)) {
        if (sd) tt_LocalFree(sd);
        return ERR_NOT_ENOUGH_MEMORY_;
    }
    for (ULONG i = 0; i < c; i++) {
        eas.p[i].grfAccessMode = 4 /* REVOKE_ACCESS */;
        memcpy(&eas.p[i].Trustee, static_cast<const TRUSTEE_W_M_ *>(tr) + i, sizeof(eas.p[i].Trustee));
    }
    void *new_acl = nullptr;
    err = tt_ntmarta_SetEntriesInAclW(c, c ? eas.p : nullptr, old_acl, &new_acl);
    if (sd) tt_LocalFree(sd);
    if (err != ERR_SUCCESS_) return err;

    err = name
        ? tt_ntmarta_SetNamedSecurityInfoW(const_cast<WCHAR *>(name), t, si, nullptr, nullptr, audit ? nullptr : new_acl, audit ? new_acl : nullptr)
        : tt_ntmarta_SetSecurityInfo(h, t, si, nullptr, nullptr, audit ? nullptr : new_acl, audit ? new_acl : nullptr);
    if (new_acl) tt_LocalFree(new_acl);
    if (err == ERR_SUCCESS_) record_ov(ov);
    return err;
}

static WINAPI DWORD tt_AccProvRevokeAccessRights(const WCHAR *o, int t, const WCHAR *p, ULONG c, void *tr, void *ov)
{ (void)p; return o ? revoke_rights_impl(nullptr, o, t, false, c, tr, ov) : ERR_INVALID_PARAMETER_; }
static WINAPI DWORD tt_AccProvRevokeAuditRights(const WCHAR *o, int t, const WCHAR *p, ULONG c, void *tr, void *ov)
{ (void)p; return o ? revoke_rights_impl(nullptr, o, t, true, c, tr, ov) : ERR_INVALID_PARAMETER_; }
static WINAPI DWORD tt_AccProvHandleRevokeAccessRights(HANDLE h, int t, const WCHAR *p, ULONG c, void *tr, void *ov)
{ (void)p; return h ? revoke_rights_impl(h, nullptr, t, false, c, tr, ov) : ERR_INVALID_HANDLE_; }
static WINAPI DWORD tt_AccProvHandleRevokeAuditRights(HANDLE h, int t, const WCHAR *p, ULONG c, void *tr, void *ov)
{ (void)p; return h ? revoke_rights_impl(h, nullptr, t, true, c, tr, ov) : ERR_INVALID_HANDLE_; }

static WINAPI DWORD tt_AccProvSetAccessRights(const WCHAR *o, int t, DWORD si, void *ow, void *gr, void *a, void *au, void *ov)
{
    if (!o) return ERR_INVALID_PARAMETER_;
    auto fn = ADV_FN("SetNamedSecurityInfoExW", DWORD (WINAPI *)(const WCHAR *, int, DWORD, const WCHAR *, void *, void *, const WCHAR *, const WCHAR *, void *));
    return fn ? fn(o, t, si, nullptr, a, au, (const WCHAR *)ow, (const WCHAR *)gr, ov) : ERR_CALL_NOT_IMPL_;
}

static WINAPI DWORD tt_AccProvHandleSetAccessRights(HANDLE h, int t, DWORD si, void *ow, void *gr, void *a, void *au, void *ov)
{
    if (!h) return ERR_INVALID_HANDLE_;
    auto fn = ADV_FN("SetSecurityInfoExW", DWORD (WINAPI *)(HANDLE, int, DWORD, const WCHAR *, void *, void *, const WCHAR *, const WCHAR *, void *));
    return fn ? fn(h, t, si, nullptr, a, au, (const WCHAR *)ow, (const WCHAR *)gr, ov) : ERR_CALL_NOT_IMPL_;
}

static WINAPI DWORD tt_EventGuidToName(const GUID *g, void *p2, WCHAR **name)
{
    (void)p2;
    if (!name || !tt_probe_out_ptr(reinterpret_cast<void **>(name))) return ERR_INVALID_PARAMETER_;
    *name = nullptr;
    GUID gv = {};
    if (!tt_probe_read_guid(g, &gv)) return ERR_INVALID_PARAMETER_;
    WCHAR *buf = static_cast<WCHAR *>(tt_LocalAlloc(0x40 /* LPTR */, 40 * sizeof(WCHAR)));
    if (!buf) return ERR_NOT_ENOUGH_MEMORY_;
    tt_guid_format_w(gv, buf, 40, true, true);
    *name = buf;
    return ERR_SUCCESS_;
}

static WINAPI void tt_EventNameFree(WCHAR *name)
{
    if (name) tt_LocalFree(name);
}

} /* namespace */

TT_EXPORTS("ntmarta", ntmarta_dll,
    TT_X(AccConvertAccessMaskToActrlAccess),
    TT_X(AccConvertAccessToSD),
    TT_X(AccConvertAccessToSecurityDescriptor),
    TT_X(AccConvertAclToAccess),
    TT_X(AccConvertSDToAccess),
    TT_X(AccFreeIndexArray),
    TT_X(AccGetAccessForTrustee),
    TT_X(AccGetExplicitEntries),
    TT_X(AccGetInheritanceSource),
    TT_X(AccLookupAccountName),
    TT_X(AccLookupAccountSid),
    TT_X(AccLookupAccountTrustee),
    TT_X(AccProvCancelOperation),
    TT_X(AccProvGetAccessInfoPerObjectType),
    TT_X(AccProvGetAllRights),
    TT_X(AccProvGetCapabilities),
    TT_X(AccProvGetOperationResults),
    TT_X(AccProvGetTrusteesAccess),
    TT_X(AccProvGrantAccessRights),
    TT_X(AccProvHandleGetAccessInfoPerObjectType),
    TT_X(AccProvHandleGetAllRights),
    TT_X(AccProvHandleGetTrusteesAccess),
    TT_X(AccProvHandleGrantAccessRights),
    TT_X(AccProvHandleIsAccessAudited),
    TT_X(AccProvHandleIsObjectAccessible),
    TT_X(AccProvHandleRevokeAccessRights),
    TT_X(AccProvHandleRevokeAuditRights),
    TT_X(AccProvHandleSetAccessRights),
    TT_X(AccProvIsAccessAudited),
    TT_X(AccProvIsObjectAccessible),
    TT_X(AccProvRevokeAccessRights),
    TT_X(AccProvRevokeAuditRights),
    TT_X(AccProvSetAccessRights),
    TT_X(AccRewriteGetExplicitEntriesFromAcl),
    TT_X(AccRewriteGetHandleRights),
    TT_X(AccRewriteGetNamedRights),
    TT_X(AccRewriteSetEntriesInAcl),
    TT_X(AccRewriteSetHandleRights),
    TT_X(AccRewriteSetNamedRights),
    TT_X(AccSetEntriesInAList),
    TT_X(AccTreeResetNamedSecurityInfo),
    TT_X(EventGuidToName),
    TT_X(EventNameFree),
    { "GetExplicitEntriesFromAclW", (void *)tt_ntmarta_GetExplicitEntriesFromAclW },
    TT_X(GetMartaExtensionInterface),
    { "GetNamedSecurityInfoW", (void *)tt_ntmarta_GetNamedSecurityInfoW },
    { "GetSecurityInfo", (void *)tt_ntmarta_GetSecurityInfo },
    { "SetEntriesInAclW", (void *)tt_ntmarta_SetEntriesInAclW },
    { "SetNamedSecurityInfoW", (void *)tt_ntmarta_SetNamedSecurityInfoW },
    { "SetSecurityInfo", (void *)tt_ntmarta_SetSecurityInfo })
