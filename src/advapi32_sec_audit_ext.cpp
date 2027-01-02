/*
 * advapi32_sec_audit_ext.cpp: Wave ADV-1 (Topic 544) — 64 advapi32 security, ACL, SD,
 * Audit, Inheritance & Trustee exports (including all 11 shared kernelbase ∩ advapi32 exports):
 *
 *   1. AccessCheckByType*AuditAlarm* (6 — 3 shared with kernelbase):
 *      AccessCheckByTypeAndAuditAlarmA/W*, AccessCheckByTypeResultListAndAuditAlarmA/W*,
 *      AccessCheckByTypeResultListAndAuditAlarmByHandleA/W*
 *   2. Audit* (7):
 *      AuditComputeEffectivePolicyByToken, AuditLookupCategoryGuidFromCategoryId,
 *      AuditLookupCategoryIdFromCategoryGuid, AuditLookupCategoryNameA,
 *      AuditLookupSubCategoryNameA, AuditQueryGlobalSaclA, AuditSetGlobalSaclA
 *   3. SD / RMControl / AccessMask / Condition / Relative SD / Domain SDDL (10 — 6 shared):
 *      GetSecurityDescriptorRMControl*, SetSecurityDescriptorRMControl*,
 *      IsValidRelativeSecurityDescriptor*, MakeAbsoluteSD2*,
 *      QuerySecurityAccessMask*, SetSecurityAccessMask*,
 *      GetStringConditionFromBinary, ConvertSDToStringSDDomainW,
 *      ConvertSDToStringSDRootDomainA, ConvertStringSDToSDRootDomainA
 *   4. Inheritance / Tree / Trustee / ExplicitAccess / AccessList / SecurityInfoEx (33):
 *      GetInheritanceSourceA/W, FreeInheritedFromArray,
 *      TreeResetNamedSecurityInfoA, TreeSetNamedSecurityInfoA,
 *      BuildImpersonateExplicitAccessWithNameA/W, BuildImpersonateTrusteeA/W,
 *      GetMultipleTrusteeA/W, GetMultipleTrusteeOperationA/W,
 *      ConvertAccessToSecurityDescriptorA/W, ConvertSecurityDescriptorToAccessA/W,
 *      ConvertSecurityDescriptorToAccessNamedA/W, GetAccessPermissionsForObjectA/W,
 *      SetEntriesInAccessListA/W, SetEntriesInAuditListA/W,
 *      SetNamedSecurityInfoExA/W, SetSecurityInfoExA/W,
 *      TrusteeAccessToObjectA/W, CancelOverlappedAccess, GetOverlappedAccessResults
 *   5. Misc Security / Reg / Audit (8 — 2 shared with kernelbase):
 *      CveEventWrite*, RegDisablePredefinedCacheEx*, ObjectDeleteAuditAlarmA,
 *      GetMangledSiteSid, GetSiteSidFromToken, IsProcessRestricted,
 *      IsTokenUntrusted, LsaClearAuditLog
 *
 * All 64 exports are registered under TT_EXPORTS("advapi32", ...). Because
 * src/loader.cpp's visit_base_sources("kernelbase") scans advapi32 and all 11 shared
 * names are in src/kernelbase_only.inc, all 11 automatically resolve from both
 * advapi32.dll and kernelbase.dll without leaking into kernel32.dll.
 */
#include "security_internal.h"
#include "util/actrl.h"
#include "util/keep_last_error.h"
#include "util/ascii.h"
#include "util/builtin_api.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/guest_scratch.h"
#include "util/peek_len.h"
#include "util/str_conv.h"
#include "util/sysv_lock.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include "util/code_ptr.h"
#include <algorithm>
#include <cstdint>
#include <cstring>
#include <map>
#include <pthread.h>
#include <string>
#include <type_traits>
#include <vector>


namespace {

/* ------------------------------------------------------------------ constants & helpers */

constexpr DWORD ERR_SUCCESS_                 = 0;
constexpr DWORD ERR_FILE_NOT_FOUND_          = 2;
constexpr DWORD ERR_ACCESS_DENIED_           = 5;
constexpr DWORD ERR_INVALID_HANDLE_          = 6;
constexpr DWORD ERR_NOT_ENOUGH_MEMORY_       = 8;
constexpr DWORD ERR_INVALID_DATA_            = 13;
constexpr DWORD ERR_OUTOFMEMORY_             = 14;
constexpr DWORD ERR_INVALID_PARAMETER_       = 87;
constexpr DWORD ERR_CALL_NOT_IMPL_           = 120;
constexpr DWORD ERR_INSUFFICIENT_BUFFER_     = 122;
constexpr DWORD ERR_NOACCESS_                = 998;
constexpr DWORD ERR_NO_TOKEN_                = 1008;
constexpr DWORD ERR_NOT_FOUND_               = 1168;
constexpr DWORD ERR_BAD_PROVIDER_            = 1204;
constexpr DWORD ERR_UNKNOWN_REVISION_        = 1305;
constexpr DWORD ERR_NO_IMPERSONATION_TOKEN_  = 1309;
constexpr DWORD ERR_PRIVILEGE_NOT_HELD_      = 1314;
constexpr DWORD ERR_INVALID_ACL_             = 1336;
constexpr DWORD ERR_INVALID_SID_             = 1337;
constexpr DWORD ERR_INVALID_SECURITY_DESCR_  = 1338;
constexpr DWORD ERR_BAD_IMPERSONATION_LEVEL_ = 1346;
constexpr DWORD ERR_GENERIC_NOT_MAPPED_      = 1360;
constexpr DWORD ERR_BAD_DESCRIPTOR_FORMAT_   = 1361;

constexpr WORD SE_DACL_PRESENT_   = 0x0004;
constexpr WORD SE_SACL_PRESENT_   = 0x0010;
constexpr WORD SE_DACL_PROTECTED_ = 0x1000;
constexpr WORD SE_SACL_PROTECTED_ = 0x2000;
constexpr WORD SE_SELF_RELATIVE_  = 0x8000;

constexpr DWORD OWNER_SEC_INFO_             = 0x00000001u;
constexpr DWORD GROUP_SEC_INFO_             = 0x00000002u;
constexpr DWORD DACL_SEC_INFO_              = 0x00000004u;
constexpr DWORD SACL_SEC_INFO_              = 0x00000008u;
constexpr DWORD LABEL_SEC_INFO_             = 0x00000010u;
constexpr DWORD ATTRIBUTE_SEC_INFO_         = 0x00000020u;
constexpr DWORD SCOPE_SEC_INFO_             = 0x00000040u;
constexpr DWORD PROCESS_TRUST_LABEL_INFO_   = 0x00000080u;
constexpr DWORD ACCESS_FILTER_SEC_INFO_     = 0x00000100u;
constexpr DWORD BACKUP_SEC_INFO_            = 0x00010000u;
constexpr DWORD UNPROTECTED_SACL_SEC_INFO_  = 0x10000000u;
constexpr DWORD UNPROTECTED_DACL_SEC_INFO_  = 0x20000000u;
constexpr DWORD PROTECTED_SACL_SEC_INFO_    = 0x40000000u;
constexpr DWORD PROTECTED_DACL_SEC_INFO_    = 0x80000000u;

constexpr DWORD READ_CONTROL_               = 0x00020000u;
constexpr DWORD WRITE_DAC_                  = 0x00040000u;
constexpr DWORD WRITE_OWNER_                = 0x00080000u;
constexpr DWORD ACCESS_SYSTEM_SECURITY_     = 0x01000000u;

constexpr ULONG ACTRL_ACCESS_ALLOWED_       = 0x00000001u;
constexpr ULONG ACTRL_ACCESS_DENIED_        = 0x00000002u;
constexpr ULONG ACTRL_AUDIT_SUCCESS_        = 0x00000004u;
constexpr ULONG ACTRL_AUDIT_FAILURE_        = 0x00000008u;
constexpr ULONG ACTRL_ACCESS_PROTECTED_     = 0x00000001u;

constexpr ULONG TRUSTEE_ACCESS_ALLOWED_     = 0x00000001u;
constexpr ULONG TRUSTEE_ACCESS_EXPLICIT_    = 0x00000001u;

extern "C" WINAPI void *tt_LocalFree(void *h);
using SaveLastError = tt::KeepLastError;

TT_DEFINE_CACHED_API(lookup_api)

/* BaseSetLastNTError: Windows' table (bug: a short list here sent every other status to ERROR_INVALID_PARAMETER) */
static DWORD ntstatus_to_win32_sec(NTSTATUS st) { return tt_ntstatus_to_dos_error(st); }

static bool safe_read_astr(const char *s, size_t, std::string &out) { return tt_peek_guest_astr(s, out); }
static bool safe_read_wstr(const WCHAR *s, size_t, std::u16string &out) { return tt_peek_guest_wstr(s, out); }

static std::u16string to_lower_u16(const std::u16string &s) { return tt_u16_ascii_lower(s); }
using GuestScratch = tt::GuestScratchBuf;

static WCHAR *local_dup_wstr(const std::u16string &s)
{
    WCHAR *p = (WCHAR *)tt_local_alloc((s.size() + 1) * sizeof(WCHAR), false);
    if (!p) return nullptr;
    if (!s.empty()) memcpy(p, s.data(), s.size() * sizeof(WCHAR));
    p[s.size()] = 0;
    return p;
}

static char *local_dup_astr(const std::string &s)
{
    char *p = (char *)tt_local_alloc(s.size() + 1, false);
    if (!p) return nullptr;
    if (!s.empty()) memcpy(p, s.data(), s.size());
    p[s.size()] = 0;
    return p;
}

/* ------------------------------------------------------------------ ABI structures */

struct GUID_S_ {
    DWORD Data1;
    WORD  Data2;
    WORD  Data3;
    BYTE  Data4[8];
};
static_assert(sizeof(GUID_S_) == 16, "GUID ABI size");

struct AUDIT_POLICY_INFO_S_ {
    GUID_S_ AuditSubCategoryGuid;
    ULONG   AuditingInformation;
    GUID_S_ AuditCategoryGuid;
};
static_assert(sizeof(AUDIT_POLICY_INFO_S_) == 36, "AUDIT_POLICY_INFORMATION ABI size");

struct TRUSTEE_W_S_ {
    TRUSTEE_W_S_ *pMultipleTrustee;
    int MultipleTrusteeOperation;
    int TrusteeForm;
    int TrusteeType;
    WCHAR *ptstrName;
};
struct TRUSTEE_A_S_ {
    TRUSTEE_A_S_ *pMultipleTrustee;
    int MultipleTrusteeOperation;
    int TrusteeForm;
    int TrusteeType;
    char *ptstrName;
};
static_assert(sizeof(TRUSTEE_W_S_) == (TT_64 ? 32 : 20), "TRUSTEE_W ABI size");
static_assert(sizeof(TRUSTEE_A_S_) == (TT_64 ? 32 : 20), "TRUSTEE_A ABI size");

struct EXPLICIT_ACCESS_W_S_ {
    DWORD grfAccessPermissions;
    int   grfAccessMode;
    DWORD grfInheritance;
    TRUSTEE_W_S_ Trustee;
};
struct EXPLICIT_ACCESS_A_S_ {
    DWORD grfAccessPermissions;
    int   grfAccessMode;
    DWORD grfInheritance;
    TRUSTEE_A_S_ Trustee;
};
static_assert(sizeof(EXPLICIT_ACCESS_W_S_) == (TT_64 ? 48 : 32), "EXPLICIT_ACCESS_W ABI size");
static_assert(sizeof(EXPLICIT_ACCESS_A_S_) == (TT_64 ? 48 : 32), "EXPLICIT_ACCESS_A ABI size");

struct OBJECTS_AND_NAME_W_S_ {
    DWORD ObjectsPresent;
    int   ObjectType;
    WCHAR *ObjectTypeName;
    WCHAR *InheritedObjectTypeName;
    WCHAR *ptstrName;
};
struct OBJECTS_AND_NAME_A_S_ {
    DWORD ObjectsPresent;
    int   ObjectType;
    char *ObjectTypeName;
    char *InheritedObjectTypeName;
    char *ptstrName;
};
struct OBJECTS_AND_SID_S_ {
    DWORD   ObjectsPresent;
    GUID_S_ ObjectTypeGuid;
    GUID_S_ InheritedObjectTypeGuid;
    void   *pSid;
};

template <class C, class T> struct ACTRL_ACCESS_ENTRY_S_ {
    T     Trustee;
    ULONG fAccessFlags;
    DWORD Access;
    DWORD ProvSpecificAccess;
    DWORD Inheritance;
    C    *lpInheritProperty;
};
template <class C, class T> struct ACTRL_ACCESS_ENTRY_LIST_S_ {
    ULONG cEntries;
    ACTRL_ACCESS_ENTRY_S_<C, T> *pAccessList;
};
template <class C, class T> struct ACTRL_PROPERTY_ENTRY_S_ {
    C *lpProperty;
    ACTRL_ACCESS_ENTRY_LIST_S_<C, T> *pAccessEntryList;
    ULONG fListFlags;
};
template <class C, class T> struct ACTRL_ALIST_S_ {
    ULONG cEntries;
    ACTRL_PROPERTY_ENTRY_S_<C, T> *pPropertyAccessList;
};

struct ACTRL_OVERLAPPED_S_ {
    union {
        void  *Provider;
        ULONG  Reserved1;
    };
    ULONG  Reserved2;
    HANDLE hEvent;
};
static_assert(sizeof(ACTRL_OVERLAPPED_S_) == (TT_64 ? 24 : 12), "ACTRL_OVERLAPPED ABI size");

template <class C> struct ACTRL_ACCESS_INFO_S_ {
    ULONG fAccessPermission;
    C    *lpAccessPermissionName;
};
template <class C> struct ACTRL_CONTROL_INFO_S_ {
    C *lpControlId;
    C *lpControlName;
};
template <class C> struct TRUSTEE_ACCESS_S_ {
    C    *lpProperty;
    DWORD Access;
    ULONG fAccessFlags;
    ULONG fReturnedAccess;
};
template <class C> struct INHERITED_FROM_S_ {
    LONG GenerationGap;
    C   *AncestorName;
};
static_assert(sizeof(INHERITED_FROM_S_<WCHAR>) == (TT_64 ? 16 : 8), "INHERITED_FROMW ABI size");
static_assert(sizeof(INHERITED_FROM_S_<char>) == (TT_64 ? 16 : 8), "INHERITED_FROMA ABI size");

/* ================================================================== 1. AccessCheckByType*AuditAlarm* */

static bool peek_sid_snap(const void *sid, BYTE out[68], NTSTATUS *pst)
{
    if (pst) *pst = 0;
    if (!sid) return false;
    if (pst && !tt_probe_read_range(sid, 8, pst)) return false;
    BYTE hdr[8] = {};
    if (!tt_peek_copy(hdr, sid, sizeof hdr)) {
        if (pst) *pst = STATUS_ACCESS_VIOLATION;
        return false;
    }
    if (hdr[0] != 1u || hdr[1] > 15u) return false;
    size_t len = 8u + 4u * (size_t)hdr[1];
    if (pst && !tt_probe_read_range(sid, len, pst)) return false;
    if (!tt_peek_copy(out, sid, len)) {
        if (pst) *pst = STATUS_ACCESS_VIOLATION;
        return false;
    }
    if (len < 68) memset(out + len, 0, 68 - len);
    if (out[0] != 1u || out[1] != hdr[1] || !sid_valid(out)) return false;
    return true;
}

static bool peek_acl_snap(const ACL_ *acl, std::vector<BYTE> &out, NTSTATUS *pst = nullptr)
{
    out.clear();
    if (pst) *pst = 0;
    if (!acl) return false;
    if (pst && !tt_probe_read_range(acl, sizeof(ACL_), pst)) return false;
    ACL_ h{};
    if (!tt_peek_copy(&h, acl, sizeof h)) {
        if (pst) *pst = STATUS_ACCESS_VIOLATION;
        return false;
    }
    if (h.AclSize < sizeof h) return false;
    if (pst && !tt_probe_read_range(acl, h.AclSize, pst)) return false;
    if (!tt::try_vec_grow(out, h.AclSize)) {
        if (pst) *pst = (NTSTATUS)0xC0000017u /* STATUS_NO_MEMORY */;
        return false;
    }
    out.resize(h.AclSize);
    if (!tt_peek_copy(out.data(), acl, h.AclSize)) {
        out.clear();
        if (pst) *pst = STATUS_ACCESS_VIOLATION;
        return false;
    }
    memcpy(out.data(), &h, sizeof h);
    if (!acl_ok(reinterpret_cast<const ACL_ *>(out.data()), h)) {
        out.clear();
        return false;
    }
    return true;
}

static bool peek_sd_read(const void *sd, NTSTATUS *status)
{
    if (status) *status = 0;
    if (!tt_probe_read_range(sd, 4, status)) return false;
    DWORD hdr = 0;
    if (!tt_peek_copy(&hdr, sd, sizeof hdr)) {
        if (status) *status = STATUS_ACCESS_VIOLATION;
        return false;
    }
    const BYTE rev = (BYTE)hdr;
    const WORD ctrl = (WORD)(hdr >> 16);
    auto check_part = [&](const void *part, int i) -> bool {
        if (i < 2) {
            if (!tt_probe_read_range(part, 8, status)) return false;
            BYTE sh[2] = {};
            if (!tt_peek_copy(sh, part, sizeof sh)) {
                if (status) *status = STATUS_ACCESS_VIOLATION;
                return false;
            }
            if (sh[0] == 1u && sh[1] <= 15u && !tt_probe_read_range(part, 8u + 4u * (size_t)sh[1], status))
                return false;
            return true;
        }
        if (!tt_probe_read_range(part, 8, status)) return false;
        WORD sz = 0;
        if (!tt_peek_copy(&sz, (const BYTE *)part + 2, sizeof sz)) {
            if (status) *status = STATUS_ACCESS_VIOLATION;
            return false;
        }
        if (sz >= 8u && !tt_probe_read_range(part, sz, status)) return false;
        return true;
    };
    if (ctrl & SE_SELF_RELATIVE_) {
        if (!tt_probe_read_range(sd, 20, status)) return false;
        if (rev != 1u) return true;
        DWORD off[4] = {};
        if (!tt_peek_copy(off, (const BYTE *)sd + 4, sizeof off)) {
            if (status) *status = STATUS_ACCESS_VIOLATION;
            return false;
        }
        for (int i = 0; i < 4; i++)
            if (off[i] && (off[i] < 20u || (off[i] & 3u))) return true;
        const uintptr_t base = (uintptr_t)sd;
        const uintptr_t umax = tt_probe_user_max();
        for (int i = 0; i < 4; i++) {
            if (!off[i]) continue;
            if (i == 2 && !(ctrl & SE_SACL_PRESENT_)) continue;
            if (i == 3 && !(ctrl & SE_DACL_PRESENT_)) continue;
            if ((uintptr_t)off[i] > umax - base) {
                if (status) *status = STATUS_ACCESS_VIOLATION;
                return false;
            }
            if (!check_part((const BYTE *)sd + off[i], i)) return false;
        }
        return true;
    }
    constexpr size_t abs_sz = TT_64 ? 40 : 20;
    constexpr size_t ptr_off = TT_64 ? 8 : 4;
    if (!tt_probe_read_range(sd, abs_sz, status)) return false;
    if (rev != 1u) return true;
    const void *ptrs[4] = {};
    if (!tt_peek_copy(ptrs, (const BYTE *)sd + ptr_off, sizeof ptrs)) {
        if (status) *status = STATUS_ACCESS_VIOLATION;
        return false;
    }
    for (int i = 0; i < 4; i++) {
        if (!ptrs[i]) continue;
        if (i == 2 && !(ctrl & SE_SACL_PRESENT_)) continue;
        if (i == 3 && !(ctrl & SE_DACL_PRESENT_)) continue;
        if (!check_part(ptrs[i], i)) return false;
    }
    return true;
}

static bool probe_optional_wstr(const WCHAR *s, size_t) { size_t n = 0; return !s || tt_peek_len(s, &n); }
static bool probe_optional_astr(const char *s, size_t) { size_t n = 0; return !s || tt_peek_len(s, &n); }

static BOOL access_check_by_type_audit_alarm_impl(const SD_ *sd, void *self_sid, DWORD desired,
                                                  DWORD audit_type, DWORD flags,
                                                  OBJECT_TYPE_LIST_ *list, DWORD nlist,
                                                  const GENERIC_MAPPING_ *mapping,
                                                  DWORD *granted, BOOL *access_status,
                                                  BOOL *gen_on_close)
{
    (void)audit_type;
    if (!granted || !access_status || !gen_on_close ||
        !tt_mem_writable(granted, sizeof(DWORD)) ||
        !tt_mem_writable(access_status, sizeof(BOOL)) ||
        !tt_mem_writable(gen_on_close, sizeof(BOOL))) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    *gen_on_close = FALSE;
    if (!TokRef((HANDLE)(LONG_PTR)-5)) {
        tt_set_last_error(ERR_NO_TOKEN_);
        return FALSE;
    }
    if (!(flags & 0x1u /* AUDIT_ALLOW_NO_PRIVILEGE */) && !token_priv_enabled(process_token(), 21 /* SeAuditPrivilege */)) {
        tt_set_last_error(ERR_PRIVILEGE_NOT_HELD_);
        return FALSE;
    }
    *granted = 0;
    *access_status = FALSE;

    NTSTATUS pst = 0;
    if (!sd || !peek_sd_read(sd, &pst)) {
        if (sd) tt_set_last_nt_error(pst); else tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    if (self_sid) {
        BYTE sid_snap[68];
        if (!peek_sid_snap(self_sid, sid_snap, &pst)) {
            if (pst) tt_set_last_nt_error(pst);
            else tt_set_last_error(ERR_INVALID_SID_);
            return FALSE;
        }
    }
    if (!mapping || !tt_mem_readable(mapping, sizeof(*mapping))) {
        tt_set_last_error(mapping ? ERR_NOACCESS_ : ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    if (nlist > 0) {
        size_t lbytes = 0;
        if (!list || !tt::checked_mul((size_t)nlist, sizeof(OBJECT_TYPE_LIST_), &lbytes) ||
            !tt_mem_readable(list, lbytes)) {
            tt_set_last_error(list ? ERR_NOACCESS_ : ERR_INVALID_PARAMETER_);
            return FALSE;
        }
        for (DWORD i = 0; i < nlist; i++) {
            const GUID *ot = nullptr;
            if (!tt_probe_peek_copy(&ot, &list[i].ObjectType, sizeof ot) ||
                (ot && !tt_mem_readable(ot, 16))) {
                tt_set_last_error(ERR_NOACCESS_);
                return FALSE;
            }
        }
    }

    typedef BOOL (WINAPI *acbt_t)(SD_ *, void *, HANDLE, DWORD, OBJECT_TYPE_LIST_ *, DWORD,
                                  const GENERIC_MAPPING_ *, void *, DWORD *, DWORD *, BOOL *);
    auto acbt = lookup_api<acbt_t>("advapi32", "AccessCheckByType");
    if (!acbt) {
        tt_set_last_error(ERR_CALL_NOT_IMPL_);
        return FALSE;
    }
    /* Allocate priv_buf + priv_len on guest heap so tt_probe_write_range (<= tt_probe_user_max()) succeeds on non-LAA i386. */
    GuestScratch scratch(512 + sizeof(DWORD));
    if (!scratch.ptr) {
        tt_set_last_error(ERR_NOT_ENOUGH_MEMORY_);
        return FALSE;
    }
    BYTE *priv_buf = scratch.ptr;
    DWORD *priv_len = reinterpret_cast<DWORD *>(priv_buf + 512);
    *priv_len = 512;
    BOOL ok = acbt(const_cast<SD_ *>(sd), self_sid, (HANDLE)(LONG_PTR)-5 /* NtCurrentThreadToken */,
                   desired, list, nlist, mapping, priv_buf, priv_len, granted, access_status);
    if (ok) *gen_on_close = FALSE;
    return ok;
}

static BOOL access_check_by_type_rl_audit_impl(HANDLE tok_h,
                                               const SD_ *sd, void *self_sid, DWORD desired,
                                               DWORD audit_type, DWORD flags,
                                               const OBJECT_TYPE_LIST_ *list, DWORD nlist,
                                               const GENERIC_MAPPING_ *mapping,
                                               DWORD *granted_list, DWORD *status_list,
                                               BOOL *gen_on_close)
{
    (void)audit_type;
    if (!gen_on_close || !tt_mem_writable(gen_on_close, sizeof(BOOL))) {
        tt_set_last_error(gen_on_close ? ERR_NOACCESS_ : ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    *gen_on_close = FALSE;
    if (!list || !nlist || !granted_list || !status_list || !sd || !mapping) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    if (tok_h == (HANDLE)(LONG_PTR)-5 && !TokRef((HANDLE)(LONG_PTR)-5)) {
        tt_set_last_error(ERR_NO_TOKEN_);
        return FALSE;
    }
    if (!(flags & 0x1u /* AUDIT_ALLOW_NO_PRIVILEGE */) && !token_priv_enabled(process_token(), 21 /* SeAuditPrivilege */)) {
        tt_set_last_error(ERR_PRIVILEGE_NOT_HELD_);
        return FALSE;
    }
    size_t out_bytes = 0;
    if (!tt::checked_mul((size_t)nlist, sizeof(DWORD), &out_bytes) ||
        !tt_mem_writable(granted_list, out_bytes) ||
        !tt_mem_writable(status_list, out_bytes)) {
        tt_set_last_error(ERR_NOACCESS_);
        return FALSE;
    }
    if (self_sid) {
        NTSTATUS pst = 0;
        BYTE sid_snap[68];
        if (!peek_sid_snap(self_sid, sid_snap, &pst)) {
            if (pst) tt_set_last_nt_error(pst);
            else tt_set_last_error(ERR_INVALID_SID_);
            return FALSE;
        }
    }
    /* Allocate priv_buf, priv_len, and nt_st on guest heap so tt_probe_write_range succeeds on non-LAA i386. */
    size_t st_bytes = 0, scratch_sz = 0;
    if (!tt::checked_mul((size_t)nlist, sizeof(NTSTATUS_S), &st_bytes) ||
        !tt::checked_add(512 + sizeof(ULONG), st_bytes, &scratch_sz)) {
        tt_set_last_error(ERR_NOT_ENOUGH_MEMORY_);
        return FALSE;
    }
    GuestScratch scratch(scratch_sz);
    if (!scratch.ptr) {
        tt_set_last_error(ERR_NOT_ENOUGH_MEMORY_);
        return FALSE;
    }
    BYTE *priv_buf = scratch.ptr;
    ULONG *priv_len = reinterpret_cast<ULONG *>(priv_buf + 512);
    *priv_len = 512;
    NTSTATUS_S *nt_st = reinterpret_cast<NTSTATUS_S *>(priv_buf + 512 + sizeof(ULONG));
    NTSTATUS_S st = nt_access_check_result_list(sd, self_sid, tok_h, desired, list, nlist, mapping,
                                                priv_buf, priv_len, granted_list, nt_st);
    if (st != 0) {
        tt_set_last_nt_error((NTSTATUS)st);
        return FALSE;
    }
    for (DWORD i = 0; i < nlist; i++)
        status_list[i] = nt_st[i] ? ntstatus_to_win32_sec((NTSTATUS)nt_st[i]) : ERR_SUCCESS_;
    *gen_on_close = FALSE;
    return TRUE;
}

static WINAPI BOOL tt_AccessCheckByTypeAndAuditAlarmW(const WCHAR *subsys, void *handle_id,
                                                      const WCHAR *obj_type, const WCHAR *obj_name,
                                                      SD_ *sd, void *self_sid, DWORD desired,
                                                      DWORD audit_type, DWORD flags,
                                                      OBJECT_TYPE_LIST_ *list, DWORD nlist,
                                                      const GENERIC_MAPPING_ *mapping, BOOL creation,
                                                      DWORD *granted, BOOL *access_status,
                                                      BOOL *gen_on_close)
{
    (void)handle_id; (void)creation;
    std::u16string s;
    if (!safe_read_wstr(subsys, 2048, s) || !probe_optional_wstr(obj_type, 2048) ||
        !probe_optional_wstr(obj_name, 2048)) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    return access_check_by_type_audit_alarm_impl(sd, self_sid, desired, audit_type, flags,
                                                 list, nlist, mapping, granted, access_status,
                                                 gen_on_close);
}

static WINAPI BOOL tt_AccessCheckByTypeAndAuditAlarmA(const char *subsys, void *handle_id,
                                                      const char *obj_type, const char *obj_name,
                                                      SD_ *sd, void *self_sid, DWORD desired,
                                                      DWORD audit_type, DWORD flags,
                                                      OBJECT_TYPE_LIST_ *list, DWORD nlist,
                                                      const GENERIC_MAPPING_ *mapping, BOOL creation,
                                                      DWORD *granted, BOOL *access_status,
                                                      BOOL *gen_on_close)
{
    (void)handle_id; (void)creation;
    std::string s;
    if (!safe_read_astr(subsys, 2048, s) || !probe_optional_astr(obj_type, 2048) ||
        !probe_optional_astr(obj_name, 2048)) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    return access_check_by_type_audit_alarm_impl(sd, self_sid, desired, audit_type, flags,
                                                 list, nlist, mapping, granted, access_status,
                                                 gen_on_close);
}

static WINAPI BOOL tt_AccessCheckByTypeResultListAndAuditAlarmW(const WCHAR *subsys, void *handle_id,
                                                                const WCHAR *obj_type, const WCHAR *obj_name,
                                                                SD_ *sd, void *self_sid, DWORD desired,
                                                                DWORD audit_type, DWORD flags,
                                                                OBJECT_TYPE_LIST_ *list, DWORD nlist,
                                                                const GENERIC_MAPPING_ *mapping, BOOL creation,
                                                                DWORD *granted_list, DWORD *status_list,
                                                                BOOL *gen_on_close)
{
    (void)handle_id; (void)creation;
    std::u16string s;
    if (!safe_read_wstr(subsys, 2048, s) || !probe_optional_wstr(obj_type, 2048) ||
        !probe_optional_wstr(obj_name, 2048)) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    return access_check_by_type_rl_audit_impl((HANDLE)(LONG_PTR)-5, sd, self_sid, desired,
                                              audit_type, flags, list, nlist, mapping,
                                              granted_list, status_list, gen_on_close);
}

static WINAPI BOOL tt_AccessCheckByTypeResultListAndAuditAlarmA(const char *subsys, void *handle_id,
                                                                const char *obj_type, const char *obj_name,
                                                                SD_ *sd, void *self_sid, DWORD desired,
                                                                DWORD audit_type, DWORD flags,
                                                                OBJECT_TYPE_LIST_ *list, DWORD nlist,
                                                                const GENERIC_MAPPING_ *mapping, BOOL creation,
                                                                DWORD *granted_list, DWORD *status_list,
                                                                BOOL *gen_on_close)
{
    (void)handle_id; (void)creation;
    std::string s;
    if (!safe_read_astr(subsys, 2048, s) || !probe_optional_astr(obj_type, 2048) ||
        !probe_optional_astr(obj_name, 2048)) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    return access_check_by_type_rl_audit_impl((HANDLE)(LONG_PTR)-5, sd, self_sid, desired,
                                              audit_type, flags, list, nlist, mapping,
                                              granted_list, status_list, gen_on_close);
}

static WINAPI BOOL tt_AccessCheckByTypeResultListAndAuditAlarmByHandleW(const WCHAR *subsys, void *handle_id,
                                                                        HANDLE client_token,
                                                                        const WCHAR *obj_type, const WCHAR *obj_name,
                                                                        SD_ *sd, void *self_sid, DWORD desired,
                                                                        DWORD audit_type, DWORD flags,
                                                                        OBJECT_TYPE_LIST_ *list, DWORD nlist,
                                                                        const GENERIC_MAPPING_ *mapping, BOOL creation,
                                                                        DWORD *granted_list, DWORD *status_list,
                                                                        BOOL *gen_on_close)
{
    (void)handle_id; (void)creation;
    std::u16string s;
    if (!safe_read_wstr(subsys, 2048, s) || !probe_optional_wstr(obj_type, 2048) ||
        !probe_optional_wstr(obj_name, 2048)) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    return access_check_by_type_rl_audit_impl(client_token, sd, self_sid, desired,
                                              audit_type, flags, list, nlist, mapping,
                                              granted_list, status_list, gen_on_close);
}

static WINAPI BOOL tt_AccessCheckByTypeResultListAndAuditAlarmByHandleA(const char *subsys, void *handle_id,
                                                                        HANDLE client_token,
                                                                        const char *obj_type, const char *obj_name,
                                                                        SD_ *sd, void *self_sid, DWORD desired,
                                                                        DWORD audit_type, DWORD flags,
                                                                        OBJECT_TYPE_LIST_ *list, DWORD nlist,
                                                                        const GENERIC_MAPPING_ *mapping, BOOL creation,
                                                                        DWORD *granted_list, DWORD *status_list,
                                                                        BOOL *gen_on_close)
{
    (void)handle_id; (void)creation;
    std::string s;
    if (!safe_read_astr(subsys, 2048, s) || !probe_optional_astr(obj_type, 2048) ||
        !probe_optional_astr(obj_name, 2048)) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    return access_check_by_type_rl_audit_impl(client_token, sd, self_sid, desired,
                                              audit_type, flags, list, nlist, mapping,
                                              granted_list, status_list, gen_on_close);
}

/* ================================================================== 2. Audit* (7) */

/* Matches kAuditCats in src/eat_grouped_sat.cpp (POLICY_AUDIT_EVENT_TYPE 0..8). */
static const GUID_S_ kAuditCatGuids[9] = {
    { 0x69979848u, 0x797Au, 0x11D9u, { 0xBE, 0xD3, 0x50, 0x50, 0x54, 0x50, 0x30, 0x30 } }, /* 0: System */
    { 0x69979849u, 0x797Au, 0x11D9u, { 0xBE, 0xD3, 0x50, 0x50, 0x54, 0x50, 0x30, 0x30 } }, /* 1: Logon/Logoff */
    { 0x6997984Au, 0x797Au, 0x11D9u, { 0xBE, 0xD3, 0x50, 0x50, 0x54, 0x50, 0x30, 0x30 } }, /* 2: Object Access */
    { 0x6997984Bu, 0x797Au, 0x11D9u, { 0xBE, 0xD3, 0x50, 0x50, 0x54, 0x50, 0x30, 0x30 } }, /* 3: Privilege Use */
    { 0x6997984Cu, 0x797Au, 0x11D9u, { 0xBE, 0xD3, 0x50, 0x50, 0x54, 0x50, 0x30, 0x30 } }, /* 4: Detailed Tracking */
    { 0x6997984Du, 0x797Au, 0x11D9u, { 0xBE, 0xD3, 0x50, 0x50, 0x54, 0x50, 0x30, 0x30 } }, /* 5: Policy Change */
    { 0x6997984Eu, 0x797Au, 0x11D9u, { 0xBE, 0xD3, 0x50, 0x50, 0x54, 0x50, 0x30, 0x30 } }, /* 6: Account Management */
    { 0x6997984Fu, 0x797Au, 0x11D9u, { 0xBE, 0xD3, 0x50, 0x50, 0x54, 0x50, 0x30, 0x30 } }, /* 7: DS Access */
    { 0x69979850u, 0x797Au, 0x11D9u, { 0xBE, 0xD3, 0x50, 0x50, 0x54, 0x50, 0x30, 0x30 } }, /* 8: Account Logon */
};

static WINAPI BOOLEAN tt_AuditComputeEffectivePolicyByToken(HANDLE hToken,
                                                            const GUID_S_ *sub_guids,
                                                            ULONG count,
                                                            AUDIT_POLICY_INFO_S_ **pp_policy)
{
    size_t gbytes = 0;
    if (!sub_guids || count == 0 || !pp_policy ||
        !tt_mem_writable(pp_policy, sizeof(*pp_policy)) ||
        !tt::checked_mul((size_t)count, sizeof(GUID_S_), &gbytes) ||
        !tt_mem_readable(sub_guids, gbytes)) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    *pp_policy = nullptr;
    TokRef tk(hToken, 0x8 /* TOKEN_QUERY */);
    if (tk.fail()) return FALSE;

    sid_buf usid = {};
    {
        tt::SysvScopedLock lk(tk->lock);
        usid = token_user_sid(tk.t);
    }
    typedef BOOLEAN (WINAPI *acebs_t)(const void *, const GUID_S_ *, ULONG, AUDIT_POLICY_INFO_S_ **);
    auto fn = lookup_api<acebs_t>("sechost", "AuditComputeEffectivePolicyBySid");
    if (!fn) {
        tt_set_last_error(ERR_CALL_NOT_IMPL_);
        return FALSE;
    }
    return fn(usid.b, sub_guids, count, pp_policy);
}

static WINAPI BOOLEAN tt_AuditLookupCategoryGuidFromCategoryId(int cat_id, GUID_S_ *out_guid)
{
    if (!out_guid || !tt_mem_writable(out_guid, sizeof(*out_guid))) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    if (cat_id < 0 || cat_id >= 9) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    memcpy(out_guid, &kAuditCatGuids[cat_id], sizeof(GUID_S_));
    return TRUE;
}

static WINAPI BOOLEAN tt_AuditLookupCategoryIdFromCategoryGuid(const GUID_S_ *cat_guid, int *out_id)
{
    GUID_S_ g = {};
    if (!tt_probe_read_guid(cat_guid, &g) ||
        !out_id || !tt_mem_writable(out_id, sizeof(*out_id))) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    for (int i = 0; i < 9; i++) {
        if (memcmp(&g, &kAuditCatGuids[i], sizeof(GUID_S_)) == 0) {
            *out_id = i;
            return TRUE;
        }
    }
    tt_set_last_error(ERR_INVALID_PARAMETER_);
    return FALSE;
}

using audit_lookup_w_fn_t = BOOLEAN (WINAPI *)(const GUID_S_ *, WCHAR **);
static BOOLEAN audit_lookup_name_a_via_w(audit_lookup_w_fn_t wfn, const GUID_S_ *guid, char **ppsz_name)
{
    GUID_S_ g = {};
    if (!tt_probe_read_guid(guid, &g) || !ppsz_name ||
        !tt_mem_writable(ppsz_name, sizeof(*ppsz_name))) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    char *zero = nullptr;
    if (!tt_poke_copy(ppsz_name, &zero, sizeof zero)) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    if (!wfn) {
        tt_set_last_error(ERR_CALL_NOT_IMPL_);
        return FALSE;
    }
    WCHAR *wstr = nullptr;
    if (!wfn(&g, &wstr) || !wstr) return FALSE;
    std::u16string u16;
    safe_read_wstr(wstr, 1024, u16);
    tt_heap_free(wstr);
    std::string ansi = tt_u16_to_acp(u16);
    /* Must be AuditFree-compatible (guest heap). */
    char *out = (char *)tt_heap_alloc(ansi.size() + 1, false);
    if (!out) {
        tt_set_last_error(ERR_OUTOFMEMORY_);
        return FALSE;
    }
    memcpy(out, ansi.c_str(), ansi.size() + 1);
    if (!tt_poke_copy(ppsz_name, &out, sizeof out)) {
        tt_heap_free(out);
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOLEAN tt_AuditLookupCategoryNameA(const GUID_S_ *cat_guid, char **ppsz_name)
{
    return audit_lookup_name_a_via_w(lookup_api<audit_lookup_w_fn_t>("sechost", "AuditLookupCategoryNameW"), cat_guid, ppsz_name);
}

static WINAPI BOOLEAN tt_AuditLookupSubCategoryNameA(const GUID_S_ *sub_guid, char **ppsz_name)
{
    return audit_lookup_name_a_via_w(lookup_api<audit_lookup_w_fn_t>("sechost", "AuditLookupSubCategoryNameW"), sub_guid, ppsz_name);
}

static WINAPI BOOLEAN tt_AuditQueryGlobalSaclA(const char *obj_type, ACL_ **pp_acl)
{
    std::string a;
    bool oom = false;
    if (!tt_peek_guest_astr(obj_type, a, false, &oom) || a.empty() || !pp_acl || !tt_mem_writable(pp_acl, sizeof(*pp_acl))) {
        tt_set_last_error(oom ? ERR_NOT_ENOUGH_MEMORY_ : ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    ACL_ *zero = nullptr;
    if (!tt_poke_copy(pp_acl, &zero, sizeof zero)) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    std::u16string w;
    if (!tt_acp_to_u16(a, w)) {
        tt_set_last_error(ERR_NOT_ENOUGH_MEMORY_);
        return FALSE;
    }
    typedef BOOLEAN (WINAPI *wfn_t)(const WCHAR *, void **);
    auto wfn = lookup_api<wfn_t>("sechost", "AuditQueryGlobalSaclW");
    if (!wfn) {
        tt_set_last_error(ERR_CALL_NOT_IMPL_);
        return FALSE;
    }
    return wfn(reinterpret_cast<const WCHAR *>(w.c_str()), reinterpret_cast<void **>(pp_acl));
}

static WINAPI BOOLEAN tt_AuditSetGlobalSaclA(const char *obj_type, ACL_ *p_acl)
{
    std::string a;
    bool oom = false;
    if (!tt_peek_guest_astr(obj_type, a, false, &oom) || a.empty()) {
        tt_set_last_error(oom ? ERR_NOT_ENOUGH_MEMORY_ : ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    std::vector<BYTE> acl_snap;
    if (p_acl) {
        NTSTATUS pst = 0;
        if (!peek_acl_snap(p_acl, acl_snap, &pst)) {
            if (pst) tt_set_last_nt_error(pst);
            else tt_set_last_error(ERR_INVALID_ACL_);
            return FALSE;
        }
    }
    std::u16string w;
    if (!tt_acp_to_u16(a, w)) {
        tt_set_last_error(ERR_NOT_ENOUGH_MEMORY_);
        return FALSE;
    }
    typedef BOOLEAN (WINAPI *wfn_t)(const WCHAR *, void *);
    auto wfn = lookup_api<wfn_t>("sechost", "AuditSetGlobalSaclW");
    if (!wfn) {
        tt_set_last_error(ERR_CALL_NOT_IMPL_);
        return FALSE;
    }
    return wfn(reinterpret_cast<const WCHAR *>(w.c_str()), p_acl ? acl_snap.data() : nullptr);
}

/* ================================================================== 3. SD / RMControl / AccessMask / Condition / Domain SDDL (10) */

static WINAPI DWORD tt_GetSecurityDescriptorRMControl(const SD_ *sd, BYTE *rm_ctrl)
{
    SaveLastError sle;
    typedef BOOLEAN (WINAPI *rtl_t)(const SD_ *, BYTE *);
    auto fn = lookup_api<rtl_t>("ntdll", "RtlGetSecurityDescriptorRMControl");
    if (!fn) return ERR_CALL_NOT_IMPL_;
    if (rm_ctrl && !tt_mem_writable(rm_ctrl, sizeof(*rm_ctrl))) return ERR_INVALID_PARAMETER_;
    return fn(sd, rm_ctrl) ? ERR_SUCCESS_ : ERR_INVALID_DATA_;
}

static WINAPI DWORD tt_SetSecurityDescriptorRMControl(SD_ *sd, const BYTE *rm_ctrl)
{
    SaveLastError sle;
    if (!sd || !tt_mem_writable(sd, 20 /* sizeof(SECURITY_DESCRIPTOR_RELATIVE) */))
        return ERR_INVALID_PARAMETER_;
    BYTE rev = 0;
    if (!tt_peek_copy(&rev, &sd->Revision, sizeof rev)) return ERR_INVALID_PARAMETER_;
    if (rev != 1) return ERR_UNKNOWN_REVISION_;
    BYTE rm_tmp = 0;
    if (rm_ctrl && !tt_peek_copy(&rm_tmp, rm_ctrl, sizeof rm_tmp))
        return ERR_INVALID_PARAMETER_;
    typedef void (WINAPI *rtl_t)(SD_ *, const BYTE *);
    auto fn = lookup_api<rtl_t>("ntdll", "RtlSetSecurityDescriptorRMControl");
    if (!fn) return ERR_CALL_NOT_IMPL_;
    fn(sd, rm_ctrl);
    return ERR_SUCCESS_;
}

static WINAPI BOOL tt_IsValidRelativeSecurityDescriptor(const SD_ *sd, ULONG len, DWORD req_info)
{
    typedef BOOLEAN (WINAPI *rtl_t)(const SD_ *, ULONG, DWORD);
    auto fn = lookup_api<rtl_t>("ntdll", "RtlValidRelativeSecurityDescriptor");
    if (!fn) {
        tt_set_last_error(ERR_CALL_NOT_IMPL_);
        return FALSE;
    }
    if (!fn(sd, len, req_info)) {
        tt_set_last_error(ERR_INVALID_SECURITY_DESCR_);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_MakeAbsoluteSD2(SD_ *sd, DWORD *buf_size)
{
    typedef NTSTATUS (WINAPI *rtl_t)(SD_ *, ULONG *);
    auto fn = lookup_api<rtl_t>("ntdll", "RtlSelfRelativeToAbsoluteSD2");
    if (!fn) {
        tt_set_last_error(ERR_CALL_NOT_IMPL_);
        return FALSE;
    }
    NTSTATUS st = fn(sd, reinterpret_cast<ULONG *>(buf_size));
    if (st != 0) {
        tt_set_last_nt_error(st);
        return FALSE;
    }
    return TRUE;
}

static WINAPI void tt_QuerySecurityAccessMask(DWORD sec_info, DWORD *desired_access)
{
    SaveLastError sle;
    if (!desired_access || !tt_mem_writable(desired_access, sizeof(*desired_access))) return;
    DWORD mask = 0;
    constexpr DWORD kReadCtrlBits =
        OWNER_SEC_INFO_ | GROUP_SEC_INFO_ | DACL_SEC_INFO_ | LABEL_SEC_INFO_ |
        ATTRIBUTE_SEC_INFO_ | SCOPE_SEC_INFO_ | PROCESS_TRUST_LABEL_INFO_ |
        ACCESS_FILTER_SEC_INFO_ | BACKUP_SEC_INFO_;
    if (sec_info & kReadCtrlBits) mask |= READ_CONTROL_;
    if (sec_info & (SACL_SEC_INFO_ | BACKUP_SEC_INFO_)) mask |= ACCESS_SYSTEM_SECURITY_;
    *desired_access = mask;
}

static WINAPI void tt_SetSecurityAccessMask(DWORD sec_info, DWORD *desired_access)
{
    SaveLastError sle;
    if (!desired_access || !tt_mem_writable(desired_access, sizeof(*desired_access))) return;
    DWORD mask = 0;
    constexpr DWORD kWriteOwnerBits =
        OWNER_SEC_INFO_ | GROUP_SEC_INFO_ | LABEL_SEC_INFO_ | BACKUP_SEC_INFO_;
    constexpr DWORD kWriteDaclBits =
        DACL_SEC_INFO_ | ATTRIBUTE_SEC_INFO_ | PROTECTED_DACL_SEC_INFO_ |
        UNPROTECTED_DACL_SEC_INFO_ | BACKUP_SEC_INFO_;
    constexpr DWORD kSysSecBits =
        SACL_SEC_INFO_ | SCOPE_SEC_INFO_ | PROCESS_TRUST_LABEL_INFO_ |
        ACCESS_FILTER_SEC_INFO_ | PROTECTED_SACL_SEC_INFO_ |
        UNPROTECTED_SACL_SEC_INFO_ | BACKUP_SEC_INFO_;
    if (sec_info & kWriteOwnerBits) mask |= WRITE_OWNER_;
    if (sec_info & kWriteDaclBits)  mask |= WRITE_DAC_;
    if (sec_info & kSysSecBits)     mask |= ACCESS_SYSTEM_SECURITY_;
    *desired_access = mask;
}

static WINAPI BOOL tt_GetStringConditionFromBinary(const BYTE *bin_cond, DWORD bin_size,
                                                   DWORD flags, WCHAR **str_out)
{
    (void)flags;
    if (!str_out || !tt_mem_writable(str_out, sizeof(*str_out))) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    *str_out = nullptr;
    if (!bin_cond || bin_size < 4 || !tt_mem_readable(bin_cond, bin_size)) {
        tt_set_last_error(bin_cond && bin_size >= 4 ? ERR_NOACCESS_ : ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    tt::TryBuf copy;
    {
        BYTE chunk[2048];
        for (size_t off = 0; off < bin_size; ) {
            size_t take = bin_size - off < sizeof(chunk) ? bin_size - off : sizeof(chunk);
            if (!tt_peek_copy(chunk, (const BYTE *)bin_cond + off, take)) {
                tt_set_last_error(ERR_NOACCESS_);
                return FALSE;
            }
            if (!copy.append(chunk, take)) {
                tt_set_last_error(ERR_NOT_ENOUGH_MEMORY_);
                return FALSE;
            }
            off += take;
        }
    }
    std::string cond_str;
    if (!cond::decompile(reinterpret_cast<const BYTE *>(copy.data()), copy.size(), cond_str)) {
        tt_set_last_error(ERR_INVALID_DATA_);
        return FALSE;
    }
    std::u16string u16 = tt_utf8_to_u16(cond_str);
    WCHAR *w = local_dup_wstr(u16);
    if (!w) {
        tt_set_last_error(ERR_NOT_ENOUGH_MEMORY_);
        return FALSE;
    }
    *str_out = w;
    return TRUE;
}

/* an optional SID that is there must be readable and valid; false: the last error is set */
static bool probe_optional_sid(const void *sid)
{
    if (!sid) return true;
    NTSTATUS pst = 0;
    BYTE sid_snap[68];
    if (!peek_sid_snap(sid, sid_snap, &pst)) {
        if (pst) tt_set_last_nt_error(pst);
        else tt_set_last_error(ERR_INVALID_SID_);
        return false;
    }
    return true;
}

static WINAPI BOOL tt_ConvertSDToStringSDDomainW(const void *dom_sid, const void *root_sid,
                                                 const SD_ *sd, DWORD rev, DWORD sec_info,
                                                 WCHAR **str_sd, ULONG *str_len)
{
    if (!probe_optional_sid(dom_sid) || !probe_optional_sid(root_sid)) return FALSE;
    NTSTATUS pst = 0;
    if (!sd || !peek_sd_read(sd, &pst)) {
        if (sd) tt_set_last_nt_error(pst); else tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    if (!str_sd || !tt_mem_writable(str_sd, sizeof(*str_sd)) ||
        (str_len && !tt_mem_writable(str_len, sizeof(*str_len)))) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    typedef BOOL (WINAPI *fn_t)(const SD_ *, DWORD, DWORD, WCHAR **, ULONG *);
    auto fn = lookup_api<fn_t>("advapi32", "ConvertSecurityDescriptorToStringSecurityDescriptorW");
    if (!fn) {
        tt_set_last_error(ERR_CALL_NOT_IMPL_);
        return FALSE;
    }
    return fn(sd, rev, sec_info, str_sd, str_len);
}

static WINAPI BOOL tt_ConvertSDToStringSDRootDomainA(const void *root_sid, const SD_ *sd,
                                                     DWORD rev, DWORD sec_info,
                                                     char **str_sd, ULONG *str_len)
{
    if (!probe_optional_sid(root_sid)) return FALSE;
    NTSTATUS pst = 0;
    if (!sd || !peek_sd_read(sd, &pst)) {
        if (sd) tt_set_last_nt_error(pst); else tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    if (!str_sd || !tt_mem_writable(str_sd, sizeof(*str_sd)) ||
        (str_len && !tt_mem_writable(str_len, sizeof(*str_len)))) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    typedef BOOL (WINAPI *fn_t)(const SD_ *, DWORD, DWORD, char **, ULONG *);
    auto fn = lookup_api<fn_t>("advapi32", "ConvertSecurityDescriptorToStringSecurityDescriptorA");
    if (!fn) {
        tt_set_last_error(ERR_CALL_NOT_IMPL_);
        return FALSE;
    }
    return fn(sd, rev, sec_info, str_sd, str_len);
}

static WINAPI BOOL tt_ConvertStringSDToSDRootDomainA(const void *root_sid, const char *str_sd,
                                                     DWORD rev, void **sd_out, ULONG *sd_size)
{
    if (!probe_optional_sid(root_sid)) return FALSE;
    std::string s;
    if (!safe_read_astr(str_sd, 0, s) ||
        !sd_out || !tt_mem_writable(sd_out, sizeof(*sd_out)) ||
        (sd_size && !tt_mem_writable(sd_size, sizeof(*sd_size)))) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    typedef BOOL (WINAPI *fn_t)(const char *, DWORD, void **, ULONG *);
    auto fn = lookup_api<fn_t>("advapi32", "ConvertStringSecurityDescriptorToSecurityDescriptorA");
    if (!fn) {
        tt_set_last_error(ERR_CALL_NOT_IMPL_);
        return FALSE;
    }
    return fn(s.c_str(), rev, sd_out, sd_size);
}

/* ================================================================== 4. Inheritance / Tree / Trustee / MARTA (33) */

/* ---- 4a. Trustee / ExplicitAccess helpers ---- */

static bool parse_sid_text(const std::string &s, sid_buf &out)
{
    if (s.size() < 4 || (s[0] != 'S' && s[0] != 's') || s[1] != '-') return false;
    const char *p = s.c_str();
    sid_buf tmp = {};
    if (!sddl_sid(p, &tmp) || *p != '\0') return false;
    out = tmp;
    return true;
}

static bool resolve_account_or_sid_u16(const std::u16string &text, sid_buf &out)
{
    if (text.empty()) return false;
    std::string a = tt_u16_to_acp(text);
    if (parse_sid_text(a, out)) return true;
    if (to_lower_u16(text) == u"current_user") {
        out = user_sid();
        return true;
    }
    DWORD sl = sizeof(out.b), dl = 64;
    WCHAR dom[64] = {};
    int use = 0;
    if (tt_LookupAccountNameW(nullptr, reinterpret_cast<const WCHAR *>(text.c_str()),
                              out.b, &sl, dom, &dl, &use))
        return true;
    if (tt_get_last_error() == ERR_INSUFFICIENT_BUFFER_ && dl > 64 && sl <= sizeof(out.b)) {
        std::vector<WCHAR> dyn_dom;
        if (!tt::try_vec_grow(dyn_dom, dl)) return false;
        dyn_dom.resize(dl);
        sl = sizeof(out.b);
        return tt_LookupAccountNameW(nullptr, reinterpret_cast<const WCHAR *>(text.c_str()),
                                     out.b, &sl, dyn_dom.data(), &dl, &use) != FALSE;
    }
    return false;
}

template <class C, class T>
static bool resolve_trustee_sid(const T *t, sid_buf &out)
{
    T tr = {};
    if (!t || !tt_mem_readable(t, sizeof(*t)) || !tt_probe_peek_copy(&tr, t, sizeof tr)) return false;
    if (!tr.ptstrName) return false;
    if (tr.TrusteeForm == 0 /* TRUSTEE_IS_SID */) {
        NTSTATUS pst = 0;
        return peek_sid_snap(tr.ptstrName, out.b, &pst);
    }
    if (tr.TrusteeForm == 3 /* TRUSTEE_IS_OBJECTS_AND_SID */) {
        OBJECTS_AND_SID_S_ os = {};
        if (!tt_mem_readable(tr.ptstrName, sizeof(OBJECTS_AND_SID_S_)) ||
            !tt_probe_peek_copy(&os, tr.ptstrName, sizeof os))
            return false;
        NTSTATUS pst = 0;
        return peek_sid_snap(os.pSid, out.b, &pst);
    }
    const C *name = nullptr;
    if (tr.TrusteeForm == 1 /* TRUSTEE_IS_NAME */) {
        name = tr.ptstrName;
    } else if (tr.TrusteeForm == 4 /* TRUSTEE_IS_OBJECTS_AND_NAME */) {
        using ON = typename std::conditional<std::is_same_v<C, WCHAR>, OBJECTS_AND_NAME_W_S_, OBJECTS_AND_NAME_A_S_>::type;
        ON on = {};
        if (!tt_mem_readable(tr.ptstrName, sizeof(ON)) || !tt_probe_peek_copy(&on, tr.ptstrName, sizeof on))
            return false;
        name = on.ptstrName;
    } else {
        return false;
    }
    std::u16string u16;
    if constexpr (std::is_same_v<C, WCHAR>) {
        if (!tt_peek_guest_wstr(name, u16) || u16.empty()) return false;
    } else {
        std::string a;
        if (!tt_peek_guest_astr(name, a) || a.empty()) return false;
        if (!tt_acp_to_u16(a, u16)) return false;
    }
    return resolve_account_or_sid_u16(u16, out);
}

static bool valid_provider_u16(const std::u16string &prov)
{
    return prov.empty() || to_lower_u16(prov) == u"windows nt access provider";
}

template <class C>
static bool check_provider_ptr(const C *prov)
{
    if (!prov) return true;
    if constexpr (std::is_same_v<C, WCHAR>) {
        std::u16string s;
        if (!safe_read_wstr(prov, 256, s)) return false;
        return valid_provider_u16(s);
    } else {
        std::string a;
        if (!safe_read_astr(prov, 256, a)) return false;
        std::u16string w;
        if (!tt_acp_to_u16(a, w)) return false;
        return valid_provider_u16(w);
    }
}

/* ---- 4b. GetInheritanceSourceA/W & FreeInheritedFromArray ---- */

static bool parent_object_path(const std::u16string &path, int obj_type, std::u16string &parent_out)
{
    parent_out.clear();
    if (path.empty()) return false;
    std::u16string p = path;
    while (p.size() > 1 && (p.back() == u'\\' || p.back() == u'/')) p.pop_back();
    size_t sep = p.find_last_of(u"\\/");
    if (sep == std::u16string::npos || sep == 0) return false;
    if (obj_type == 1 /* SE_FILE_OBJECT */) {
        /* Drive root like "C:" -> "C:\" */
        if (sep == 2 && p[1] == u':') {
            if (path.size() <= 3) return false;
            parent_out = p.substr(0, 3);
            return true;
        }
        /* UNC root \\server\share has no parent */
        if (p.size() >= 2 && p[0] == u'\\' && p[1] == u'\\') {
            size_t s1 = p.find(u'\\', 2);
            if (s1 == std::u16string::npos || s1 >= sep) return false;
        }
        parent_out = p.substr(0, sep);
        return !parent_out.empty();
    }
    if (obj_type == 4 /* SE_REGISTRY_KEY */ || obj_type == 12 || obj_type == 13) {
        parent_out = p.substr(0, sep);
        return !parent_out.empty();
    }
    return false;
}

static bool acl_has_inheritable_match(const ACL_ *parent_acl, const BYTE *child_ace,
                                      bool is_container, size_t depth)
{
    if (!parent_acl || !acl_ok(parent_acl)) return false;
    BYTE ctype = child_ace[0];
    if (ctype > 3) return false;
    const BYTE *csid = child_ace + 8;
    if (!sid_valid(csid)) return false;
    BYTE need_flag = is_container ? 0x02u /* CONTAINER_INHERIT_ACE */ : 0x01u /* OBJECT_INHERIT_ACE */;
    const BYTE *p = reinterpret_cast<const BYTE *>(parent_acl) + sizeof(ACL_);
    for (WORD i = 0; i < parent_acl->AceCount; i++) {
        WORD sz = 0;
        memcpy(&sz, p + 2, 2);
        if (sz < 4) break;
        if (sz < 16) { p += sz; continue; }
        /* NO_PROPAGATE_INHERIT_ACE (0x04) stops propagation after the immediate child (depth 0). */
        if (depth > 0 && (p[1] & 0x04u)) { p += sz; continue; }
        if (p[0] == ctype && (p[1] & need_flag) && sid_valid(p + 8) && sid_eq(p + 8, csid))
            return true;
        p += sz;
    }
    return false;
}

template <class C>
static DWORD get_inheritance_source_impl(const C *obj_name, int obj_type, DWORD sec_info,
                                         BOOL container, GUID_S_ **class_guids, DWORD guid_count,
                                         ACL_ *acl, void *pfn_array, const GENERIC_MAPPING_ *mapping,
                                         INHERITED_FROM_S_<C> *out_arr)
{
    SaveLastError sle;
    (void)pfn_array;
    if (obj_type <= 0 || obj_type > 13) return ERR_INVALID_PARAMETER_;
    if (!(sec_info & (DACL_SEC_INFO_ | SACL_SEC_INFO_))) return ERR_INVALID_PARAMETER_;
    std::u16string path_u16;
    if constexpr (std::is_same_v<C, WCHAR>) {
        if (!safe_read_wstr(obj_name, 0, path_u16) || path_u16.empty())
            return ERR_INVALID_PARAMETER_;
    } else {
        std::string a;
        if (!safe_read_astr(obj_name, 0, a) || a.empty())
            return ERR_INVALID_PARAMETER_;
        if (!tt_acp_to_u16(a, path_u16)) return ERR_NOT_ENOUGH_MEMORY_;
    }
    GENERIC_MAPPING_ map_snap{};
    if (!mapping || !tt_peek_copy(&map_snap, mapping, sizeof map_snap)) return ERR_INVALID_PARAMETER_;
    if (guid_count > 0) {
        size_t gbytes = 0;
        if (!class_guids || !tt::checked_mul((size_t)guid_count, sizeof(GUID_S_ *), &gbytes))
            return ERR_INVALID_PARAMETER_;
        for (DWORD i = 0; i < guid_count; i++) {
            GUID_S_ *gp = nullptr;
            GUID_S_ gtmp{};
            if (!tt_peek_copy(&gp, &class_guids[i], sizeof gp) || !gp || !tt_peek_copy(&gtmp, gp, sizeof gtmp))
                return ERR_INVALID_PARAMETER_;
        }
    }
    NTSTATUS pst = 0;
    if (!acl) return ERR_INVALID_PARAMETER_;
    std::vector<BYTE> acl_snap;
    if (!peek_acl_snap(acl, acl_snap, &pst)) return pst ? ntstatus_to_win32_sec(pst) : ERR_INVALID_ACL_;
    const ACL_ *sacl = reinterpret_cast<const ACL_ *>(acl_snap.data());

    WORD ace_cnt = sacl->AceCount;
    if (ace_cnt > 0) {
        size_t abytes = (size_t)ace_cnt * sizeof(INHERITED_FROM_S_<C>);
        if (!out_arr || !tt_mem_writable(out_arr, abytes)) return ERR_INVALID_PARAMETER_;
    }

    /* Pre-collect ancestor paths up to the root and their DACLs/SACLs for real gap resolution. */
    struct Ancestor {
        std::u16string name;
        std::vector<BYTE> acl_bytes;
    };
    std::vector<Ancestor> ancestors;
    typedef DWORD (WINAPI *gnsi_t)(const WCHAR *, int, DWORD, void **, void **, void **, void **, void **);
    auto gnsi = lookup_api<gnsi_t>("advapi32", "GetNamedSecurityInfoW");
    DWORD query_bit = (sec_info & DACL_SEC_INFO_) ? DACL_SEC_INFO_ : SACL_SEC_INFO_;
    std::u16string cur = path_u16;
    for (;;) {
        std::u16string par;
        if (!parent_object_path(cur, obj_type, par) || par.size() >= cur.size() || par == cur) break;
        Ancestor anc;
        anc.name = std::move(par);
        if (gnsi && (obj_type == 1 || obj_type == 4 || obj_type == 12 || obj_type == 13)) {
            void *d = nullptr, *s = nullptr, *sd = nullptr;
            if (gnsi(reinterpret_cast<const WCHAR *>(anc.name.c_str()), obj_type, query_bit,
                     nullptr, nullptr, (query_bit == DACL_SEC_INFO_) ? &d : nullptr,
                     (query_bit == SACL_SEC_INFO_) ? &s : nullptr, &sd) == 0) {
                const ACL_ *pa = (const ACL_ *)((query_bit == DACL_SEC_INFO_) ? d : s);
                if (pa) (void)peek_acl_snap(pa, anc.acl_bytes);
                if (sd) tt_heap_free(sd);
            }
        }
        if (!tt::try_vec_grow(ancestors, ancestors.size() + 1u)) return ERR_NOT_ENOUGH_MEMORY_;
        ancestors.push_back(std::move(anc));
        cur = ancestors.back().name;
    }

    auto alloc_name = [](const std::u16string &s) -> C * {
        if constexpr (std::is_same_v<C, WCHAR>) return local_dup_wstr(s);
        else return local_dup_astr(tt_u16_to_acp(s));
    };

    const BYTE *p = acl_snap.data() + sizeof(ACL_);
    for (WORD i = 0; i < ace_cnt; i++) {
        WORD sz = 0;
        memcpy(&sz, p + 2, 2);
        out_arr[i].GenerationGap = 0;
        out_arr[i].AncestorName = nullptr;
        if (p[1] & 0x10u /* INHERITED_ACE */) {
            LONG found_gap = -1;
            const std::u16string *found_name = nullptr;
            for (size_t d = 0; d < ancestors.size(); d++) {
                if (!ancestors[d].acl_bytes.empty()) {
                    const ACL_ *pa = reinterpret_cast<const ACL_ *>(ancestors[d].acl_bytes.data());
                    if (acl_has_inheritable_match(pa, p, container != FALSE, d)) {
                        found_gap = (LONG)(d + 1);
                        found_name = &ancestors[d].name;
                        break;
                    }
                }
            }
            if (found_gap < 0 && !ancestors.empty()) {
                found_gap = 1;
                found_name = &ancestors[0].name;
            }
            out_arr[i].GenerationGap = found_gap;
            if (found_name) {
                C *dup = alloc_name(*found_name);
                if (!dup) {
                    for (WORD j = 0; j < i; j++) {
                        if (out_arr[j].AncestorName) {
                            tt_heap_free(out_arr[j].AncestorName);
                            out_arr[j].AncestorName = nullptr;
                        }
                    }
                    return ERR_NOT_ENOUGH_MEMORY_;
                }
                out_arr[i].AncestorName = dup;
            }
        }
        p += sz;
    }
    return ERR_SUCCESS_;
}

static WINAPI DWORD tt_GetInheritanceSourceW(WCHAR *obj_name, int obj_type, DWORD sec_info,
                                             BOOL container, GUID_S_ **class_guids, DWORD guid_count,
                                             ACL_ *acl, void *pfn_array, const GENERIC_MAPPING_ *mapping,
                                             INHERITED_FROM_S_<WCHAR> *out_arr)
{
    return get_inheritance_source_impl<WCHAR>(obj_name, obj_type, sec_info, container,
                                              class_guids, guid_count, acl, pfn_array, mapping, out_arr);
}

static WINAPI DWORD tt_GetInheritanceSourceA(char *obj_name, int obj_type, DWORD sec_info,
                                             BOOL container, GUID_S_ **class_guids, DWORD guid_count,
                                             ACL_ *acl, void *pfn_array, const GENERIC_MAPPING_ *mapping,
                                             INHERITED_FROM_S_<char> *out_arr)
{
    return get_inheritance_source_impl<char>(obj_name, obj_type, sec_info, container,
                                             class_guids, guid_count, acl, pfn_array, mapping, out_arr);
}

static WINAPI DWORD tt_FreeInheritedFromArray(INHERITED_FROM_S_<WCHAR> *arr, WORD ace_cnt, void *pfn_array)
{
    SaveLastError sle;
    (void)pfn_array;
    if (ace_cnt == 0) return ERR_SUCCESS_;
    if (!arr || !tt_mem_writable(arr, (size_t)ace_cnt * sizeof(*arr)))
        return ERR_INVALID_PARAMETER_;
    for (WORD i = 0; i < ace_cnt; i++) {
        if (arr[i].AncestorName) {
            tt_heap_free(arr[i].AncestorName);
            arr[i].AncestorName = nullptr;
        }
    }
    return ERR_SUCCESS_;
}

/* ---- 4c. TreeResetNamedSecurityInfoA & TreeSetNamedSecurityInfoA ---- */

struct TreeSecSnap {
    sid_buf owner{}, group{};
    std::vector<BYTE> dacl, sacl;
    bool has_owner = false, has_group = false, has_dacl = false, has_sacl = false;
};

static DWORD probe_tree_inputs(const char *obj_name, DWORD sec_info, void *owner, void *group,
                               ACL_ *dacl, ACL_ *sacl, std::u16string &wname_out, TreeSecSnap &snap)
{
    std::string a;
    if (!safe_read_astr(obj_name, 0, a) || a.empty()) return ERR_INVALID_PARAMETER_;
    NTSTATUS pst = 0;
    if ((sec_info & OWNER_SEC_INFO_) && owner) {
        if (!peek_sid_snap(owner, snap.owner.b, &pst)) return ERR_INVALID_SID_;
        snap.has_owner = true;
    }
    if ((sec_info & GROUP_SEC_INFO_) && group) {
        if (!peek_sid_snap(group, snap.group.b, &pst)) return ERR_INVALID_SID_;
        snap.has_group = true;
    }
    if ((sec_info & DACL_SEC_INFO_) && dacl) {
        if (!peek_acl_snap(dacl, snap.dacl, &pst)) return ERR_INVALID_ACL_;
        snap.has_dacl = true;
    }
    if ((sec_info & SACL_SEC_INFO_) && sacl) {
        if (!peek_acl_snap(sacl, snap.sacl, &pst)) return ERR_INVALID_ACL_;
        snap.has_sacl = true;
    }
    if (!tt_acp_to_u16(a, wname_out)) return ERR_NOT_ENOUGH_MEMORY_;
    return ERR_SUCCESS_;
}

typedef void (WINAPI *fn_progress_a_t)(char *obj_name, DWORD status, int *invoke_setting, void *args, BOOL sec_set);
struct TreeAnsiProgressCtx {
    fn_progress_a_t cb;
    void *args;
};

static WINAPI void tree_ansi_progress_thunk(WCHAR *obj_name, DWORD status, int *invoke_setting, void *args, BOOL sec_set)
{
    auto *ctx = static_cast<TreeAnsiProgressCtx *>(args);
    char *heap_buf = nullptr;
    if (obj_name) {
        size_t wlen = 0;
        while (obj_name[wlen]) wlen++;
        int need = (wlen > 0 && wlen <= (size_t)INT_MAX) ? tt_utf16_to_acp(obj_name, (int)wlen, nullptr, 0) : 0;
        if (need < 0) need = 0;
        heap_buf = (char *)tt_heap_alloc((size_t)need + 1, false);
        if (heap_buf) {
            int got = need > 0 ? tt_utf16_to_acp(obj_name, (int)wlen, heap_buf, need) : 0;
            heap_buf[got > 0 ? got : 0] = '\0';
        }
    }
    if (heap_buf) {
        tt::UnwindUndo buf_undo(heap_buf, tt_heap_free);
        { tt::AppCall app; ctx->cb(heap_buf, status, invoke_setting, ctx->args, sec_set); }
        buf_undo.end();
        tt_heap_free(heap_buf);
    } else {
        tt::AppCall app;
        ctx->cb(nullptr, status, invoke_setting, ctx->args, sec_set);
    }
}

static WINAPI DWORD tt_TreeResetNamedSecurityInfoA(char *obj_name, int obj_type, DWORD sec_info,
                                                   void *owner, void *group, ACL_ *dacl, ACL_ *sacl,
                                                   BOOL keep_explicit, void *progress, int pis, void *args)
{
    SaveLastError sle;
    std::u16string wname;
    TreeSecSnap snap;
    DWORD perr = probe_tree_inputs(obj_name, sec_info, owner, group, dacl, sacl, wname, snap);
    if (perr) return perr;
    if (progress && !tt_code_callable(progress)) return ERR_INVALID_PARAMETER_;
    typedef DWORD (WINAPI *wfn_t)(WCHAR *, int, DWORD, void *, void *, ACL_ *, ACL_ *, BOOL, void *, int, void *);
    auto wfn = lookup_api<wfn_t>("advapi32", "TreeResetNamedSecurityInfoW");
    if (!wfn) return ERR_CALL_NOT_IMPL_;
    TreeAnsiProgressCtx ctx{ reinterpret_cast<fn_progress_a_t>(progress), args };
    return wfn(reinterpret_cast<WCHAR *>(const_cast<char16_t *>(wname.c_str())), obj_type, sec_info,
               snap.has_owner ? snap.owner.b : owner,
               snap.has_group ? snap.group.b : group,
               snap.has_dacl ? reinterpret_cast<ACL_ *>(snap.dacl.data()) : dacl,
               snap.has_sacl ? reinterpret_cast<ACL_ *>(snap.sacl.data()) : sacl,
               keep_explicit,
               progress ? reinterpret_cast<void *>(tree_ansi_progress_thunk) : nullptr, pis,
               progress ? &ctx : args);
}

static WINAPI DWORD tt_TreeSetNamedSecurityInfoA(char *obj_name, int obj_type, DWORD sec_info,
                                                 void *owner, void *group, ACL_ *dacl, ACL_ *sacl,
                                                 DWORD action, void *progress, int pis, void *args)
{
    SaveLastError sle;
    std::u16string wname;
    TreeSecSnap snap;
    DWORD perr = probe_tree_inputs(obj_name, sec_info, owner, group, dacl, sacl, wname, snap);
    if (perr) return perr;
    if (progress && !tt_code_callable(progress)) return ERR_INVALID_PARAMETER_;
    typedef DWORD (WINAPI *wfn_t)(WCHAR *, int, DWORD, void *, void *, ACL_ *, ACL_ *, DWORD, void *, int, void *);
    auto wfn = lookup_api<wfn_t>("advapi32", "TreeSetNamedSecurityInfoW");
    if (!wfn) return ERR_CALL_NOT_IMPL_;
    TreeAnsiProgressCtx ctx{ reinterpret_cast<fn_progress_a_t>(progress), args };
    return wfn(reinterpret_cast<WCHAR *>(const_cast<char16_t *>(wname.c_str())), obj_type, sec_info,
               snap.has_owner ? snap.owner.b : owner,
               snap.has_group ? snap.group.b : group,
               snap.has_dacl ? reinterpret_cast<ACL_ *>(snap.dacl.data()) : dacl,
               snap.has_sacl ? reinterpret_cast<ACL_ *>(snap.sacl.data()) : sacl,
               action,
               progress ? reinterpret_cast<void *>(tree_ansi_progress_thunk) : nullptr, pis,
               progress ? &ctx : args);
}

/* ---- 4d. BuildImpersonate* & GetMultipleTrustee* (8) ---- */

static WINAPI void tt_BuildImpersonateTrusteeW(TRUSTEE_W_S_ *t, TRUSTEE_W_S_ *imp)
{
    SaveLastError sle;
    if (!t || !tt_mem_writable(t, sizeof(*t))) return;
    t->pMultipleTrustee = imp;
    t->MultipleTrusteeOperation = 1 /* TRUSTEE_IS_IMPERSONATE */;
}

static WINAPI void tt_BuildImpersonateTrusteeA(TRUSTEE_A_S_ *t, TRUSTEE_A_S_ *imp)
{
    SaveLastError sle;
    if (!t || !tt_mem_writable(t, sizeof(*t))) return;
    t->pMultipleTrustee = imp;
    t->MultipleTrusteeOperation = 1 /* TRUSTEE_IS_IMPERSONATE */;
}

static WINAPI void tt_BuildImpersonateExplicitAccessWithNameW(EXPLICIT_ACCESS_W_S_ *ea, WCHAR *name,
                                                              TRUSTEE_W_S_ *imp, DWORD perms,
                                                              int mode, DWORD inherit)
{
    SaveLastError sle;
    if (!ea || !tt_mem_writable(ea, sizeof(*ea))) return;
    ea->grfAccessPermissions = perms;
    ea->grfAccessMode = mode;
    ea->grfInheritance = inherit;
    ea->Trustee.pMultipleTrustee = imp;
    ea->Trustee.MultipleTrusteeOperation = 1 /* TRUSTEE_IS_IMPERSONATE */;
    ea->Trustee.TrusteeForm = 1 /* TRUSTEE_IS_NAME */;
    ea->Trustee.TrusteeType = 0 /* TRUSTEE_IS_UNKNOWN */;
    ea->Trustee.ptstrName = name;
}

static WINAPI void tt_BuildImpersonateExplicitAccessWithNameA(EXPLICIT_ACCESS_A_S_ *ea, char *name,
                                                              TRUSTEE_A_S_ *imp, DWORD perms,
                                                              int mode, DWORD inherit)
{
    SaveLastError sle;
    if (!ea || !tt_mem_writable(ea, sizeof(*ea))) return;
    ea->grfAccessPermissions = perms;
    ea->grfAccessMode = mode;
    ea->grfInheritance = inherit;
    ea->Trustee.pMultipleTrustee = imp;
    ea->Trustee.MultipleTrusteeOperation = 1 /* TRUSTEE_IS_IMPERSONATE */;
    ea->Trustee.TrusteeForm = 1 /* TRUSTEE_IS_NAME */;
    ea->Trustee.TrusteeType = 0 /* TRUSTEE_IS_UNKNOWN */;
    ea->Trustee.ptstrName = name;
}

static WINAPI TRUSTEE_W_S_ *tt_GetMultipleTrusteeW(const TRUSTEE_W_S_ *t)
{
    SaveLastError sle;
    TRUSTEE_W_S_ tr = {};
    if (!t || !tt_mem_readable(t, sizeof(*t)) || !tt_probe_peek_copy(&tr, t, sizeof tr)) return nullptr;
    return tr.pMultipleTrustee;
}

static WINAPI TRUSTEE_A_S_ *tt_GetMultipleTrusteeA(const TRUSTEE_A_S_ *t)
{
    SaveLastError sle;
    TRUSTEE_A_S_ tr = {};
    if (!t || !tt_mem_readable(t, sizeof(*t)) || !tt_probe_peek_copy(&tr, t, sizeof tr)) return nullptr;
    return tr.pMultipleTrustee;
}

static WINAPI int tt_GetMultipleTrusteeOperationW(const TRUSTEE_W_S_ *t)
{
    SaveLastError sle;
    TRUSTEE_W_S_ tr = {};
    if (!t || !tt_mem_readable(t, sizeof(*t)) || !tt_probe_peek_copy(&tr, t, sizeof tr))
        return 0 /* NO_MULTIPLE_TRUSTEE */;
    return tr.MultipleTrusteeOperation;
}

static WINAPI int tt_GetMultipleTrusteeOperationA(const TRUSTEE_A_S_ *t)
{
    SaveLastError sle;
    TRUSTEE_A_S_ tr = {};
    if (!t || !tt_mem_readable(t, sizeof(*t)) || !tt_probe_peek_copy(&tr, t, sizeof tr))
        return 0 /* NO_MULTIPLE_TRUSTEE */;
    return tr.MultipleTrusteeOperation;
}

/* ---- 4e. MARTA ACTRL_ACCESS / ACTRL_AUDIT <-> SECURITY_DESCRIPTOR conversion & merge ---- */

template <class C, class T>
static DWORD alist_to_acl(const ACTRL_ALIST_S_<C, T> *alist, bool is_sacl,
                          std::vector<BYTE> &acl_out, bool &protected_out)
{
    acl_out.clear();
    protected_out = false;
    if (!alist) return ERR_SUCCESS_;
    ACTRL_ALIST_S_<C, T> hdr = {};
    if (!tt_mem_readable(alist, sizeof(*alist)) || !tt_probe_peek_copy(&hdr, alist, sizeof hdr))
        return ERR_INVALID_PARAMETER_;
    size_t prop_bytes = 0;
    if (hdr.cEntries > 0 && (!hdr.pPropertyAccessList ||
                             !tt::checked_mul((size_t)hdr.cEntries, sizeof(ACTRL_PROPERTY_ENTRY_S_<C, T>), &prop_bytes) ||
                             !tt_mem_readable(hdr.pPropertyAccessList, prop_bytes)))
        return ERR_INVALID_PARAMETER_;

    std::vector<BYTE> deny_aces, allow_aces;
    WORD deny_cnt = 0, allow_cnt = 0;
    size_t ace_bytes = 0;

    for (ULONG p = 0; p < hdr.cEntries; p++) {
        ACTRL_PROPERTY_ENTRY_S_<C, T> pe = {};
        if (!tt_probe_peek_copy(&pe, &hdr.pPropertyAccessList[p], sizeof pe))
            return ERR_INVALID_PARAMETER_;
        if (pe.fListFlags & ACTRL_ACCESS_PROTECTED_) protected_out = true;
        if (!pe.pAccessEntryList) continue;
        ACTRL_ACCESS_ENTRY_LIST_S_<C, T> el = {};
        if (!tt_mem_readable(pe.pAccessEntryList, sizeof(ACTRL_ACCESS_ENTRY_LIST_S_<C, T>)) ||
            !tt_probe_peek_copy(&el, pe.pAccessEntryList, sizeof el))
            return ERR_INVALID_PARAMETER_;
        size_t el_bytes = 0;
        if (el.cEntries > 0 && (!el.pAccessList ||
                                !tt::checked_mul((size_t)el.cEntries, sizeof(ACTRL_ACCESS_ENTRY_S_<C, T>), &el_bytes) ||
                                !tt_mem_readable(el.pAccessList, el_bytes)))
            return ERR_INVALID_PARAMETER_;
        for (ULONG e = 0; e < el.cEntries; e++) {
            ACTRL_ACCESS_ENTRY_S_<C, T> en = {};
            if (!tt_probe_peek_copy(&en, &el.pAccessList[e], sizeof en))
                return ERR_INVALID_PARAMETER_;
            sid_buf s = {};
            if (!resolve_trustee_sid<C, T>(&en.Trustee, s)) return ERR_INVALID_PARAMETER_;
            DWORD slen = sid_len(s.b);
            WORD ace_sz = (WORD)(8u + slen);
            /* Bound total ACL bytes to 16-bit ACL::AclSize limit before make_acl(). */
            if (sizeof(ACL_) + ace_bytes + ace_sz > 0xFFF8u) return ERR_INVALID_ACL_;
            ace_bytes += ace_sz;
            BYTE flags = (BYTE)(en.Inheritance & 0x1Fu);
            BYTE ace_type = 0;
            if (!is_sacl) {
                ace_type = (en.fAccessFlags & ACTRL_ACCESS_DENIED_) ? 1u : 0u;
            } else {
                ace_type = 2u; /* SYSTEM_AUDIT_ACE_TYPE */
                if (en.fAccessFlags & ACTRL_AUDIT_SUCCESS_) flags |= 0x40u;
                if (en.fAccessFlags & ACTRL_AUDIT_FAILURE_) flags |= 0x80u;
            }
            std::vector<BYTE> &dst = (!is_sacl && ace_type == 1u) ? deny_aces : allow_aces;
            WORD &cnt = (!is_sacl && ace_type == 1u) ? deny_cnt : allow_cnt;
            size_t base = dst.size();
            dst.resize(base + ace_sz);
            dst[base + 0] = ace_type;
            dst[base + 1] = flags;
            memcpy(&dst[base + 2], &ace_sz, 2);
            memcpy(&dst[base + 4], &en.Access, 4);
            memcpy(&dst[base + 8], s.b, slen);
            cnt++;
        }
    }

    std::vector<BYTE> all = std::move(deny_aces);
    all.insert(all.end(), allow_aces.begin(), allow_aces.end());
    if (all.size() > 0xFFFFu - sizeof(ACL_)) return ERR_INVALID_ACL_;
    bool saved_ovf = tt_sec::acl_overflow;
    tt_sec::acl_overflow = false;
    acl_out = make_acl(all, (WORD)(deny_cnt + allow_cnt), 2);
    bool ovf = tt_sec::acl_overflow;
    tt_sec::acl_overflow = saved_ovf;
    if (ovf) {
        acl_out.clear();
        return ERR_INVALID_ACL_;
    }
    return ERR_SUCCESS_;
}

template <class C, class T>
static DWORD convert_access_to_sd_impl(const ACTRL_ALIST_S_<C, T> *acc_list,
                                       const ACTRL_ALIST_S_<C, T> *aud_list,
                                       const C *owner_name, const C *group_name,
                                       void **pp_sd)
{
    SaveLastError sle;
    void *nul = nullptr;
    if (!pp_sd || !tt_mem_writable(pp_sd, sizeof(*pp_sd)) || !tt_probe_poke_copy(pp_sd, &nul, sizeof(nul)))
        return ERR_INVALID_PARAMETER_;

    sid_buf osid = {}, gsid = {};
    bool has_owner = false, has_group = false;
    if (owner_name) {
        std::u16string ow;
        bool oom = false;
        if constexpr (std::is_same_v<C, WCHAR>) {
            if (!tt_peek_guest_wstr(owner_name, ow, false, &oom))
                return oom ? ERR_NOT_ENOUGH_MEMORY_ : ERR_INVALID_PARAMETER_;
        } else {
            std::string oa;
            if (!tt_peek_guest_astr(owner_name, oa, false, &oom))
                return oom ? ERR_NOT_ENOUGH_MEMORY_ : ERR_INVALID_PARAMETER_;
            if (!tt_acp_to_u16(oa, ow)) return ERR_NOT_ENOUGH_MEMORY_;
        }
        if (!ow.empty()) {
            if (!resolve_account_or_sid_u16(ow, osid)) return ERR_INVALID_PARAMETER_;
            has_owner = true;
        }
    }
    if (group_name) {
        std::u16string gr;
        bool oom = false;
        if constexpr (std::is_same_v<C, WCHAR>) {
            if (!tt_peek_guest_wstr(group_name, gr, false, &oom))
                return oom ? ERR_NOT_ENOUGH_MEMORY_ : ERR_INVALID_PARAMETER_;
        } else {
            std::string ga;
            if (!tt_peek_guest_astr(group_name, ga, false, &oom))
                return oom ? ERR_NOT_ENOUGH_MEMORY_ : ERR_INVALID_PARAMETER_;
            if (!tt_acp_to_u16(ga, gr)) return ERR_NOT_ENOUGH_MEMORY_;
        }
        if (!gr.empty()) {
            if (!resolve_account_or_sid_u16(gr, gsid)) return ERR_INVALID_PARAMETER_;
            has_group = true;
        }
    }

    std::vector<BYTE> dacl_bytes, sacl_bytes;
    bool dacl_prot = false, sacl_prot = false;
    DWORD err = alist_to_acl<C, T>(acc_list, false, dacl_bytes, dacl_prot);
    if (err) return err;
    err = alist_to_acl<C, T>(aud_list, true, sacl_bytes, sacl_prot);
    if (err) return err;

    sd_view v = {};
    DWORD what = 0;
    if (has_owner) { v.part[0] = osid.b; what |= OWNER_SEC_INFO_; }
    if (has_group) { v.part[1] = gsid.b; what |= GROUP_SEC_INFO_; }
    if (aud_list) {
        v.part[2] = sacl_bytes.data();
        v.ctrl |= SE_SACL_PRESENT_;
        if (sacl_prot) v.ctrl |= SE_SACL_PROTECTED_;
        what |= SACL_SEC_INFO_;
    }
    if (acc_list) {
        v.part[3] = dacl_bytes.data();
        v.ctrl |= SE_DACL_PRESENT_;
        if (dacl_prot) v.ctrl |= SE_DACL_PROTECTED_;
        what |= DACL_SEC_INFO_;
    }

    std::vector<BYTE> blob = build_sd(v, what);
    if (blob.size() < 20) return ERR_NOT_ENOUGH_MEMORY_;
    void *out = tt_local_alloc(blob.size(), false);
    if (!out) return ERR_NOT_ENOUGH_MEMORY_;
    memcpy(out, blob.data(), blob.size());
    if (!tt_probe_poke_copy(pp_sd, &out, sizeof(out))) {
        tt_LocalFree(out);
        return ERR_INVALID_PARAMETER_;
    }
    return ERR_SUCCESS_;
}

static WINAPI DWORD tt_ConvertAccessToSecurityDescriptorW(ACTRL_ALIST_S_<WCHAR, TRUSTEE_W_S_> *acc,
                                                          ACTRL_ALIST_S_<WCHAR, TRUSTEE_W_S_> *aud,
                                                          const WCHAR *owner, const WCHAR *group,
                                                          void **pp_sd)
{
    return convert_access_to_sd_impl<WCHAR, TRUSTEE_W_S_>(acc, aud, owner, group, pp_sd);
}

static WINAPI DWORD tt_ConvertAccessToSecurityDescriptorA(ACTRL_ALIST_S_<char, TRUSTEE_A_S_> *acc,
                                                          ACTRL_ALIST_S_<char, TRUSTEE_A_S_> *aud,
                                                          const char *owner, const char *group,
                                                          void **pp_sd)
{
    return convert_access_to_sd_impl<char, TRUSTEE_A_S_>(acc, aud, owner, group, pp_sd);
}

template <class C, class T>
static DWORD convert_sd_to_access_impl(const SD_ *sd,
                                       ACTRL_ALIST_S_<C, T> **acc_out,
                                       ACTRL_ALIST_S_<C, T> **aud_out,
                                       C **owner_out, C **group_out)
{
    if ((acc_out && !tt_mem_writable(acc_out, sizeof(void *))) ||
        (aud_out && !tt_mem_writable(aud_out, sizeof(void *))) ||
        (owner_out && !tt_mem_writable(owner_out, sizeof(void *))) ||
        (group_out && !tt_mem_writable(group_out, sizeof(void *))))
        return ERR_INVALID_PARAMETER_;
    NTSTATUS pst = 0;
    if (!sd) return ERR_INVALID_PARAMETER_;
    sd_snap v;
    bool bad_acl = false;
    if (!sd_copy(v, sd, &pst, &bad_acl))
        return pst ? ntstatus_to_win32_sec(pst) : bad_acl ? ERR_INVALID_ACL_ : ERR_INVALID_SECURITY_DESCR_;

    C *ow = nullptr, *gr = nullptr;
    ACTRL_ALIST_S_<C, T> *ac = nullptr, *au = nullptr;
    bool oom = false;

    if (owner_out && v.part[0]) { ow = tt_sid_to_local_str<C>(v.part[0]); if (!ow) oom = true; }
    if (!oom && group_out && v.part[1]) { gr = tt_sid_to_local_str<C>(v.part[1]); if (!gr) oom = true; }
    if (!oom && acc_out) { ac = tt_acl_to_actrl_alist<ACTRL_ALIST_S_<C, T>>(v.part[3], v.ctrl, false); if (!ac) oom = true; }
    if (!oom && aud_out) { au = tt_acl_to_actrl_alist<ACTRL_ALIST_S_<C, T>>(v.part[2], v.ctrl, true); if (!au) oom = true; }
    if (oom) {
        if (ow) tt_heap_free(ow);
        if (gr) tt_heap_free(gr);
        if (ac) tt_heap_free(ac);
        if (au) tt_heap_free(au);
        if (owner_out) *owner_out = nullptr;
        if (group_out) *group_out = nullptr;
        if (acc_out)   *acc_out = nullptr;
        if (aud_out)   *aud_out = nullptr;
        return ERR_NOT_ENOUGH_MEMORY_;
    }
    if (owner_out) *owner_out = ow;
    if (group_out) *group_out = gr;
    if (acc_out)   *acc_out = ac;
    if (aud_out)   *aud_out = au;
    return ERR_SUCCESS_;
}

static WINAPI DWORD tt_ConvertSecurityDescriptorToAccessW(HANDLE hobj, int obj_type, SD_ *sd,
                                                          ACTRL_ALIST_S_<WCHAR, TRUSTEE_W_S_> **acc,
                                                          ACTRL_ALIST_S_<WCHAR, TRUSTEE_W_S_> **aud,
                                                          WCHAR **owner, WCHAR **group)
{
    SaveLastError sle;
    (void)hobj; (void)obj_type;
    return convert_sd_to_access_impl<WCHAR, TRUSTEE_W_S_>(sd, acc, aud, owner, group);
}

static WINAPI DWORD tt_ConvertSecurityDescriptorToAccessA(HANDLE hobj, int obj_type, SD_ *sd,
                                                          ACTRL_ALIST_S_<char, TRUSTEE_A_S_> **acc,
                                                          ACTRL_ALIST_S_<char, TRUSTEE_A_S_> **aud,
                                                          char **owner, char **group)
{
    SaveLastError sle;
    (void)hobj; (void)obj_type;
    return convert_sd_to_access_impl<char, TRUSTEE_A_S_>(sd, acc, aud, owner, group);
}

static WINAPI DWORD tt_ConvertSecurityDescriptorToAccessNamedW(const WCHAR *obj_name, int obj_type, SD_ *sd,
                                                               ACTRL_ALIST_S_<WCHAR, TRUSTEE_W_S_> **acc,
                                                               ACTRL_ALIST_S_<WCHAR, TRUSTEE_W_S_> **aud,
                                                               WCHAR **owner, WCHAR **group)
{
    SaveLastError sle;
    (void)obj_type;
    if (obj_name && !probe_optional_wstr(obj_name, 0)) return ERR_INVALID_PARAMETER_;
    return convert_sd_to_access_impl<WCHAR, TRUSTEE_W_S_>(sd, acc, aud, owner, group);
}

static WINAPI DWORD tt_ConvertSecurityDescriptorToAccessNamedA(const char *obj_name, int obj_type, SD_ *sd,
                                                               ACTRL_ALIST_S_<char, TRUSTEE_A_S_> **acc,
                                                               ACTRL_ALIST_S_<char, TRUSTEE_A_S_> **aud,
                                                               char **owner, char **group)
{
    SaveLastError sle;
    (void)obj_type;
    if (obj_name && !probe_optional_astr(obj_name, 0)) return ERR_INVALID_PARAMETER_;
    return convert_sd_to_access_impl<char, TRUSTEE_A_S_>(sd, acc, aud, owner, group);
}

/* ---- 4f. GetAccessPermissionsForObjectA/W ---- */

struct PermDesc {
    ULONG mask;
    const char *name;
};

static const PermDesc kFilePerms[] = {
    { 0x00000001u, "Read" },
    { 0x00000002u, "Write" },
    { 0x00000004u, "Append" },
    { 0x00000020u, "Execute" },
    { 0x00010000u, "Delete" },
    { 0x00020000u, "Read Permissions" },
    { 0x00040000u, "Change Permissions" },
    { 0x00080000u, "Take Ownership" },
};

static const PermDesc kRegPerms[] = {
    { 0x00000001u, "Query Value" },
    { 0x00000002u, "Set Value" },
    { 0x00000004u, "Create Subkey" },
    { 0x00000008u, "Enumerate Subkeys" },
    { 0x00000010u, "Notify" },
    { 0x00000020u, "Create Link" },
    { 0x00010000u, "Delete" },
    { 0x00020000u, "Read Control" },
};

static const PermDesc kGenericPerms[] = {
    { 0x00010000u, "Delete" },
    { 0x00020000u, "Read Control" },
    { 0x00040000u, "Write DAC" },
    { 0x00080000u, "Write Owner" },
    { 0x00100000u, "Synchronize" },
};

template <class C>
static DWORD get_access_perms_impl(const C *obj_name, int obj_type, const C *prop_name,
                                   const C *provider, ULONG *pc_entries,
                                   ACTRL_ACCESS_INFO_S_<C> **pp_info,
                                   ULONG *pc_ctrl, ACTRL_CONTROL_INFO_S_<C> **pp_ctrl,
                                   DWORD *pf_flags)
{
    SaveLastError sle;
    if constexpr (std::is_same_v<C, WCHAR>) {
        if (!probe_optional_wstr(obj_name, 0) || !probe_optional_wstr(prop_name, 0))
            return ERR_INVALID_PARAMETER_;
    } else {
        if (!probe_optional_astr(obj_name, 0) || !probe_optional_astr(prop_name, 0))
            return ERR_INVALID_PARAMETER_;
    }
    if (!check_provider_ptr<C>(provider)) return ERR_BAD_PROVIDER_;
    if (obj_type <= 0 || obj_type > 13) return ERR_INVALID_PARAMETER_;
    if (!pc_entries || !pp_info || !pc_ctrl || !pp_ctrl || !pf_flags ||
        !tt_mem_writable(pc_entries, sizeof(*pc_entries)) ||
        !tt_mem_writable(pp_info, sizeof(*pp_info)) ||
        !tt_mem_writable(pc_ctrl, sizeof(*pc_ctrl)) ||
        !tt_mem_writable(pp_ctrl, sizeof(*pp_ctrl)) ||
        !tt_mem_writable(pf_flags, sizeof(*pf_flags)))
        return ERR_INVALID_PARAMETER_;

    const PermDesc *table = kGenericPerms;
    size_t count = sizeof(kGenericPerms) / sizeof(kGenericPerms[0]);
    if (obj_type == 1 /* SE_FILE_OBJECT */) {
        table = kFilePerms;
        count = sizeof(kFilePerms) / sizeof(kFilePerms[0]);
    } else if (obj_type == 4 || obj_type == 12 || obj_type == 13 /* SE_REGISTRY_KEY* */) {
        table = kRegPerms;
        count = sizeof(kRegPerms) / sizeof(kRegPerms[0]);
    }

    size_t str_bytes = 0;
    for (size_t i = 0; i < count; i++)
        str_bytes += ((strlen(table[i].name) + 1) * sizeof(C) + 7u) & ~7u;
    size_t total = count * sizeof(ACTRL_ACCESS_INFO_S_<C>) + str_bytes;
    BYTE *blk = (BYTE *)tt_local_alloc(total, true);
    if (!blk) return ERR_NOT_ENOUGH_MEMORY_;
    auto *arr = reinterpret_cast<ACTRL_ACCESS_INFO_S_<C> *>(blk);
    BYTE *sp = blk + count * sizeof(ACTRL_ACCESS_INFO_S_<C>);
    for (size_t i = 0; i < count; i++) {
        size_t len = strlen(table[i].name);
        C *dst = reinterpret_cast<C *>(sp);
        for (size_t j = 0; j <= len; j++) dst[j] = (C)(unsigned char)table[i].name[j];
        arr[i].fAccessPermission = table[i].mask;
        arr[i].lpAccessPermissionName = dst;
        sp += ((len + 1) * sizeof(C) + 7u) & ~7u;
    }
    ULONG cnt = (ULONG)count, z_ctrl = 0;
    ACTRL_CONTROL_INFO_S_<C> *z_pctrl = nullptr;
    DWORD z_flags = 0 /* ACTRL_ACCESS_NO_OPTIONS */;
    if (!tt_probe_poke_copy(pc_entries, &cnt, sizeof(cnt)) ||
        !tt_probe_poke_copy(pc_ctrl, &z_ctrl, sizeof(z_ctrl)) ||
        !tt_probe_poke_copy(pp_ctrl, &z_pctrl, sizeof(z_pctrl)) ||
        !tt_probe_poke_copy(pf_flags, &z_flags, sizeof(z_flags)) ||
        !tt_probe_poke_copy(pp_info, &arr, sizeof(arr))) {
        tt_LocalFree(blk);
        return ERR_INVALID_PARAMETER_;
    }
    return ERR_SUCCESS_;
}

static WINAPI DWORD tt_GetAccessPermissionsForObjectW(const WCHAR *obj_name, int obj_type,
                                                      const WCHAR *prop_name, const WCHAR *provider,
                                                      ULONG *pc_entries, ACTRL_ACCESS_INFO_S_<WCHAR> **pp_info,
                                                      ULONG *pc_ctrl, ACTRL_CONTROL_INFO_S_<WCHAR> **pp_ctrl,
                                                      DWORD *pf_flags)
{
    return get_access_perms_impl<WCHAR>(obj_name, obj_type, prop_name, provider,
                                        pc_entries, pp_info, pc_ctrl, pp_ctrl, pf_flags);
}

static WINAPI DWORD tt_GetAccessPermissionsForObjectA(const char *obj_name, int obj_type,
                                                      const char *prop_name, const char *provider,
                                                      ULONG *pc_entries, ACTRL_ACCESS_INFO_S_<char> **pp_info,
                                                      ULONG *pc_ctrl, ACTRL_CONTROL_INFO_S_<char> **pp_ctrl,
                                                      DWORD *pf_flags)
{
    return get_access_perms_impl<char>(obj_name, obj_type, prop_name, provider,
                                       pc_entries, pp_info, pc_ctrl, pp_ctrl, pf_flags);
}

/* ---- 4g. SetEntriesInAccessListA/W & SetEntriesInAuditListA/W ---- */

struct MergedEntry {
    sid_buf sid;
    ULONG fAccessFlags;
    DWORD Access;
    DWORD ProvSpecificAccess;
    DWORD Inheritance;
};

struct MergedProp {
    bool has_name = false;
    std::u16string name;
    ULONG list_flags = 0;
    std::vector<MergedEntry> entries;
};

template <class C, class T>
static DWORD set_entries_in_alist_impl(ULONG c_entries, const ACTRL_ACCESS_ENTRY_S_<C, T> *in_entries,
                                       int access_mode, const C *prop_name,
                                       const ACTRL_ALIST_S_<C, T> *old_list,
                                       ACTRL_ALIST_S_<C, T> **pp_new_list, bool is_audit)
{
    SaveLastError sle;
    if (!pp_new_list || !tt_mem_writable(pp_new_list, sizeof(*pp_new_list)))
        return ERR_INVALID_PARAMETER_;
    *pp_new_list = nullptr;
    size_t in_bytes = 0;
    if (c_entries > 0 && (!in_entries ||
                          !tt::checked_mul((size_t)c_entries, sizeof(*in_entries), &in_bytes) ||
                          !tt_mem_readable(in_entries, in_bytes)))
        return ERR_INVALID_PARAMETER_;
    if (access_mode < 0 || access_mode > 6) return ERR_INVALID_PARAMETER_;

    bool target_has_prop = false;
    std::u16string target_prop;
    if (prop_name) {
        if constexpr (std::is_same_v<C, WCHAR>) {
            if (!safe_read_wstr(prop_name, 1024, target_prop)) return ERR_INVALID_PARAMETER_;
        } else {
            std::string pa;
            if (!safe_read_astr(prop_name, 1024, pa)) return ERR_INVALID_PARAMETER_;
            if (!tt_acp_to_u16(pa, target_prop)) return ERR_NOT_ENOUGH_MEMORY_;
        }
        target_has_prop = !target_prop.empty();
    }

    std::vector<MergedProp> props;
    if (old_list) {
        ACTRL_ALIST_S_<C, T> ohdr = {};
        if (!tt_mem_readable(old_list, sizeof(*old_list)) || !tt_probe_peek_copy(&ohdr, old_list, sizeof ohdr))
            return ERR_INVALID_PARAMETER_;
        size_t oprop_bytes = 0;
        if (ohdr.cEntries > 0 &&
            (!ohdr.pPropertyAccessList ||
             !tt::checked_mul((size_t)ohdr.cEntries, sizeof(ACTRL_PROPERTY_ENTRY_S_<C, T>), &oprop_bytes) ||
             !tt_mem_readable(ohdr.pPropertyAccessList, oprop_bytes)))
            return ERR_INVALID_PARAMETER_;
        for (ULONG p = 0; p < ohdr.cEntries; p++) {
            ACTRL_PROPERTY_ENTRY_S_<C, T> pe = {};
            if (!tt_probe_peek_copy(&pe, &ohdr.pPropertyAccessList[p], sizeof pe))
                return ERR_INVALID_PARAMETER_;
            MergedProp mp;
            mp.list_flags = pe.fListFlags;
            if (pe.lpProperty) {
                if constexpr (std::is_same_v<C, WCHAR>) {
                    if (!safe_read_wstr(pe.lpProperty, 0, mp.name)) return ERR_INVALID_PARAMETER_;
                } else {
                    std::string pa;
                    if (!safe_read_astr(pe.lpProperty, 0, pa)) return ERR_INVALID_PARAMETER_;
                    if (!tt_acp_to_u16(pa, mp.name)) return ERR_NOT_ENOUGH_MEMORY_;
                }
                mp.has_name = !mp.name.empty();
            }
            if (pe.pAccessEntryList) {
                ACTRL_ACCESS_ENTRY_LIST_S_<C, T> el = {};
                if (!tt_mem_readable(pe.pAccessEntryList, sizeof(ACTRL_ACCESS_ENTRY_LIST_S_<C, T>)) ||
                    !tt_probe_peek_copy(&el, pe.pAccessEntryList, sizeof el))
                    return ERR_INVALID_PARAMETER_;
                size_t el_bytes = 0;
                if (el.cEntries > 0 &&
                    (!el.pAccessList ||
                     !tt::checked_mul((size_t)el.cEntries, sizeof(ACTRL_ACCESS_ENTRY_S_<C, T>), &el_bytes) ||
                     !tt_mem_readable(el.pAccessList, el_bytes)))
                    return ERR_INVALID_PARAMETER_;
                for (ULONG e = 0; e < el.cEntries; e++) {
                    ACTRL_ACCESS_ENTRY_S_<C, T> en = {};
                    if (!tt_probe_peek_copy(&en, &el.pAccessList[e], sizeof en))
                        return ERR_INVALID_PARAMETER_;
                    MergedEntry me = {};
                    if (!resolve_trustee_sid<C, T>(&en.Trustee, me.sid)) return ERR_INVALID_PARAMETER_;
                    me.fAccessFlags = en.fAccessFlags;
                    me.Access = en.Access;
                    me.ProvSpecificAccess = en.ProvSpecificAccess;
                    me.Inheritance = en.Inheritance;
                    mp.entries.push_back(me);
                }
            }
            props.push_back(std::move(mp));
        }
    }

    size_t target_idx = SIZE_MAX;
    std::u16string target_lo = to_lower_u16(target_prop);
    for (size_t i = 0; i < props.size(); i++) {
        if (props[i].has_name == target_has_prop &&
            (!target_has_prop || to_lower_u16(props[i].name) == target_lo)) {
            target_idx = i;
            break;
        }
    }
    if (target_idx == SIZE_MAX) {
        MergedProp mp;
        mp.has_name = target_has_prop;
        mp.name = target_prop;
        props.push_back(std::move(mp));
        target_idx = props.size() - 1;
    }

    /* Resolve all incoming entries first so SET_ACCESS only replaces old_list entries
     * and never wipes earlier entries from the same in_entries batch. */
    tt::TryBuf batch_tb;
    for (ULONG i = 0; i < c_entries; i++) {
        ACTRL_ACCESS_ENTRY_S_<C, T> en = {};
        if (!tt_probe_peek_copy(&en, &in_entries[i], sizeof en)) return ERR_INVALID_PARAMETER_;
        MergedEntry me = {};
        if (!resolve_trustee_sid<C, T>(&en.Trustee, me.sid)) return ERR_INVALID_PARAMETER_;
        me.Access = en.Access;
        me.ProvSpecificAccess = en.ProvSpecificAccess;
        me.Inheritance = en.Inheritance;
        if (!is_audit) {
            if (access_mode == 3 /* DENY_ACCESS */) me.fAccessFlags = ACTRL_ACCESS_DENIED_;
            else if (access_mode == 1 /* GRANT_ACCESS */ || access_mode == 2 /* SET_ACCESS */)
                me.fAccessFlags = ACTRL_ACCESS_ALLOWED_;
            else me.fAccessFlags = en.fAccessFlags ? en.fAccessFlags : ACTRL_ACCESS_ALLOWED_;
        } else {
            if (access_mode == 5 /* SET_AUDIT_SUCCESS */) me.fAccessFlags = ACTRL_AUDIT_SUCCESS_;
            else if (access_mode == 6 /* SET_AUDIT_FAILURE */) me.fAccessFlags = ACTRL_AUDIT_FAILURE_;
            else me.fAccessFlags = en.fAccessFlags ? en.fAccessFlags : ACTRL_AUDIT_SUCCESS_;
        }
        if (!batch_tb.append(&me, sizeof(me))) return ERR_NOT_ENOUGH_MEMORY_;
    }
    const auto *batch_p = reinterpret_cast<const MergedEntry *>(batch_tb.data());
    size_t batch_n = batch_tb.size() / sizeof(MergedEntry);

    MergedProp &tp = props[target_idx];
    if (access_mode == 4 /* REVOKE_ACCESS */ || access_mode == 2 /* SET_ACCESS */) {
        tp.entries.erase(
            std::remove_if(tp.entries.begin(), tp.entries.end(),
                           [&](const MergedEntry &x) {
                               for (size_t bi = 0; bi < batch_n; bi++)
                                   if (sid_eq(x.sid.b, batch_p[bi].sid.b)) return true;
                               return false;
                           }),
            tp.entries.end());
    }
    if (access_mode != 4 /* REVOKE_ACCESS */) {
        for (size_t bi = 0; bi < batch_n; bi++) tp.entries.push_back(batch_p[bi]);
    }

    using ALIST  = ACTRL_ALIST_S_<C, T>;
    using PENTRY = ACTRL_PROPERTY_ENTRY_S_<C, T>;
    using ELIST  = ACTRL_ACCESS_ENTRY_LIST_S_<C, T>;
    using ENTRY  = ACTRL_ACCESS_ENTRY_S_<C, T>;

    auto align8 = [](size_t v) -> size_t { return (v + 7u) & ~7u; };
    auto align8_checked = [](size_t v, size_t *out) -> bool {
        if (v > SIZE_MAX - 7u) return false;
        *out = (v + 7u) & ~7u;
        return true;
    };
    size_t p_raw = 0, p_sz = 0, el_raw = 0, el_sz = 0, total = align8(sizeof(ALIST));
    if (!tt::checked_mul(props.size(), sizeof(PENTRY), &p_raw) || !align8_checked(p_raw, &p_sz) ||
        !tt::checked_mul(props.size(), sizeof(ELIST), &el_raw) || !align8_checked(el_raw, &el_sz) ||
        !tt::checked_add(total, p_sz, &total) || !tt::checked_add(total, el_sz, &total))
        return ERR_NOT_ENOUGH_MEMORY_;
    size_t total_entries = 0;
    size_t extra_bytes = 0;
    for (const auto &mp : props) {
        if (!tt::checked_add(total_entries, mp.entries.size(), &total_entries)) return ERR_NOT_ENOUGH_MEMORY_;
        if (mp.has_name) {
            size_t chars = std::is_same_v<C, WCHAR> ? mp.name.size() : tt_u16_to_acp(mp.name).size();
            size_t c1 = 0, nb = 0, na = 0;
            if (!tt::checked_add(chars, (size_t)1u, &c1) || !tt::checked_mul(c1, sizeof(C), &nb) ||
                !align8_checked(nb, &na) || !tt::checked_add(extra_bytes, na, &extra_bytes))
                return ERR_NOT_ENOUGH_MEMORY_;
        }
        for (const auto &me : mp.entries) {
            size_t sa = 0;
            if (!align8_checked(sid_len(me.sid.b), &sa) || !tt::checked_add(extra_bytes, sa, &extra_bytes))
                return ERR_NOT_ENOUGH_MEMORY_;
        }
    }
    size_t en_raw = 0, en_sz = 0;
    if (!tt::checked_mul(total_entries, sizeof(ENTRY), &en_raw) || !align8_checked(en_raw, &en_sz) ||
        !tt::checked_add(total, en_sz, &total) || !tt::checked_add(total, extra_bytes, &total))
        return ERR_NOT_ENOUGH_MEMORY_;

    BYTE *blk = (BYTE *)tt_local_alloc(total, true);
    if (!blk) return ERR_NOT_ENOUGH_MEMORY_;
    BYTE *cur = blk;
    auto *al = reinterpret_cast<ALIST *>(cur); cur += align8(sizeof(ALIST));
    auto *pe = reinterpret_cast<PENTRY *>(cur); cur += align8(props.size() * sizeof(PENTRY));
    auto *el = reinterpret_cast<ELIST *>(cur); cur += align8(props.size() * sizeof(ELIST));
    auto *en = reinterpret_cast<ENTRY *>(cur); cur += align8(total_entries * sizeof(ENTRY));
    BYTE *data = cur;

    al->cEntries = (ULONG)props.size();
    al->pPropertyAccessList = pe;
    size_t epos = 0;
    for (size_t i = 0; i < props.size(); i++) {
        const auto &mp = props[i];
        if (mp.has_name) {
            C *np = reinterpret_cast<C *>(data);
            if constexpr (std::is_same_v<C, WCHAR>) {
                memcpy(np, mp.name.data(), mp.name.size() * sizeof(WCHAR));
                np[mp.name.size()] = 0;
                data += align8((mp.name.size() + 1) * sizeof(WCHAR));
            } else {
                std::string a = tt_u16_to_acp(mp.name);
                memcpy(np, a.c_str(), a.size() + 1);
                data += align8(a.size() + 1);
            }
            pe[i].lpProperty = np;
        }
        pe[i].pAccessEntryList = &el[i];
        pe[i].fListFlags = mp.list_flags;
        el[i].cEntries = (ULONG)mp.entries.size();
        el[i].pAccessList = mp.entries.empty() ? nullptr : &en[epos];
        for (const auto &me : mp.entries) {
            DWORD sl = sid_len(me.sid.b);
            memcpy(data, me.sid.b, sl);
            en[epos].Trustee.TrusteeForm = 0 /* TRUSTEE_IS_SID */;
            en[epos].Trustee.TrusteeType = 0;
            en[epos].Trustee.ptstrName = reinterpret_cast<decltype(en[epos].Trustee.ptstrName)>(data);
            en[epos].fAccessFlags = me.fAccessFlags;
            en[epos].Access = me.Access;
            en[epos].ProvSpecificAccess = me.ProvSpecificAccess;
            en[epos].Inheritance = me.Inheritance;
            en[epos].lpInheritProperty = nullptr;
            data += align8(sl);
            epos++;
        }
    }
    *pp_new_list = al;
    return ERR_SUCCESS_;
}

static WINAPI DWORD tt_SetEntriesInAccessListW(ULONG n, ACTRL_ACCESS_ENTRY_S_<WCHAR, TRUSTEE_W_S_> *entries,
                                               int mode, const WCHAR *prop,
                                               ACTRL_ALIST_S_<WCHAR, TRUSTEE_W_S_> *old_list,
                                               ACTRL_ALIST_S_<WCHAR, TRUSTEE_W_S_> **new_list)
{
    return set_entries_in_alist_impl<WCHAR, TRUSTEE_W_S_>(n, entries, mode, prop, old_list, new_list, false);
}

static WINAPI DWORD tt_SetEntriesInAccessListA(ULONG n, ACTRL_ACCESS_ENTRY_S_<char, TRUSTEE_A_S_> *entries,
                                               int mode, const char *prop,
                                               ACTRL_ALIST_S_<char, TRUSTEE_A_S_> *old_list,
                                               ACTRL_ALIST_S_<char, TRUSTEE_A_S_> **new_list)
{
    return set_entries_in_alist_impl<char, TRUSTEE_A_S_>(n, entries, mode, prop, old_list, new_list, false);
}

static WINAPI DWORD tt_SetEntriesInAuditListW(ULONG n, ACTRL_ACCESS_ENTRY_S_<WCHAR, TRUSTEE_W_S_> *entries,
                                              int mode, const WCHAR *prop,
                                              ACTRL_ALIST_S_<WCHAR, TRUSTEE_W_S_> *old_list,
                                              ACTRL_ALIST_S_<WCHAR, TRUSTEE_W_S_> **new_list)
{
    return set_entries_in_alist_impl<WCHAR, TRUSTEE_W_S_>(n, entries, mode, prop, old_list, new_list, true);
}

static WINAPI DWORD tt_SetEntriesInAuditListA(ULONG n, ACTRL_ACCESS_ENTRY_S_<char, TRUSTEE_A_S_> *entries,
                                              int mode, const char *prop,
                                              ACTRL_ALIST_S_<char, TRUSTEE_A_S_> *old_list,
                                              ACTRL_ALIST_S_<char, TRUSTEE_A_S_> **new_list)
{
    return set_entries_in_alist_impl<char, TRUSTEE_A_S_>(n, entries, mode, prop, old_list, new_list, true);
}

/* ---- 4h. Overlapped access tracking + SetNamedSecurityInfoEx / SetSecurityInfoEx ---- */

struct OverlappedRec {
    DWORD result = ERR_SUCCESS_;
    ULONG items = 1;
    bool  cancelled = false;
};
pthread_mutex_t g_ov_lock = PTHREAD_MUTEX_INITIALIZER;
std::map<const void *, OverlappedRec> g_ov_map;

static void record_overlapped_result(ACTRL_OVERLAPPED_S_ *ov, DWORD result)
{
    if (!ov) return;
    {
        tt::SysvScopedLock lk(g_ov_lock);
        auto it = g_ov_map.find(ov);
        if (it != g_ov_map.end()) {
            it->second = { result, 1u, false };
        } else if (tt::try_alloc_probe(sizeof(decltype(g_ov_map)::value_type) + sizeof(void *) * 4u + 64u)) {
            g_ov_map[ov] = { result, 1u, false };
        }
    }
    HANDLE ev = nullptr;
    if (!tt_peek_copy(&ev, &ov->hEvent, sizeof(ev))) return;
    if (ev) {
        auto set_ev = lookup_api<BOOL (WINAPI *)(HANDLE)>("kernel32", "SetEvent");
        if (set_ev) set_ev(ev);
    }
}

template <class C, class T>
static DWORD prepare_sec_info_ex_parts(DWORD &sec_info,
                                       const ACTRL_ALIST_S_<C, T> *acc,
                                       const ACTRL_ALIST_S_<C, T> *aud,
                                       const C *owner, const C *group,
                                       sid_buf &osid, bool &has_owner,
                                       sid_buf &gsid, bool &has_group,
                                       std::vector<BYTE> &dacl_bytes, bool &has_dacl,
                                       std::vector<BYTE> &sacl_bytes, bool &has_sacl)
{
    has_owner = has_group = has_dacl = has_sacl = false;
    if (sec_info & OWNER_SEC_INFO_) {
        if (!owner) return ERR_INVALID_PARAMETER_;
        std::u16string ow;
        if constexpr (std::is_same_v<C, WCHAR>) {
            if (!safe_read_wstr(owner, 256, ow)) return ERR_INVALID_PARAMETER_;
        } else {
            std::string oa;
            if (!safe_read_astr(owner, 256, oa)) return ERR_INVALID_PARAMETER_;
            if (!tt_acp_to_u16(oa, ow)) return ERR_NOT_ENOUGH_MEMORY_;
        }
        if (!resolve_account_or_sid_u16(ow, osid)) return ERR_INVALID_PARAMETER_;
        has_owner = true;
    }
    if (sec_info & GROUP_SEC_INFO_) {
        if (!group) return ERR_INVALID_PARAMETER_;
        std::u16string gr;
        if constexpr (std::is_same_v<C, WCHAR>) {
            if (!safe_read_wstr(group, 256, gr)) return ERR_INVALID_PARAMETER_;
        } else {
            std::string ga;
            if (!safe_read_astr(group, 256, ga)) return ERR_INVALID_PARAMETER_;
            if (!tt_acp_to_u16(ga, gr)) return ERR_NOT_ENOUGH_MEMORY_;
        }
        if (!resolve_account_or_sid_u16(gr, gsid)) return ERR_INVALID_PARAMETER_;
        has_group = true;
    }
    if (sec_info & DACL_SEC_INFO_) {
        bool prot = false;
        DWORD err = alist_to_acl<C, T>(acc, false, dacl_bytes, prot);
        if (err) return err;
        has_dacl = (acc != nullptr);
        if (prot) sec_info |= PROTECTED_DACL_SEC_INFO_;
    }
    if (sec_info & SACL_SEC_INFO_) {
        bool prot = false;
        DWORD err = alist_to_acl<C, T>(aud, true, sacl_bytes, prot);
        if (err) return err;
        has_sacl = (aud != nullptr);
        if (prot) sec_info |= PROTECTED_SACL_SEC_INFO_;
    }
    return ERR_SUCCESS_;
}

template <class C, class T>
static DWORD set_named_sec_info_ex_impl(const C *obj_name, int obj_type, DWORD sec_info,
                                        const C *provider,
                                        const ACTRL_ALIST_S_<C, T> *acc,
                                        const ACTRL_ALIST_S_<C, T> *aud,
                                        const C *owner, const C *group,
                                        ACTRL_OVERLAPPED_S_ *ov)
{
    SaveLastError sle;
    std::u16string wname;
    if constexpr (std::is_same_v<C, WCHAR>) {
        if (!safe_read_wstr(obj_name, 0, wname) || wname.empty())
            return ERR_INVALID_PARAMETER_;
    } else {
        std::string a;
        if (!safe_read_astr(obj_name, 0, a) || a.empty())
            return ERR_INVALID_PARAMETER_;
        if (!tt_acp_to_u16(a, wname)) return ERR_NOT_ENOUGH_MEMORY_;
    }
    if (!check_provider_ptr<C>(provider)) return ERR_BAD_PROVIDER_;
    if (ov && !tt_mem_writable(ov, sizeof(*ov))) return ERR_INVALID_PARAMETER_;

    sid_buf osid = {}, gsid = {};
    std::vector<BYTE> dacl_b, sacl_b;
    bool has_o = false, has_g = false, has_d = false, has_s = false;
    DWORD err = prepare_sec_info_ex_parts<C, T>(sec_info, acc, aud, owner, group,
                                                osid, has_o, gsid, has_g,
                                                dacl_b, has_d, sacl_b, has_s);
    if (err) return err;

    typedef DWORD (WINAPI *snsi_t)(WCHAR *, int, DWORD, void *, void *, ACL_ *, ACL_ *);
    auto snsi = lookup_api<snsi_t>("advapi32", "SetNamedSecurityInfoW");
    if (!snsi) return ERR_CALL_NOT_IMPL_;
    err = snsi(reinterpret_cast<WCHAR *>(const_cast<char16_t *>(wname.c_str())), obj_type, sec_info,
               has_o ? osid.b : nullptr, has_g ? gsid.b : nullptr,
               has_d ? reinterpret_cast<ACL_ *>(dacl_b.data()) : nullptr,
               has_s ? reinterpret_cast<ACL_ *>(sacl_b.data()) : nullptr);
    record_overlapped_result(ov, err);
    return err;
}

template <class C, class T>
static DWORD set_sec_info_ex_impl(HANDLE hobj, int obj_type, DWORD sec_info,
                                  const C *provider,
                                  const ACTRL_ALIST_S_<C, T> *acc,
                                  const ACTRL_ALIST_S_<C, T> *aud,
                                  const C *owner, const C *group,
                                  ACTRL_OVERLAPPED_S_ *ov)
{
    SaveLastError sle;
    if (!hobj) return ERR_INVALID_HANDLE_;
    if (!check_provider_ptr<C>(provider)) return ERR_BAD_PROVIDER_;
    if (ov && !tt_mem_writable(ov, sizeof(*ov))) return ERR_INVALID_PARAMETER_;

    sid_buf osid = {}, gsid = {};
    std::vector<BYTE> dacl_b, sacl_b;
    bool has_o = false, has_g = false, has_d = false, has_s = false;
    DWORD err = prepare_sec_info_ex_parts<C, T>(sec_info, acc, aud, owner, group,
                                                osid, has_o, gsid, has_g,
                                                dacl_b, has_d, sacl_b, has_s);
    if (err) return err;

    typedef DWORD (WINAPI *ssi_t)(HANDLE, int, DWORD, void *, void *, ACL_ *, ACL_ *);
    auto ssi = lookup_api<ssi_t>("advapi32", "SetSecurityInfo");
    if (!ssi) return ERR_CALL_NOT_IMPL_;
    err = ssi(hobj, obj_type, sec_info,
              has_o ? osid.b : nullptr, has_g ? gsid.b : nullptr,
              has_d ? reinterpret_cast<ACL_ *>(dacl_b.data()) : nullptr,
              has_s ? reinterpret_cast<ACL_ *>(sacl_b.data()) : nullptr);
    record_overlapped_result(ov, err);
    return err;
}

static WINAPI DWORD tt_SetNamedSecurityInfoExW(const WCHAR *obj_name, int obj_type, DWORD sec_info,
                                               const WCHAR *provider,
                                               ACTRL_ALIST_S_<WCHAR, TRUSTEE_W_S_> *acc,
                                               ACTRL_ALIST_S_<WCHAR, TRUSTEE_W_S_> *aud,
                                               const WCHAR *owner, const WCHAR *group,
                                               ACTRL_OVERLAPPED_S_ *ov)
{
    return set_named_sec_info_ex_impl<WCHAR, TRUSTEE_W_S_>(obj_name, obj_type, sec_info, provider,
                                                           acc, aud, owner, group, ov);
}

static WINAPI DWORD tt_SetNamedSecurityInfoExA(const char *obj_name, int obj_type, DWORD sec_info,
                                               const char *provider,
                                               ACTRL_ALIST_S_<char, TRUSTEE_A_S_> *acc,
                                               ACTRL_ALIST_S_<char, TRUSTEE_A_S_> *aud,
                                               const char *owner, const char *group,
                                               ACTRL_OVERLAPPED_S_ *ov)
{
    return set_named_sec_info_ex_impl<char, TRUSTEE_A_S_>(obj_name, obj_type, sec_info, provider,
                                                          acc, aud, owner, group, ov);
}

static WINAPI DWORD tt_SetSecurityInfoExW(HANDLE hobj, int obj_type, DWORD sec_info,
                                          const WCHAR *provider,
                                          ACTRL_ALIST_S_<WCHAR, TRUSTEE_W_S_> *acc,
                                          ACTRL_ALIST_S_<WCHAR, TRUSTEE_W_S_> *aud,
                                          const WCHAR *owner, const WCHAR *group,
                                          ACTRL_OVERLAPPED_S_ *ov)
{
    return set_sec_info_ex_impl<WCHAR, TRUSTEE_W_S_>(hobj, obj_type, sec_info, provider,
                                                     acc, aud, owner, group, ov);
}

static WINAPI DWORD tt_SetSecurityInfoExA(HANDLE hobj, int obj_type, DWORD sec_info,
                                          const char *provider,
                                          ACTRL_ALIST_S_<char, TRUSTEE_A_S_> *acc,
                                          ACTRL_ALIST_S_<char, TRUSTEE_A_S_> *aud,
                                          const char *owner, const char *group,
                                          ACTRL_OVERLAPPED_S_ *ov)
{
    return set_sec_info_ex_impl<char, TRUSTEE_A_S_>(hobj, obj_type, sec_info, provider,
                                                    acc, aud, owner, group, ov);
}

/* ---- 4i. TrusteeAccessToObjectA/W ---- */

template <class C, class T>
static DWORD trustee_access_to_obj_impl(const C *obj_name, int obj_type, const C *provider,
                                        const T *trustee, ULONG c_entries,
                                        TRUSTEE_ACCESS_S_<C> *access_list)
{
    SaveLastError sle;
    std::u16string wname;
    if constexpr (std::is_same_v<C, WCHAR>) {
        if (!safe_read_wstr(obj_name, 0, wname) || wname.empty())
            return ERR_INVALID_PARAMETER_;
    } else {
        std::string a;
        if (!safe_read_astr(obj_name, 0, a) || a.empty())
            return ERR_INVALID_PARAMETER_;
        if (!tt_acp_to_u16(a, wname)) return ERR_NOT_ENOUGH_MEMORY_;
    }
    if (!check_provider_ptr<C>(provider)) return ERR_BAD_PROVIDER_;
    size_t al_bytes = 0;
    if (c_entries == 0 || !access_list ||
        !tt::checked_mul((size_t)c_entries, sizeof(*access_list), &al_bytes) ||
        !tt_mem_writable(access_list, al_bytes))
        return ERR_INVALID_PARAMETER_;

    for (ULONG i = 0; i < c_entries; i++) {
        const C *prop = nullptr;
        if (!tt_peek_copy(&prop, &access_list[i].lpProperty, sizeof prop))
            return ERR_INVALID_PARAMETER_;
        if constexpr (std::is_same_v<C, WCHAR>) {
            if (!probe_optional_wstr(prop, 1024)) return ERR_INVALID_PARAMETER_;
        } else {
            if (!probe_optional_astr(prop, 1024)) return ERR_INVALID_PARAMETER_;
        }
    }

    sid_buf tsid = {};
    if (!resolve_trustee_sid<C, T>(trustee, tsid)) return ERR_INVALID_PARAMETER_;

    typedef DWORD (WINAPI *gnsi_t)(const WCHAR *, int, DWORD, void **, void **, void **, void **, void **);
    auto gnsi = lookup_api<gnsi_t>("advapi32", "GetNamedSecurityInfoW");
    typedef DWORD (WINAPI *ger_t)(ACL_ *, TRUSTEE_W_S_ *, DWORD *);
    auto ger = lookup_api<ger_t>("advapi32", "GetEffectiveRightsFromAclW");
    if (!gnsi || !ger) return ERR_CALL_NOT_IMPL_;

    void *dacl = nullptr, *sd = nullptr;
    DWORD err = gnsi(reinterpret_cast<const WCHAR *>(wname.c_str()), obj_type, DACL_SEC_INFO_,
                     nullptr, nullptr, &dacl, nullptr, &sd);
    if (err) return err;

    TRUSTEE_W_S_ tw = {};
    tw.TrusteeForm = 0 /* TRUSTEE_IS_SID */;
    tw.ptstrName = reinterpret_cast<WCHAR *>(tsid.b);
    DWORD eff = 0;
    err = ger(reinterpret_cast<ACL_ *>(dacl), &tw, &eff);
    if (sd) tt_heap_free(sd);
    if (err) return err;

    for (ULONG i = 0; i < c_entries; i++) {
        DWORD want = 0;
        if (!tt_peek_copy(&want, &access_list[i].Access, sizeof want))
            return ERR_INVALID_PARAMETER_;
        DWORD ret_acc = (want == 0 || (eff & want) == want) ? TRUSTEE_ACCESS_ALLOWED_ : 0u;
        if (!tt_poke_copy(&access_list[i].fReturnedAccess, &ret_acc, sizeof ret_acc))
            return ERR_INVALID_PARAMETER_;
    }
    return ERR_SUCCESS_;
}

static WINAPI DWORD tt_TrusteeAccessToObjectW(const WCHAR *obj_name, int obj_type, const WCHAR *provider,
                                              TRUSTEE_W_S_ *trustee, ULONG c_entries,
                                              TRUSTEE_ACCESS_S_<WCHAR> *access_list)
{
    return trustee_access_to_obj_impl<WCHAR, TRUSTEE_W_S_>(obj_name, obj_type, provider,
                                                           trustee, c_entries, access_list);
}

static WINAPI DWORD tt_TrusteeAccessToObjectA(const char *obj_name, int obj_type, const char *provider,
                                              TRUSTEE_A_S_ *trustee, ULONG c_entries,
                                              TRUSTEE_ACCESS_S_<char> *access_list)
{
    return trustee_access_to_obj_impl<char, TRUSTEE_A_S_>(obj_name, obj_type, provider,
                                                          trustee, c_entries, access_list);
}

/* ---- 4j. CancelOverlappedAccess & GetOverlappedAccessResults ---- */

static WINAPI DWORD tt_CancelOverlappedAccess(ACTRL_OVERLAPPED_S_ *ov)
{
    SaveLastError sle;
    if (!ov || !tt_mem_writable(ov, sizeof(*ov))) return ERR_INVALID_PARAMETER_;
    {
        tt::ScopedLock lk(g_ov_lock);
        auto it = g_ov_map.find(ov);
        if (it != g_ov_map.end()) it->second.cancelled = true;
    }
    HANDLE ev = ov->hEvent;
    if (ev) {
        auto set_ev = lookup_api<BOOL (WINAPI *)(HANDLE)>("kernel32", "SetEvent");
        if (set_ev) set_ev(ev);
    }
    return ERR_SUCCESS_;
}

static WINAPI DWORD tt_GetOverlappedAccessResults(ACTRL_OVERLAPPED_S_ *ov, BOOL wait_for_comp,
                                                  DWORD *p_result, ULONG *pc_items)
{
    SaveLastError sle;
    (void)wait_for_comp;
    if (!ov || !tt_mem_readable(ov, sizeof(*ov)) ||
        !p_result || !tt_mem_writable(p_result, sizeof(*p_result)) ||
        (pc_items && !tt_mem_writable(pc_items, sizeof(*pc_items))))
        return ERR_INVALID_PARAMETER_;
    OverlappedRec rec = { ERR_SUCCESS_, 0u, false };
    {
        tt::SysvScopedLock lk(g_ov_lock);
        auto it = g_ov_map.find(ov);
        if (it != g_ov_map.end()) {
            rec = it->second;
            g_ov_map.erase(it);
        }
    }
    if (rec.cancelled) {
        *p_result = 995u /* ERROR_OPERATION_ABORTED */;
        if (pc_items) *pc_items = 0u;
    } else {
        *p_result = rec.result;
        if (pc_items) *pc_items = rec.items;
    }
    return ERR_SUCCESS_;
}

/* ================================================================== 5. Misc Security / Reg / Audit (8) */

static WINAPI LONG tt_CveEventWrite(const WCHAR *cve_id, const WCHAR *details)
{
    SaveLastError sle;
    std::u16string id;
    if (!safe_read_wstr(cve_id, 1024, id) || id.empty()) return (LONG)ERR_INVALID_PARAMETER_;
    std::u16string det;
    if (details && !safe_read_wstr(details, 4096, det)) return (LONG)ERR_INVALID_PARAMETER_;
    if (__builtin_expect(tt_debug, 0)) {
        std::string id_a = tt_u16_to_acp(id);
        if (!det.empty()) {
            std::string det_a = tt_u16_to_acp(det);
            TT_TRACE("CveEventWrite: %s (%s)", id_a.c_str(), det_a.c_str());
        } else {
            TT_TRACE("CveEventWrite: %s", id_a.c_str());
        }
    }
    return (LONG)ERR_SUCCESS_;
}

static WINAPI LONG tt_RegDisablePredefinedCacheEx(void)
{
    SaveLastError sle;
    auto fn = lookup_api<LONG (WINAPI *)(void)>("advapi32", "RegDisablePredefinedCache");
    return fn ? fn() : (LONG)ERR_SUCCESS_;
}

static WINAPI BOOL tt_ObjectDeleteAuditAlarmA(const char *subsys, void *handle_id, BOOL gen_on_close)
{
    (void)handle_id; (void)gen_on_close;
    std::string s;
    if (!safe_read_astr(subsys, 2048, s)) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    return TRUE;
}

static WINAPI DWORD tt_GetMangledSiteSid(const void *sid, ULONG cch_buf, WCHAR *out_buf)
{
    SaveLastError sle;
    NTSTATUS pst = 0;
    if (!sid) return ERR_INVALID_PARAMETER_;
    sid_buf sb{};
    if (!peek_sid_snap(sid, sb.b, &pst)) return pst ? ntstatus_to_win32_sec(pst) : ERR_INVALID_SID_;
    char *s = sid_string(sb.b);
    if (!s) return ERR_INVALID_SID_;
    std::string mangled(s);
    free(s);
    for (char &ch : mangled) if (ch == '-') ch = '_';
    if (cch_buf <= mangled.size()) return ERR_INSUFFICIENT_BUFFER_;
    if (!out_buf) return ERR_INVALID_PARAMETER_;
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)cch_buf, sizeof(WCHAR), &bytes) || !tt_mem_writable(out_buf, bytes))
        return ERR_INVALID_PARAMETER_;
    for (size_t i = 0; i <= mangled.size(); i++) out_buf[i] = (WCHAR)(unsigned char)mangled[i];
    return ERR_SUCCESS_;
}

static WINAPI void *tt_GetSiteSidFromToken(HANDLE hToken)
{
    TokRef tk(hToken, 0x8 /* TOKEN_QUERY */);
    if (tk.fail()) return nullptr;
    sid_buf found = {};
    bool have = false;
    {
        tt::SysvScopedLock lk(tk->lock);
        for (const auto &rs : tk->restrict_sids) {
            /* SECURITY_INTERNETSITE_AUTHORITY = {0, 0, 0, 0, 0, 7} */
            if (sid_valid(rs.b) && memcmp(rs.b + 2, "\0\0\0\0\0\x07", 6) == 0) {
                found = rs;
                have = true;
                break;
            }
        }
    }
    if (!have) {
        tt_set_last_error(ERR_NOT_FOUND_);
        return nullptr;
    }
    DWORD sl = sid_len(found.b);
    void *out = tt_local_alloc(sl, false);
    if (!out) {
        tt_set_last_error(ERR_NOT_ENOUGH_MEMORY_);
        return nullptr;
    }
    memcpy(out, found.b, sl);
    return out;
}

static WINAPI BOOL tt_IsProcessRestricted(void)
{
    token *t = process_token();
    if (!t) return FALSE;
    tt::ScopedLock lk(t->lock);
    return (t->filtered || t->nrestrict > 0 || !t->restrict_sids.empty()) ? TRUE : FALSE;
}

static WINAPI BOOL tt_IsTokenUntrusted(HANDLE hToken)
{
    TokRef tk(hToken, 0x8 /* TOKEN_QUERY */);
    if (tk.fail()) return FALSE;
    tt::SysvScopedLock lk(tk->lock);
    return ((tk->kind & IMP_ANONYMOUS) != 0 || token_il(tk.t) == 0u) ? TRUE : FALSE;
}

static WINAPI LONG tt_LsaClearAuditLog(HANDLE policy_handle)
{
    SaveLastError sle;
    constexpr DWORD LSA_POL_AUDIT_LOG_ADMIN_ = 0x00000200u;
    LONG st = lsa_check_policy_ext(policy_handle, LSA_POL_AUDIT_LOG_ADMIN_);
    if (st != 0) return st;
    return 0 /* STATUS_SUCCESS */;
}

} /* anonymous namespace */

/* ------------------------------------------------------------------ export registration (64 exports) */

TT_EXPORTS("advapi32", advapi32_sec_audit_ext,
    /* 1. AccessCheckByType*AuditAlarm* (6 — 3 shared with kernelbase) */
    TT_X(AccessCheckByTypeAndAuditAlarmA),
    TT_X(AccessCheckByTypeAndAuditAlarmW),
    TT_X(AccessCheckByTypeResultListAndAuditAlarmA),
    TT_X(AccessCheckByTypeResultListAndAuditAlarmW),
    TT_X(AccessCheckByTypeResultListAndAuditAlarmByHandleA),
    TT_X(AccessCheckByTypeResultListAndAuditAlarmByHandleW),
    /* 2. Audit* (7) */
    TT_X(AuditComputeEffectivePolicyByToken),
    TT_X(AuditLookupCategoryGuidFromCategoryId),
    TT_X(AuditLookupCategoryIdFromCategoryGuid),
    TT_X(AuditLookupCategoryNameA),
    TT_X(AuditLookupSubCategoryNameA),
    TT_X(AuditQueryGlobalSaclA),
    TT_X(AuditSetGlobalSaclA),
    /* 3. SD / RMControl / AccessMask / Condition / Relative SD / Domain SDDL (10 — 6 shared) */
    TT_X(GetSecurityDescriptorRMControl),
    TT_X(SetSecurityDescriptorRMControl),
    TT_X(IsValidRelativeSecurityDescriptor),
    TT_X(MakeAbsoluteSD2),
    TT_X(QuerySecurityAccessMask),
    TT_X(SetSecurityAccessMask),
    TT_X(GetStringConditionFromBinary),
    TT_X(ConvertSDToStringSDDomainW),
    TT_X(ConvertSDToStringSDRootDomainA),
    TT_X(ConvertStringSDToSDRootDomainA),
    /* 4. Inheritance / Tree / Trustee / ExplicitAccess / AccessList / SecurityInfoEx (33) */
    TT_X(GetInheritanceSourceA),
    TT_X(GetInheritanceSourceW),
    TT_X(FreeInheritedFromArray),
    TT_X(TreeResetNamedSecurityInfoA),
    TT_X(TreeSetNamedSecurityInfoA),
    TT_X(BuildImpersonateExplicitAccessWithNameA),
    TT_X(BuildImpersonateExplicitAccessWithNameW),
    TT_X(BuildImpersonateTrusteeA),
    TT_X(BuildImpersonateTrusteeW),
    TT_X(GetMultipleTrusteeA),
    TT_X(GetMultipleTrusteeW),
    TT_X(GetMultipleTrusteeOperationA),
    TT_X(GetMultipleTrusteeOperationW),
    TT_X(ConvertAccessToSecurityDescriptorA),
    TT_X(ConvertAccessToSecurityDescriptorW),
    TT_X(ConvertSecurityDescriptorToAccessA),
    TT_X(ConvertSecurityDescriptorToAccessW),
    TT_X(ConvertSecurityDescriptorToAccessNamedA),
    TT_X(ConvertSecurityDescriptorToAccessNamedW),
    TT_X(GetAccessPermissionsForObjectA),
    TT_X(GetAccessPermissionsForObjectW),
    TT_X(SetEntriesInAccessListA),
    TT_X(SetEntriesInAccessListW),
    TT_X(SetEntriesInAuditListA),
    TT_X(SetEntriesInAuditListW),
    TT_X(SetNamedSecurityInfoExA),
    TT_X(SetNamedSecurityInfoExW),
    TT_X(SetSecurityInfoExA),
    TT_X(SetSecurityInfoExW),
    TT_X(TrusteeAccessToObjectA),
    TT_X(TrusteeAccessToObjectW),
    TT_X(CancelOverlappedAccess),
    TT_X(GetOverlappedAccessResults),
    /* 5. Misc Security / Reg / Audit (8 — 2 shared) */
    TT_X(CveEventWrite),
    TT_X(RegDisablePredefinedCacheEx),
    TT_X(ObjectDeleteAuditAlarmA),
    TT_X(GetMangledSiteSid),
    TT_X(GetSiteSidFromToken),
    TT_X(IsProcessRestricted),
    TT_X(IsTokenUntrusted),
    TT_X(LsaClearAuditLog))
