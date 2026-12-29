/*
 * Wave 3 Security / Token / Audit / Code-Integrity Signing syscalls (ntdll.dll, 13 Nt/Zw pairs):
 *   - Access check result lists:
 *       NtAccessCheckByTypeResultList
 *       NtAccessCheckByTypeResultListAndAuditAlarm
 *       NtAccessCheckByTypeResultListAndAuditAlarmByHandle
 *   - Extended token creation / filtering / claims:
 *       NtAdjustTokenClaimsAndDeviceGroups
 *       NtCreateTokenEx
 *       NtFilterTokenEx
 *   - Thread & container impersonation:
 *       NtImpersonateThread
 *       NtRevertContainerImpersonation
 *   - Code integrity cached signing level v2:
 *       NtSetCachedSigningLevel2
 *   - Security audit alarms:
 *       NtDeleteObjectAuditAlarm
 *       NtOpenObjectAuditAlarm
 *       NtPrivilegeObjectAuditAlarm
 *       NtPrivilegedServiceAuditAlarm
 */
#include "security_internal.h"
#include "util/guest_copy.h"
#include "util/handle_rights.h"
#include "util/try_alloc.h"
#include <algorithm>
#include <memory>
#include <unordered_map>

namespace {

constexpr NTSTATUS_S ST_OK                    = 0;
constexpr NTSTATUS_S ST_ACCESS_VIOLATION      = (NTSTATUS_S)0xC0000005;
constexpr NTSTATUS_S ST_INVALID_HANDLE        = (NTSTATUS_S)0xC0000008;
constexpr NTSTATUS_S ST_INVALID_PARAMETER     = (NTSTATUS_S)0xC000000D;
constexpr NTSTATUS_S ST_ACCESS_DENIED         = (NTSTATUS_S)0xC0000022;
constexpr NTSTATUS_S ST_BUFFER_TOO_SMALL      = (NTSTATUS_S)0xC0000023;
constexpr NTSTATUS_S ST_OBJECT_TYPE_MISMATCH  = (NTSTATUS_S)0xC0000024;
constexpr NTSTATUS_S ST_NO_IMPERSONATION_TOK  = (NTSTATUS_S)0xC000005C;
constexpr NTSTATUS_S ST_PRIVILEGE_NOT_HELD    = (NTSTATUS_S)0xC0000061;
constexpr NTSTATUS_S ST_ALLOTTED_SPACE_EXCEEDED = (NTSTATUS_S)0xC0000099;
constexpr NTSTATUS_S ST_INSUFFICIENT_RES      = (NTSTATUS_S)0xC000009A;
constexpr NTSTATUS_S ST_BAD_IMPERSONATION_LVL = (NTSTATUS_S)0xC00000A5;
constexpr NTSTATUS_S ST_NOT_SUPPORTED         = (NTSTATUS_S)0xC00000BB;

struct TOKEN_SEC_ATTRS_INFO_ {
    USHORT Version;
    USHORT Reserved;
    ULONG AttributeCount;
    void *pAttributeV1;
};
static_assert(sizeof(TOKEN_SEC_ATTRS_INFO_) == (TT_64 ? 16 : 12), "TOKEN_SECURITY_ATTRIBUTES_INFORMATION ABI size");

struct SID_ATTR_SEC_ { void *Sid; DWORD Attributes; };
struct TOK_GRPS_SEC_ { DWORD GroupCount; SID_ATTR_SEC_ Groups[1]; };
static_assert(sizeof(SID_ATTR_SEC_) == (TT_64 ? 16 : 8), "SID_AND_ATTRIBUTES ABI size");

struct SQOS_ {
    ULONG Length;
    ULONG ImpersonationLevel;
    BYTE ContextTrackingMode;
    BYTE EffectiveOnly;
    BYTE Pad[2];
};
static_assert(sizeof(SQOS_) == 12, "SECURITY_QUALITY_OF_SERVICE ABI size");

struct SE_FILE_CACHE_CLAIM_INFORMATION_ {
    ULONG Size;
    void *Claim;
};
struct SE_SET_FILE_CACHE_INFORMATION_ {
    ULONG Size;
    UNICODE_STRING CatalogDirectoryPath;
    SE_FILE_CACHE_CLAIM_INFORMATION_ OriginClaimInfo;
};
static_assert(sizeof(SE_FILE_CACHE_CLAIM_INFORMATION_) == (TT_64 ? 16 : 8), "SE_FILE_CACHE_CLAIM_INFORMATION ABI size");
static_assert(sizeof(SE_SET_FILE_CACHE_INFORMATION_) == (TT_64 ? 40 : 20), "SE_SET_FILE_CACHE_INFORMATION ABI size");
static_assert(offsetof(SE_SET_FILE_CACHE_INFORMATION_, CatalogDirectoryPath) == (TT_64 ? 8 : 4), "SE_SET_FILE_CACHE_INFORMATION::CatalogDirectoryPath");
static_assert(offsetof(SE_SET_FILE_CACHE_INFORMATION_, OriginClaimInfo) == (TT_64 ? 24 : 12), "SE_SET_FILE_CACHE_INFORMATION::OriginClaimInfo");

bool probe_opt_us(const UNICODE_STRING *us, NTSTATUS *pst)
{
    if (!us) return true;
    UNICODE_STRING u = {};
    if (!tt_probe_read_range(us, sizeof u, pst)) return false;
    if (!tt_peek_copy(&u, us, sizeof u)) {
        if (pst) *pst = (NTSTATUS)ST_ACCESS_VIOLATION;
        return false;
    }
    if (u.Length == 0) return true;
    return tt_probe_read_range(u.Buffer, u.Length, pst);
}

bool probe_tok_groups_read(const void *grps, NTSTATUS *pst)
{
    if (!grps) return true;
    DWORD cnt = 0;
    if (!tt_probe_read_val((const DWORD *)grps, &cnt, pst)) return false;
    constexpr size_t hdr_off = offsetof(TOK_GRPS_SEC_, Groups);
    size_t arr_bytes = 0, total = 0;
    if (cnt && (!tt::checked_mul((size_t)cnt, sizeof(SID_ATTR_SEC_), &arr_bytes) ||
                !tt::checked_add(hdr_off, arr_bytes, &total))) {
        *pst = (NTSTATUS)ST_ACCESS_VIOLATION;
        return false;
    }
    if (cnt && !tt_probe_read_range(grps, total, pst)) return false;
    return true;
}

bool probe_sec_attrs_info_read(const void *info, NTSTATUS *pst)
{
    if (!info) return true;
    TOKEN_SEC_ATTRS_INFO_ hdr = {};
    if (!tt_probe_read_val((const TOKEN_SEC_ATTRS_INFO_ *)info, &hdr, pst)) return false;
    if (hdr.AttributeCount && !hdr.pAttributeV1) {
        *pst = (NTSTATUS)ST_ACCESS_VIOLATION;
        return false;
    }
    if (hdr.AttributeCount) {
        /* TOKEN_SECURITY_ATTRIBUTE_V1: UNICODE_STRING Name + USHORT ValueType + USHORT Reserved +
         * ULONG Flags + ULONG ValueCount + union Values (pointer) = 40 bytes x64 / 24 bytes i386 */
        constexpr size_t attr_sz = TT_64 ? 40u : 24u;
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)hdr.AttributeCount, attr_sz, &bytes)) {
            *pst = (NTSTATUS)ST_ACCESS_VIOLATION;
            return false;
        }
        if (!tt_probe_read_range(hdr.pAttributeV1, bytes, pst)) return false;
    }
    return true;
}

bool probe_priv_set_read(const void *privs, bool required, NTSTATUS *pst)
{
    if (!privs) {
        if (!required) return true;
        *pst = (NTSTATUS)ST_ACCESS_VIOLATION;
        return false;
    }
    DWORD hdr[2] = {};
    if (!tt_probe_read_range(privs, sizeof hdr, pst)) return false;
    if (!tt_peek_copy(hdr, privs, sizeof hdr)) {
        *pst = (NTSTATUS)ST_ACCESS_VIOLATION;
        return false;
    }
    size_t lbytes = 0, total = 0;
    if (hdr[0] && (!tt::checked_mul((size_t)hdr[0], 12u, &lbytes) ||
                   !tt::checked_add((size_t)8u, lbytes, &total))) {
        *pst = (NTSTATUS)ST_ACCESS_VIOLATION;
        return false;
    }
    if (hdr[0] && !tt_probe_read_range(privs, total, pst)) return false;
    return true;
}

bool is_any_pseudo_handle(HANDLE h)
{
    LONG_PTR v = (LONG_PTR)h;
    return v == -1 || v == -2 || v == -4 || v == -5 || v == -6;
}

NTSTATUS_S signing_file_check(HANDLE h)
{
    if (is_any_pseudo_handle(h)) return ST_OBJECT_TYPE_MISMATCH;
    DWORD a; tt::Ref f = tt_ref_rights(h, 0, &a);
    if (!f) return ST_INVALID_HANDLE;
    if (f->type != TT_OBJ_FILE || f->u.file.fd < 0 || f->u.file.pipe || f->u.file.sock)
        return ST_OBJECT_TYPE_MISMATCH;
    if (a && !(a & (0x1u /* FILE_READ_DATA */ | 0x20u /* FILE_EXECUTE */)))
        return ST_ACCESS_DENIED;
    return ST_OK;
}

} // namespace

/* ---- 1. NtAccessCheckByTypeResultList (0x0064, 11 args) ---- */
static WINAPI NTSTATUS_S tt_NtAccessCheckByTypeResultList(SD_ *sd, void *self_sid, HANDLE client_token,
                                                          DWORD desired, OBJECT_TYPE_LIST_ *list, ULONG nlist,
                                                          const GENERIC_MAPPING_ *map, void *privs, ULONG *privlen,
                                                          DWORD *granted_list, NTSTATUS_S *status_list)
{
    return nt_access_check_result_list(sd, self_sid, client_token, desired, list, nlist, map,
                                       privs, privlen, granted_list, status_list);
}

namespace tt_sec {
NTSTATUS_S nt_access_check_result_list_host_privs(const SD_ *sd, const void *self, HANDLE token_h, DWORD desired,
                                                  const OBJECT_TYPE_LIST_ *list, ULONG nlist, const GENERIC_MAPPING_ *map,
                                                  void *privs, ULONG *privlen, DWORD *granted_list, NTSTATUS_S *status_list);
}

/* ---- 2. NtAccessCheckByTypeResultListAndAuditAlarm (0x0065, 16 args) ---- */
static WINAPI NTSTATUS_S tt_NtAccessCheckByTypeResultListAndAuditAlarm(const UNICODE_STRING *subsystem, HANDLE handle_id,
                                                                       const UNICODE_STRING *type_name, const UNICODE_STRING *obj_name,
                                                                       SD_ *sd, void *self_sid, DWORD desired, ULONG audit_type,
                                                                       ULONG flags, OBJECT_TYPE_LIST_ *list, ULONG nlist,
                                                                       const GENERIC_MAPPING_ *map, BOOLEAN creation,
                                                                       DWORD *granted_list, NTSTATUS_S *status_list,
                                                                       BOOLEAN *on_close)
{
    (void)handle_id; (void)audit_type; (void)creation;
    NTSTATUS pst = 0;
    if (!probe_opt_us(subsystem, &pst)) return (NTSTATUS_S)pst;
    if (!probe_opt_us(type_name, &pst)) return (NTSTATUS_S)pst;
    if (!probe_opt_us(obj_name, &pst)) return (NTSTATUS_S)pst;
    if (!tt_probe_write_range(on_close, sizeof(BOOLEAN), &pst)) return (NTSTATUS_S)pst;
    if (!nlist) return ST_INVALID_PARAMETER;
    size_t out_bytes = 0;
    if ((size_t)nlist > (size_t)-1 / sizeof(OBJECT_TYPE_LIST_) ||
        !tt::checked_mul((size_t)nlist, sizeof(DWORD), &out_bytes))
        return ST_ACCESS_VIOLATION;
    if (!tt_probe_write_range(granted_list, out_bytes, &pst)) return (NTSTATUS_S)pst;
    if (!tt_probe_write_range(status_list, out_bytes, &pst)) return (NTSTATUS_S)pst;
    if (sd && !tt_probe_read_range(sd, 20 /* SECURITY_DESCRIPTOR_MIN_LENGTH */, &pst)) return (NTSTATUS_S)pst;
    token *imp = thread_token(tt_current());
    if (!imp) return ST_NO_IMPERSONATION_TOK;
    token_unref(imp);
    if (!(flags & 0x1u /* AUDIT_ALLOW_NO_PRIVILEGE */) &&
        !token_priv_enabled(process_token(), 21 /* SeAuditPrivilege */))
        return ST_PRIVILEGE_NOT_HELD;
    BYTE priv_buf[64] = {};
    ULONG priv_len = sizeof priv_buf;
    NTSTATUS_S st = nt_access_check_result_list_host_privs(sd, self_sid, (HANDLE)(LONG_PTR)-5 /* NtCurrentThreadToken */,
                                                           desired, list, nlist, map, priv_buf, &priv_len,
                                                           granted_list, status_list);
    if (st == (NTSTATUS_S)0xC000007C /* STATUS_NO_TOKEN */) return ST_NO_IMPERSONATION_TOK;
    if (st == ST_OK) {
        BOOLEAN no_close = FALSE;
        if (!tt_poke_copy(on_close, &no_close, sizeof no_close)) return ST_ACCESS_VIOLATION;
    }
    return st;
}

/* ---- 3. NtAccessCheckByTypeResultListAndAuditAlarmByHandle (0x0066, 17 args) ---- */
static WINAPI NTSTATUS_S tt_NtAccessCheckByTypeResultListAndAuditAlarmByHandle(const UNICODE_STRING *subsystem, HANDLE handle_id,
                                                                               HANDLE client_token, const UNICODE_STRING *type_name,
                                                                               const UNICODE_STRING *obj_name, SD_ *sd, void *self_sid,
                                                                               DWORD desired, ULONG audit_type, ULONG flags,
                                                                               OBJECT_TYPE_LIST_ *list, ULONG nlist,
                                                                               const GENERIC_MAPPING_ *map, BOOLEAN creation,
                                                                               DWORD *granted_list, NTSTATUS_S *status_list,
                                                                               BOOLEAN *on_close)
{
    (void)handle_id; (void)audit_type; (void)creation;
    NTSTATUS pst = 0;
    if (!probe_opt_us(subsystem, &pst)) return (NTSTATUS_S)pst;
    if (!probe_opt_us(type_name, &pst)) return (NTSTATUS_S)pst;
    if (!probe_opt_us(obj_name, &pst)) return (NTSTATUS_S)pst;
    if (!tt_probe_write_range(on_close, sizeof(BOOLEAN), &pst)) return (NTSTATUS_S)pst;
    if (!nlist) return ST_INVALID_PARAMETER;
    size_t out_bytes = 0;
    if ((size_t)nlist > (size_t)-1 / sizeof(OBJECT_TYPE_LIST_) ||
        !tt::checked_mul((size_t)nlist, sizeof(DWORD), &out_bytes))
        return ST_ACCESS_VIOLATION;
    if (!tt_probe_write_range(granted_list, out_bytes, &pst)) return (NTSTATUS_S)pst;
    if (!tt_probe_write_range(status_list, out_bytes, &pst)) return (NTSTATUS_S)pst;
    if (sd && !tt_probe_read_range(sd, 20 /* SECURITY_DESCRIPTOR_MIN_LENGTH */, &pst)) return (NTSTATUS_S)pst;
    if (!(flags & 0x1u /* AUDIT_ALLOW_NO_PRIVILEGE */) &&
        !token_priv_enabled(process_token(), 21 /* SeAuditPrivilege */))
        return ST_PRIVILEGE_NOT_HELD;
    BYTE priv_buf[64] = {};
    ULONG priv_len = sizeof priv_buf;
    NTSTATUS_S st = nt_access_check_result_list_host_privs(sd, self_sid, client_token, desired, list, nlist, map,
                                                           priv_buf, &priv_len, granted_list, status_list);
    if (st == ST_OK) {
        BOOLEAN no_close = FALSE;
        if (!tt_poke_copy(on_close, &no_close, sizeof no_close)) return ST_ACCESS_VIOLATION;
    }
    return st;
}

/* ---- 4. NtAdjustTokenClaimsAndDeviceGroups (0x006d, 16 args) ---- */
static WINAPI NTSTATUS_S tt_NtAdjustTokenClaimsAndDeviceGroups(HANDLE token_h, BOOLEAN user_reset,
                                                               BOOLEAN dev_reset, BOOLEAN dev_grp_reset,
                                                               const void *new_user, const void *new_dev,
                                                               const void *new_dev_grps,
                                                               ULONG user_buf_len, void *prev_user,
                                                               ULONG dev_buf_len, void *prev_dev,
                                                               ULONG dev_grp_buf_len, void *prev_dev_grps,
                                                               ULONG *user_ret_len, ULONG *dev_ret_len,
                                                               ULONG *dev_grp_ret_len)
{
    NTSTATUS pst = 0;
    if (!user_reset && !probe_sec_attrs_info_read(new_user, &pst)) return (NTSTATUS_S)pst;
    if (!dev_reset && !probe_sec_attrs_info_read(new_dev, &pst)) return (NTSTATUS_S)pst;
    if (!dev_grp_reset && !probe_tok_groups_read(new_dev_grps, &pst)) return (NTSTATUS_S)pst;

    if (prev_user) {
        if (!tt_probe_write_range(user_ret_len, sizeof(ULONG), &pst)) return (NTSTATUS_S)pst;
        if (user_buf_len && !tt_probe_write_range(prev_user, user_buf_len, &pst)) return (NTSTATUS_S)pst;
    } else if (user_ret_len && !tt_probe_write_range(user_ret_len, sizeof(ULONG), &pst)) {
        return (NTSTATUS_S)pst;
    }
    if (prev_dev) {
        if (!tt_probe_write_range(dev_ret_len, sizeof(ULONG), &pst)) return (NTSTATUS_S)pst;
        if (dev_buf_len && !tt_probe_write_range(prev_dev, dev_buf_len, &pst)) return (NTSTATUS_S)pst;
    } else if (dev_ret_len && !tt_probe_write_range(dev_ret_len, sizeof(ULONG), &pst)) {
        return (NTSTATUS_S)pst;
    }
    if (prev_dev_grps) {
        if (!tt_probe_write_range(dev_grp_ret_len, sizeof(ULONG), &pst)) return (NTSTATUS_S)pst;
        if (dev_grp_buf_len && !tt_probe_write_range(prev_dev_grps, dev_grp_buf_len, &pst)) return (NTSTATUS_S)pst;
    } else if (dev_grp_ret_len && !tt_probe_write_range(dev_grp_ret_len, sizeof(ULONG), &pst)) {
        return (NTSTATUS_S)pst;
    }

    bool want_query = prev_user || prev_dev || prev_dev_grps;
    DWORD need_acc = 0x40u /* TOKEN_ADJUST_GROUPS */ | (want_query ? 0x8u /* TOKEN_QUERY */ : 0u);
    DWORD err = 0;
    token *k = token_of(token_h, need_acc, &err);
    if (!k) return token_err_to_nt_ext(token_h, err);
    token_unref(k);

    bool too_small = false;
    ULONG need_attr = (ULONG)sizeof(TOKEN_SEC_ATTRS_INFO_);
    ULONG need_grp = (ULONG)sizeof(DWORD);
    TOKEN_SEC_ATTRS_INFO_ empty_attr = { 1, 0, 0, nullptr };
    DWORD zero_dw = 0;

    if (prev_user) {
        if (!tt_poke(user_ret_len, need_attr)) return ST_ACCESS_VIOLATION;
        if (user_buf_len < need_attr) too_small = true;
        else if (!tt_poke_copy(prev_user, &empty_attr, sizeof empty_attr)) return ST_ACCESS_VIOLATION;
    } else if (user_ret_len) {
        if (!tt_poke(user_ret_len, zero_dw)) return ST_ACCESS_VIOLATION;
    }
    if (prev_dev) {
        if (!tt_poke(dev_ret_len, need_attr)) return ST_ACCESS_VIOLATION;
        if (dev_buf_len < need_attr) too_small = true;
        else if (!tt_poke_copy(prev_dev, &empty_attr, sizeof empty_attr)) return ST_ACCESS_VIOLATION;
    } else if (dev_ret_len) {
        if (!tt_poke(dev_ret_len, zero_dw)) return ST_ACCESS_VIOLATION;
    }
    if (prev_dev_grps) {
        if (!tt_poke(dev_grp_ret_len, need_grp)) return ST_ACCESS_VIOLATION;
        if (dev_grp_buf_len < need_grp) too_small = true;
        else if (!tt_poke((DWORD *)prev_dev_grps, zero_dw)) return ST_ACCESS_VIOLATION;
    } else if (dev_grp_ret_len) {
        if (!tt_poke(dev_grp_ret_len, zero_dw)) return ST_ACCESS_VIOLATION;
    }
    return too_small ? ST_BUFFER_TOO_SMALL : ST_OK;
}

/* ---- 5. NtCreateTokenEx (0x00c6, 17 args) ---- */
static WINAPI NTSTATUS_S tt_NtCreateTokenEx(HANDLE *out, DWORD access, const void *oa, int token_type,
                                            const LUID_ *auth_id, const int64_t *expire, const void *user,
                                            const void *groups, const void *privs,
                                            const void *user_attrs, const void *dev_attrs,
                                            const void *dev_groups, const void *mandatory_policy,
                                            const void *owner, const void *primary_group,
                                            const void *default_dacl, const void *source)
{
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(out, sizeof(HANDLE), &pst)) return (NTSTATUS_S)pst;
    if (!probe_sec_attrs_info_read(user_attrs, &pst)) return (NTSTATUS_S)pst;
    if (!probe_sec_attrs_info_read(dev_attrs, &pst)) return (NTSTATUS_S)pst;
    if (!probe_tok_groups_read(dev_groups, &pst)) return (NTSTATUS_S)pst;
    if (mandatory_policy && tt_session0) {   /* others lack the privilege, which Windows asks for first */
        ULONG pol = 0;
        if (!tt_probe_read_val((const ULONG *)mandatory_policy, &pol, &pst)) return (NTSTATUS_S)pst;
        if (pol & ~0x3u /* TOKEN_MANDATORY_POLICY_VALID_MASK */) return ST_INVALID_PARAMETER;
    }
    return nt_create_token_impl(out, access, oa, token_type, auth_id, expire, user, groups, privs,
                                owner, primary_group, default_dacl, source);
}

/* ---- 6. NtFilterTokenEx (0x00e6, 14 args) ---- */
static WINAPI NTSTATUS_S tt_NtFilterTokenEx(HANDLE existing, ULONG flags, const void *sids_disable,
                                            const void *privs_delete, const void *sids_restrict,
                                            ULONG dis_user_claims_cnt, const UNICODE_STRING *dis_user_claims,
                                            ULONG dis_dev_claims_cnt, const UNICODE_STRING *dis_dev_claims,
                                            const void *dis_dev_groups, const void *res_user_attrs,
                                            const void *res_dev_attrs, const void *res_dev_groups,
                                            HANDLE *out)
{
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(out, sizeof(HANDLE), &pst)) return (NTSTATUS_S)pst;
    if (dis_user_claims_cnt) {
        size_t bytes = 0;
        if (!dis_user_claims || !tt::checked_mul((size_t)dis_user_claims_cnt, sizeof(UNICODE_STRING), &bytes))
            return ST_ACCESS_VIOLATION;
        if (!tt_probe_read_range(dis_user_claims, bytes, &pst)) return (NTSTATUS_S)pst;
        for (ULONG i = 0; i < dis_user_claims_cnt; i++) {
            if (!probe_opt_us(dis_user_claims + i, &pst)) return (NTSTATUS_S)pst;
        }
    }
    if (dis_dev_claims_cnt) {
        size_t bytes = 0;
        if (!dis_dev_claims || !tt::checked_mul((size_t)dis_dev_claims_cnt, sizeof(UNICODE_STRING), &bytes))
            return ST_ACCESS_VIOLATION;
        if (!tt_probe_read_range(dis_dev_claims, bytes, &pst)) return (NTSTATUS_S)pst;
        for (ULONG i = 0; i < dis_dev_claims_cnt; i++) {
            if (!probe_opt_us(dis_dev_claims + i, &pst)) return (NTSTATUS_S)pst;
        }
    }
    if (!probe_tok_groups_read(dis_dev_groups, &pst)) return (NTSTATUS_S)pst;
    if (!probe_sec_attrs_info_read(res_user_attrs, &pst)) return (NTSTATUS_S)pst;
    if (!probe_sec_attrs_info_read(res_dev_attrs, &pst)) return (NTSTATUS_S)pst;
    if (!probe_tok_groups_read(res_dev_groups, &pst)) return (NTSTATUS_S)pst;
    return nt_filter_token_impl(existing, flags, sids_disable, privs_delete, sids_restrict, out);
}

/* ---- 7. NtImpersonateThread (0x00fe, 3 args) ---- */
static WINAPI NTSTATUS_S tt_NtImpersonateThread(HANDLE server_thread_h, HANDLE client_thread_h, const void *sqos_ptr)
{
    NTSTATUS pst = 0;
    if (!sqos_ptr) return ST_INVALID_PARAMETER;
    SQOS_ sqos = {};
    if (!tt_probe_read_val((const SQOS_ *)sqos_ptr, &sqos, &pst)) return (NTSTATUS_S)pst;
    if (sqos.Length != sizeof(SQOS_)) return ST_INVALID_PARAMETER;
    if (sqos.ImpersonationLevel > 3 /* SecurityDelegation */) return ST_BAD_IMPERSONATION_LVL;

    auto resolve_thread = [](HANDLE h, DWORD want_right, tt::Ref &ref_out, tt_thread **t_out) -> NTSTATUS_S {
        LONG_PTR v = (LONG_PTR)h;
        if (v == -2) {
            *t_out = tt_current();
            return *t_out ? ST_OK : ST_INVALID_HANDLE;
        }
        if (v == -1 || v == -4 || v == -5 || v == -6) return ST_OBJECT_TYPE_MISMATCH;
        DWORD acc; tt::Ref r = tt_ref_rights(h, 0, &acc);
        if (!r) return ST_INVALID_HANDLE;
        if (r->type != TT_OBJ_THREAD) return ST_OBJECT_TYPE_MISMATCH;
        if (acc && !(acc & want_right)) return ST_ACCESS_DENIED;
        *t_out = r->u.thread.t;
        ref_out = std::move(r);
        return *t_out ? ST_OK : ST_INVALID_HANDLE;
    };

    tt::Ref srv_ref, cli_ref;
    tt_thread *srv = nullptr, *cli = nullptr;
    if (NTSTATUS_S st = resolve_thread(server_thread_h, 0x0100u /* THREAD_IMPERSONATE */, srv_ref, &srv))
        return st;
    if (NTSTATUS_S st = resolve_thread(client_thread_h, 0x0200u /* THREAD_DIRECT_IMPERSONATION */, cli_ref, &cli))
        return st;

    token *src = thread_token(cli);
    bool src_owned = (src != nullptr);
    if (!src) src = process_token();
    if (src_owned && token_type_imp(src) && (int)sqos.ImpersonationLevel > (int)(src->kind & 0xFFu)) {
        token_unref(src);
        return ST_BAD_IMPERSONATION_LVL;
    }
    DWORD new_kind = imp_kind((int)sqos.ImpersonationLevel)
                   | (src->kind & IMP_ANONYMOUS)
                   | (sqos.ImpersonationLevel == 0 ? IMP_ANONYMOUS : 0u);
    token *dup = token_copy(src, new_kind);
    if (src_owned) token_unref(src);
    if (!dup) return ST_INSUFFICIENT_RES;
    dup = impersonation_apply_downgrade(dup, false);
    set_thread_token(srv, dup);
    return ST_OK;
}

/* ---- 8. NtRevertContainerImpersonation (0x017e, 0 args) ---- */
static WINAPI NTSTATUS_S tt_NtRevertContainerImpersonation(void)
{
    /* No active container silo impersonation context in Titania; Windows succeeds as a no-op. */
    return ST_OK;
}

/* ---- 9. NtSetCachedSigningLevel2 (0x018c, 6 args) ---- */
static WINAPI NTSTATUS_S tt_NtSetCachedSigningLevel2(ULONG flags, BYTE level, const HANDLE *sources,
                                                     ULONG count, HANDLE target, const void *cache_info)
{
    (void)flags;
    NTSTATUS pst = 0;
    if (level > 0x0Fu /* SE_SIGNING_LEVEL_CUSTOM_6 */) return ST_INVALID_PARAMETER;
    if (count && !sources) return ST_INVALID_PARAMETER;
    if (count) {
        size_t total_bytes = 0;
        if (!tt::checked_mul((size_t)count, sizeof(HANDLE), &total_bytes)) return ST_ACCESS_VIOLATION;
        if (!tt_probe_read_range(sources, total_bytes, &pst)) return (NTSTATUS_S)pst;
    }
    if (cache_info) {
        SE_SET_FILE_CACHE_INFORMATION_ ci = {};
        if (!tt_probe_read_val((const SE_SET_FILE_CACHE_INFORMATION_ *)cache_info, &ci, &pst))
            return (NTSTATUS_S)pst;
        if (ci.Size < sizeof(ci)) return ST_INVALID_PARAMETER;
        if (ci.CatalogDirectoryPath.Length &&
            !tt_probe_read_range(ci.CatalogDirectoryPath.Buffer, ci.CatalogDirectoryPath.Length, &pst))
            return (NTSTATUS_S)pst;
        if (ci.OriginClaimInfo.Size &&
            !tt_probe_read_range(ci.OriginClaimInfo.Claim, ci.OriginClaimInfo.Size, &pst))
            return (NTSTATUS_S)pst;
    }
    for (ULONG off = 0; off < count; ) {
        ULONG chunk = std::min<ULONG>(count - off, 64u);
        HANDLE src[64];
        if (!tt_peek_copy(src, sources + off, (size_t)chunk * sizeof(HANDLE))) return ST_ACCESS_VIOLATION;
        for (ULONG i = 0; i < chunk; i++) {
            if (NTSTATUS_S st = signing_file_check(src[i])) return st;
        }
        off += chunk;
    }
    if (target) {
        if (NTSTATUS_S st = signing_file_check(target)) return st;
    } else if (!count) {
        return ST_INVALID_PARAMETER;
    }
    return ST_NOT_SUPPORTED;
}

/* ---- 10. NtDeleteObjectAuditAlarm (0x00d5, 3 args) ---- */
static WINAPI NTSTATUS_S tt_NtDeleteObjectAuditAlarm(const UNICODE_STRING *subsystem, HANDLE handle_id,
                                                     BOOLEAN generate_on_close)
{
    (void)handle_id;
    NTSTATUS pst = 0;
    if (!probe_opt_us(subsystem, &pst)) return (NTSTATUS_S)pst;
    if (generate_on_close && !token_priv_enabled(process_token(), 21 /* SeAuditPrivilege */))
        return ST_PRIVILEGE_NOT_HELD;
    return ST_OK;
}

/* ---- 11. NtOpenObjectAuditAlarm (0x0126, 12 args) ---- */
static WINAPI NTSTATUS_S tt_NtOpenObjectAuditAlarm(const UNICODE_STRING *subsystem, void *handle_id,
                                                   const UNICODE_STRING *type_name, const UNICODE_STRING *obj_name,
                                                   SD_ *sd, HANDLE client_token, DWORD desired, DWORD granted,
                                                   const void *privs, BOOLEAN obj_creation, BOOLEAN access_granted,
                                                   BOOLEAN *generate_on_close)
{
    (void)handle_id; (void)desired; (void)granted; (void)obj_creation; (void)access_granted;
    NTSTATUS pst = 0;
    if (!probe_opt_us(subsystem, &pst)) return (NTSTATUS_S)pst;
    if (!probe_opt_us(type_name, &pst)) return (NTSTATUS_S)pst;
    if (!probe_opt_us(obj_name, &pst)) return (NTSTATUS_S)pst;
    if (sd && !probe_sd_read(sd, &pst)) return (NTSTATUS_S)pst;
    if (!probe_priv_set_read(privs, false, &pst)) return (NTSTATUS_S)pst;
    if (!tt_probe_write_range(generate_on_close, sizeof(BOOLEAN), &pst)) return (NTSTATUS_S)pst;
    if (!token_priv_enabled(process_token(), 21 /* SeAuditPrivilege */))
        return ST_PRIVILEGE_NOT_HELD;
    DWORD err = 0;
    token *k = token_of(client_token, 0x8u /* TOKEN_QUERY */, &err);
    if (!k) return token_err_to_nt_ext(client_token, err);
    token_unref(k);
    BOOLEAN no_close = FALSE;
    if (!tt_poke_copy(generate_on_close, &no_close, sizeof no_close)) return ST_ACCESS_VIOLATION;
    return ST_OK;
}

/* ---- 12. NtPrivilegeObjectAuditAlarm (0x0139, 6 args) ---- */
static WINAPI NTSTATUS_S tt_NtPrivilegeObjectAuditAlarm(const UNICODE_STRING *subsystem, HANDLE handle_id,
                                                        HANDLE client_token, DWORD desired,
                                                        const void *privs, BOOLEAN access_granted)
{
    (void)handle_id; (void)desired; (void)access_granted;
    NTSTATUS pst = 0;
    if (!probe_opt_us(subsystem, &pst)) return (NTSTATUS_S)pst;
    if (!probe_priv_set_read(privs, true, &pst)) return (NTSTATUS_S)pst;
    if (!token_priv_enabled(process_token(), 21 /* SeAuditPrivilege */))
        return ST_PRIVILEGE_NOT_HELD;
    DWORD err = 0;
    token *k = token_of(client_token, 0x8u /* TOKEN_QUERY */, &err);
    if (!k) return token_err_to_nt_ext(client_token, err);
    token_unref(k);
    return ST_OK;
}

/* ---- 13. NtPrivilegedServiceAuditAlarm (0x013a, 5 args) ---- */
static WINAPI NTSTATUS_S tt_NtPrivilegedServiceAuditAlarm(const UNICODE_STRING *subsystem,
                                                          const UNICODE_STRING *service_name,
                                                          HANDLE client_token, const void *privs,
                                                          BOOLEAN access_granted)
{
    (void)access_granted;
    NTSTATUS pst = 0;
    if (!probe_opt_us(subsystem, &pst)) return (NTSTATUS_S)pst;
    if (!probe_opt_us(service_name, &pst)) return (NTSTATUS_S)pst;
    if (!probe_priv_set_read(privs, true, &pst)) return (NTSTATUS_S)pst;
    if (!token_priv_enabled(process_token(), 21 /* SeAuditPrivilege */))
        return ST_PRIVILEGE_NOT_HELD;
    DWORD err = 0;
    token *k = token_of(client_token, 0x8u /* TOKEN_QUERY */, &err);
    if (!k) return token_err_to_nt_ext(client_token, err);
    token_unref(k);
    return ST_OK;
}

/* ================================================================== Win11 / Server 2025 Security Rtl* (51 exports) */

namespace {

constexpr NTSTATUS_S ST_NO_MEMORY_S     = (NTSTATUS_S)0xC0000017;
constexpr NTSTATUS_S ST_INVALID_SID_S   = (NTSTATUS_S)0xC0000078;
constexpr NTSTATUS_S ST_INVALID_ACL_S   = (NTSTATUS_S)0xC0000077;
constexpr NTSTATUS_S ST_NOT_FOUND_S     = (NTSTATUS_S)0xC0000225;

struct SID_RAW_ {
    BYTE Revision;
    BYTE SubAuthorityCount;
    BYTE IdentifierAuthority[6];
    DWORD SubAuthority[1];
};

bool sid_read_checked(const void *p, std::vector<BYTE> &out, NTSTATUS *pst)
{
    out.clear();
    if (!p) { if (pst) *pst = (NTSTATUS)ST_INVALID_SID_S; return false; }
    sid_buf sb;
    if (!sid_copy(sb, p, pst)) { if (pst && !*pst) *pst = (NTSTATUS)ST_INVALID_SID_S; return false; }
    out.assign(sb.b, sb.b + sid_len(sb.b));
    return true;
}

uint64_t sid_auth(const std::vector<BYTE> &s)
{
    uint64_t a = 0;
    for (int i = 0; i < 6; i++) a = (a << 8) | s[2 + i];
    return a;
}

DWORD sid_sub(const std::vector<BYTE> &s, size_t idx)
{
    DWORD v = 0;
    if (8u + (idx + 1u) * 4u <= s.size()) memcpy(&v, s.data() + 8u + idx * 4u, 4);
    return v;
}

void *nt_heap_alloc(SIZE_T bytes)
{
    struct KeepLastError { DWORD e; KeepLastError() : e(tt_get_last_error()) {} ~KeepLastError() { tt_set_last_error(e); } } keep;
    static void *gph_s_, *ha_s_;
    auto gph = (HANDLE (WINAPI *)(void))tt_cached_builtin(&gph_s_, "kernel32", "GetProcessHeap");
    auto ha = (void *(WINAPI *)(HANDLE, DWORD, SIZE_T))tt_cached_builtin(&ha_s_, "kernel32", "HeapAlloc");
    return (gph && ha) ? ha(gph(), 8 /* HEAP_ZERO_MEMORY */, bytes) : nullptr;
}

/* the header, read once, of an ACL that is valid and readable as far as it says */
bool acl_header(const ACL_ *acl, ACL_ &hdr, NTSTATUS *pst)
{
    if (!tt_probe_read_range(acl, sizeof hdr, pst)) return false;
    if (!tt_peek_copy(&hdr, acl, sizeof hdr)) {
        if (pst) *pst = (NTSTATUS)ST_ACCESS_VIOLATION;
        return false;
    }
    if (hdr.AclSize < sizeof hdr || (hdr.AclSize & 3u) != 0 || hdr.AclRevision < 2 || hdr.AclRevision > 4) {
        if (pst) *pst = (NTSTATUS)ST_INVALID_ACL_S;
        return false;
    }
    return tt_probe_read_range(acl, hdr.AclSize, pst);
}

NTSTATUS_S append_typed_ace(ACL_ *acl, ULONG ace_rev, ULONG ace_flags, DWORD mask, const std::vector<BYTE> &s,
                            BYTE ace_type, const void *extra, ULONG extra_len)
{
    NTSTATUS pst = 0;
    if (!acl || s.empty()) return ST_INVALID_PARAMETER;
    if (ace_rev < 2 || ace_rev > 4) return (NTSTATUS_S)0xC0000059; /* STATUS_REVISION_MISMATCH */
    if (extra_len && !extra) return ST_INVALID_PARAMETER;
    ACL_ hdr;
    if (!acl_header(acl, hdr, &pst)) return (NTSTATUS_S)pst;

    if (!tt_probe_write_range(acl, hdr.AclSize, &pst)) return (NTSTATUS_S)pst;
    size_t pos = sizeof(ACL_);
    for (WORD i = 0; i < hdr.AceCount; i++) {
        if (pos + 4 > hdr.AclSize) return ST_INVALID_ACL_S;
        WORD sz = 0;
        if (!tt_peek_u16((const BYTE *)acl + pos + 2, &sz)) return ST_ACCESS_VIOLATION;
        if (sz < 4 || pos + sz > hdr.AclSize) return ST_INVALID_ACL_S;
        pos += sz;
    }
    size_t raw_sz = 8u + s.size() + extra_len;
    size_t ace_sz = (raw_sz + 3u) & ~3u;
    if (ace_sz > 0xFFFFu || pos + ace_sz > hdr.AclSize) return ST_BUFFER_TOO_SMALL;
    std::vector<BYTE> ace_buf;
    if (!tt::try_vec_grow(ace_buf, ace_sz)) return ST_NO_MEMORY_S;
    ace_buf.assign(ace_sz, 0);
    ace_buf[0] = ace_type;
    ace_buf[1] = (BYTE)ace_flags;
    WORD w_sz = (WORD)ace_sz;
    memcpy(ace_buf.data() + 2, &w_sz, 2);
    memcpy(ace_buf.data() + 4, &mask, 4);
    memcpy(ace_buf.data() + 8, s.data(), s.size());
    if (extra_len) memcpy(ace_buf.data() + 8 + s.size(), extra, extra_len);
    BYTE *dst = (BYTE *)acl + pos;
    if (!tt_poke_copy(dst, ace_buf.data(), ace_sz)) return ST_ACCESS_VIOLATION;
    hdr.AceCount++;
    if (ace_rev > hdr.AclRevision) hdr.AclRevision = (BYTE)ace_rev;
    if (!tt_poke_copy(acl, &hdr, sizeof hdr)) return ST_ACCESS_VIOLATION;
    return ST_OK;
}

struct BoundaryDescObj {
    std::u16string name;
    ULONG flags = 0;
    std::vector<std::vector<BYTE>> sids;
    std::vector<BYTE> integrity_sid;
};
pthread_mutex_t g_bd_mu = PTHREAD_MUTEX_INITIALIZER;
uintptr_t g_bd_next_id = 0xBD000002u;
std::unordered_map<uintptr_t, std::unique_ptr<BoundaryDescObj>> g_bd_map;

struct GuidKey {
    uint64_t lo, hi;
    bool operator==(const GuidKey &o) const { return lo == o.lo && hi == o.hi; }
};
struct GuidKeyHash {
    size_t operator()(const GuidKey &k) const { return (size_t)(k.lo ^ (k.hi * 0x9E3779B97F4A7C15ULL)); }
};
pthread_mutex_t g_ppol_mu = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<GuidKey, ULONG_PTR, GuidKeyHash> g_ppol_map;

struct SID_HASH_ {
    ULONG SidCount;
    const SID_ATTR_SEC_ *SidAttr;
    ULONG_PTR Hash[32];
};

ULONG_PTR sid_hash_val(const std::vector<BYTE> &s)
{
    ULONG_PTR h = 2166136261u;
    for (BYTE b : s) h = (h ^ b) * 16777619u;
    return h ? h : 1u;
}

} // namespace

/* CDECL varargs (NTAPIV on Windows i386!) */
static CDECL NTSTATUS_S tt_RtlInitializeSidEx(void *sid, const BYTE *auth, BYTE sub_count, ...)
{
    NTSTATUS pst = 0;
    if (!sid || !auth || sub_count > 15) return ST_INVALID_PARAMETER;
    if (!tt_probe_read_range(auth, 6, &pst)) return (NTSTATUS_S)pst;
    size_t need = 8u + (size_t)sub_count * 4u;
    if (!tt_probe_write_range(sid, need, &pst)) return (NTSTATUS_S)pst;
    BYTE buf[68] = {};
    buf[0] = 1;
    buf[1] = sub_count;
    if (!tt_peek_copy(buf + 2, auth, 6)) return ST_ACCESS_VIOLATION;
    tt_va_list ap;
    tt_va_start(ap, sub_count);
    for (BYTE i = 0; i < sub_count; i++) {
        ULONG_PTR slot = 0;
        memcpy(&slot, (const uint8_t *)ap + (size_t)i * sizeof(void *), sizeof slot);
        DWORD sub = (DWORD)slot;
        memcpy(buf + 8 + (size_t)i * 4, &sub, 4);
    }
    tt_va_end(ap);
    if (!tt_poke_copy(sid, buf, need)) return ST_ACCESS_VIOLATION;
    return ST_OK;
}

static WINAPI NTSTATUS_S tt_RtlAllocateAndInitializeSidEx(const BYTE *auth, BYTE sub_count,
                                                            const DWORD *sub_auths, void **out_sid)
{
    NTSTATUS pst = 0;
    if (!auth || !out_sid || sub_count > 15 || (sub_count && !sub_auths)) return ST_INVALID_PARAMETER;
    if (!tt_probe_read_range(auth, 6, &pst)) return (NTSTATUS_S)pst;
    if (sub_count && !tt_probe_read_range(sub_auths, (size_t)sub_count * 4u, &pst)) return (NTSTATUS_S)pst;
    if (!tt_probe_write_range(out_sid, sizeof *out_sid, &pst)) return (NTSTATUS_S)pst;
    if (!tt_poke(out_sid, (void *)nullptr)) return ST_ACCESS_VIOLATION;
    BYTE ab[6] = {};
    DWORD subs[15] = {};
    if (!tt_peek_copy(ab, auth, 6)) return ST_ACCESS_VIOLATION;
    if (sub_count && !tt_peek_copy(subs, sub_auths, (size_t)sub_count * 4u)) return ST_ACCESS_VIOLATION;
    size_t need = 8u + (size_t)sub_count * 4u;
    BYTE *b = (BYTE *)nt_heap_alloc(need);
    if (!b) return ST_NO_MEMORY_S;
    b[0] = 1;
    b[1] = sub_count;
    memcpy(b + 2, ab, 6);
    if (sub_count) memcpy(b + 8, subs, (size_t)sub_count * 4u);
    if (!tt_poke(out_sid, (void *)b)) { tt_heap_free(b); return ST_ACCESS_VIOLATION; }
    return ST_OK;
}

static WINAPI NTSTATUS_S tt_RtlCreateVirtualAccountSid(const UNICODE_STRING *name, const void *base_sid,
                                                       void *sid, ULONG *sid_len)
{
    NTSTATUS pst = 0;
    if (!name || !sid_len) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(sid_len, sizeof *sid_len, &pst)) return (NTSTATUS_S)pst;
    uint32_t cap = 0;
    if (!tt_peek_u32(sid_len, &cap)) return ST_ACCESS_VIOLATION;
    std::u16string uname;
    if (!tt_probe_unicode_string(name, uname, &pst)) return (NTSTATUS_S)pst;
    std::vector<BYTE> base;
    if (base_sid && !sid_read_checked(base_sid, base, &pst)) return (NTSTATUS_S)pst;
    if (!base.empty() && base[1] >= 15) return ST_INVALID_SID_S;
    ULONG need = base.empty() ? (8u + 6u * 4u) : (ULONG)(base.size() + 4u);
    if (!sid || cap < need) {
        if (!tt_poke(sid_len, need)) return ST_ACCESS_VIOLATION;
        return ST_BUFFER_TOO_SMALL;
    }
    if (!tt_probe_write_range(sid, need, &pst)) return (NTSTATUS_S)pst;
    DWORD h1 = 2166136261u;
    for (char16_t c : uname) h1 = (h1 ^ (DWORD)c) * 16777619u;
    BYTE out_buf[68] = {};
    if (!base.empty()) {
        memcpy(out_buf, base.data(), base.size());
        out_buf[1]++;
        memcpy(out_buf + base.size(), &h1, 4);
    } else {
        out_buf[0] = 1; out_buf[1] = 6; out_buf[7] = 5;
        DWORD subs[6] = { 80, h1, h1 ^ 0x5A5A5A5Au, h1 * 3u, h1 * 5u, h1 * 7u };
        memcpy(out_buf + 8, subs, sizeof subs);
    }
    if (!tt_poke_copy(sid, out_buf, need) || !tt_poke(sid_len, need)) return ST_ACCESS_VIOLATION;
    return ST_OK;
}

static WINAPI BOOLEAN tt_RtlIsCapabilitySid(const void *sid)
{
    std::vector<BYTE> s;
    NTSTATUS pst = 0;
    if (!sid_read_checked(sid, s, &pst)) return FALSE;
    return (sid_auth(s) == 15 && s[1] >= 2 && sid_sub(s, 0) == 3) ? TRUE : FALSE;
}

static WINAPI BOOLEAN tt_RtlIsPackageSid(const void *sid)
{
    std::vector<BYTE> s;
    NTSTATUS pst = 0;
    if (!sid_read_checked(sid, s, &pst)) return FALSE;
    return (sid_auth(s) == 15 && s[1] >= 2 && sid_sub(s, 0) == 2) ? TRUE : FALSE;
}

static WINAPI BOOLEAN tt_RtlIsElevatedRid(ULONG rid)
{
    switch (rid) {
    case 500: case 512: case 518: case 519: case 544: case 548: case 549: case 550: case 551: case 552:
        return TRUE;
    default:
        return FALSE;
    }
}

static WINAPI BOOLEAN tt_RtlIsValidProcessTrustLabelSid(const void *sid)
{
    std::vector<BYTE> s;
    NTSTATUS pst = 0;
    if (!sid_read_checked(sid, s, &pst)) return FALSE;
    return (sid_auth(s) == 19 && s[1] == 2) ? TRUE : FALSE;
}

static WINAPI NTSTATUS_S tt_RtlGetAppContainerSidType(const void *sid, ULONG *type)
{
    NTSTATUS pst = 0;
    if (!type) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(type, sizeof *type, &pst)) return (NTSTATUS_S)pst;
    if (!tt_poke(type, (ULONG)0)) return ST_ACCESS_VIOLATION;
    std::vector<BYTE> s;
    if (!sid_read_checked(sid, s, &pst)) return (NTSTATUS_S)pst;
    ULONG out_t = 0;
    NTSTATUS_S ret = ST_OK;
    if (sid_auth(s) != 15 || s[1] < 2 || sid_sub(s, 0) != 2) out_t = 1; /* NotAppContainer */
    else if (s[1] == 8) out_t = 3;  /* Parent */
    else if (s[1] == 12) out_t = 2; /* Child */
    else ret = ST_INVALID_SID_S;
    if (!tt_poke(type, out_t)) return ST_ACCESS_VIOLATION;
    return ret;
}

static WINAPI NTSTATUS_S tt_RtlGetAppContainerParent(const void *child_sid, void **parent_sid)
{
    NTSTATUS pst = 0;
    if (!parent_sid) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(parent_sid, sizeof *parent_sid, &pst)) return (NTSTATUS_S)pst;
    if (!tt_poke(parent_sid, (void *)nullptr)) return ST_ACCESS_VIOLATION;
    std::vector<BYTE> s;
    if (!sid_read_checked(child_sid, s, &pst)) return (NTSTATUS_S)pst;
    if (sid_auth(s) != 15 || s[1] != 12 || sid_sub(s, 0) != 2) return ST_INVALID_SID_S;
    size_t plen = 8u + 8u * 4u;
    BYTE *p = (BYTE *)nt_heap_alloc(plen);
    if (!p) return ST_NO_MEMORY_S;
    memcpy(p, s.data(), plen);
    p[1] = 8;
    if (!tt_poke(parent_sid, (void *)p)) { tt_heap_free(p); return ST_ACCESS_VIOLATION; }
    return ST_OK;
}

static WINAPI NTSTATUS_S tt_RtlIsParentOfChildAppContainer(const void *parent_sid, const void *child_sid)
{
    NTSTATUS pst = 0;
    std::vector<BYTE> p, c;
    if (!sid_read_checked(parent_sid, p, &pst)) return (NTSTATUS_S)pst;
    if (!sid_read_checked(child_sid, c, &pst)) return (NTSTATUS_S)pst;
    if (sid_auth(p) != 15 || p[1] != 8 || sid_sub(p, 0) != 2) return ST_INVALID_SID_S;
    if (sid_auth(c) != 15 || c[1] != 12 || sid_sub(c, 0) != 2) return ST_INVALID_SID_S;
    return memcmp(p.data() + 8, c.data() + 8, 8u * 4u) == 0 ? ST_OK : (NTSTATUS_S)0xC0000001;
}

static ULONG live_peb_session_id(void)
{
    extern uint8_t *tt_current_peb(void);
    uint8_t *peb = tt_current_peb();
    uint32_t sid = tt_session_id();
    if (peb) (void)tt_peek_u32(peb + PEB_SessionId, &sid);
    return sid;
}

static bool append_u32_u16(std::u16string &out, uint64_t v)
{
    char tmp[24];
    int n = 0;
    do { tmp[n++] = (char)('0' + (v % 10u)); v /= 10u; } while (v);
    size_t need = 0;
    if (!tt::checked_add(out.size(), (size_t)n, &need) || !tt::try_str_reserve(out, need)) return false;
    while (n--) out.push_back((char16_t)tmp[n]);
    return true;
}

static bool append_sid_u16(std::u16string &out, const BYTE *sid, size_t len)
{
    if (!sid || len < 8u || sid[0] != 1u) return false;
    BYTE cnt = sid[1];
    if (cnt > 15u || len < 8u + (size_t)cnt * 4u) return false;
    uint64_t auth = 0;
    for (int i = 0; i < 6; i++) auth = (auth << 8) | sid[2 + i];
    size_t need = 0;
    if (!tt::checked_add(out.size(), (size_t)4, &need) || !tt::try_str_reserve(out, need)) return false;
    out.append(u"S-1-");
    if (!append_u32_u16(out, auth)) return false;
    for (BYTE i = 0; i < cnt; i++) {
        uint32_t sub = tt_rd32_le(sid + 8u + (size_t)i * 4u);
        if (!tt::checked_add(out.size(), (size_t)1, &need) || !tt::try_str_reserve(out, need)) return false;
        out.push_back(u'-');
        if (!append_u32_u16(out, sub)) return false;
    }
    return true;
}

static NTSTATUS_S write_named_obj_path(const std::u16string &p, UNICODE_STRING *out_path)
{
    if (p.size() > 0x7FFEu) return ST_INVALID_PARAMETER;
    size_t bytes = (p.size() + 1) * sizeof(WCHAR);
    WCHAR *buf = (WCHAR *)nt_heap_alloc(bytes);
    if (!buf) return ST_NO_MEMORY_S;
    if (!p.empty()) memcpy(buf, p.data(), p.size() * sizeof(WCHAR));
    buf[p.size()] = 0;
    UNICODE_STRING u{};
    u.Length = (USHORT)(p.size() * sizeof(WCHAR));
    u.MaximumLength = (USHORT)bytes;
    u.Buffer = buf;
    if (!tt_poke_copy(out_path, &u, sizeof u)) {
        tt_heap_free(buf);
        return ST_ACCESS_VIOLATION;
    }
    return ST_OK;
}

static WINAPI NTSTATUS_S tt_RtlGetAppContainerNamedObjectPath(HANDLE tok, const void *ac_sid,
                                                              BOOLEAN relative, UNICODE_STRING *out_path)
{
    NTSTATUS pst = 0;
    if (!out_path) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(out_path, sizeof *out_path, &pst)) return (NTSTATUS_S)pst;
    if (tok && ac_sid) return ST_INVALID_PARAMETER;
    std::vector<BYTE> sid_bytes;
    sid_buf pkg{};
    size_t pkg_len = 0;
    bool has_ac_sid = false;
    bool other_session = false;
    if (ac_sid) {
        if (!sid_read_checked(ac_sid, sid_bytes, &pst)) return (NTSTATUS_S)pst;
        if (sid_auth(sid_bytes) != 15 || (sid_bytes[1] != 8 && sid_bytes[1] != 12) || sid_sub(sid_bytes, 0) != 2)
            return ST_INVALID_PARAMETER;
        has_ac_sid = true;
    } else if (tok) {
        DWORD err = 0;
        token *k = token_of(tok, 0x8u /* TOKEN_QUERY */, &err);
        if (!k) return token_err_to_nt_ext(tok, err);
        {
            tt::ScopedLock l(k->lock);
            other_session = k->other_session;
            if (k->appcontainer && sid_valid(k->pkg_sid.b)) {
                pkg = k->pkg_sid;
                pkg_len = sid_len(pkg.b);
                has_ac_sid = true;
            }
        }
        token_unref(k);
    }
    ULONG sess = other_session ? (ULONG)!tt_session_id() : live_peb_session_id();
    std::u16string p;
    if (relative) {
        if (!tt::try_str_reserve(p, 32)) return ST_NO_MEMORY_S;
        p = u"AppContainerNamedObjects";
    } else {
        if (!tt::try_str_reserve(p, 48)) return ST_NO_MEMORY_S;
        p = u"\\Sessions\\";
        if (!append_u32_u16(p, sess)) return ST_NO_MEMORY_S;
        size_t need = 0;
        if (!tt::checked_add(p.size(), (size_t)25, &need) || !tt::try_str_reserve(p, need)) return ST_NO_MEMORY_S;
        p.append(u"\\AppContainerNamedObjects");
    }
    if (has_ac_sid) {
        size_t need = 0;
        if (!tt::checked_add(p.size(), (size_t)1, &need) || !tt::try_str_reserve(p, need)) return ST_NO_MEMORY_S;
        p.push_back(u'\\');
        const BYTE *sb = pkg_len ? pkg.b : sid_bytes.data();
        size_t sl = pkg_len ? pkg_len : sid_bytes.size();
        if (!append_sid_u16(p, sb, sl)) return ST_NO_MEMORY_S;
    }
    return write_named_obj_path(p, out_path);
}

static WINAPI NTSTATUS_S tt_RtlGetTokenNamedObjectPath(HANDLE tok, const void *sid, UNICODE_STRING *out_path)
{
    NTSTATUS pst = 0;
    if (!out_path) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(out_path, sizeof *out_path, &pst)) return (NTSTATUS_S)pst;
    std::vector<BYTE> sid_bytes;
    sid_buf pkg{};
    size_t pkg_len = 0;
    bool has_ac_sid = false;
    bool other_session = false;
    if (sid) {
        if (!sid_read_checked(sid, sid_bytes, &pst)) return (NTSTATUS_S)pst;
        if (sid_auth(sid_bytes) == 15 && (sid_bytes[1] == 8 || sid_bytes[1] == 12) && sid_sub(sid_bytes, 0) == 2)
            has_ac_sid = true;
    }
    if (tok) {
        DWORD err = 0;
        token *k = token_of(tok, 0x8u /* TOKEN_QUERY */, &err);
        if (!k) return token_err_to_nt_ext(tok, err);
        {
            tt::ScopedLock l(k->lock);
            other_session = k->other_session;
            if (!has_ac_sid && k->appcontainer && sid_valid(k->pkg_sid.b)) {
                pkg = k->pkg_sid;
                pkg_len = sid_len(pkg.b);
                has_ac_sid = true;
            }
        }
        token_unref(k);
    }
    ULONG sess = other_session ? (ULONG)!tt_session_id() : live_peb_session_id();
    std::u16string p;
    if (!tt::try_str_reserve(p, 48)) return ST_NO_MEMORY_S;
    p = u"\\Sessions\\";
    if (!append_u32_u16(p, sess)) return ST_NO_MEMORY_S;
    if (has_ac_sid) {
        size_t need = 0;
        if (!tt::checked_add(p.size(), (size_t)26, &need) || !tt::try_str_reserve(p, need)) return ST_NO_MEMORY_S;
        p.append(u"\\AppContainerNamedObjects\\");
        const BYTE *sb = pkg_len ? pkg.b : sid_bytes.data();
        size_t sl = pkg_len ? pkg_len : sid_bytes.size();
        if (!append_sid_u16(p, sb, sl)) return ST_NO_MEMORY_S;
    } else {
        size_t need = 0;
        if (!tt::checked_add(p.size(), (size_t)17, &need) || !tt::try_str_reserve(p, need)) return ST_NO_MEMORY_S;
        p.append(u"\\BaseNamedObjects");
    }
    return write_named_obj_path(p, out_path);
}

static WINAPI NTSTATUS_S tt_RtlSidDominates(const void *sid1, const void *sid2, BOOLEAN *dom)
{
    NTSTATUS pst = 0;
    if (!dom) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(dom, sizeof *dom, &pst)) return (NTSTATUS_S)pst;
    BOOLEAN out_v = FALSE;
    if (!tt_poke_copy(dom, &out_v, sizeof out_v)) return ST_ACCESS_VIOLATION;
    std::vector<BYTE> s1, s2;
    if (!sid_read_checked(sid1, s1, &pst)) return (NTSTATUS_S)pst;
    if (!sid_read_checked(sid2, s2, &pst)) return (NTSTATUS_S)pst;
    if (sid_auth(s1) == 16 && sid_auth(s2) == 16 && s1[1] >= 1 && s2[1] >= 1)
        out_v = (sid_sub(s1, 0) >= sid_sub(s2, 0)) ? TRUE : FALSE;
    else
        out_v = (s1 == s2) ? TRUE : FALSE;
    if (!tt_poke_copy(dom, &out_v, sizeof out_v)) return ST_ACCESS_VIOLATION;
    return ST_OK;
}

static WINAPI NTSTATUS_S tt_RtlSidDominatesForTrust(const void *sid1, const void *sid2, BOOLEAN *dom)
{
    NTSTATUS pst = 0;
    if (!dom) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(dom, sizeof *dom, &pst)) return (NTSTATUS_S)pst;
    BOOLEAN out_v = FALSE;
    if (!tt_poke_copy(dom, &out_v, sizeof out_v)) return ST_ACCESS_VIOLATION;
    std::vector<BYTE> s1, s2;
    if (!sid_read_checked(sid1, s1, &pst)) return (NTSTATUS_S)pst;
    if (!sid_read_checked(sid2, s2, &pst)) return (NTSTATUS_S)pst;
    if (sid_auth(s1) != 19 || s1[1] != 2 || sid_auth(s2) != 19 || s2[1] != 2) return ST_INVALID_SID_S;
    out_v = (sid_sub(s1, 0) >= sid_sub(s2, 0) && sid_sub(s1, 1) >= sid_sub(s2, 1)) ? TRUE : FALSE;
    if (!tt_poke_copy(dom, &out_v, sizeof out_v)) return ST_ACCESS_VIOLATION;
    return ST_OK;
}

static WINAPI NTSTATUS_S tt_RtlSidEqualLevel(const void *sid1, const void *sid2, BOOLEAN *eq)
{
    NTSTATUS pst = 0;
    if (!eq) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(eq, sizeof *eq, &pst)) return (NTSTATUS_S)pst;
    BOOLEAN out_v = FALSE;
    if (!tt_poke_copy(eq, &out_v, sizeof out_v)) return ST_ACCESS_VIOLATION;
    std::vector<BYTE> s1, s2;
    if (!sid_read_checked(sid1, s1, &pst)) return (NTSTATUS_S)pst;
    if (!sid_read_checked(sid2, s2, &pst)) return (NTSTATUS_S)pst;
    if (sid_auth(s1) == 16 && sid_auth(s2) == 16 && s1[1] >= 1 && s2[1] >= 1)
        out_v = (sid_sub(s1, 0) == sid_sub(s2, 0)) ? TRUE : FALSE;
    if (!tt_poke_copy(eq, &out_v, sizeof out_v)) return ST_ACCESS_VIOLATION;
    return ST_OK;
}

static WINAPI NTSTATUS_S tt_RtlSidIsHigherLevel(const void *sid1, const void *sid2, BOOLEAN *higher)
{
    NTSTATUS pst = 0;
    if (!higher) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(higher, sizeof *higher, &pst)) return (NTSTATUS_S)pst;
    BOOLEAN out_v = FALSE;
    if (!tt_poke_copy(higher, &out_v, sizeof out_v)) return ST_ACCESS_VIOLATION;
    std::vector<BYTE> s1, s2;
    if (!sid_read_checked(sid1, s1, &pst)) return (NTSTATUS_S)pst;
    if (!sid_read_checked(sid2, s2, &pst)) return (NTSTATUS_S)pst;
    if (sid_auth(s1) == 16 && sid_auth(s2) == 16 && s1[1] >= 1 && s2[1] >= 1)
        out_v = (sid_sub(s1, 0) > sid_sub(s2, 0)) ? TRUE : FALSE;
    if (!tt_poke_copy(higher, &out_v, sizeof out_v)) return ST_ACCESS_VIOLATION;
    return ST_OK;
}

static WINAPI NTSTATUS_S tt_RtlSidHashInitialize(const SID_ATTR_SEC_ *sid_attr, ULONG sid_count, SID_HASH_ *hash)
{
    NTSTATUS pst = 0;
    if (!hash) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(hash, sizeof *hash, &pst)) return (NTSTATUS_S)pst;
    SID_HASH_ out = {};
    out.SidCount = sid_count;
    out.SidAttr = sid_attr;
    ULONG n = sid_count < 32u ? sid_count : 32u;
    for (ULONG i = 0; i < n; i++) {
        SID_ATTR_SEC_ sa{};
        if (!tt_probe_read_range(sid_attr + i, sizeof sa, &pst) || !tt_peek_copy(&sa, sid_attr + i, sizeof sa))
            return pst ? (NTSTATUS_S)pst : ST_ACCESS_VIOLATION;
        std::vector<BYTE> s;
        if (sa.Sid && sid_read_checked(sa.Sid, s, &pst)) out.Hash[i] = sid_hash_val(s);
    }
    if (!tt_poke_copy(hash, &out, sizeof out)) return ST_ACCESS_VIOLATION;
    return ST_OK;
}

static WINAPI const SID_ATTR_SEC_ *tt_RtlSidHashLookup(const SID_HASH_ *hash, const void *sid)
{
    NTSTATUS pst = 0;
    if (!hash || !sid) return nullptr;
    SID_HASH_ h{};
    if (!tt_probe_read_range(hash, sizeof h, &pst) || !tt_peek_copy(&h, hash, sizeof h)) return nullptr;
    std::vector<BYTE> target;
    if (!sid_read_checked(sid, target, &pst)) return nullptr;
    ULONG_PTR hv = sid_hash_val(target);
    for (ULONG i = 0; i < h.SidCount; i++) {
        size_t off = 0;
        if (!tt::checked_mul<size_t>(i, sizeof(SID_ATTR_SEC_), &off) ||
            (uintptr_t)h.SidAttr > UINTPTR_MAX - off)
            return nullptr;
        if (i < 32u && h.Hash[i] && h.Hash[i] != hv) continue;
        SID_ATTR_SEC_ sa{};
        if (!tt_probe_read_range(h.SidAttr + i, sizeof sa, &pst) || !tt_peek_copy(&sa, h.SidAttr + i, sizeof sa)) return nullptr;
        std::vector<BYTE> cur;
        if (sa.Sid && sid_read_checked(sa.Sid, cur, &pst) && cur == target) return h.SidAttr + i;
    }
    return nullptr;
}

static WINAPI NTSTATUS_S tt_RtlAddAccessFilterAce(ACL_ *acl, ULONG ace_rev, ULONG ace_flags,
                                                  const void *sid, BYTE ace_type, DWORD mask,
                                                  const void *cond, ULONG cond_len)
{
    NTSTATUS pst = 0;
    if (!acl || !sid) return ST_INVALID_PARAMETER;
    if (ace_type != 0x15 /* SYSTEM_ACCESS_FILTER_ACE_TYPE */) return ST_INVALID_PARAMETER;
    std::vector<BYTE> cond_buf;
    if (cond_len) {
        /* Conditional ACE data must carry 'artx' header plus at least one opcode byte. */
        if (!cond || cond_len <= 4u) return ST_INVALID_PARAMETER;
        if (cond_len > 0xFFFFu) return ST_BUFFER_TOO_SMALL;
        if (!tt_probe_read_range(cond, cond_len, &pst)) return (NTSTATUS_S)pst;
        if (!tt::try_vec_grow(cond_buf, cond_len)) return (NTSTATUS_S)0xC0000017;
        cond_buf.resize(cond_len);
        if (!tt_peek_copy(cond_buf.data(), cond, cond_len)) return ST_ACCESS_VIOLATION;
        if (memcmp(cond_buf.data(), "artx", 4u) != 0) return ST_INVALID_PARAMETER;
    } else if (cond) {
        return ST_INVALID_PARAMETER;
    }
    if (ace_rev < 2 || ace_rev > 4) return (NTSTATUS_S)0xC0000059; /* STATUS_REVISION_MISMATCH */
    ACL_ hdr{};
    if (!acl_header(acl, hdr, &pst)) return (NTSTATUS_S)pst;
    std::vector<BYTE> s;
    if (!sid_read_checked(sid, s, &pst)) return (NTSTATUS_S)pst;
    return append_typed_ace(acl, ace_rev, ace_flags, mask, s, ace_type,
                            cond_buf.empty() ? nullptr : cond_buf.data(), (ULONG)cond_buf.size());
}

/* ---- Claim / Resource Security Attribute serialization helpers ---- */
struct CLAIM_ATTR_V1_S {
    const WCHAR *Name;
    USHORT ValueType;
    USHORT Reserved;
    ULONG Flags;
    ULONG ValueCount;
    const void *Values;
};
static_assert(sizeof(CLAIM_ATTR_V1_S) == (TT_64 ? 32 : 20), "CLAIM_SECURITY_ATTRIBUTE_V1 ABI size");

struct CLAIM_FQBN_V1_S {
    alignas(8) uint64_t Version;
    const WCHAR *Name;
};
static_assert(sizeof(CLAIM_FQBN_V1_S) == 16, "CLAIM_SECURITY_ATTRIBUTE_FQBN_VALUE ABI size");
struct CLAIM_OCTET_V1_S {
    const void *pValue;
    ULONG ValueLength;
};
static_assert(sizeof(CLAIM_OCTET_V1_S) == (TT_64 ? 16 : 8), "CLAIM_SECURITY_ATTRIBUTE_OCTET_STRING_VALUE ABI size");

struct ParsedSecAttr {
    std::u16string name;
    USHORT value_type = 0;
    ULONG flags = 0;
    std::vector<uint64_t> nums;
    std::vector<std::u16string> strs;
    std::vector<std::pair<uint64_t, std::u16string>> fqbns;
    std::vector<std::vector<BYTE>> octets;
};

static NTSTATUS_S probe_c_wstr_sec(const WCHAR *p, std::u16string &out)
{
    out.clear();
    if (!p) return ST_INVALID_PARAMETER;
    NTSTATUS pst = 0;
    size_t len = 0;
    for (;;) {
        uint16_t ch = 0;
        if (!tt_probe_read_range(p + len, sizeof(WCHAR), &pst)) return (NTSTATUS_S)pst;
        if (!tt_peek_u16(p + len, &ch)) return ST_ACCESS_VIOLATION;
        if (!ch) break;
        if (len >= 0x7FFEu) return ST_INVALID_PARAMETER;
        if (!tt::try_str_reserve(out, len + 1u)) return ST_NO_MEMORY_S;
        out.push_back((char16_t)ch);
        len++;
    }
    return ST_OK;
}

/* Parse a CLAIM_SECURITY_ATTRIBUTE_V1 */
static NTSTATUS_S parse_one_sec_attr(const void *attr_ptr, ParsedSecAttr &out)
{
    NTSTATUS pst = 0;
    out = {};
    CLAIM_ATTR_V1_S a{};
    if (!tt_probe_read_range(attr_ptr, sizeof a, &pst) || !tt_peek_copy(&a, attr_ptr, sizeof a))
        return pst ? (NTSTATUS_S)pst : ST_ACCESS_VIOLATION;
    if (NTSTATUS_S st = probe_c_wstr_sec(a.Name, out.name)) return st;
    USHORT vtype = a.ValueType, res = a.Reserved;
    ULONG flags = a.Flags, vcount = a.ValueCount;
    const void *vals = a.Values;
    if (res != 0 || out.name.empty() || !vcount || !vals) return ST_INVALID_PARAMETER;
    out.value_type = vtype;
    out.flags = flags;
    size_t bytes = 0;
    switch (vtype) {
    case 1: /* INT64 */
    case 2: /* UINT64 */
    case 6: /* BOOLEAN */
        if (!tt::checked_mul((size_t)vcount, sizeof(uint64_t), &bytes) ||
            !tt_probe_read_range(vals, bytes, &pst)) return pst ? (NTSTATUS_S)pst : ST_INVALID_PARAMETER;
        if (!tt::try_vec_grow(out.nums, vcount)) return ST_NO_MEMORY_S;
        out.nums.resize(vcount);
        if (!tt_peek_copy(out.nums.data(), vals, bytes)) return ST_ACCESS_VIOLATION;
        return ST_OK;
    case 3: /* STRING */ {
        if (!tt::checked_mul((size_t)vcount, sizeof(const WCHAR *), &bytes) ||
            !tt_probe_read_range(vals, bytes, &pst)) return pst ? (NTSTATUS_S)pst : ST_INVALID_PARAMETER;
        if (!tt::try_vec_grow(out.strs, vcount)) return ST_NO_MEMORY_S;
        for (ULONG i = 0; i < vcount; i++) {
            const WCHAR *sp = nullptr;
            if (!tt_probe_read_range((const WCHAR *const *)vals + i, sizeof sp, &pst) ||
                !tt_peek_copy(&sp, (const WCHAR *const *)vals + i, sizeof sp))
                return pst ? (NTSTATUS_S)pst : ST_ACCESS_VIOLATION;
            std::u16string s;
            if (NTSTATUS_S st = probe_c_wstr_sec(sp, s)) return st;
            out.strs.push_back(std::move(s));
        }
        return ST_OK;
    }
    case 4: /* FQBN */ {
        if (!tt::checked_mul((size_t)vcount, sizeof(CLAIM_FQBN_V1_S), &bytes) ||
            !tt_probe_read_range(vals, bytes, &pst)) return pst ? (NTSTATUS_S)pst : ST_INVALID_PARAMETER;
        if (!tt::try_vec_grow(out.fqbns, vcount)) return ST_NO_MEMORY_S;
        for (ULONG i = 0; i < vcount; i++) {
            CLAIM_FQBN_V1_S f{};
            if (!tt_probe_read_range((const CLAIM_FQBN_V1_S *)vals + i, sizeof f, &pst) ||
                !tt_peek_copy(&f, (const CLAIM_FQBN_V1_S *)vals + i, sizeof f))
                return pst ? (NTSTATUS_S)pst : ST_ACCESS_VIOLATION;
            std::u16string s;
            if (NTSTATUS_S st = probe_c_wstr_sec(f.Name, s)) return st;
            out.fqbns.emplace_back(f.Version, std::move(s));
        }
        return ST_OK;
    }
    case 5: /* SID */
    case 0x10: /* OCTET_STRING */ {
        if (!tt::checked_mul((size_t)vcount, sizeof(CLAIM_OCTET_V1_S), &bytes) ||
            !tt_probe_read_range(vals, bytes, &pst)) return pst ? (NTSTATUS_S)pst : ST_INVALID_PARAMETER;
        if (!tt::try_vec_grow(out.octets, vcount)) return ST_NO_MEMORY_S;
        for (ULONG i = 0; i < vcount; i++) {
            CLAIM_OCTET_V1_S o{};
            if (!tt_probe_read_range((const CLAIM_OCTET_V1_S *)vals + i, sizeof o, &pst) ||
                !tt_peek_copy(&o, (const CLAIM_OCTET_V1_S *)vals + i, sizeof o))
                return pst ? (NTSTATUS_S)pst : ST_ACCESS_VIOLATION;
            if (o.ValueLength && (!o.pValue || !tt_probe_read_range(o.pValue, o.ValueLength, &pst)))
                return pst ? (NTSTATUS_S)pst : ST_INVALID_PARAMETER;
            std::vector<BYTE> b;
            if (o.ValueLength) {
                if (!tt::try_vec_grow(b, o.ValueLength)) return ST_NO_MEMORY_S;
                b.resize(o.ValueLength);
                if (!tt_peek_copy(b.data(), o.pValue, o.ValueLength)) return ST_ACCESS_VIOLATION;
            }
            out.octets.push_back(std::move(b));
        }
        return ST_OK;
    }
    default:
        return ST_INVALID_PARAMETER;
    }
}

/* Serialize one ParsedSecAttr into CLAIM_SECURITY_ATTRIBUTE_RELATIVE_V1 format */
static NTSTATUS_S serialize_sec_attr_rel(const ParsedSecAttr &a, std::vector<BYTE> &out, size_t max_sz)
{
    out.clear();
    ULONG vcount = 0;
    if (a.value_type == 1 || a.value_type == 2 || a.value_type == 6) vcount = (ULONG)a.nums.size();
    else if (a.value_type == 3) vcount = (ULONG)a.strs.size();
    else if (a.value_type == 4) vcount = (ULONG)a.fqbns.size();
    else if (a.value_type == 5 || a.value_type == 0x10) vcount = (ULONG)a.octets.size();
    else return ST_INVALID_PARAMETER;
    if (!vcount) return ST_INVALID_PARAMETER;

    size_t hdr_sz = 0;
    if (!tt::checked_mul((size_t)vcount, sizeof(DWORD), &hdr_sz) || !tt::checked_add((size_t)16u, hdr_sz, &hdr_sz))
        return ST_INVALID_PARAMETER;
    if (hdr_sz > max_sz) return ST_BUFFER_TOO_SMALL;
    if (!tt::try_alloc_probe(hdr_sz)) return ST_NO_MEMORY_S;
    out.assign(hdr_sz, 0);

    auto grow_by = [&](size_t add, size_t *off_out) -> NTSTATUS_S {
        size_t pad = (4u - (out.size() & 3u)) & 3u;
        size_t off = 0, nsz = 0;
        if (!tt::checked_add(out.size(), pad, &off) || !tt::checked_add(off, add, &nsz))
            return ST_BUFFER_TOO_SMALL;
        if (nsz > max_sz) return ST_BUFFER_TOO_SMALL;
        if (nsz > out.capacity()) {
            size_t cap = std::max(nsz, out.capacity() <= max_sz / 2u ? out.capacity() * 2u : max_sz);
            if (!tt::try_alloc_probe(cap)) {
                if (!tt::try_alloc_probe(nsz)) return ST_NO_MEMORY_S;
                cap = nsz;
            }
            out.reserve(cap);
        }
        out.resize(nsz, 0);
        if (off_out) *off_out = off;
        return ST_OK;
    };
    auto append_wstr = [&](const std::u16string &s, DWORD *off_out) -> NTSTATUS_S {
        size_t nb = 0, off = 0;
        if (!tt::checked_add(s.size(), (size_t)1u, &nb) || !tt::checked_mul(nb, (size_t)2u, &nb))
            return ST_INVALID_PARAMETER;
        if (NTSTATUS_S st = grow_by(nb, &off)) return st;
        if (!s.empty()) memcpy(out.data() + off, s.data(), s.size() * 2u);
        *off_out = (DWORD)off;
        return ST_OK;
    };

    DWORD name_off = 0;
    if (NTSTATUS_S st = append_wstr(a.name, &name_off)) return st;
    tt_wr32_le(out.data() + 0, name_off);
    tt_wr16_le(out.data() + 4, a.value_type);
    tt_wr16_le(out.data() + 6, 0);
    tt_wr32_le(out.data() + 8, a.flags);
    tt_wr32_le(out.data() + 12, vcount);

    for (ULONG i = 0; i < vcount; i++) {
        DWORD voff = 0;
        if (a.value_type == 1 || a.value_type == 2 || a.value_type == 6) {
            size_t off = 0;
            if (NTSTATUS_S st = grow_by(8u, &off)) return st;
            voff = (DWORD)off;
            tt_wr64_le(out.data() + voff, a.nums[i]);
        } else if (a.value_type == 3) {
            if (NTSTATUS_S st = append_wstr(a.strs[i], &voff)) return st;
        } else if (a.value_type == 4) {
            size_t off = 0;
            if (NTSTATUS_S st = grow_by(12u, &off)) return st;
            voff = (DWORD)off;
            DWORD fn_off = 0;
            if (NTSTATUS_S st = append_wstr(a.fqbns[i].second, &fn_off)) return st;
            tt_wr64_le(out.data() + voff, a.fqbns[i].first);
            tt_wr32_le(out.data() + voff + 8, fn_off);
        } else {
            size_t blen = a.octets[i].size(), need = 0, off = 0;
            if (blen > 0xFFFFFFFFu || !tt::checked_add((size_t)4u, blen, &need)) return ST_BUFFER_TOO_SMALL;
            if (NTSTATUS_S st = grow_by(need, &off)) return st;
            voff = (DWORD)off;
            tt_wr32_le(out.data() + voff, (DWORD)blen);
            if (blen) memcpy(out.data() + voff + 4, a.octets[i].data(), blen);
        }
        tt_wr32_le(out.data() + 16u + (size_t)i * 4u, voff);
    }
    return grow_by(0, nullptr);
}

static NTSTATUS_S tt_RtlAddResourceAttributeAce_impl(ACL_ *acl, ULONG ace_rev, ULONG ace_flags,
                                                     DWORD mask, const void *sid, const void *attrs, ULONG *ret_len)
{
    NTSTATUS pst = 0;
    if (ret_len && (!tt_probe_write_range(ret_len, sizeof *ret_len, &pst) || !tt_poke(ret_len, (ULONG)0)))
        return pst ? (NTSTATUS_S)pst : ST_ACCESS_VIOLATION;
    if (!acl || !sid || !attrs) return ST_INVALID_PARAMETER;
    if (ace_rev < 1 || ace_rev > 4) return (NTSTATUS_S)0xC0000059; /* STATUS_REVISION_MISMATCH */

    ACL_ hdr{};
    if (!acl_header(acl, hdr, &pst)) return (NTSTATUS_S)pst;
    std::vector<BYTE> s;
    if (!sid_read_checked(sid, s, &pst)) return (NTSTATUS_S)pst;

    TOKEN_SEC_ATTRS_INFO_ ainfo{};
    if (!tt_probe_read_range(attrs, sizeof ainfo, &pst) || !tt_peek_copy(&ainfo, attrs, sizeof ainfo))
        return pst ? (NTSTATUS_S)pst : ST_ACCESS_VIOLATION;
    if (ainfo.Version != 1 || ainfo.Reserved != 0 || ainfo.AttributeCount != 1 || !ainfo.pAttributeV1)
        return ST_INVALID_PARAMETER;

    ParsedSecAttr pa;
    if (NTSTATUS_S st = parse_one_sec_attr(ainfo.pAttributeV1, pa)) return st;
    std::vector<BYTE> rel;
    if (NTSTATUS_S st = serialize_sec_attr_rel(pa, rel, 0xFFFFu)) return st;

    size_t pos = sizeof(ACL_);
    for (WORD i = 0; i < hdr.AceCount; i++) {
        if (pos + 4 > hdr.AclSize) return ST_INVALID_ACL_S;
        WORD sz = 0;
        if (!tt_peek_u16((const BYTE *)acl + pos + 2, &sz)) return ST_ACCESS_VIOLATION;
        if (sz < 4 || pos + sz > hdr.AclSize) return ST_INVALID_ACL_S;
        pos += sz;
    }
    size_t raw_sz = 8u + s.size() + rel.size();
    size_t ace_sz = (raw_sz + 3u) & ~3u;
    if (ace_sz > 0xFFFFu) return ST_ALLOTTED_SPACE_EXCEEDED;
    if (ret_len && !tt_poke(ret_len, (ULONG)(pos + ace_sz))) return ST_ACCESS_VIOLATION;
    if (pos + ace_sz > hdr.AclSize) return ST_ALLOTTED_SPACE_EXCEEDED;
    return append_typed_ace(acl, ace_rev < 2 ? 2u : ace_rev, ace_flags, mask, s,
                            0x12 /* SYSTEM_RESOURCE_ATTRIBUTE_ACE_TYPE */,
                            rel.data(), (ULONG)rel.size());
}

static WINAPI NTSTATUS_S tt_RtlAddResourceAttributeAce(ACL_ *acl, ULONG ace_rev, ULONG ace_flags,
                                                       DWORD mask, const void *sid, const void *attrs, ULONG *ret_len)
{
    return tt_RtlAddResourceAttributeAce_impl(acl, ace_rev, ace_flags, mask, sid, attrs, ret_len);
}

static WINAPI NTSTATUS_S tt_RtlAddScopedPolicyIDAce(ACL_ *acl, ULONG ace_rev, ULONG ace_flags,
                                                    DWORD mask, const void *sid)
{
    NTSTATUS pst = 0;
    if (!acl || !sid) return ST_INVALID_PARAMETER;
    if (ace_rev < 2 || ace_rev > 4) return (NTSTATUS_S)0xC0000059; /* STATUS_REVISION_MISMATCH */
    if ((ace_flags & ~0x1Fu) != 0) return ST_INVALID_PARAMETER;
    ACL_ hdr{};
    if (!acl_header(acl, hdr, &pst)) return (NTSTATUS_S)pst;
    std::vector<BYTE> s;
    if (!sid_read_checked(sid, s, &pst)) return (NTSTATUS_S)pst;
    /* Win11: AccessMask must be 0 and SID must use SECURITY_SCOPED_POLICY_ID_AUTHORITY (S-1-17-*). */
    if (mask != 0 || s.size() < 12u || s[0] != 1 || s[1] < 1 ||
        s[2] != 0 || s[3] != 0 || s[4] != 0 || s[5] != 0 || s[6] != 0 || s[7] != 17)
        return ST_INVALID_PARAMETER;
    NTSTATUS_S st = append_typed_ace(acl, ace_rev, ace_flags, mask, s, 0x13 /* SYSTEM_SCOPED_POLICY_ID_ACE_TYPE */, nullptr, 0);
    return st == ST_BUFFER_TOO_SMALL ? ST_ALLOTTED_SPACE_EXCEEDED : st;
}

static WINAPI void *tt_RtlFindAceByType(const ACL_ *acl, BYTE ace_type, ULONG *index)
{
    NTSTATUS pst = 0;
    ACL_ hdr;
    if (!acl || !acl_header(acl, hdr, &pst)) return nullptr;
    uint32_t start = 0;
    if (index) {
        if (!tt_probe_read_range(index, sizeof *index, &pst) || !tt_peek_u32(index, &start)) return nullptr;
    }
    size_t pos = sizeof(ACL_);
    for (ULONG i = 0; i < hdr.AceCount; i++) {
        if (pos + 4 > hdr.AclSize) return nullptr;
        BYTE t = 0;
        WORD sz = 0;
        if (!tt_peek_u8((const BYTE *)acl + pos, &t) || !tt_peek_u16((const BYTE *)acl + pos + 2, &sz)) return nullptr;
        if (sz < 4 || pos + sz > hdr.AclSize) return nullptr;
        if (i >= start && t == ace_type) {
            if (index && tt_probe_write_range(index, sizeof *index, &pst)) (void)tt_poke(index, i);
            return (void *)((const BYTE *)acl + pos);
        }
        pos += sz;
    }
    return nullptr;
}

static WINAPI NTSTATUS_S tt_RtlGetAcesBufferSize(const ACL_ *acl, ULONG *size)
{
    NTSTATUS pst = 0;
    if (!acl || !size) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(size, sizeof *size, &pst) || !tt_poke(size, (ULONG)0))
        return pst ? (NTSTATUS_S)pst : ST_ACCESS_VIOLATION;
    ACL_ hdr;
    if (!acl_header(acl, hdr, &pst)) return (NTSTATUS_S)pst;
    size_t pos = sizeof(ACL_);
    for (WORD i = 0; i < hdr.AceCount; i++) {
        if (pos + 4 > hdr.AclSize) return ST_INVALID_ACL_S;
        WORD sz = 0;
        if (!tt_peek_u16((const BYTE *)acl + pos + 2, &sz)) return ST_ACCESS_VIOLATION;
        if (sz < 4 || pos + sz > hdr.AclSize) return ST_INVALID_ACL_S;
        pos += sz;
    }
    if (!tt_poke(size, (ULONG)(pos - sizeof(ACL_)))) return ST_ACCESS_VIOLATION;
    return ST_OK;
}

/* Win11 (ntrtl.h): BOOLEAN RtlOwnerAcesPresent(_In_ PACL pAcl) checks for S-1-3-4 OWNER_RIGHTS ACEs. */
static WINAPI BOOLEAN tt_RtlOwnerAcesPresent(const ACL_ *acl)
{
    NTSTATUS pst = 0;
    ACL_ hdr{};
    if (!acl || !acl_header(acl, hdr, &pst)) return FALSE;
    std::vector<BYTE> buf;
    if (!tt::try_vec_grow(buf, hdr.AclSize)) return FALSE;
    buf.resize(hdr.AclSize);
    if (!tt_peek_copy(buf.data(), acl, hdr.AclSize)) return FALSE;
    sid_buf owner_rights = make_sid(3, { 4 }); /* S-1-3-4 OWNER_RIGHTS */
    const BYTE *p = buf.data() + sizeof(ACL_);
    const BYTE *end = buf.data() + hdr.AclSize;
    for (WORD i = 0; i < hdr.AceCount; i++) {
        if (p + 4 > end) break;
        WORD sz = tt_rd16_le(p + 2);
        if (sz < 4 || p + sz > end) break;
        size_t off = ace_sid_at(p);
        if (off > 0 && off + 8u <= sz && sid_valid(p + off) && off + sid_len(p + off) <= sz &&
            sid_eq(p + off, owner_rights.b))
            return TRUE;
        p += sz;
    }
    return FALSE;
}

/* Pack an ACL tightly, optionally deduplicating exact duplicate ALLOW ACEs (types 0, 5) */
static std::vector<BYTE> normalize_acl_copy(const ACL_ *acl, bool dedup_allow)
{
    std::vector<BYTE> aces;
    WORD count = 0;
    std::vector<std::pair<size_t, size_t>> seen_allow;
    const BYTE *p = (const BYTE *)(acl + 1);
    const BYTE *end = (const BYTE *)acl + acl->AclSize;
    for (WORD i = 0; i < acl->AceCount; i++) {
        if (p + 4 > end) break;
        WORD sz = tt_rd16_le(p + 2);
        if (sz < 4 || p + sz > end) break;
        bool dup = false;
        if (dedup_allow && (p[0] == 0 || p[0] == 5)) {
            for (const auto &s : seen_allow) {
                if (s.second == sz && memcmp(aces.data() + s.first, p, sz) == 0) { dup = true; break; }
            }
            if (!dup) seen_allow.emplace_back(aces.size(), sz);
        }
        if (!dup) {
            aces.insert(aces.end(), p, p + sz);
            count++;
        }
        p += sz;
    }
    return make_acl(aces, count, acl->AclRevision);
}

static WINAPI BOOLEAN tt_RtlNormalizeSecurityDescriptor(SD_ **sd, ULONG len, SD_ **new_sd,
                                                        ULONG *new_len, BOOLEAN check_only)
{
    NTSTATUS pst = 0;
    if (!sd || len < 20u) return FALSE;
    SD_ *cur = nullptr;
    if (!tt_probe_read_range(sd, sizeof cur, &pst) || !tt_peek_copy(&cur, sd, sizeof cur) || !cur) return FALSE;
    if (new_sd && !tt_probe_write_range(new_sd, sizeof *new_sd, &pst)) return FALSE;
    if (new_len && !tt_probe_write_range(new_len, sizeof *new_len, &pst)) return FALSE;
    if (!tt_probe_read_range(cur, len, &pst)) return FALSE;
    std::vector<BYTE> orig_snap;
    if (!tt::try_vec_grow(orig_snap, len)) return FALSE;
    orig_snap.resize(len);
    if (!tt_peek_copy(orig_snap.data(), cur, len)) return FALSE;

    sd_snap snap;
    if (!sd_copy(snap, cur, &pst) || !(snap.ctrl & 0x8000u)) return FALSE;
    /* Verify every present self-relative part lies within [20, len) and parts do not overlap. */
    const BYTE *hdr20 = orig_snap.data();
    DWORD offs[4] = {};
    size_t plens[4] = {};
    for (int i = 0; i < 4; i++) {
        DWORD off = tt_rd32_le(hdr20 + 4 + 4 * i);
        if (!off || !snap.part[i]) continue;
        if (off < 20u || off >= len) return FALSE;
        size_t plen = (i < 2) ? sid_len(snap.part[i]) : ((const ACL_ *)snap.part[i])->AclSize;
        if (plen > len - off) return FALSE;
        offs[i] = off;
        plens[i] = plen;
    }
    for (int i = 0; i < 4; i++) {
        if (!plens[i]) continue;
        for (int j = i + 1; j < 4; j++) {
            if (!plens[j]) continue;
            if (offs[i] < offs[j] + plens[j] && offs[j] < offs[i] + plens[i]) return FALSE;
        }
    }

    WORD ctrl = (WORD)(snap.ctrl | 0x8000u);
    std::vector<BYTE> sacl_norm, dacl_norm;
    const BYTE *parts[4] = { snap.part[0], snap.part[1], snap.part[2], snap.part[3] };
    /* Empty SACL (0 ACEs) is stripped by normalization */
    if (parts[2]) {
        const ACL_ *sa = (const ACL_ *)parts[2];
        if (sa->AceCount == 0) {
            parts[2] = nullptr;
            ctrl &= (WORD)~(0x0010u /* SE_SACL_PRESENT */ | 0x0020u /* SE_SACL_DEFAULTED */);
        } else {
            sacl_norm = normalize_acl_copy(sa, true);
            parts[2] = sacl_norm.data();
        }
    }
    if (parts[3]) {
        dacl_norm = normalize_acl_copy((const ACL_ *)parts[3], true);
        parts[3] = dacl_norm.data();
    }

    /* Canonical NTFS $SDS order: Header (20B) -> SACL -> DACL -> Owner -> Group (4-byte aligned) */
    std::vector<BYTE> out(20, 0);
    out[0] = 1;
    out[1] = 0;
    tt_wr16_le(out.data() + 2, ctrl);
    static const int order[4] = { 2 /* SACL */, 3 /* DACL */, 0 /* Owner */, 1 /* Group */ };
    for (int idx : order) {
        const BYTE *p = parts[idx];
        if (!p) continue;
        while (out.size() & 3u) out.push_back(0);
        size_t plen = (idx < 2) ? sid_len(p) : ((const ACL_ *)p)->AclSize;
        tt_wr32_le(out.data() + 4 + 4 * idx, (DWORD)out.size());
        out.insert(out.end(), p, p + plen);
    }
    while (out.size() & 3u) out.push_back(0);

    bool changed = (out.size() != len) || (memcmp(out.data(), orig_snap.data(), len) != 0);
    if (!changed) return FALSE;
    if (check_only) return TRUE;

    if (new_sd) {
        SD_ *dst = nullptr;
        if (!tt_probe_read_range(new_sd, sizeof dst, &pst) || !tt_peek_copy(&dst, new_sd, sizeof dst)) return FALSE;
        if (dst) {
            uint32_t cap = 0;
            if (!new_len || !tt_probe_read_range(new_len, sizeof cap, &pst) || !tt_peek_u32(new_len, &cap)) return FALSE;
            if (cap < out.size()) { (void)tt_poke(new_len, (ULONG)out.size()); return FALSE; }
            if (!tt_probe_write_range(dst, out.size(), &pst) || !tt_poke_copy(dst, out.data(), out.size())) return FALSE;
            if (!tt_poke(new_len, (ULONG)out.size())) return FALSE;
            return TRUE;
        }
        BYTE *alloc_buf = (BYTE *)nt_heap_alloc(out.size());
        if (!alloc_buf) return FALSE;
        memcpy(alloc_buf, out.data(), out.size());
        if ((new_len && !tt_poke(new_len, (ULONG)out.size())) || !tt_poke(new_sd, (SD_ *)alloc_buf)) {
            tt_heap_free(alloc_buf);
            return FALSE;
        }
        return TRUE;
    }

    if (out.size() <= len && tt_probe_write_range(cur, out.size(), &pst) && tt_poke_copy(cur, out.data(), out.size())) {
        if (new_len && !tt_poke(new_len, (ULONG)out.size())) return FALSE;
        return TRUE;
    }
    if (!tt_probe_write_range(sd, sizeof *sd, &pst)) return FALSE;
    BYTE *alloc_buf = (BYTE *)nt_heap_alloc(out.size());
    if (!alloc_buf) return FALSE;
    memcpy(alloc_buf, out.data(), out.size());
    if ((new_len && !tt_poke(new_len, (ULONG)out.size())) || !tt_poke(sd, (SD_ *)alloc_buf)) {
        tt_heap_free(alloc_buf);
        return FALSE;
    }
    return TRUE;
}

static NTSTATUS_S replace_sid_in_acl_copy(const ACL_ *src, const std::vector<BYTE> &os,
                                          const std::vector<BYTE> &ns, std::vector<BYTE> &out_acl,
                                          ULONG &replaced_cnt, bool preserve_cap)
{
    std::vector<BYTE> aces;
    const BYTE *p = (const BYTE *)(src + 1);
    const BYTE *end = (const BYTE *)src + src->AclSize;
    for (WORD i = 0; i < src->AceCount; i++) {
        if (p + 4 > end) return ST_INVALID_ACL_S;
        WORD sz = tt_rd16_le(p + 2);
        if (sz < 4 || p + sz > end) return ST_INVALID_ACL_S;
        size_t off = ace_sid_at(p);
        if (off > 0 && off + os.size() <= sz && sid_valid(p + off) &&
            sid_len(p + off) == os.size() && memcmp(p + off, os.data(), os.size()) == 0) {
            size_t tail = sz - (off + os.size());
            size_t nsz = (off + ns.size() + tail + 3u) & ~3u;
            if (nsz > 0xFFFFu) return ST_BUFFER_TOO_SMALL;
            size_t base = aces.size();
            aces.resize(base + nsz, 0);
            memcpy(aces.data() + base, p, off);
            tt_wr16_le(aces.data() + base + 2, (WORD)nsz);
            memcpy(aces.data() + base + off, ns.data(), ns.size());
            if (tail) memcpy(aces.data() + base + off + ns.size(), p + off + os.size(), tail);
            replaced_cnt++;
        } else {
            aces.insert(aces.end(), p, p + sz);
        }
        p += sz;
    }
    size_t total = sizeof(ACL_) + aces.size();
    if (total > 0xFFFFu) return ST_BUFFER_TOO_SMALL;
    if (preserve_cap && total > src->AclSize) return ST_BUFFER_TOO_SMALL;
    size_t out_sz = preserve_cap ? src->AclSize : total;
    out_acl.assign(out_sz, 0);
    ACL_ nh = *src;
    nh.AclSize = (WORD)out_sz;
    memcpy(out_acl.data(), &nh, sizeof nh);
    if (!aces.empty()) memcpy(out_acl.data() + sizeof(ACL_), aces.data(), aces.size());
    return ST_OK;
}

static WINAPI NTSTATUS_S tt_RtlReplaceSidInSd(SD_ *sd, const void *old_sid, const void *new_sid, ULONG *replaced)
{
    NTSTATUS pst = 0;
    if (!sd || !old_sid || !new_sid) return ST_INVALID_PARAMETER;
    if (replaced && (!tt_probe_write_range(replaced, sizeof *replaced, &pst) || !tt_poke(replaced, (ULONG)0)))
        return pst ? (NTSTATUS_S)pst : ST_ACCESS_VIOLATION;
    sd_snap snap;
    if (!sd_copy(snap, sd, &pst)) return pst ? (NTSTATUS_S)pst : (NTSTATUS_S)0xC0000079; /* STATUS_INVALID_SECURITY_DESCR */
    std::vector<BYTE> os, ns;
    if (!sid_read_checked(old_sid, os, &pst)) return (NTSTATUS_S)pst;
    if (!sid_read_checked(new_sid, ns, &pst)) return (NTSTATUS_S)pst;

    ULONG cnt = 0;
    if (snap.ctrl & 0x8000u) {
        /* Self-relative SD: snapshot offsets once, preserve layout/AclSize in-place when SID lengths match. */
        BYTE hdr20[20] = {};
        if (!tt_probe_read_range(sd, sizeof hdr20, &pst) || !tt_peek_copy(hdr20, sd, sizeof hdr20))
            return pst ? (NTSTATUS_S)pst : ST_ACCESS_VIOLATION;
        DWORD offs[4] = {};
        size_t plens[4] = {};
        size_t orig_len = 20u;
        for (int i = 0; i < 4; i++) {
            offs[i] = tt_rd32_le(hdr20 + 4 + 4 * i);
            if (!offs[i] || !snap.part[i]) continue;
            if (offs[i] < 20u) return (NTSTATUS_S)0xC0000079;
            size_t plen = (i < 2) ? sid_len(snap.part[i]) : ((const ACL_ *)snap.part[i])->AclSize;
            size_t end_i = 0;
            if (!tt::checked_add((size_t)offs[i], plen, &end_i)) return (NTSTATUS_S)0xC0000079;
            plens[i] = plen;
            if (end_i > orig_len) orig_len = end_i;
        }
        if (os.size() == ns.size()) {
            if (!tt_probe_read_range(sd, orig_len, &pst)) return (NTSTATUS_S)pst;
            std::vector<BYTE> out_sd;
            if (!tt::try_vec_grow(out_sd, orig_len)) return ST_NO_MEMORY_S;
            out_sd.resize(orig_len);
            if (!tt_peek_copy(out_sd.data(), sd, orig_len)) return ST_ACCESS_VIOLATION;
            for (int i = 0; i < 2; i++) {
                if (offs[i] && snap.part[i] && plens[i] == os.size() &&
                    memcmp(snap.part[i], os.data(), os.size()) == 0) {
                    memcpy(out_sd.data() + offs[i], ns.data(), ns.size());
                    cnt++;
                }
            }
            for (int i = 2; i < 4; i++) {
                if (!offs[i] || !snap.part[i]) continue;
                std::vector<BYTE> new_acl;
                if (NTSTATUS_S st = replace_sid_in_acl_copy((const ACL_ *)snap.part[i], os, ns, new_acl, cnt, true))
                    return st;
                if (new_acl.size() <= plens[i])
                    memcpy(out_sd.data() + offs[i], new_acl.data(), new_acl.size());
            }
            if (!cnt) return ST_OK;
            if (!tt_probe_write_range(sd, orig_len, &pst)) return (NTSTATUS_S)pst;
            if (!tt_poke_copy(sd, out_sd.data(), orig_len)) return ST_ACCESS_VIOLATION;
            if (replaced && !tt_poke(replaced, cnt)) return ST_ACCESS_VIOLATION;
            return ST_OK;
        }
        sd_view nv = snap;
        if (nv.part[0] && sid_len(nv.part[0]) == os.size() && memcmp(nv.part[0], os.data(), os.size()) == 0) {
            nv.part[0] = ns.data();
            cnt++;
        }
        if (nv.part[1] && sid_len(nv.part[1]) == os.size() && memcmp(nv.part[1], os.data(), os.size()) == 0) {
            nv.part[1] = ns.data();
            cnt++;
        }
        std::vector<BYTE> new_sacl, new_dacl;
        if (nv.part[2]) {
            if (NTSTATUS_S st = replace_sid_in_acl_copy((const ACL_ *)nv.part[2], os, ns, new_sacl, cnt, false))
                return st;
            nv.part[2] = new_sacl.data();
        }
        if (nv.part[3]) {
            if (NTSTATUS_S st = replace_sid_in_acl_copy((const ACL_ *)nv.part[3], os, ns, new_dacl, cnt, false))
                return st;
            nv.part[3] = new_dacl.data();
        }
        if (!cnt) return ST_OK;
        std::vector<BYTE> rebuilt = build_sd(nv, 1 | 2 | 4 | 8);
        if (rebuilt.size() > orig_len) return ST_BUFFER_TOO_SMALL;
        if (!tt_probe_write_range(sd, orig_len, &pst)) return (NTSTATUS_S)pst;
        if (!tt_poke_copy(sd, rebuilt.data(), rebuilt.size())) return ST_ACCESS_VIOLATION;
        if (rebuilt.size() < orig_len && !tt_poke_zero((BYTE *)sd + rebuilt.size(), orig_len - rebuilt.size()))
            return ST_ACCESS_VIOLATION;
        if (replaced && !tt_poke(replaced, cnt)) return ST_ACCESS_VIOLATION;
        return ST_OK;
    }

    /* Absolute SD: validate all replacements and writability before mutating anything */
    SD_ abs_hdr = {};
    if (!tt_probe_read_range(sd, sizeof abs_hdr, &pst) || !tt_peek_copy(&abs_hdr, sd, sizeof abs_hdr))
        return pst ? (NTSTATUS_S)pst : ST_ACCESS_VIOLATION;
    void *parts[4] = {
        abs_hdr.Owner,
        abs_hdr.Group,
        (abs_hdr.Control & 0x0010u /* SE_SACL_PRESENT */) ? abs_hdr.Sacl : nullptr,
        (abs_hdr.Control & 0x0004u /* SE_DACL_PRESENT */) ? abs_hdr.Dacl : nullptr,
    };
    bool repl_owner = snap.part[0] && sid_len(snap.part[0]) == os.size() && memcmp(snap.part[0], os.data(), os.size()) == 0;
    bool repl_group = snap.part[1] && sid_len(snap.part[1]) == os.size() && memcmp(snap.part[1], os.data(), os.size()) == 0;
    if ((repl_owner || repl_group) && ns.size() > os.size()) return ST_BUFFER_TOO_SMALL;
    if (repl_owner && !tt_probe_write_range(parts[0], ns.size(), &pst)) return (NTSTATUS_S)pst;
    if (repl_group && !tt_probe_write_range(parts[1], ns.size(), &pst)) return (NTSTATUS_S)pst;

    std::vector<BYTE> new_sacl, new_dacl;
    ULONG sacl_cnt = 0, dacl_cnt = 0;
    if (snap.part[2]) {
        if (NTSTATUS_S st = replace_sid_in_acl_copy((const ACL_ *)snap.part[2], os, ns, new_sacl, sacl_cnt, true))
            return st;
        if (sacl_cnt && !tt_probe_write_range(parts[2], new_sacl.size(), &pst)) return (NTSTATUS_S)pst;
    }
    if (snap.part[3]) {
        if (NTSTATUS_S st = replace_sid_in_acl_copy((const ACL_ *)snap.part[3], os, ns, new_dacl, dacl_cnt, true))
            return st;
        if (dacl_cnt && !tt_probe_write_range(parts[3], new_dacl.size(), &pst)) return (NTSTATUS_S)pst;
    }
    if (repl_owner) { if (!tt_poke_copy(parts[0], ns.data(), ns.size())) return ST_ACCESS_VIOLATION; cnt++; }
    if (repl_group) { if (!tt_poke_copy(parts[1], ns.data(), ns.size())) return ST_ACCESS_VIOLATION; cnt++; }
    if (sacl_cnt) { if (!tt_poke_copy(parts[2], new_sacl.data(), new_sacl.size())) return ST_ACCESS_VIOLATION; cnt += sacl_cnt; }
    if (dacl_cnt) { if (!tt_poke_copy(parts[3], new_dacl.data(), new_dacl.size())) return ST_ACCESS_VIOLATION; cnt += dacl_cnt; }
    if (replaced && !tt_poke(replaced, cnt)) return ST_ACCESS_VIOLATION;
    return ST_OK;
}

static WINAPI NTSTATUS_S tt_RtlIsUntrustedObject(HANDLE tok, HANDLE obj, BOOLEAN *untrusted)
{
    NTSTATUS pst = 0;
    if (!untrusted) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(untrusted, sizeof *untrusted, &pst)) return (NTSTATUS_S)pst;
    BOOLEAN out = FALSE;
    if (!tt_poke_copy(untrusted, &out, sizeof out)) return ST_ACCESS_VIOLATION;
    if (tok) {
        DWORD err = 0;
        token *k = token_of(tok, 0x8u /* TOKEN_QUERY */, &err);
        if (!k) return token_err_to_nt_ext(tok, err);
        {
            tt::ScopedLock l(k->lock);
            if (token_il(k) < 0x1000u) out = TRUE;
        }
        token_unref(k);
    }
    if (obj) {
        LONG_PTR ov = (LONG_PTR)obj;
        if (ov == -4 || ov == -5 || ov == -6) {
            DWORD err = 0;
            token *ok = token_of(obj, 0, &err);
            if (!ok) return token_err_to_nt_ext(obj, err);
            token_unref(ok);
        } else if (ov != -1 && ov != -2) {
            tt::Ref r = tt::handle(obj, 0);
            if (!r) return ST_INVALID_HANDLE;
        }
    }
    if (out && !tt_poke_copy(untrusted, &out, sizeof out)) return ST_ACCESS_VIOLATION;
    return ST_OK;
}

static WINAPI NTSTATUS_S tt_RtlCheckTokenMembershipEx(HANDLE tok, const void *sid, ULONG flags, BOOLEAN *is_member)
{
    NTSTATUS pst = 0;
    if (!is_member) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(is_member, sizeof *is_member, &pst)) return (NTSTATUS_S)pst;
    BOOLEAN out_v = FALSE;
    if (!tt_poke_copy(is_member, &out_v, sizeof out_v)) return ST_ACCESS_VIOLATION;
    if (flags & ~3u) return ST_INVALID_PARAMETER;
    std::vector<BYTE> s;
    if (!sid_read_checked(sid, s, &pst)) return (NTSTATUS_S)pst;
    if (s.size() > 68u) return ST_INVALID_PARAMETER;
    static void *s_fn;
    auto fn = (BOOL (WINAPI *)(HANDLE, const void *, DWORD, BOOL *))tt_cached_builtin(&s_fn, "kernelbase", "CheckTokenMembershipEx");
    if (!fn) return ST_OK;
    struct ctme_sc_t { BYTE sid[68]; BOOL m; };
    tt::GuestScratch<ctme_sc_t> sc;
    if (!sc.ptr) return (NTSTATUS_S)0xC0000017;
    memcpy(sc->sid, s.data(), s.size());
    sc->m = FALSE;
    DWORD saved_le = tt_get_last_error();
    BOOL ok = fn(tok, sc->sid, flags, &sc->m);
    DWORD err = ok ? 0u : tt_get_last_error();
    tt_set_last_error(saved_le);
    if (!ok) return token_err_to_nt_ext(tok, err);
    out_v = sc->m ? TRUE : FALSE;
    if (!tt_poke_copy(is_member, &out_v, sizeof out_v)) return ST_ACCESS_VIOLATION;
    return ST_OK;
}

static WINAPI NTSTATUS_S tt_RtlCheckTokenMembership(HANDLE tok, const void *sid, BOOLEAN *is_member)
{
    return tt_RtlCheckTokenMembershipEx(tok, sid, 0, is_member);
}

static WINAPI NTSTATUS_S tt_RtlCheckTokenCapability(HANDLE tok, const void *cap_sid, BOOLEAN *has_cap)
{
    NTSTATUS pst = 0;
    if (!has_cap) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(has_cap, sizeof *has_cap, &pst)) return (NTSTATUS_S)pst;
    BOOLEAN out_v = FALSE;
    if (!tt_poke_copy(has_cap, &out_v, sizeof out_v)) return ST_ACCESS_VIOLATION;
    std::vector<BYTE> s;
    if (!sid_read_checked(cap_sid, s, &pst)) return (NTSTATUS_S)pst;
    if (tok) {
        DWORD err = 0;
        token *k = token_of(tok, 0x8u, &err);
        if (!k) return token_err_to_nt_ext(tok, err);
        token_unref(k);
    }
    out_v = !tt_access_limited() ? TRUE : FALSE;
    if (!tt_poke_copy(has_cap, &out_v, sizeof out_v)) return ST_ACCESS_VIOLATION;
    return ST_OK;
}

static WINAPI NTSTATUS_S tt_RtlCapabilityCheck(HANDLE tok, const UNICODE_STRING *cap_name, BOOLEAN *has_cap)
{
    NTSTATUS pst = 0;
    if (!cap_name || !has_cap) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(has_cap, sizeof *has_cap, &pst)) return (NTSTATUS_S)pst;
    BOOLEAN out_v = FALSE;
    if (!tt_poke_copy(has_cap, &out_v, sizeof out_v)) return ST_ACCESS_VIOLATION;
    if (!probe_opt_us(cap_name, &pst)) return (NTSTATUS_S)pst;
    if (tok) {
        DWORD err = 0;
        token *k = token_of(tok, 0x8u, &err);
        if (!k) return token_err_to_nt_ext(tok, err);
        token_unref(k);
    }
    out_v = !tt_access_limited() ? TRUE : FALSE;
    if (!tt_poke_copy(has_cap, &out_v, sizeof out_v)) return ST_ACCESS_VIOLATION;
    return ST_OK;
}

static WINAPI NTSTATUS_S tt_RtlCapabilityCheckForSingleSessionSku(HANDLE tok, const UNICODE_STRING *cap_name, BOOLEAN *has_cap)
{
    return tt_RtlCapabilityCheck(tok, cap_name, has_cap);
}

static WINAPI NTSTATUS_S tt_RtlCheckSandboxedToken(HANDLE tok, BOOLEAN *is_sandboxed)
{
    NTSTATUS pst = 0;
    if (!is_sandboxed) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(is_sandboxed, sizeof *is_sandboxed, &pst)) return (NTSTATUS_S)pst;
    BOOLEAN out_v = FALSE;
    if (!tt_poke_copy(is_sandboxed, &out_v, sizeof out_v)) return ST_ACCESS_VIOLATION;
    token *k = nullptr;
    if (tok) {
        DWORD err = 0;
        k = token_of(tok, 0x8u /* TOKEN_QUERY */, &err);
        if (!k) return token_err_to_nt_ext(tok, err);
    } else {
        k = tt_thread_has_teb() ? thread_token(tt_current()) : nullptr;
        if (!k) { k = process_token(); if (k) token_ref(k); }
    }
    bool sb = false;
    if (k) {
        {
            tt::ScopedLock l(k->lock);
            sb = k->appcontainer || !k->restrict_sids.empty() || k->nrestrict > 0 ||
                 k->write_restricted || (k->filtered && !k->lua) || token_il(k) < 0x2000u;
        }
        token_unref(k);
    }
    out_v = sb ? TRUE : FALSE;
    if (!tt_poke_copy(is_sandboxed, &out_v, sizeof out_v)) return ST_ACCESS_VIOLATION;
    return ST_OK;
}

static WINAPI NTSTATUS_S tt_RtlImpersonateSelfEx(ULONG level, DWORD access, HANDLE *thr_tok)
{
    NTSTATUS pst = 0;
    if (thr_tok && !tt_probe_write_range(thr_tok, sizeof *thr_tok, &pst)) return (NTSTATUS_S)pst;
    if (thr_tok && !tt_poke(thr_tok, (HANDLE)nullptr)) return ST_ACCESS_VIOLATION;
    static void *imp_s_, *ott_s_;
    auto pImp = (NTSTATUS_S (WINAPI *)(ULONG))tt_cached_builtin(&imp_s_, "ntdll", "RtlImpersonateSelf");
    if (!pImp) return ST_NOT_SUPPORTED;
    token *prev = (thr_tok && tt_thread_has_teb()) ? thread_token(tt_current()) : nullptr;
    NTSTATUS_S st = pImp(level);
    if (st || !thr_tok) {
        token_unref(prev);
        return st;
    }
    auto pOtt = (NTSTATUS_S (WINAPI *)(HANDLE, DWORD, BOOLEAN, HANDLE *))tt_cached_builtin(&ott_s_, "ntdll", "NtOpenThreadToken");
    if (!pOtt) {
        token_unref(prev);
        return ST_OK;
    }
    st = pOtt((HANDLE)(intptr_t)-2, access ? access : 0x00020008u, TRUE, thr_tok);
    if (st) {
        if (tt_thread_has_teb()) set_thread_token(tt_current(), prev);
        else token_unref(prev);
    } else {
        token_unref(prev);
    }
    return st;
}

static WINAPI NTSTATUS_S tt_RtlRemovePrivileges(HANDLE tok, const ULONG *keep_privs, ULONG keep_count)
{
    NTSTATUS pst = 0;
    size_t bytes = 0;
    if (keep_count && (!keep_privs || !tt::checked_mul((size_t)keep_count, sizeof(ULONG), &bytes) ||
                       !tt_probe_read_range(keep_privs, bytes, &pst)))
        return pst ? (NTSTATUS_S)pst : ST_INVALID_PARAMETER;
    std::vector<ULONG> keep;
    if (keep_count) {
        if (!tt::try_vec_grow(keep, keep_count)) return ST_NO_MEMORY_S;
        keep.resize(keep_count);
        if (!tt_peek_copy(keep.data(), keep_privs, bytes)) return ST_ACCESS_VIOLATION;
    }
    DWORD err = 0;
    token *k = token_of(tok, 0x20u /* TOKEN_ADJUST_PRIVILEGES */, &err);
    if (!k) return token_err_to_nt_ext(tok, err);
    {
        tt::ScopedLock l(k->lock);
        int out_n = 0;
        for (int i = 0; i < k->nprivs; i++) {
            bool found = false;
            for (ULONG id : keep) {
                if (k->p[i].luid == id) { found = true; break; }
            }
            if (found) k->p[out_n++] = k->p[i];
        }
        if (out_n != k->nprivs) {
            k->nprivs = out_n;
            token_changed(k);
        }
    }
    token_unref(k);
    return ST_OK;
}

static WINAPI NTSTATUS_S tt_RtlQueryElevationFlags(ULONG *flags)
{
    NTSTATUS pst = 0;
    if (!flags) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(flags, sizeof *flags, &pst)) return (NTSTATUS_S)pst;
    if (!tt_poke(flags, (ULONG)0)) return ST_ACCESS_VIOLATION;
    return ST_OK;
}

static WINAPI NTSTATUS_S tt_RtlQueryTokenHostIdAsUlong64(HANDLE tok, ULONG64 *host_id)
{
    NTSTATUS pst = 0;
    if (!host_id) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(host_id, sizeof *host_id, &pst)) return (NTSTATUS_S)pst;
    ULONG64 zero = 0;
    if (!tt_poke_copy(host_id, &zero, sizeof zero)) return ST_ACCESS_VIOLATION;
    if (tok) {
        DWORD err = 0;
        token *k = token_of(tok, 0x8u, &err);
        if (!k) return token_err_to_nt_ext(tok, err);
        token_unref(k);
    }
    return ST_OK;
}

static WINAPI NTSTATUS_S tt_RtlQueryPackageClaims(HANDLE tok, WCHAR *pkg_full_name, SIZE_T *pkg_len,
                                                  WCHAR *app_id, SIZE_T *app_len, ULONG64 *dyn_id,
                                                  void *pkg_info, void *cap_info)
{
    (void)tok; (void)pkg_full_name; (void)app_id; (void)dyn_id; (void)pkg_info; (void)cap_info;
    NTSTATUS pst = 0;
    if (pkg_len && !tt_probe_write_range(pkg_len, sizeof *pkg_len, &pst)) return (NTSTATUS_S)pst;
    if (app_len && !tt_probe_write_range(app_len, sizeof *app_len, &pst)) return (NTSTATUS_S)pst;
    if (pkg_len && !tt_poke(pkg_len, (SIZE_T)0)) return ST_ACCESS_VIOLATION;
    if (app_len && !tt_poke(app_len, (SIZE_T)0)) return ST_ACCESS_VIOLATION;
    return ST_NOT_FOUND_S;
}

static WINAPI NTSTATUS_S tt_RtlQueryPackageIdentityEx(HANDLE tok, WCHAR *pkg_full_name, SIZE_T *pkg_len,
                                                      WCHAR *pkg_rel_app_id, SIZE_T *app_len,
                                                      void *pkg_props, ULONG *flags)
{
    (void)tok; (void)pkg_full_name; (void)pkg_rel_app_id; (void)pkg_props; (void)flags;
    NTSTATUS pst = 0;
    if (pkg_len && !tt_probe_write_range(pkg_len, sizeof *pkg_len, &pst)) return (NTSTATUS_S)pst;
    if (app_len && !tt_probe_write_range(app_len, sizeof *app_len, &pst)) return (NTSTATUS_S)pst;
    if (pkg_len && !tt_poke(pkg_len, (SIZE_T)0)) return ST_ACCESS_VIOLATION;
    if (app_len && !tt_poke(app_len, (SIZE_T)0)) return ST_ACCESS_VIOLATION;
    return ST_NOT_FOUND_S;
}

static WINAPI NTSTATUS_S tt_RtlAppxIsFileOwnedByTrustedInstaller(HANDLE file, BOOLEAN *owned)
{
    (void)file;
    NTSTATUS pst = 0;
    if (!owned) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(owned, sizeof *owned, &pst)) return (NTSTATUS_S)pst;
    BOOLEAN out_v = FALSE;
    if (!tt_poke_copy(owned, &out_v, sizeof out_v)) return ST_ACCESS_VIOLATION;
    return ST_OK;
}

template <class C>
static bool sec_hash_insert_oom_ok(const C &c) noexcept
{
    size_t need = sizeof(typename C::value_type) + 64u, next_sz = 0;
    if (!tt::checked_add(c.size(), (size_t)1u, &next_sz)) return false;
    if (next_sz >= c.bucket_count()) {
        size_t base = c.bucket_count() > (size_t)16u ? c.bucket_count() : (size_t)16u;
        size_t rehash_bytes = 0;
        if (!tt::checked_mul(base, (size_t)3u * sizeof(void *), &rehash_bytes) ||
            !tt::checked_add(need, rehash_bytes, &need))
            return false;
    }
    return tt::try_alloc_probe(need);
}

static WINAPI void *tt_RtlCreateBoundaryDescriptor(const UNICODE_STRING *name, ULONG flags)
{
    NTSTATUS pst = 0;
    if (!name) return nullptr;
    std::u16string s;
    if (!tt_probe_unicode_string(name, s, &pst) || s.empty()) return nullptr;
    std::unique_ptr<BoundaryDescObj> o(new (std::nothrow) BoundaryDescObj());
    if (!o) return nullptr;
    o->name = std::move(s);
    o->flags = flags;
    uintptr_t id = 0;
    {
        tt::ScopedLock l(g_bd_mu);
        if (!sec_hash_insert_oom_ok(g_bd_map)) return nullptr;
        id = (g_bd_next_id += 4u) | 2u;
        while (!id || g_bd_map.find(id) != g_bd_map.end()) id = (g_bd_next_id += 4u) | 2u;
        g_bd_map[id] = std::move(o);
    }
    return (void *)id;
}

static WINAPI NTSTATUS_S tt_RtlAddSIDToBoundaryDescriptor(void **bd, const void *sid)
{
    NTSTATUS pst = 0;
    if (!bd || !sid) return ST_INVALID_PARAMETER;
    void *h = nullptr;
    if (!tt_probe_read_val(bd, &h, &pst) || !h) return ST_INVALID_PARAMETER;
    std::vector<BYTE> s;
    if (!sid_read_checked(sid, s, &pst)) return (NTSTATUS_S)pst;
    {
        tt::ScopedLock l(g_bd_mu);
        auto it = g_bd_map.find((uintptr_t)h);
        if (it == g_bd_map.end()) return ST_INVALID_HANDLE;
        if (!tt::try_vec_grow(it->second->sids, it->second->sids.size() + 1u))
            return ST_NO_MEMORY_S;
        it->second->sids.push_back(std::move(s));
    }
    return ST_OK;
}

static WINAPI NTSTATUS_S tt_RtlAddIntegrityLabelToBoundaryDescriptor(void **bd, const void *label_sid)
{
    NTSTATUS pst = 0;
    if (!bd || !label_sid) return ST_INVALID_PARAMETER;
    void *h = nullptr;
    if (!tt_probe_read_val(bd, &h, &pst) || !h) return ST_INVALID_PARAMETER;
    std::vector<BYTE> s;
    if (!sid_read_checked(label_sid, s, &pst)) return (NTSTATUS_S)pst;
    std::vector<BYTE> old_label;
    {
        tt::ScopedLock l(g_bd_mu);
        auto it = g_bd_map.find((uintptr_t)h);
        if (it == g_bd_map.end()) return ST_INVALID_HANDLE;
        old_label = std::move(it->second->integrity_sid);
        it->second->integrity_sid = std::move(s);
    }
    return ST_OK;
}

static WINAPI void tt_RtlDeleteBoundaryDescriptor(void *bd)
{
    if (!bd) return;
    std::unique_ptr<BoundaryDescObj> o;
    {
        tt::ScopedLock l(g_bd_mu);
        auto it = g_bd_map.find((uintptr_t)bd);
        if (it != g_bd_map.end()) { o = std::move(it->second); g_bd_map.erase(it); }
    }
}

static WINAPI NTSTATUS_S tt_RtlQueryProtectedPolicy(const GUID *guid, ULONG_PTR *val)
{
    NTSTATUS pst = 0;
    if (!guid || !val) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(val, sizeof *val, &pst)) return (NTSTATUS_S)pst;
    BYTE gb[16];
    if (!tt_probe_read_range(guid, 16, &pst) || !tt_peek_copy(gb, guid, 16))
        return pst ? (NTSTATUS_S)pst : ST_ACCESS_VIOLATION;
    GuidKey k{};
    memcpy(&k.lo, gb, 8);
    memcpy(&k.hi, gb + 8, 8);
    ULONG_PTR out = 0;
    bool found = false;
    {
        tt::ScopedLock l(g_ppol_mu);
        auto it = g_ppol_map.find(k);
        found = (it != g_ppol_map.end());
        if (found) out = it->second;
    }
    if (!tt_poke(val, found ? out : (ULONG_PTR)0)) return ST_ACCESS_VIOLATION;
    return found ? ST_OK : ST_NOT_FOUND_S;
}

static WINAPI NTSTATUS_S tt_RtlSetProtectedPolicy(const GUID *guid, ULONG_PTR val, ULONG_PTR *old_val)
{
    NTSTATUS pst = 0;
    if (!guid) return ST_INVALID_PARAMETER;
    if (old_val && !tt_probe_write_range(old_val, sizeof *old_val, &pst)) return (NTSTATUS_S)pst;
    BYTE gb[16];
    if (!tt_probe_read_range(guid, 16, &pst) || !tt_peek_copy(gb, guid, 16))
        return pst ? (NTSTATUS_S)pst : ST_ACCESS_VIOLATION;
    GuidKey k{};
    memcpy(&k.lo, gb, 8);
    memcpy(&k.hi, gb + 8, 8);
    ULONG_PTR prev = 0;
    {
        tt::ScopedLock l(g_ppol_mu);
        auto it = g_ppol_map.find(k);
        if (it != g_ppol_map.end()) {
            prev = it->second;
            it->second = val;
        } else {
            if (!sec_hash_insert_oom_ok(g_ppol_map)) return ST_NO_MEMORY_S;
            g_ppol_map.emplace(k, val);
        }
    }
    if (old_val && !tt_poke(old_val, prev)) return ST_ACCESS_VIOLATION;
    return ST_OK;
}

static WINAPI BOOLEAN tt_RtlValidProcessProtection(BYTE prot)
{
    BYTE type = prot & 0x07u;
    BYTE audit = (prot >> 3) & 1u;
    BYTE signer = (prot >> 4) & 0x0Fu;
    if (audit) return FALSE;
    if (type == 0) return signer == 0 ? TRUE : FALSE;
    return (type <= 2 && signer <= 8) ? TRUE : FALSE;
}

static WINAPI BOOLEAN tt_RtlTestProtectedAccess(BYTE src, BYTE dst)
{
    BYTE dst_type = dst & 0x07u;
    if (dst_type == 0) return TRUE;
    BYTE src_type = src & 0x07u;
    if (src_type == 0) return FALSE;
    BYTE src_signer = (src >> 4) & 0x0Fu;
    BYTE dst_signer = (dst >> 4) & 0x0Fu;
    if (src_type < dst_type) return FALSE; /* Protected(2) dominates ProtectedLight(1) */
    return src_signer >= dst_signer ? TRUE : FALSE;
}

constexpr NTSTATUS_S ST_INTEGER_OVERFLOW_S = (NTSTATUS_S)0xC0000095;

/* Win11 26100 ntdll!RtlpConvertAbsoluteToRelativeSecurityAttribute (@12):
 * converts a single CLAIM_SECURITY_ATTRIBUTE_V1 into a CLAIM_SECURITY_ATTRIBUTE_RELATIVE_V1. */
static WINAPI NTSTATUS_S tt_RtlpConvertAbsoluteToRelativeSecurityAttribute(const void *abs_attr, void *rel_buf,
                                                                          ULONG *rel_len)
{
    NTSTATUS pst = 0;
    if (!abs_attr || !rel_len) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(rel_len, sizeof *rel_len, &pst)) return (NTSTATUS_S)pst;

    CLAIM_ATTR_V1_S a{};
    if (!tt_probe_read_range(abs_attr, sizeof a, &pst) || !tt_peek_copy(&a, abs_attr, sizeof a))
        return pst ? (NTSTATUS_S)pst : ST_ACCESS_VIOLATION;

    auto add_u32 = [](uint32_t acc, uint32_t extra, uint32_t *out) -> bool {
        if (extra > 0xFFFFFFFFu - acc) return false;
        *out = acc + extra;
        return true;
    };

    uint32_t hdr_sz = 0x14u;
    if (a.ValueCount) {
        uint64_t arr = (uint64_t)(a.ValueCount - 1u) * 4u;
        if (arr > 0xFFFFFFFFu || !add_u32((uint32_t)arr, 0x14u, &hdr_sz))
            return ST_INTEGER_OVERFLOW_S;
    }

    if (!a.Name) return ST_INVALID_PARAMETER;
    std::u16string name;
    if (NTSTATUS_S st = probe_c_wstr_sec(a.Name, name)) return st;
    uint32_t name_bytes = (uint32_t)((name.size() + 1u) * 2u);

    uint32_t total = 0;
    if (!add_u32(hdr_sz, name_bytes, &total)) return ST_INTEGER_OVERFLOW_S;

    std::vector<uint64_t> nums;
    std::vector<std::u16string> strs;
    std::vector<std::vector<BYTE>> octets;
    bool valid_type = false;

    if (a.ValueType == 1 || a.ValueType == 2 || a.ValueType == 6) {
        valid_type = true;
        uint64_t payload = (uint64_t)a.ValueCount * 8u;
        if (payload > 0xFFFFFFFFu || !add_u32(total, (uint32_t)payload, &total))
            return ST_INTEGER_OVERFLOW_S;
        if (a.ValueCount) {
            if (!a.Values) return ST_INVALID_PARAMETER;
            if (!tt_probe_read_range(a.Values, (size_t)payload, &pst)) return (NTSTATUS_S)pst;
            if (!tt::try_vec_grow(nums, a.ValueCount)) return ST_NO_MEMORY_S;
            nums.resize(a.ValueCount);
            if (!tt_peek_copy(nums.data(), a.Values, (size_t)payload)) return ST_ACCESS_VIOLATION;
        }
    } else if (a.ValueType == 3) {
        valid_type = true;
        if (a.ValueCount) {
            if (!a.Values) return ST_INVALID_PARAMETER;
            size_t ptrs_sz = 0;
            if (!tt::checked_mul((size_t)a.ValueCount, sizeof(const WCHAR *), &ptrs_sz))
                return ST_INTEGER_OVERFLOW_S;
            if (!tt_probe_read_range(a.Values, ptrs_sz, &pst)) return (NTSTATUS_S)pst;
            if (!tt::try_vec_grow(strs, a.ValueCount)) return ST_NO_MEMORY_S;
            for (ULONG i = 0; i < a.ValueCount; i++) {
                const WCHAR *sp = nullptr;
                if (!tt_peek_copy(&sp, (const BYTE *)a.Values + (size_t)i * sizeof(sp), sizeof(sp)))
                    return ST_ACCESS_VIOLATION;
                std::u16string s;
                if (NTSTATUS_S st = probe_c_wstr_sec(sp, s)) return st;
                uint32_t sb = (uint32_t)((s.size() + 1u) * 2u);
                if (!add_u32(total, sb, &total)) return ST_INTEGER_OVERFLOW_S;
                strs.push_back(std::move(s));
            }
        }
    } else if (a.ValueType == 5 || a.ValueType == 0x10) {
        valid_type = true;
        if (a.ValueCount) {
            if (!a.Values) return ST_INVALID_PARAMETER;
            size_t arr_sz = 0;
            if (!tt::checked_mul((size_t)a.ValueCount, sizeof(CLAIM_OCTET_V1_S), &arr_sz))
                return ST_INTEGER_OVERFLOW_S;
            if (!tt_probe_read_range(a.Values, arr_sz, &pst)) return (NTSTATUS_S)pst;
            if (!tt::try_vec_grow(octets, a.ValueCount)) return ST_NO_MEMORY_S;
            for (ULONG i = 0; i < a.ValueCount; i++) {
                CLAIM_OCTET_V1_S oct{};
                if (!tt_peek_copy(&oct, (const BYTE *)a.Values + (size_t)i * sizeof(oct), sizeof(oct)))
                    return ST_ACCESS_VIOLATION;
                uint32_t next = 0;
                if (!add_u32(total, oct.ValueLength, &next) || !add_u32(next, 4u, &total))
                    return ST_INTEGER_OVERFLOW_S;
                std::vector<BYTE> b;
                if (oct.ValueLength) {
                    if (!oct.pValue) return ST_INVALID_PARAMETER;
                    if (!tt_probe_read_range(oct.pValue, oct.ValueLength, &pst)) return (NTSTATUS_S)pst;
                    if (!tt::try_vec_grow(b, oct.ValueLength)) return ST_NO_MEMORY_S;
                    b.resize(oct.ValueLength);
                    if (!tt_peek_copy(b.data(), oct.pValue, oct.ValueLength)) return ST_ACCESS_VIOLATION;
                }
                octets.push_back(std::move(b));
            }
        }
    }

    uint32_t aligned = 0;
    if (!add_u32(total, 3u, &aligned)) return ST_INTEGER_OVERFLOW_S;
    aligned &= ~3u;

    uint32_t cap = 0;
    if (!tt_peek_u32(rel_len, &cap)) return ST_ACCESS_VIOLATION;
    if (cap < aligned) {
        if (!tt_poke(rel_len, (ULONG)aligned)) return ST_ACCESS_VIOLATION;
        return ST_BUFFER_TOO_SMALL;
    }
    if (!rel_buf || !valid_type) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(rel_buf, aligned, &pst)) return (NTSTATUS_S)pst;

    std::vector<BYTE> out_buf;
    if (!tt::try_vec_grow(out_buf, aligned)) return ST_NO_MEMORY_S;
    out_buf.assign(aligned, 0);
    BYTE *dst = out_buf.data();

    tt_wr32_le(dst + 0, hdr_sz);
    tt_wr16_le(dst + 4, a.ValueType);
    tt_wr16_le(dst + 6, a.Reserved);
    tt_wr32_le(dst + 8, a.Flags);
    tt_wr32_le(dst + 12, a.ValueCount);

    memcpy(dst + hdr_sz, name.data(), name.size() * 2u);
    uint32_t cur = hdr_sz + name_bytes;

    if (a.ValueType == 1 || a.ValueType == 2 || a.ValueType == 6) {
        for (ULONG i = 0; i < a.ValueCount; i++) {
            tt_wr32_le(dst + 16u + (size_t)i * 4u, cur);
            tt_wr64_le(dst + cur, nums[i]);
            cur += 8u;
        }
    } else if (a.ValueType == 3) {
        for (ULONG i = 0; i < a.ValueCount; i++) {
            tt_wr32_le(dst + 16u + (size_t)i * 4u, cur);
            size_t slen = strs[i].size();
            if (slen) memcpy(dst + cur, strs[i].data(), slen * 2u);
            cur += (uint32_t)((slen + 1u) * 2u);
        }
    } else {
        for (ULONG i = 0; i < a.ValueCount; i++) {
            tt_wr32_le(dst + 16u + (size_t)i * 4u, cur);
            uint32_t blen = (uint32_t)octets[i].size();
            tt_wr32_le(dst + cur, blen);
            cur += 4u;
            if (blen) {
                memcpy(dst + cur, octets[i].data(), blen);
                cur += blen;
            }
        }
    }
    if (!tt_poke_copy(rel_buf, out_buf.data(), aligned) || !tt_poke(rel_len, (ULONG)aligned))
        return ST_ACCESS_VIOLATION;
    return ST_OK;
}

/* Win11 26100 ntdll!RtlpConvertRelativeToAbsoluteSecurityAttribute (@16):
 * converts a single CLAIM_SECURITY_ATTRIBUTE_RELATIVE_V1 (size rel_size) into CLAIM_SECURITY_ATTRIBUTE_V1. */
static WINAPI NTSTATUS_S tt_RtlpConvertRelativeToAbsoluteSecurityAttribute(const void *rel_attr, ULONG rel_size,
                                                                          void *abs_buf, ULONG *abs_len)
{
    NTSTATUS pst = 0;
    if (!rel_attr || !abs_len) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(abs_len, sizeof *abs_len, &pst)) return (NTSTATUS_S)pst;
    if (rel_size < 0x14u) return ST_INVALID_ACL_S;
    if (!tt_probe_read_range(rel_attr, rel_size, &pst)) return (NTSTATUS_S)pst;
    std::vector<BYTE> snap;
    if (!tt::try_vec_grow(snap, rel_size)) return ST_NO_MEMORY_S;
    snap.resize(rel_size);
    if (!tt_peek_copy(snap.data(), rel_attr, rel_size)) return ST_ACCESS_VIOLATION;
    const BYTE *src = snap.data();

    auto add_u32 = [](uint32_t acc, uint32_t extra, uint32_t *out) -> bool {
        if (extra > 0xFFFFFFFFu - acc) return false;
        *out = acc + extra;
        return true;
    };
    auto align4_u32 = [&](uint32_t v, uint32_t *out) -> bool {
        if (!add_u32(v, 3u, out)) return false;
        *out &= ~3u;
        return true;
    };
    auto measure_wstr_bounded = [](const BYTE *base, uint32_t off, uint32_t total_len,
                                   uint32_t *cb_no_nul) -> NTSTATUS_S {
        uint32_t rem = total_len - off;
        uint32_t max_chars = rem / 2u;
        for (uint32_t i = 0; i < max_chars; i++) {
            uint16_t ch = tt_rd16_le(base + off + (size_t)i * 2u);
            if (ch == 0) { *cb_no_nul = i * 2u; return ST_OK; }
        }
        return ST_INVALID_PARAMETER;
    };

    uint32_t name_off = tt_rd32_le(src + 0);
    if (name_off > rel_size || rel_size - name_off < 4u) return ST_INVALID_ACL_S;
    uint32_t name_cb = 0;
    if (NTSTATUS_S st = measure_wstr_bounded(src, name_off, rel_size, &name_cb)) return st;
    uint32_t name_bytes = 0, name_aligned = 0, need = 0;
    if (!add_u32(name_cb, 2u, &name_bytes) || !align4_u32(name_bytes, &name_aligned) ||
        !add_u32(name_aligned, (uint32_t)sizeof(CLAIM_ATTR_V1_S), &need))
        return ST_INTEGER_OVERFLOW_S;

    USHORT vtype = tt_rd16_le(src + 4);
    USHORT res = tt_rd16_le(src + 6);
    ULONG flags = tt_rd32_le(src + 8);
    ULONG vcount = tt_rd32_le(src + 12);
    uint64_t offs_bytes = (uint64_t)vcount * 4u;
    if (offs_bytes > 0xFFFFFFFFu) return ST_INTEGER_OVERFLOW_S;
    if ((uint64_t)(rel_size - 0x10u) < offs_bytes) return ST_INVALID_ACL_S;

    bool valid_type = false;
    std::vector<uint32_t> str_cbs;
    if (vtype == 1 || vtype == 2 || vtype == 6) {
        valid_type = true;
        uint64_t arr = (uint64_t)vcount * 8u;
        if (arr > 0xFFFFFFFFu || !add_u32(need, (uint32_t)arr, &need)) return ST_INTEGER_OVERFLOW_S;
        for (ULONG i = 0; i < vcount; i++) {
            uint32_t off = tt_rd32_le(src + 16u + (size_t)i * 4u);
            if (off > rel_size || rel_size - off < 8u) return ST_INVALID_ACL_S;
        }
    } else if (vtype == 3) {
        valid_type = true;
        uint64_t arr = (uint64_t)vcount * (uint64_t)sizeof(WCHAR *);
        if (arr > 0xFFFFFFFFu || !add_u32(need, (uint32_t)arr, &need)) return ST_INTEGER_OVERFLOW_S;
        if (vcount && !tt::try_alloc_probe((size_t)vcount * sizeof(uint32_t))) return ST_NO_MEMORY_S;
        str_cbs.resize(vcount);
        for (ULONG i = 0; i < vcount; i++) {
            uint32_t off = tt_rd32_le(src + 16u + (size_t)i * 4u);
            if (off > rel_size || rel_size - off < 2u) return ST_INVALID_ACL_S;
            uint32_t scb = 0;
            if (NTSTATUS_S st = measure_wstr_bounded(src, off, rel_size, &scb)) return st;
            str_cbs[i] = scb;
            uint32_t sb = 0, sa = 0;
            if (!add_u32(scb, 2u, &sb) || !align4_u32(sb, &sa) || !add_u32(need, sa, &need))
                return ST_INTEGER_OVERFLOW_S;
        }
    } else if (vtype == 5 || vtype == 0x10) {
        valid_type = true;
        uint64_t arr = (uint64_t)vcount * (uint64_t)sizeof(CLAIM_OCTET_V1_S);
        if (arr > 0xFFFFFFFFu || !add_u32(need, (uint32_t)arr, &need)) return ST_INTEGER_OVERFLOW_S;
        for (ULONG i = 0; i < vcount; i++) {
            uint32_t off = tt_rd32_le(src + 16u + (size_t)i * 4u);
            if (off > rel_size || rel_size - off < 4u) return ST_INVALID_ACL_S;
            uint32_t vlen = tt_rd32_le(src + off);
            uint32_t data_off = 0;
            if (!add_u32(off, 4u, &data_off)) return ST_INTEGER_OVERFLOW_S;
            if (rel_size - data_off < vlen) return ST_INVALID_ACL_S;
            uint32_t va = 0;
            if (!align4_u32(vlen, &va) || !add_u32(need, va, &need)) return ST_INTEGER_OVERFLOW_S;
        }
    }

    uint32_t cap = 0;
    if (!tt_peek_u32(abs_len, &cap)) return ST_ACCESS_VIOLATION;
    if (cap < need) {
        if (!tt_poke(abs_len, (ULONG)need)) return ST_ACCESS_VIOLATION;
        return ST_BUFFER_TOO_SMALL;
    }
    if (!abs_buf) return ST_INVALID_PARAMETER;
    if (!valid_type) return ST_INVALID_ACL_S;
    if (!tt_probe_write_range(abs_buf, need, &pst)) return (NTSTATUS_S)pst;

    std::vector<BYTE> out_buf;
    if (!tt::try_vec_grow(out_buf, need)) return ST_NO_MEMORY_S;
    out_buf.assign(need, 0);
    BYTE *dst = out_buf.data();
    BYTE *guest_base = (BYTE *)abs_buf;

    uint32_t name_dst = (uint32_t)sizeof(CLAIM_ATTR_V1_S);
    memcpy(dst + name_dst, src + name_off, name_bytes);
    uint32_t cur = name_dst + name_aligned;

    CLAIM_ATTR_V1_S out_hdr{};
    out_hdr.Name = (const WCHAR *)(guest_base + name_dst);
    out_hdr.ValueType = vtype;
    out_hdr.Reserved = res;
    out_hdr.Flags = flags;
    out_hdr.ValueCount = vcount;
    out_hdr.Values = guest_base + cur;

    if (vtype == 1 || vtype == 2 || vtype == 6) {
        for (ULONG i = 0; i < vcount; i++) {
            uint32_t off = tt_rd32_le(src + 16u + (size_t)i * 4u);
            memcpy(dst + cur + (size_t)i * 8u, src + off, 8u);
        }
    } else if (vtype == 3) {
        uint32_t arr_off = cur;
        uint32_t data_off = cur + vcount * (uint32_t)sizeof(WCHAR *);
        for (ULONG i = 0; i < vcount; i++) {
            uint32_t off = tt_rd32_le(src + 16u + (size_t)i * 4u);
            uint32_t sb = str_cbs[i] + 2u;
            memcpy(dst + data_off, src + off, sb);
            const WCHAR *p = (const WCHAR *)(guest_base + data_off);
            memcpy(dst + arr_off + (size_t)i * sizeof(p), &p, sizeof(p));
            data_off += (sb + 3u) & ~3u;
        }
    } else {
        uint32_t arr_off = cur;
        uint32_t data_off = cur + vcount * (uint32_t)sizeof(CLAIM_OCTET_V1_S);
        for (ULONG i = 0; i < vcount; i++) {
            uint32_t off = tt_rd32_le(src + 16u + (size_t)i * 4u);
            uint32_t vlen = tt_rd32_le(src + off);
            CLAIM_OCTET_V1_S oct{};
            oct.ValueLength = vlen;
            if (vlen) {
                memcpy(dst + data_off, src + off + 4u, vlen);
                oct.pValue = guest_base + data_off;
            }
            memcpy(dst + arr_off + (size_t)i * sizeof(oct), &oct, sizeof(oct));
            data_off += (vlen + 3u) & ~3u;
        }
    }
    memcpy(dst, &out_hdr, sizeof out_hdr);
    if (!tt_poke_copy(abs_buf, out_buf.data(), need) || !tt_poke(abs_len, (ULONG)need))
        return ST_ACCESS_VIOLATION;
    return ST_OK;
}

static bool res_attr_ace_name(const BYTE *ace, size_t ace_sz, std::u16string &name_out)
{
    name_out.clear();
    if (ace_sz < 16u || ace[0] != 0x12u) return false;
    const BYTE *sid = ace + 8u;
    if (sid[0] != 1u || sid[1] > 15u) return false;
    size_t sid_len = 8u + 4u * (size_t)sid[1];
    if (8u + sid_len + 0x14u > ace_sz) return false;
    const BYTE *rel = ace + 8u + sid_len;
    size_t rel_sz = ace_sz - (8u + sid_len);
    uint32_t noff = tt_rd32_le(rel);
    if (noff >= rel_sz) return false;
    size_t rem = rel_sz - noff;
    for (size_t i = 0; i + 2u <= rem; i += 2u) {
        char16_t ch = (char16_t)tt_rd16_le(rel + noff + i);
        if (!ch) return true;
        if (ch >= u'a' && ch <= u'z') ch = (char16_t)(ch - 32);
        name_out.push_back(ch);
    }
    return false;
}

static bool res_attr_ace_present(const BYTE *ace, size_t ace_sz, const BYTE *acl_buf, size_t acl_len,
                                 bool check_inherit, bool *exact_match)
{
    if (exact_match) *exact_match = false;
    if (!acl_buf || acl_len < 8u) return false;
    std::u16string target;
    bool have_name = res_attr_ace_name(ace, ace_sz, target);
    WORD cnt = tt_rd16_le(acl_buf + 4);
    size_t pos = 8u;
    for (WORD i = 0; i < cnt && pos + 4u <= acl_len; i++) {
        WORD sz = tt_rd16_le(acl_buf + pos + 2);
        if (sz < 4u || pos + sz > acl_len) break;
        if (acl_buf[pos] == 0x12u) {
            std::u16string cur;
            bool match = have_name && res_attr_ace_name(acl_buf + pos, sz, cur) && cur == target;
            if (!have_name && sz == ace_sz && memcmp(acl_buf + pos + 4u, ace + 4u, sz - 4u) == 0)
                match = true;
            if (match) {
                if (check_inherit && exact_match) {
                    *exact_match = (sz == ace_sz && memcmp(acl_buf + pos + 4u, ace + 4u, sz - 4u) == 0);
                }
                return true;
            }
        }
        pos += sz;
    }
    return false;
}

/* Win11 26100 ntdll!RtlpMergeSecurityAttributeInformation (@16):
 * merges SYSTEM_RESOURCE_ATTRIBUTE_ACE (0x12) and other ACEs from two ACLs into a heap-allocated ACL. */
static WINAPI NTSTATUS_S tt_RtlpMergeSecurityAttributeInformation(const void *acl1, const void *acl2,
                                                                  void **merged_acl_out, BOOLEAN include_second)
{
    NTSTATUS pst = 0;
    if (!merged_acl_out) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(merged_acl_out, sizeof *merged_acl_out, &pst)) return (NTSTATUS_S)pst;

    if (!acl1 && !acl2) {
        if (!tt_poke(merged_acl_out, (void *)nullptr)) return ST_ACCESS_VIOLATION;
        return ST_OK;
    }

    auto read_acl_snap = [&](const void *p, std::vector<BYTE> &out) -> NTSTATUS_S {
        out.clear();
        if (!p) return ST_OK;
        BYTE hdr[8] = {};
        if (!tt_probe_read_range(p, sizeof hdr, &pst) || !tt_peek_copy(hdr, p, sizeof hdr))
            return pst ? (NTSTATUS_S)pst : ST_ACCESS_VIOLATION;
        WORD sz = tt_rd16_le(hdr + 2);
        WORD cnt = tt_rd16_le(hdr + 4);
        if (sz < 8u) return ST_INVALID_ACL_S;
        if (!tt_probe_read_range(p, sz, &pst)) return (NTSTATUS_S)pst;
        if (!tt::try_vec_grow(out, sz)) return ST_NO_MEMORY_S;
        out.resize(sz);
        memcpy(out.data(), hdr, sizeof hdr);
        if (sz > sizeof hdr && !tt_peek_copy(out.data() + sizeof hdr, (const BYTE *)p + sizeof hdr, sz - sizeof hdr))
            return ST_ACCESS_VIOLATION;
        size_t pos = 8u;
        for (WORD i = 0; i < cnt; i++) {
            if (pos + 4u > sz) return ST_INVALID_ACL_S;
            WORD asz = tt_rd16_le(out.data() + pos + 2);
            if (asz < 4u || pos + asz > sz) return ST_INVALID_ACL_S;
            pos += asz;
        }
        return ST_OK;
    };

    std::vector<BYTE> a1, a2;
    if (NTSTATUS_S st = read_acl_snap(acl1, a1)) { (void)tt_poke(merged_acl_out, (void *)nullptr); return st; }
    if (NTSTATUS_S st = read_acl_snap(acl2, a2)) { (void)tt_poke(merged_acl_out, (void *)nullptr); return st; }

    uint32_t total_size = (uint32_t)a1.size() + (uint32_t)a2.size();
    if (total_size < 8u) {
        (void)tt_poke(merged_acl_out, (void *)nullptr);
        return ST_INVALID_ACL_S;
    }

    uint32_t alloc_size = total_size > 0xFFFFu ? 0xFFFFu : total_size;
    BYTE *out = (BYTE *)tt_heap_alloc(alloc_size, true);
    if (!out) {
        (void)tt_poke(merged_acl_out, (void *)nullptr);
        return ST_NO_MEMORY_S;
    }
    out[0] = 2u; /* ACL_REVISION */
    tt_wr16_le(out + 2, 8u);
    tt_wr16_le(out + 4, 0u);
    uint32_t out_pos = 8u;

    auto append_ace = [&](const BYTE *ace, WORD asz, BYTE set_flag, BYTE clr_flag) -> bool {
        if (out_pos + asz > alloc_size) return false;
        memcpy(out + out_pos, ace, asz);
        out[out_pos + 1] = (BYTE)((out[out_pos + 1] & ~clr_flag) | set_flag);
        out_pos += asz;
        tt_wr16_le(out + 2, (WORD)out_pos);
        tt_wr16_le(out + 4, (WORD)(tt_rd16_le(out + 4) + 1u));
        return true;
    };

    auto fail_acl = [&]() -> NTSTATUS_S {
        tt_heap_free(out);
        (void)tt_poke(merged_acl_out, (void *)nullptr);
        return ST_INVALID_ACL_S;
    };

    /* Pass 1: explicit (non-INHERITED_ACE) 0x12 ACEs from acl1 */
    if (!a1.empty()) {
        WORD cnt = tt_rd16_le(a1.data() + 4);
        size_t pos = 8u;
        for (WORD i = 0; i < cnt && pos + 4u <= a1.size(); i++) {
            WORD asz = tt_rd16_le(a1.data() + pos + 2);
            if (asz < 4u || pos + asz > a1.size()) break;
            const BYTE *ace = a1.data() + pos;
            if (ace[0] == 0x12u && !(ace[1] & 0x10u) &&
                !res_attr_ace_present(ace, asz, out, out_pos, false, nullptr)) {
                bool exact = false;
                BYTE set_f = 0;
                if (!a2.empty() && !include_second &&
                    res_attr_ace_present(ace, asz, a2.data(), a2.size(), true, &exact) && exact)
                    set_f = 0x10u;
                if (!append_ace(ace, asz, set_f, 0)) return fail_acl();
            }
            pos += asz;
        }
    }

    /* Pass 2: explicit (non-INHERITED_ACE) 0x12 ACEs from acl2 when include_second != 0 */
    if (!a2.empty() && include_second) {
        WORD cnt = tt_rd16_le(a2.data() + 4);
        size_t pos = 8u;
        for (WORD i = 0; i < cnt && pos + 4u <= a2.size(); i++) {
            WORD asz = tt_rd16_le(a2.data() + pos + 2);
            if (asz < 4u || pos + asz > a2.size()) break;
            const BYTE *ace = a2.data() + pos;
            if (ace[0] == 0x12u && !(ace[1] & 0x10u) &&
                !res_attr_ace_present(ace, asz, out, out_pos, false, nullptr)) {
                if (!append_ace(ace, asz, 0, 0)) return fail_acl();
            }
            pos += asz;
        }
    }

    /* Pass 3: INHERITED_ACE 0x12 ACEs from acl1 */
    if (!a1.empty()) {
        WORD cnt = tt_rd16_le(a1.data() + 4);
        size_t pos = 8u;
        for (WORD i = 0; i < cnt && pos + 4u <= a1.size(); i++) {
            WORD asz = tt_rd16_le(a1.data() + pos + 2);
            if (asz < 4u || pos + asz > a1.size()) break;
            const BYTE *ace = a1.data() + pos;
            if (ace[0] == 0x12u && (ace[1] & 0x10u) &&
                !res_attr_ace_present(ace, asz, out, out_pos, false, nullptr)) {
                bool exact = false;
                bool keep_inh = !a2.empty() &&
                                res_attr_ace_present(ace, asz, a2.data(), a2.size(), true, &exact) && exact;
                if (!append_ace(ace, asz, keep_inh ? 0x10u : 0u, keep_inh ? 0u : 0x10u))
                    return fail_acl();
            }
            pos += asz;
        }
    }

    /* Pass 4: non-0x12 ACEs from acl1 */
    if (!a1.empty()) {
        WORD cnt = tt_rd16_le(a1.data() + 4);
        size_t pos = 8u;
        for (WORD i = 0; i < cnt && pos + 4u <= a1.size(); i++) {
            WORD asz = tt_rd16_le(a1.data() + pos + 2);
            if (asz < 4u || pos + asz > a1.size()) break;
            const BYTE *ace = a1.data() + pos;
            if (ace[0] != 0x12u && !append_ace(ace, asz, 0, 0)) return fail_acl();
            pos += asz;
        }
    }

    /* Pass 5: non-0x12 ACEs from acl2 when include_second != 0 */
    if (!a2.empty() && include_second) {
        WORD cnt = tt_rd16_le(a2.data() + 4);
        size_t pos = 8u;
        for (WORD i = 0; i < cnt && pos + 4u <= a2.size(); i++) {
            WORD asz = tt_rd16_le(a2.data() + pos + 2);
            if (asz < 4u || pos + asz > a2.size()) break;
            const BYTE *ace = a2.data() + pos;
            if (ace[0] != 0x12u && !append_ace(ace, asz, 0, 0)) return fail_acl();
            pos += asz;
        }
    }

    if (!tt_poke(merged_acl_out, (void *)out)) { tt_heap_free(out); return ST_ACCESS_VIOLATION; }
    return ST_OK;
}

#define SEC_NTZW(n) TT_X(Nt##n), { "Zw" #n, (void *)tt_Nt##n }

TT_EXPORTS("ntdll", ntdll_sec_syscalls,
    SEC_NTZW(AccessCheckByTypeResultList),
    SEC_NTZW(AccessCheckByTypeResultListAndAuditAlarm),
    SEC_NTZW(AccessCheckByTypeResultListAndAuditAlarmByHandle),
    SEC_NTZW(AdjustTokenClaimsAndDeviceGroups),
    SEC_NTZW(CreateTokenEx),
    SEC_NTZW(FilterTokenEx),
    SEC_NTZW(ImpersonateThread),
    SEC_NTZW(RevertContainerImpersonation),
    SEC_NTZW(SetCachedSigningLevel2),
    SEC_NTZW(DeleteObjectAuditAlarm),
    SEC_NTZW(OpenObjectAuditAlarm),
    SEC_NTZW(PrivilegeObjectAuditAlarm),
    SEC_NTZW(PrivilegedServiceAuditAlarm),
    /* Win11 / Server 2025 Security Rtl* (51) */
    TT_X(RtlAddAccessFilterAce), TT_X(RtlAddIntegrityLabelToBoundaryDescriptor),
    TT_X(RtlAddResourceAttributeAce), TT_X(RtlAddSIDToBoundaryDescriptor),
    TT_X(RtlAddScopedPolicyIDAce), TT_X(RtlAllocateAndInitializeSidEx),
    TT_X(RtlAppxIsFileOwnedByTrustedInstaller), TT_X(RtlCapabilityCheck),
    TT_X(RtlCapabilityCheckForSingleSessionSku), TT_X(RtlCheckSandboxedToken),
    TT_X(RtlCheckTokenCapability), TT_X(RtlCheckTokenMembership),
    TT_X(RtlCheckTokenMembershipEx), TT_X(RtlCreateBoundaryDescriptor),
    TT_X(RtlCreateVirtualAccountSid), TT_X(RtlDeleteBoundaryDescriptor),
    TT_X(RtlFindAceByType), TT_X(RtlGetAcesBufferSize),
    TT_X(RtlGetAppContainerNamedObjectPath), TT_X(RtlGetAppContainerParent),
    TT_X(RtlGetAppContainerSidType), TT_X(RtlGetTokenNamedObjectPath),
    TT_X(RtlImpersonateSelfEx), TT_X(RtlInitializeSidEx),
    TT_X(RtlIsCapabilitySid), TT_X(RtlIsElevatedRid),
    TT_X(RtlIsPackageSid), TT_X(RtlIsParentOfChildAppContainer),
    TT_X(RtlIsUntrustedObject), TT_X(RtlIsValidProcessTrustLabelSid),
    TT_X(RtlNormalizeSecurityDescriptor), TT_X(RtlOwnerAcesPresent),
    TT_X(RtlQueryElevationFlags), TT_X(RtlQueryPackageClaims),
    TT_X(RtlQueryPackageIdentityEx), TT_X(RtlQueryProtectedPolicy),
    TT_X(RtlQueryTokenHostIdAsUlong64), TT_X(RtlRemovePrivileges),
    TT_X(RtlReplaceSidInSd), TT_X(RtlSetProtectedPolicy),
    TT_X(RtlSidDominates), TT_X(RtlSidDominatesForTrust),
    TT_X(RtlSidEqualLevel), TT_X(RtlSidHashInitialize),
    TT_X(RtlSidHashLookup), TT_X(RtlSidIsHigherLevel),
    TT_X(RtlTestProtectedAccess), TT_X(RtlValidProcessProtection),
    TT_X(RtlpConvertAbsoluteToRelativeSecurityAttribute),
    TT_X(RtlpConvertRelativeToAbsoluteSecurityAttribute),
    TT_X(RtlpMergeSecurityAttributeInformation))
