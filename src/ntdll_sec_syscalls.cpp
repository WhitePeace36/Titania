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
#include "util/handle_rights.h"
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
    std::u16string tmp;
    return tt_probe_unicode_string(us, tmp, pst);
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
    memcpy(hdr, privs, sizeof hdr);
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
    (void)handle_id; (void)audit_type; (void)flags; (void)creation;
    NTSTATUS pst = 0;
    if (!probe_opt_us(subsystem, &pst)) return (NTSTATUS_S)pst;
    if (!probe_opt_us(type_name, &pst)) return (NTSTATUS_S)pst;
    if (!probe_opt_us(obj_name, &pst)) return (NTSTATUS_S)pst;
    if (!tt_probe_write_range(on_close, sizeof(BOOLEAN), &pst)) return (NTSTATUS_S)pst;
    BYTE priv_buf[64] = {};
    ULONG priv_len = sizeof priv_buf;
    NTSTATUS_S st = nt_access_check_result_list_host_privs(sd, self_sid, (HANDLE)(LONG_PTR)-5 /* NtCurrentThreadToken */,
                                                           desired, list, nlist, map, priv_buf, &priv_len,
                                                           granted_list, status_list);
    if (st == (NTSTATUS_S)0xC000007C /* STATUS_NO_TOKEN */) return ST_NO_IMPERSONATION_TOK;
    if (st == ST_OK) {
        BOOLEAN no_close = FALSE;
        memcpy(on_close, &no_close, sizeof no_close);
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
    (void)handle_id; (void)audit_type; (void)flags; (void)creation;
    NTSTATUS pst = 0;
    if (!probe_opt_us(subsystem, &pst)) return (NTSTATUS_S)pst;
    if (!probe_opt_us(type_name, &pst)) return (NTSTATUS_S)pst;
    if (!probe_opt_us(obj_name, &pst)) return (NTSTATUS_S)pst;
    if (!tt_probe_write_range(on_close, sizeof(BOOLEAN), &pst)) return (NTSTATUS_S)pst;
    BYTE priv_buf[64] = {};
    ULONG priv_len = sizeof priv_buf;
    NTSTATUS_S st = nt_access_check_result_list_host_privs(sd, self_sid, client_token, desired, list, nlist, map,
                                                           priv_buf, &priv_len, granted_list, status_list);
    if (st == ST_OK) {
        BOOLEAN no_close = FALSE;
        memcpy(on_close, &no_close, sizeof no_close);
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
        memcpy(user_ret_len, &need_attr, sizeof need_attr);
        if (user_buf_len < need_attr) too_small = true;
        else memcpy(prev_user, &empty_attr, sizeof empty_attr);
    } else if (user_ret_len) {
        memcpy(user_ret_len, &zero_dw, sizeof zero_dw);
    }
    if (prev_dev) {
        memcpy(dev_ret_len, &need_attr, sizeof need_attr);
        if (dev_buf_len < need_attr) too_small = true;
        else memcpy(prev_dev, &empty_attr, sizeof empty_attr);
    } else if (dev_ret_len) {
        memcpy(dev_ret_len, &zero_dw, sizeof zero_dw);
    }
    if (prev_dev_grps) {
        memcpy(dev_grp_ret_len, &need_grp, sizeof need_grp);
        if (dev_grp_buf_len < need_grp) too_small = true;
        else memcpy(prev_dev_grps, &zero_dw, sizeof zero_dw);
    } else if (dev_grp_ret_len) {
        memcpy(dev_grp_ret_len, &zero_dw, sizeof zero_dw);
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
    if (count > 64 || (count && !sources)) return ST_INVALID_PARAMETER;
    HANDLE src[64] = {};
    if (count) {
        if (!tt_probe_read_range(sources, (size_t)count * sizeof(HANDLE), &pst)) return (NTSTATUS_S)pst;
        memcpy(src, sources, (size_t)count * sizeof(HANDLE));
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
    for (ULONG i = 0; i < count; i++) {
        if (NTSTATUS_S st = signing_file_check(src[i])) return st;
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
    if (generate_on_close && !priv_enabled(21 /* SeAuditPrivilege */))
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
    DWORD err = 0;
    token *k = token_of(client_token, 0x8u /* TOKEN_QUERY */, &err);
    if (!k) return token_err_to_nt_ext(client_token, err);
    token_unref(k);
    BOOLEAN no_close = FALSE;
    memcpy(generate_on_close, &no_close, sizeof no_close);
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
    tt_read_once(hdr, acl);
    if (hdr.AclSize < sizeof hdr || hdr.AclRevision < 2 || hdr.AclRevision > 4) {
        if (pst) *pst = (NTSTATUS)ST_INVALID_ACL_S;
        return false;
    }
    return tt_probe_read_range(acl, hdr.AclSize, pst);
}

NTSTATUS_S append_typed_ace(ACL_ *acl, ULONG ace_rev, ULONG ace_flags, DWORD mask, const void *sid, BYTE ace_type,
                            const void *extra, ULONG extra_len)
{
    NTSTATUS pst = 0;
    if (!acl || !sid) return ST_INVALID_PARAMETER;
    if (ace_rev < 2 || ace_rev > 4) return (NTSTATUS_S)0xC0000059; /* STATUS_REVISION_MISMATCH */
    ACL_ hdr;
    if (!acl_header(acl, hdr, &pst)) return (NTSTATUS_S)pst;
    std::vector<BYTE> s;
    if (!sid_read_checked(sid, s, &pst)) return (NTSTATUS_S)pst;
    if (extra_len && (!extra || !tt_probe_read_range(extra, extra_len, &pst))) return pst ? (NTSTATUS_S)pst : ST_INVALID_PARAMETER;

    if (!tt_probe_write_range(acl, hdr.AclSize, &pst)) return (NTSTATUS_S)pst;
    size_t pos = sizeof(ACL_);
    for (WORD i = 0; i < hdr.AceCount; i++) {
        if (pos + 4 > hdr.AclSize) return ST_INVALID_ACL_S;
        WORD sz = 0;
        tt_read_once(sz, (const BYTE *)acl + pos + 2);
        if (sz < 4 || pos + sz > hdr.AclSize) return ST_INVALID_ACL_S;
        pos += sz;
    }
    size_t raw_sz = 8u + s.size() + extra_len;
    size_t ace_sz = (raw_sz + 3u) & ~3u;
    if (ace_sz > 0xFFFFu || pos + ace_sz > hdr.AclSize) return ST_BUFFER_TOO_SMALL;
    BYTE *dst = (BYTE *)acl + pos;
    memset(dst, 0, ace_sz);
    dst[0] = ace_type;
    dst[1] = (BYTE)ace_flags;
    WORD w_sz = (WORD)ace_sz;
    memcpy(dst + 2, &w_sz, 2);
    memcpy(dst + 4, &mask, 4);
    memcpy(dst + 8, s.data(), s.size());
    if (extra_len) memcpy(dst + 8 + s.size(), extra, extra_len);
    hdr.AceCount++;
    if (ace_rev > hdr.AclRevision) hdr.AclRevision = (BYTE)ace_rev;
    memcpy(acl, &hdr, sizeof hdr);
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
    BYTE *b = (BYTE *)sid;
    b[0] = 1;
    b[1] = sub_count;
    memcpy(b + 2, auth, 6);
    tt_va_list ap;
    tt_va_start(ap, sub_count);
    for (BYTE i = 0; i < sub_count; i++) {
        ULONG_PTR slot = 0;
        memcpy(&slot, (const uint8_t *)ap + (size_t)i * sizeof(void *), sizeof slot);
        DWORD sub = (DWORD)slot;
        memcpy(b + 8 + (size_t)i * 4, &sub, 4);
    }
    tt_va_end(ap);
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
    *out_sid = nullptr;
    size_t need = 8u + (size_t)sub_count * 4u;
    BYTE *b = (BYTE *)nt_heap_alloc(need);
    if (!b) return ST_NO_MEMORY_S;
    b[0] = 1;
    b[1] = sub_count;
    memcpy(b + 2, auth, 6);
    if (sub_count) memcpy(b + 8, sub_auths, (size_t)sub_count * 4u);
    *out_sid = b;
    return ST_OK;
}

static WINAPI NTSTATUS_S tt_RtlCreateVirtualAccountSid(const UNICODE_STRING *name, const void *base_sid,
                                                       void *sid, ULONG *sid_len)
{
    NTSTATUS pst = 0;
    if (!name || !sid_len) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(sid_len, sizeof *sid_len, &pst)) return (NTSTATUS_S)pst;
    std::u16string uname;
    if (!tt_probe_unicode_string(name, uname, &pst)) return (NTSTATUS_S)pst;
    std::vector<BYTE> base;
    if (base_sid && !sid_read_checked(base_sid, base, &pst)) return (NTSTATUS_S)pst;
    if (!base.empty() && base[1] >= 15) return ST_INVALID_SID_S;
    ULONG need = base.empty() ? (8u + 6u * 4u) : (ULONG)(base.size() + 4u);
    if (!sid || *sid_len < need) { *sid_len = need; return ST_BUFFER_TOO_SMALL; }
    if (!tt_probe_write_range(sid, need, &pst)) return (NTSTATUS_S)pst;
    DWORD h1 = 2166136261u;
    for (char16_t c : uname) h1 = (h1 ^ (DWORD)c) * 16777619u;
    BYTE *b = (BYTE *)sid;
    if (!base.empty()) {
        memcpy(b, base.data(), base.size());
        b[1]++;
        memcpy(b + base.size(), &h1, 4);
    } else {
        memset(b, 0, need);
        b[0] = 1; b[1] = 6; b[7] = 5;
        DWORD subs[6] = { 80, h1, h1 ^ 0x5A5A5A5Au, h1 * 3u, h1 * 5u, h1 * 7u };
        memcpy(b + 8, subs, sizeof subs);
    }
    *sid_len = need;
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
    *type = 0;
    std::vector<BYTE> s;
    if (!sid_read_checked(sid, s, &pst)) return (NTSTATUS_S)pst;
    if (sid_auth(s) != 15 || s[1] < 2 || sid_sub(s, 0) != 2) { *type = 1; return ST_OK; } /* NotAppContainer */
    if (s[1] == 8) { *type = 3; return ST_OK; }  /* Parent */
    if (s[1] == 12) { *type = 2; return ST_OK; } /* Child */
    *type = 0;
    return ST_INVALID_SID_S;
}

static WINAPI NTSTATUS_S tt_RtlGetAppContainerParent(const void *child_sid, void **parent_sid)
{
    NTSTATUS pst = 0;
    if (!parent_sid) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(parent_sid, sizeof *parent_sid, &pst)) return (NTSTATUS_S)pst;
    *parent_sid = nullptr;
    std::vector<BYTE> s;
    if (!sid_read_checked(child_sid, s, &pst)) return (NTSTATUS_S)pst;
    if (sid_auth(s) != 15 || s[1] != 12 || sid_sub(s, 0) != 2) return ST_INVALID_SID_S;
    size_t plen = 8u + 8u * 4u;
    BYTE *p = (BYTE *)nt_heap_alloc(plen);
    if (!p) return ST_NO_MEMORY_S;
    memcpy(p, s.data(), plen);
    p[1] = 8;
    *parent_sid = p;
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

static WINAPI NTSTATUS_S tt_RtlGetAppContainerNamedObjectPath(HANDLE tok, const void *ac_sid,
                                                              BOOLEAN relative, UNICODE_STRING *out_path)
{
    (void)tok; (void)ac_sid;
    NTSTATUS pst = 0;
    if (!out_path) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(out_path, sizeof *out_path, &pst)) return (NTSTATUS_S)pst;
    std::u16string p = relative ? u"AppContainerNamedObjects" : u"\\Sessions\\1\\AppContainerNamedObjects";
    size_t bytes = (p.size() + 1) * sizeof(WCHAR);
    WCHAR *buf = (WCHAR *)nt_heap_alloc(bytes);
    if (!buf) return ST_NO_MEMORY_S;
    memcpy(buf, p.data(), p.size() * sizeof(WCHAR));
    buf[p.size()] = 0;
    UNICODE_STRING u{};
    u.Length = (USHORT)(p.size() * sizeof(WCHAR));
    u.MaximumLength = (USHORT)bytes;
    u.Buffer = buf;
    memcpy(out_path, &u, sizeof u);
    return ST_OK;
}

static WINAPI NTSTATUS_S tt_RtlGetTokenNamedObjectPath(HANDLE tok, const void *sid, UNICODE_STRING *out_path)
{
    (void)tok; (void)sid;
    NTSTATUS pst = 0;
    if (!out_path) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(out_path, sizeof *out_path, &pst)) return (NTSTATUS_S)pst;
    std::u16string p = u"\\Sessions\\1\\BaseNamedObjects";
    size_t bytes = (p.size() + 1) * sizeof(WCHAR);
    WCHAR *buf = (WCHAR *)nt_heap_alloc(bytes);
    if (!buf) return ST_NO_MEMORY_S;
    memcpy(buf, p.data(), p.size() * sizeof(WCHAR));
    buf[p.size()] = 0;
    UNICODE_STRING u{};
    u.Length = (USHORT)(p.size() * sizeof(WCHAR));
    u.MaximumLength = (USHORT)bytes;
    u.Buffer = buf;
    memcpy(out_path, &u, sizeof u);
    return ST_OK;
}

static WINAPI NTSTATUS_S tt_RtlSidDominates(const void *sid1, const void *sid2, BOOLEAN *dom)
{
    NTSTATUS pst = 0;
    if (!dom) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(dom, sizeof *dom, &pst)) return (NTSTATUS_S)pst;
    *dom = FALSE;
    std::vector<BYTE> s1, s2;
    if (!sid_read_checked(sid1, s1, &pst)) return (NTSTATUS_S)pst;
    if (!sid_read_checked(sid2, s2, &pst)) return (NTSTATUS_S)pst;
    if (sid_auth(s1) == 16 && sid_auth(s2) == 16 && s1[1] >= 1 && s2[1] >= 1) {
        *dom = (sid_sub(s1, 0) >= sid_sub(s2, 0)) ? TRUE : FALSE;
        return ST_OK;
    }
    *dom = (s1 == s2) ? TRUE : FALSE;
    return ST_OK;
}

static WINAPI NTSTATUS_S tt_RtlSidDominatesForTrust(const void *sid1, const void *sid2, BOOLEAN *dom)
{
    NTSTATUS pst = 0;
    if (!dom) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(dom, sizeof *dom, &pst)) return (NTSTATUS_S)pst;
    *dom = FALSE;
    std::vector<BYTE> s1, s2;
    if (!sid_read_checked(sid1, s1, &pst)) return (NTSTATUS_S)pst;
    if (!sid_read_checked(sid2, s2, &pst)) return (NTSTATUS_S)pst;
    if (sid_auth(s1) != 19 || s1[1] != 2 || sid_auth(s2) != 19 || s2[1] != 2) return ST_INVALID_SID_S;
    *dom = (sid_sub(s1, 0) >= sid_sub(s2, 0) && sid_sub(s1, 1) >= sid_sub(s2, 1)) ? TRUE : FALSE;
    return ST_OK;
}

static WINAPI NTSTATUS_S tt_RtlSidEqualLevel(const void *sid1, const void *sid2, BOOLEAN *eq)
{
    NTSTATUS pst = 0;
    if (!eq) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(eq, sizeof *eq, &pst)) return (NTSTATUS_S)pst;
    *eq = FALSE;
    std::vector<BYTE> s1, s2;
    if (!sid_read_checked(sid1, s1, &pst)) return (NTSTATUS_S)pst;
    if (!sid_read_checked(sid2, s2, &pst)) return (NTSTATUS_S)pst;
    if (sid_auth(s1) == 16 && sid_auth(s2) == 16 && s1[1] >= 1 && s2[1] >= 1)
        *eq = (sid_sub(s1, 0) == sid_sub(s2, 0)) ? TRUE : FALSE;
    return ST_OK;
}

static WINAPI NTSTATUS_S tt_RtlSidIsHigherLevel(const void *sid1, const void *sid2, BOOLEAN *higher)
{
    NTSTATUS pst = 0;
    if (!higher) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(higher, sizeof *higher, &pst)) return (NTSTATUS_S)pst;
    *higher = FALSE;
    std::vector<BYTE> s1, s2;
    if (!sid_read_checked(sid1, s1, &pst)) return (NTSTATUS_S)pst;
    if (!sid_read_checked(sid2, s2, &pst)) return (NTSTATUS_S)pst;
    if (sid_auth(s1) == 16 && sid_auth(s2) == 16 && s1[1] >= 1 && s2[1] >= 1)
        *higher = (sid_sub(s1, 0) > sid_sub(s2, 0)) ? TRUE : FALSE;
    return ST_OK;
}

static WINAPI NTSTATUS_S tt_RtlSidHashInitialize(const SID_ATTR_SEC_ *sid_attr, ULONG sid_count, SID_HASH_ *hash)
{
    NTSTATUS pst = 0;
    if (!hash) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(hash, sizeof *hash, &pst)) return (NTSTATUS_S)pst;
    memset(hash, 0, sizeof *hash);
    hash->SidCount = sid_count;
    hash->SidAttr = sid_attr;
    ULONG n = sid_count < 32u ? sid_count : 32u;
    for (ULONG i = 0; i < n; i++) {
        SID_ATTR_SEC_ sa{};
        if (!tt_probe_read_val(sid_attr + i, &sa, &pst)) return (NTSTATUS_S)pst;
        std::vector<BYTE> s;
        if (sa.Sid && sid_read_checked(sa.Sid, s, &pst)) hash->Hash[i] = sid_hash_val(s);
    }
    return ST_OK;
}

static WINAPI const SID_ATTR_SEC_ *tt_RtlSidHashLookup(const SID_HASH_ *hash, const void *sid)
{
    NTSTATUS pst = 0;
    if (!hash || !sid) return nullptr;
    SID_HASH_ h{};
    if (!tt_probe_read_val(hash, &h, &pst)) return nullptr;
    std::vector<BYTE> target;
    if (!sid_read_checked(sid, target, &pst)) return nullptr;
    ULONG_PTR hv = sid_hash_val(target);
    for (ULONG i = 0; i < h.SidCount && i < 1024u; i++) {
        if (i < 32u && h.Hash[i] && h.Hash[i] != hv) continue;
        SID_ATTR_SEC_ sa{};
        if (!tt_probe_read_val(h.SidAttr + i, &sa, &pst)) return nullptr;
        std::vector<BYTE> cur;
        if (sa.Sid && sid_read_checked(sa.Sid, cur, &pst) && cur == target) return h.SidAttr + i;
    }
    return nullptr;
}

static WINAPI NTSTATUS_S tt_RtlAddAccessFilterAce(ACL_ *acl, ULONG ace_rev, ULONG ace_flags,
                                                  const void *sid, BYTE ace_type, DWORD mask,
                                                  const void *cond, ULONG cond_len)
{
    return append_typed_ace(acl, ace_rev, ace_flags, mask, sid, ace_type ? ace_type : 0x15, cond, cond_len);
}

static WINAPI NTSTATUS_S tt_RtlAddResourceAttributeAce(ACL_ *acl, ULONG ace_rev, ULONG ace_flags,
                                                       DWORD mask, const void *sid, const void *attrs, ULONG *ret_len)
{
    (void)attrs;
    NTSTATUS pst = 0;
    if (ret_len && !tt_probe_write_range(ret_len, sizeof *ret_len, &pst)) return (NTSTATUS_S)pst;
    if (ret_len) *ret_len = 0;
    return append_typed_ace(acl, ace_rev, ace_flags, mask, sid, 0x12 /* SYSTEM_RESOURCE_ATTRIBUTE_ACE_TYPE */, nullptr, 0);
}

static WINAPI NTSTATUS_S tt_RtlAddScopedPolicyIDAce(ACL_ *acl, ULONG ace_rev, ULONG ace_flags,
                                                    DWORD mask, const void *sid)
{
    return append_typed_ace(acl, ace_rev, ace_flags, mask, sid, 0x13 /* SYSTEM_SCOPED_POLICY_ID_ACE_TYPE */, nullptr, 0);
}

static WINAPI void *tt_RtlFindAceByType(const ACL_ *acl, BYTE ace_type, ULONG *index)
{
    NTSTATUS pst = 0;
    ACL_ hdr;
    if (!acl || !acl_header(acl, hdr, &pst)) return nullptr;
    ULONG start = 0;
    if (index) {
        if (!tt_probe_read_val(index, &start, &pst)) return nullptr;
    }
    size_t pos = sizeof(ACL_);
    for (ULONG i = 0; i < hdr.AceCount; i++) {
        if (pos + 4 > hdr.AclSize) return nullptr;
        BYTE t = *((const BYTE *)acl + pos);
        WORD sz = 0;
        tt_read_once(sz, (const BYTE *)acl + pos + 2);
        if (sz < 4 || pos + sz > hdr.AclSize) return nullptr;
        if (i >= start && t == ace_type) {
            if (index && tt_probe_write_range(index, sizeof *index, &pst)) *index = i;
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
    if (!tt_probe_write_range(size, sizeof *size, &pst)) return (NTSTATUS_S)pst;
    *size = 0;
    ACL_ hdr;
    if (!acl_header(acl, hdr, &pst)) return (NTSTATUS_S)pst;
    size_t pos = sizeof(ACL_);
    for (WORD i = 0; i < hdr.AceCount; i++) {
        if (pos + 4 > hdr.AclSize) return ST_INVALID_ACL_S;
        WORD sz = 0;
        tt_read_once(sz, (const BYTE *)acl + pos + 2);
        if (sz < 4 || pos + sz > hdr.AclSize) return ST_INVALID_ACL_S;
        pos += sz;
    }
    *size = (ULONG)(pos - sizeof(ACL_));
    return ST_OK;
}

static WINAPI BOOLEAN tt_RtlOwnerAcesPresent(const SD_ *sd)
{
    NTSTATUS pst = 0;
    if (!sd || !probe_sd_read(sd, &pst)) return FALSE;
    return FALSE;
}

static WINAPI BOOLEAN tt_RtlNormalizeSecurityDescriptor(SD_ **sd, ULONG len, SD_ **new_sd,
                                                        ULONG *new_len, BOOLEAN check_only)
{
    (void)len; (void)check_only;
    NTSTATUS pst = 0;
    if (!sd) return FALSE;
    SD_ *cur = nullptr;
    if (!tt_probe_read_val(sd, &cur, &pst) || !cur) return FALSE;
    if (new_sd && tt_probe_write_range(new_sd, sizeof *new_sd, &pst)) *new_sd = cur;
    if (new_len && tt_probe_write_range(new_len, sizeof *new_len, &pst)) *new_len = len;
    return TRUE;
}

static WINAPI NTSTATUS_S tt_RtlReplaceSidInSd(SD_ *sd, const void *old_sid, const void *new_sid, ULONG *replaced)
{
    NTSTATUS pst = 0;
    if (!sd || !old_sid || !new_sid) return ST_INVALID_PARAMETER;
    if (replaced && !tt_probe_write_range(replaced, sizeof *replaced, &pst)) return (NTSTATUS_S)pst;
    if (replaced) *replaced = 0;
    if (!probe_sd_read(sd, &pst)) return (NTSTATUS_S)pst;
    std::vector<BYTE> os, ns;
    if (!sid_read_checked(old_sid, os, &pst)) return (NTSTATUS_S)pst;
    if (!sid_read_checked(new_sid, ns, &pst)) return (NTSTATUS_S)pst;
    return ST_OK;
}

static WINAPI NTSTATUS_S tt_RtlIsUntrustedObject(HANDLE tok, HANDLE obj, BOOLEAN *untrusted)
{
    (void)tok; (void)obj;
    NTSTATUS pst = 0;
    if (!untrusted) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(untrusted, sizeof *untrusted, &pst)) return (NTSTATUS_S)pst;
    *untrusted = FALSE;
    return ST_OK;
}

static WINAPI NTSTATUS_S tt_RtlCheckTokenMembershipEx(HANDLE tok, const void *sid, ULONG flags, BOOLEAN *is_member)
{
    NTSTATUS pst = 0;
    if (!is_member) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(is_member, sizeof *is_member, &pst)) return (NTSTATUS_S)pst;
    *is_member = FALSE;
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
    *is_member = sc->m ? TRUE : FALSE;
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
    *has_cap = FALSE;
    std::vector<BYTE> s;
    if (!sid_read_checked(cap_sid, s, &pst)) return (NTSTATUS_S)pst;
    if (tok) {
        DWORD err = 0;
        token *k = token_of(tok, 0x8u, &err);
        if (!k) return token_err_to_nt_ext(tok, err);
        token_unref(k);
    }
    *has_cap = !tt_access_limited() ? TRUE : FALSE;
    return ST_OK;
}

static WINAPI NTSTATUS_S tt_RtlCapabilityCheck(HANDLE tok, const UNICODE_STRING *cap_name, BOOLEAN *has_cap)
{
    NTSTATUS pst = 0;
    if (!cap_name || !has_cap) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(has_cap, sizeof *has_cap, &pst)) return (NTSTATUS_S)pst;
    *has_cap = FALSE;
    if (!probe_opt_us(cap_name, &pst)) return (NTSTATUS_S)pst;
    if (tok) {
        DWORD err = 0;
        token *k = token_of(tok, 0x8u, &err);
        if (!k) return token_err_to_nt_ext(tok, err);
        token_unref(k);
    }
    *has_cap = !tt_access_limited() ? TRUE : FALSE;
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
    *is_sandboxed = FALSE;
    if (tok) {
        DWORD err = 0;
        token *k = token_of(tok, 0x8u, &err);
        if (!k) return token_err_to_nt_ext(tok, err);
        token_unref(k);
    }
    return ST_OK;
}

static WINAPI NTSTATUS_S tt_RtlImpersonateSelfEx(ULONG level, DWORD access, HANDLE *thr_tok)
{
    NTSTATUS pst = 0;
    if (thr_tok && !tt_probe_write_range(thr_tok, sizeof *thr_tok, &pst)) return (NTSTATUS_S)pst;
    if (thr_tok) *thr_tok = nullptr;
    static void *imp_s_, *ott_s_;
    auto pImp = (NTSTATUS_S (WINAPI *)(ULONG))tt_cached_builtin(&imp_s_, "ntdll", "RtlImpersonateSelf");
    if (!pImp) return ST_NOT_SUPPORTED;
    NTSTATUS_S st = pImp(level);
    if (st || !thr_tok) return st;
    auto pOtt = (NTSTATUS_S (WINAPI *)(HANDLE, DWORD, BOOLEAN, HANDLE *))tt_cached_builtin(&ott_s_, "ntdll", "NtOpenThreadToken");
    return pOtt ? pOtt((HANDLE)(intptr_t)-2, access ? access : 0x00020008u, TRUE, thr_tok) : ST_OK;
}

static WINAPI NTSTATUS_S tt_RtlRemovePrivileges(HANDLE tok, const ULONG *keep_privs, ULONG keep_count)
{
    NTSTATUS pst = 0;
    size_t bytes = 0;
    if (keep_count && (!keep_privs || !tt::checked_mul((size_t)keep_count, sizeof(ULONG), &bytes) ||
                       !tt_probe_read_range(keep_privs, bytes, &pst)))
        return pst ? (NTSTATUS_S)pst : ST_INVALID_PARAMETER;
    DWORD err = 0;
    token *k = token_of(tok, 0x20u /* TOKEN_ADJUST_PRIVILEGES */, &err);
    if (!k) return token_err_to_nt_ext(tok, err);
    token_unref(k);
    return ST_OK;
}

static WINAPI NTSTATUS_S tt_RtlQueryElevationFlags(ULONG *flags)
{
    NTSTATUS pst = 0;
    if (!flags) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(flags, sizeof *flags, &pst)) return (NTSTATUS_S)pst;
    *flags = 0;
    return ST_OK;
}

static WINAPI NTSTATUS_S tt_RtlQueryTokenHostIdAsUlong64(HANDLE tok, ULONG64 *host_id)
{
    NTSTATUS pst = 0;
    if (!host_id) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(host_id, sizeof *host_id, &pst)) return (NTSTATUS_S)pst;
    *host_id = 0;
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
    if (pkg_len) *pkg_len = 0;
    if (app_len) *app_len = 0;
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
    if (pkg_len) *pkg_len = 0;
    if (app_len) *app_len = 0;
    return ST_NOT_FOUND_S;
}

static WINAPI NTSTATUS_S tt_RtlAppxIsFileOwnedByTrustedInstaller(HANDLE file, BOOLEAN *owned)
{
    (void)file;
    NTSTATUS pst = 0;
    if (!owned) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(owned, sizeof *owned, &pst)) return (NTSTATUS_S)pst;
    *owned = FALSE;
    return ST_OK;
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
    pthread_mutex_lock(&g_bd_mu);
    uintptr_t id = (g_bd_next_id += 4u) | 2u;
    g_bd_map[id] = std::move(o);
    pthread_mutex_unlock(&g_bd_mu);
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
    pthread_mutex_lock(&g_bd_mu);
    auto it = g_bd_map.find((uintptr_t)h);
    if (it == g_bd_map.end()) { pthread_mutex_unlock(&g_bd_mu); return ST_INVALID_HANDLE; }
    it->second->sids.push_back(std::move(s));
    pthread_mutex_unlock(&g_bd_mu);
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
    pthread_mutex_lock(&g_bd_mu);
    auto it = g_bd_map.find((uintptr_t)h);
    if (it == g_bd_map.end()) { pthread_mutex_unlock(&g_bd_mu); return ST_INVALID_HANDLE; }
    it->second->integrity_sid = std::move(s);
    pthread_mutex_unlock(&g_bd_mu);
    return ST_OK;
}

static WINAPI void tt_RtlDeleteBoundaryDescriptor(void *bd)
{
    if (!bd) return;
    std::unique_ptr<BoundaryDescObj> o;
    pthread_mutex_lock(&g_bd_mu);
    auto it = g_bd_map.find((uintptr_t)bd);
    if (it != g_bd_map.end()) { o = std::move(it->second); g_bd_map.erase(it); }
    pthread_mutex_unlock(&g_bd_mu);
}

static WINAPI NTSTATUS_S tt_RtlQueryProtectedPolicy(const GUID *guid, ULONG_PTR *val)
{
    NTSTATUS pst = 0;
    if (!guid || !val) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(val, sizeof *val, &pst)) return (NTSTATUS_S)pst;
    *val = 0;
    GuidKey k{};
    if (!tt_probe_read_range(guid, 16, &pst)) return (NTSTATUS_S)pst;
    memcpy(&k.lo, guid, 8);
    memcpy(&k.hi, (const BYTE *)guid + 8, 8);
    ULONG_PTR out = 0;
    pthread_mutex_lock(&g_ppol_mu);
    auto it = g_ppol_map.find(k);
    bool found = (it != g_ppol_map.end());
    if (found) out = it->second;
    pthread_mutex_unlock(&g_ppol_mu);
    if (found) *val = out;
    return found ? ST_OK : ST_NOT_FOUND_S;
}

static WINAPI NTSTATUS_S tt_RtlSetProtectedPolicy(const GUID *guid, ULONG_PTR val, ULONG_PTR *old_val)
{
    NTSTATUS pst = 0;
    if (!guid) return ST_INVALID_PARAMETER;
    if (old_val && !tt_probe_write_range(old_val, sizeof *old_val, &pst)) return (NTSTATUS_S)pst;
    GuidKey k{};
    if (!tt_probe_read_range(guid, 16, &pst)) return (NTSTATUS_S)pst;
    memcpy(&k.lo, guid, 8);
    memcpy(&k.hi, (const BYTE *)guid + 8, 8);
    pthread_mutex_lock(&g_ppol_mu);
    ULONG_PTR prev = 0;
    auto it = g_ppol_map.find(k);
    if (it != g_ppol_map.end()) prev = it->second;
    g_ppol_map[k] = val;
    pthread_mutex_unlock(&g_ppol_mu);
    if (old_val) *old_val = prev;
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

static WINAPI NTSTATUS_S tt_RtlpConvertAbsoluteToRelativeSecurityAttribute(const void *abs_attr, void *rel_buf,
                                                                          ULONG *rel_len)
{
    NTSTATUS pst = 0;
    if (!abs_attr || !rel_len) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(rel_len, sizeof *rel_len, &pst)) return (NTSTATUS_S)pst;
    if (!tt_probe_read_range(abs_attr, sizeof(TOKEN_SEC_ATTRS_INFO_), &pst)) return (NTSTATUS_S)pst;
    ULONG need = 16u;
    if (!rel_buf || *rel_len < need) { *rel_len = need; return ST_BUFFER_TOO_SMALL; }
    if (!tt_probe_write_range(rel_buf, need, &pst)) return (NTSTATUS_S)pst;
    memset(rel_buf, 0, need);
    USHORT ver = 1;
    memcpy(rel_buf, &ver, 2);
    *rel_len = need;
    return ST_OK;
}

static WINAPI NTSTATUS_S tt_RtlpConvertRelativeToAbsoluteSecurityAttribute(const void *rel_attr, void *abs_buf,
                                                                          ULONG *abs_len, ULONG flags)
{
    (void)flags;
    NTSTATUS pst = 0;
    if (!rel_attr || !abs_len) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(abs_len, sizeof *abs_len, &pst)) return (NTSTATUS_S)pst;
    if (!tt_probe_read_range(rel_attr, 8, &pst)) return (NTSTATUS_S)pst;
    ULONG need = (ULONG)sizeof(TOKEN_SEC_ATTRS_INFO_);
    if (!abs_buf || *abs_len < need) { *abs_len = need; return ST_BUFFER_TOO_SMALL; }
    if (!tt_probe_write_range(abs_buf, need, &pst)) return (NTSTATUS_S)pst;
    memset(abs_buf, 0, need);
    USHORT ver = 1;
    memcpy(abs_buf, &ver, 2);
    *abs_len = need;
    return ST_OK;
}

static WINAPI NTSTATUS_S tt_RtlpMergeSecurityAttributeInformation(const void *a, const void *b,
                                                                  void *out, ULONG *out_len)
{
    (void)b;
    return tt_RtlpConvertAbsoluteToRelativeSecurityAttribute(a, out, out_len);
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
