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
    tt::Ref f = tt::handle(h, 0);
    if (!f) return ST_INVALID_HANDLE;
    if (f->type != TT_OBJ_FILE || f->u.file.fd < 0 || f->u.file.pipe || f->u.file.sock)
        return ST_OBJECT_TYPE_MISMATCH;
    DWORD a = tt_handle_access(h);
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
    NTSTATUS_S st = nt_access_check_result_list(sd, self_sid, (HANDLE)(LONG_PTR)-5 /* NtCurrentThreadToken */,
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
    NTSTATUS_S st = nt_access_check_result_list(sd, self_sid, client_token, desired, list, nlist, map,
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
    if (mandatory_policy) {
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
        tt::Ref r = tt::handle(h, 0);
        if (!r) return ST_INVALID_HANDLE;
        if (r->type != TT_OBJ_THREAD) return ST_OBJECT_TYPE_MISMATCH;
        DWORD acc = tt_handle_access(h);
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
    SEC_NTZW(PrivilegedServiceAuditAlarm))
