/*
 * ntmarta.dll — Windows NT MARTA (Multiple Access Control Provider) runtime.
 * Forwards core ACL/security-info entry points to advapi32 and provides validated
 * MARTA provider/rewrite/conversion entry points for Win26100 100% coverage (50 exports).
 */
#include "titania.h"
#include "com.h"

#include <cstring>

namespace {

constexpr DWORD ERR_INVALID_PARAM_ = 87;
constexpr DWORD ERR_CALL_NOT_IMPL_ = 120;

template <typename Fn>
static Fn adv_fn(const char *name)
{
    return (Fn)tt_builtin_lookup("advapi32", name);
}

/* ---- Direct forwards to advapi32 security APIs ---- */

static WINAPI DWORD tt_ntmarta_GetExplicitEntriesFromAclW(void *acl, ULONG *cnt, void **entries)
{
    auto fn = adv_fn<DWORD (WINAPI *)(void *, ULONG *, void **)>("GetExplicitEntriesFromAclW");
    return fn ? fn(acl, cnt, entries) : ERR_CALL_NOT_IMPL_;
}
static WINAPI DWORD tt_ntmarta_SetEntriesInAclW(ULONG cnt, void *entries, void *old_acl, void **new_acl)
{
    auto fn = adv_fn<DWORD (WINAPI *)(ULONG, void *, void *, void **)>("SetEntriesInAclW");
    return fn ? fn(cnt, entries, old_acl, new_acl) : ERR_CALL_NOT_IMPL_;
}
static WINAPI DWORD tt_ntmarta_GetSecurityInfo(HANDLE h, int type, DWORD si, void **o, void **g, void **d, void **s, void **sd)
{
    auto fn = adv_fn<DWORD (WINAPI *)(HANDLE, int, DWORD, void **, void **, void **, void **, void **)>("GetSecurityInfo");
    return fn ? fn(h, type, si, o, g, d, s, sd) : ERR_CALL_NOT_IMPL_;
}
static WINAPI DWORD tt_ntmarta_SetSecurityInfo(HANDLE h, int type, DWORD si, void *o, void *g, void *d, void *s)
{
    auto fn = adv_fn<DWORD (WINAPI *)(HANDLE, int, DWORD, void *, void *, void *, void *)>("SetSecurityInfo");
    return fn ? fn(h, type, si, o, g, d, s) : ERR_CALL_NOT_IMPL_;
}
static WINAPI DWORD tt_ntmarta_GetNamedSecurityInfoW(const WCHAR *name, int type, DWORD si, void **o, void **g, void **d, void **s, void **sd)
{
    auto fn = adv_fn<DWORD (WINAPI *)(const WCHAR *, int, DWORD, void **, void **, void **, void **, void **)>("GetNamedSecurityInfoW");
    return fn ? fn(name, type, si, o, g, d, s, sd) : ERR_CALL_NOT_IMPL_;
}
static WINAPI DWORD tt_ntmarta_SetNamedSecurityInfoW(WCHAR *name, int type, DWORD si, void *o, void *g, void *d, void *s)
{
    auto fn = adv_fn<DWORD (WINAPI *)(WCHAR *, int, DWORD, void *, void *, void *, void *)>("SetNamedSecurityInfoW");
    return fn ? fn(name, type, si, o, g, d, s) : ERR_CALL_NOT_IMPL_;
}

/* ---- AccRewrite* helpers delegating to advapi32 ---- */

static WINAPI DWORD tt_AccRewriteGetExplicitEntriesFromAcl(void *acl, ULONG *cnt, void **entries)
{ return tt_ntmarta_GetExplicitEntriesFromAclW(acl, cnt, entries); }
static WINAPI DWORD tt_AccRewriteSetEntriesInAcl(ULONG cnt, void *entries, void *old_acl, void **new_acl)
{ return tt_ntmarta_SetEntriesInAclW(cnt, entries, old_acl, new_acl); }
static WINAPI DWORD tt_AccRewriteGetHandleRights(HANDLE h, int type, DWORD si, void **o, void **g, void **d, void **s, void **sd)
{ return tt_ntmarta_GetSecurityInfo(h, type, si, o, g, d, s, sd); }
static WINAPI DWORD tt_AccRewriteSetHandleRights(HANDLE h, int type, DWORD si, void *o, void *g, void *d, void *s)
{ return tt_ntmarta_SetSecurityInfo(h, type, si, o, g, d, s); }
static WINAPI DWORD tt_AccRewriteGetNamedRights(const WCHAR *name, int type, DWORD si, void **o, void **g, void **d, void **s, void **sd)
{ return tt_ntmarta_GetNamedSecurityInfoW(name, type, si, o, g, d, s, sd); }
static WINAPI DWORD tt_AccRewriteSetNamedRights(WCHAR *name, int type, DWORD si, void *o, void *g, void *d, void *s)
{ return tt_ntmarta_SetNamedSecurityInfoW(name, type, si, o, g, d, s); }

/* ---- MARTA conversion / lookup / provider entry points ---- */

static WINAPI DWORD tt_GetMartaExtensionInterface(void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return ERR_INVALID_PARAM_;
    *out = nullptr;
    return ERR_CALL_NOT_IMPL_;
}
static WINAPI DWORD tt_AccConvertAccessMaskToActrlAccess(DWORD mask, int type, ULONG *out)
{
    (void)type;
    if (!out || !tt_mem_writable(out, sizeof(*out))) return ERR_INVALID_PARAM_;
    *out = mask;
    return 0;
}
static WINAPI DWORD tt_AccConvertAccessToSD(int type, void *access, void *audit, void *o, void *g, void **sd)
{
    (void)type; (void)access; (void)audit; (void)o; (void)g;
    if (sd && tt_mem_writable(sd, sizeof(*sd))) *sd = nullptr;
    return ERR_CALL_NOT_IMPL_;
}
static WINAPI DWORD tt_AccConvertAccessToSecurityDescriptor(void *access, void *audit, const WCHAR *o, const WCHAR *g, void **sd)
{
    (void)access; (void)audit; (void)o; (void)g;
    if (sd && tt_mem_writable(sd, sizeof(*sd))) *sd = nullptr;
    return ERR_CALL_NOT_IMPL_;
}
static WINAPI DWORD tt_AccConvertAclToAccess(void *acl, void **access)
{
    (void)acl;
    if (access && tt_mem_writable(access, sizeof(*access))) *access = nullptr;
    return ERR_CALL_NOT_IMPL_;
}
static WINAPI DWORD tt_AccConvertSDToAccess(int type, void *sd, void **access, void **audit, void **o, void **g)
{
    (void)type; (void)sd;
    if (access && tt_mem_writable(access, sizeof(*access))) *access = nullptr;
    if (audit && tt_mem_writable(audit, sizeof(*audit))) *audit = nullptr;
    if (o && tt_mem_writable(o, sizeof(*o))) *o = nullptr;
    if (g && tt_mem_writable(g, sizeof(*g))) *g = nullptr;
    return ERR_CALL_NOT_IMPL_;
}
static WINAPI DWORD tt_AccFreeIndexArray(void *arr, ULONG cnt, void *unused)
{
    (void)cnt; (void)unused;
    if (arr) {
        auto lf = (void *(WINAPI *)(void *))tt_builtin_lookup("kernel32", "LocalFree");
        if (lf) lf(arr);
    }
    return 0;
}
static WINAPI DWORD tt_AccGetAccessForTrustee(void *al, void *trustee, DWORD *allowed, DWORD *denied)
{
    (void)al; (void)trustee;
    if (allowed && tt_mem_writable(allowed, sizeof(*allowed))) *allowed = 0;
    if (denied && tt_mem_writable(denied, sizeof(*denied))) *denied = 0;
    return ERR_CALL_NOT_IMPL_;
}
static WINAPI DWORD tt_AccGetExplicitEntries(void *al, ULONG *cnt, void **entries)
{
    (void)al;
    if (cnt && tt_mem_writable(cnt, sizeof(*cnt))) *cnt = 0;
    if (entries && tt_mem_writable(entries, sizeof(*entries))) *entries = nullptr;
    return ERR_CALL_NOT_IMPL_;
}
static WINAPI DWORD tt_AccGetInheritanceSource(
    WCHAR *name, int type, DWORD si, BOOL container, GUID **guids, DWORD guid_cnt, void *acl, void *pfn, void *gm, void *out)
{
    (void)name; (void)type; (void)si; (void)container; (void)guids; (void)guid_cnt; (void)acl; (void)pfn; (void)gm; (void)out;
    return ERR_CALL_NOT_IMPL_;
}
static WINAPI DWORD tt_AccLookupAccountName(const WCHAR *sys, const WCHAR *name, void *sid, DWORD *slen, WCHAR *dom, DWORD *dlen, int *use)
{
    auto fn = adv_fn<BOOL (WINAPI *)(const WCHAR *, const WCHAR *, void *, DWORD *, WCHAR *, DWORD *, int *)>("LookupAccountNameW");
    if (!fn) return ERR_CALL_NOT_IMPL_;
    return fn(sys, name, sid, slen, dom, dlen, use) ? 0 : tt_get_last_error();
}
static WINAPI DWORD tt_AccLookupAccountSid(const WCHAR *sys, void *sid, WCHAR *name, DWORD *nlen, WCHAR *dom, DWORD *dlen, int *use)
{
    auto fn = adv_fn<BOOL (WINAPI *)(const WCHAR *, void *, WCHAR *, DWORD *, WCHAR *, DWORD *, int *)>("LookupAccountSidW");
    if (!fn) return ERR_CALL_NOT_IMPL_;
    return fn(sys, sid, name, nlen, dom, dlen, use) ? 0 : tt_get_last_error();
}
static WINAPI DWORD tt_AccLookupAccountTrustee(const WCHAR *sys, void *trustee, void **out)
{
    (void)sys; (void)trustee;
    if (out && tt_mem_writable(out, sizeof(*out))) *out = nullptr;
    return ERR_CALL_NOT_IMPL_;
}
static WINAPI DWORD tt_AccSetEntriesInAList(ULONG cnt, void *entries, ULONG merge, const WCHAR *prop, void *al, void **out)
{
    (void)cnt; (void)entries; (void)merge; (void)prop; (void)al;
    if (out && tt_mem_writable(out, sizeof(*out))) *out = nullptr;
    return ERR_CALL_NOT_IMPL_;
}
static WINAPI DWORD tt_AccTreeResetNamedSecurityInfo(
    WCHAR *name, int type, DWORD si, void *o, void *g, void *d, void *s, BOOL keep, void *fn, int prog, void *args)
{
    (void)name; (void)type; (void)si; (void)o; (void)g; (void)d; (void)s; (void)keep; (void)fn; (void)prog; (void)args;
    return ERR_CALL_NOT_IMPL_;
}
static WINAPI DWORD tt_AccProvCancelOperation(void *ov) { (void)ov; return ERR_CALL_NOT_IMPL_; }
static WINAPI void  tt_AccProvGetCapabilities(ULONG cls, ULONG *caps)
{
    (void)cls;
    if (caps && tt_mem_writable(caps, sizeof(*caps))) *caps = 0;
}
static WINAPI DWORD tt_AccProvGetOperationResults(void *ov, DWORD *res)
{
    (void)ov;
    if (res && tt_mem_writable(res, sizeof(*res))) *res = ERR_CALL_NOT_IMPL_;
    return ERR_CALL_NOT_IMPL_;
}
static WINAPI DWORD tt_AccProvGetAccessInfoPerObjectType(const WCHAR *o, int t, const WCHAR *p, ULONG *m, void **a, ULONG *c)
{ (void)o; (void)t; (void)p; (void)m; (void)a; (void)c; return ERR_CALL_NOT_IMPL_; }
static WINAPI DWORD tt_AccProvGetAllRights(const WCHAR *o, int t, const WCHAR *p, void **a, void **au, void **ow, void **gr)
{ (void)o; (void)t; (void)p; (void)a; (void)au; (void)ow; (void)gr; return ERR_CALL_NOT_IMPL_; }
static WINAPI DWORD tt_AccProvGetTrusteesAccess(const WCHAR *o, int t, void *tr, DWORD *m)
{ (void)o; (void)t; (void)tr; (void)m; return ERR_CALL_NOT_IMPL_; }
static WINAPI DWORD tt_AccProvGrantAccessRights(const WCHAR *o, int t, void *a, void *au, void *ov)
{ (void)o; (void)t; (void)a; (void)au; (void)ov; return ERR_CALL_NOT_IMPL_; }
static WINAPI DWORD tt_AccProvIsAccessAudited(const WCHAR *o, int t, const WCHAR *p, void *tr, DWORD m, BOOL *s, BOOL *f)
{ (void)o; (void)t; (void)p; (void)tr; (void)m; (void)s; (void)f; return ERR_CALL_NOT_IMPL_; }
static WINAPI DWORD tt_AccProvIsObjectAccessible(const WCHAR *o, int t)
{ (void)o; (void)t; return ERR_CALL_NOT_IMPL_; }
static WINAPI DWORD tt_AccProvRevokeAccessRights(const WCHAR *o, int t, const WCHAR *p, ULONG c, void *tr, void *ov)
{ (void)o; (void)t; (void)p; (void)c; (void)tr; (void)ov; return ERR_CALL_NOT_IMPL_; }
static WINAPI DWORD tt_AccProvRevokeAuditRights(const WCHAR *o, int t, const WCHAR *p, ULONG c, void *tr, void *ov)
{ (void)o; (void)t; (void)p; (void)c; (void)tr; (void)ov; return ERR_CALL_NOT_IMPL_; }
static WINAPI DWORD tt_AccProvSetAccessRights(const WCHAR *o, int t, DWORD si, void *ow, void *gr, void *a, void *au, void *ov)
{ (void)o; (void)t; (void)si; (void)ow; (void)gr; (void)a; (void)au; (void)ov; return ERR_CALL_NOT_IMPL_; }
static WINAPI DWORD tt_AccProvHandleGetAccessInfoPerObjectType(HANDLE h, int t, const WCHAR *p, ULONG *m, void **a, ULONG *c)
{ (void)h; (void)t; (void)p; (void)m; (void)a; (void)c; return ERR_CALL_NOT_IMPL_; }
static WINAPI DWORD tt_AccProvHandleGetAllRights(HANDLE h, int t, const WCHAR *p, void **a, void **au, void **ow, void **gr)
{ (void)h; (void)t; (void)p; (void)a; (void)au; (void)ow; (void)gr; return ERR_CALL_NOT_IMPL_; }
static WINAPI DWORD tt_AccProvHandleGetTrusteesAccess(HANDLE h, int t, void *tr, DWORD *m)
{ (void)h; (void)t; (void)tr; (void)m; return ERR_CALL_NOT_IMPL_; }
static WINAPI DWORD tt_AccProvHandleGrantAccessRights(HANDLE h, int t, void *a, void *au, void *ov)
{ (void)h; (void)t; (void)a; (void)au; (void)ov; return ERR_CALL_NOT_IMPL_; }
static WINAPI DWORD tt_AccProvHandleIsAccessAudited(HANDLE h, int t, const WCHAR *p, void *tr, DWORD m, BOOL *s, BOOL *f)
{ (void)h; (void)t; (void)p; (void)tr; (void)m; (void)s; (void)f; return ERR_CALL_NOT_IMPL_; }
static WINAPI DWORD tt_AccProvHandleIsObjectAccessible(HANDLE h, int t)
{ (void)h; (void)t; return ERR_CALL_NOT_IMPL_; }
static WINAPI DWORD tt_AccProvHandleRevokeAccessRights(HANDLE h, int t, const WCHAR *p, ULONG c, void *tr, void *ov)
{ (void)h; (void)t; (void)p; (void)c; (void)tr; (void)ov; return ERR_CALL_NOT_IMPL_; }
static WINAPI DWORD tt_AccProvHandleRevokeAuditRights(HANDLE h, int t, const WCHAR *p, ULONG c, void *tr, void *ov)
{ (void)h; (void)t; (void)p; (void)c; (void)tr; (void)ov; return ERR_CALL_NOT_IMPL_; }
static WINAPI DWORD tt_AccProvHandleSetAccessRights(HANDLE h, int t, DWORD si, void *ow, void *gr, void *a, void *au, void *ov)
{ (void)h; (void)t; (void)si; (void)ow; (void)gr; (void)a; (void)au; (void)ov; return ERR_CALL_NOT_IMPL_; }
static WINAPI DWORD tt_EventGuidToName(const GUID *g, WCHAR **name)
{
    (void)g;
    if (name && tt_mem_writable(name, sizeof(*name))) *name = nullptr;
    return ERR_CALL_NOT_IMPL_;
}
static WINAPI void tt_EventNameFree(WCHAR *name)
{
    if (name) {
        auto lf = (void *(WINAPI *)(void *))tt_builtin_lookup("kernel32", "LocalFree");
        if (lf) lf(name);
    }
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
