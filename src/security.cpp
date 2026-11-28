/*
 * advapi32 security: access tokens, SIDs, privileges, account lookup, security descriptors and
 * ACLs, and the ETW entry points programs call unconditionally.
 *
 * The process runs as a standard (non-elevated) desktop user: a per-machine user SID
 * S-1-5-21-a-b-c-1000 derived from /etc/machine-id, the usual default groups, medium integrity,
 * and the five privileges such a user holds. AdjustTokenPrivileges reports ERROR_NOT_ALL_ASSIGNED
 * for anything else, as Windows does. There is no impersonation, so thread tokens do not exist.
 */
#include "titania.h"
#include <string>
#include <sys/stat.h>
#include <vector>
#include "com.h"
#include <ctype.h>
#include <unistd.h>

/* Like Proton, programs run as an elevated administrator: launchers, installers and anti-cheat
 * setups insist on it and Wine-based environments always granted it. TITANIA_UAC=1 models UAC
 * instead: a filtered token (Administrators for deny only, medium integrity) and elevation only
 * for "runas" children. */
static bool default_elevated(void) { const char *u = getenv("TITANIA_UAC"); return !u || !*u || !strcmp(u, "0"); }
bool tt_elevated = default_elevated();
__thread bool tt_spawn_elevate;

namespace {

/* ---- SIDs (binary layout: revision, count, 6-byte authority, count x DWORD) ---- */
struct sid_buf { BYTE b[68]; };   /* SECURITY_MAX_SID_SIZE */
DWORD sid_len(const void *s) { return 8 + 4 * ((const BYTE *)s)[1]; }
bool sid_valid(const void *s) { const BYTE *b = (const BYTE *)s; return b && b[0] == 1 && b[1] <= 15; }
sid_buf make_sid(uint64_t auth, std::initializer_list<DWORD> subs)
{
    sid_buf s = {};
    s.b[0] = 1; s.b[1] = (BYTE)subs.size();
    for (int i = 0; i < 6; i++) s.b[2 + i] = (BYTE)(auth >> (8 * (5 - i)));
    int i = 0; for (DWORD v : subs) memcpy(s.b + 8 + 4 * i++, &v, 4);
    return s;
}
uint32_t machine_part(int i)
{
    static uint32_t parts[3];
    static bool init;
    if (!init) {
        char id[64] = "titania"; FILE *f = fopen("/etc/machine-id", "r");
        if (f) { if (!fgets(id, sizeof id, f)) id[0] = 0; fclose(f); }
        uint64_t h = 1469598103934665603ull;   /* FNV-1a */
        for (int k = 0; k < 3; k++) { for (char *p = id; *p && *p != '\n'; p++) h = (h ^ (uint8_t)*p) * 1099511628211ull; h = (h ^ (uint64_t)k) * 1099511628211ull; parts[k] = (uint32_t)(h >> 16) | 0x10000000u; }
        init = true;
    }
    return parts[i];
}
sid_buf user_sid(void) { return make_sid(5, { 21, machine_part(0), machine_part(1), machine_part(2), 1000 }); }
sid_buf none_group_sid(void) { return make_sid(5, { 21, machine_part(0), machine_part(1), machine_part(2), 513 }); }

/* well-known SIDs by WELL_KNOWN_SID_TYPE and by SDDL alias */
struct wk { int type; const char *alias; uint64_t auth; DWORD subs[3]; int n; const char *name, *domain; int use; };
const wk known[] = {
    { 0, NULL, 0, { 0 }, 1, "NULL SID", "", 5 },
    { 1, "WD", 1, { 0 }, 1, "Everyone", "", 5 },
    { 2, NULL, 2, { 0 }, 1, "LOCAL", "", 5 },
    { 3, "CO", 3, { 0 }, 1, "CREATOR OWNER", "", 5 },
    { 4, "CG", 3, { 1 }, 1, "CREATOR GROUP", "", 5 },
    { 7, NULL, 5, { 0 }, 0, "NT AUTHORITY", "", 3 },
    { 11, "IU", 5, { 4 }, 1, "INTERACTIVE", "NT AUTHORITY", 5 },
    { 17, "AU", 5, { 11 }, 1, "Authenticated Users", "NT AUTHORITY", 5 },
    { 22, "SY", 5, { 18 }, 1, "SYSTEM", "NT AUTHORITY", 5 },
    { 23, "LS", 5, { 19 }, 1, "LOCAL SERVICE", "NT AUTHORITY", 5 },
    { 24, "NS", 5, { 20 }, 1, "NETWORK SERVICE", "NT AUTHORITY", 5 },
    { 25, NULL, 5, { 32 }, 1, "BUILTIN", "", 3 },
    { 26, "BA", 5, { 32, 544 }, 2, "Administrators", "BUILTIN", 4 },
    { 27, "BU", 5, { 32, 545 }, 2, "Users", "BUILTIN", 4 },
    { 28, "BG", 5, { 32, 546 }, 2, "Guests", "BUILTIN", 4 },
    { 65, NULL, 16, { 0 }, 1, "Untrusted Mandatory Level", "Mandatory Label", 10 },
    { 66, "LW", 16, { 4096 }, 1, "Low Mandatory Level", "Mandatory Label", 10 },
    { 67, "ME", 16, { 8192 }, 1, "Medium Mandatory Level", "Mandatory Label", 10 },
    { 68, "HI", 16, { 12288 }, 1, "High Mandatory Level", "Mandatory Label", 10 },
    { 69, "SI", 16, { 16384 }, 1, "System Mandatory Level", "Mandatory Label", 10 },
    { 84, "AC", 15, { 2, 1 }, 2, "ALL APPLICATION PACKAGES", "APPLICATION PACKAGE AUTHORITY", 5 },
    { 86, NULL, 15, { 3, 1 }, 2, "Your Internet connection", "APPLICATION PACKAGE AUTHORITY", 5 },
};
sid_buf wk_sid(const wk &w)
{
    sid_buf s = {};
    s.b[0] = 1; s.b[1] = (BYTE)w.n;
    for (int i = 0; i < 6; i++) s.b[2 + i] = (BYTE)(w.auth >> (8 * (5 - i)));
    for (int i = 0; i < w.n; i++) memcpy(s.b + 8 + 4 * i, &w.subs[i], 4);
    return s;
}
bool sid_eq(const void *a, const void *b) { return sid_valid(a) && sid_valid(b) && sid_len(a) == sid_len(b) && !memcmp(a, b, sid_len(a)); }

/* ---- the token ---- */
struct priv { DWORD luid; const char *name; DWORD attrs; };
priv privs[] = {   /* what a standard user's token holds, then what an elevated administrator's adds */
    { 19, "SeShutdownPrivilege", 0 }, { 23, "SeChangeNotifyPrivilege", 3 }, { 25, "SeUndockPrivilege", 0 },
    { 33, "SeIncreaseWorkingSetPrivilege", 0 }, { 34, "SeTimeZonePrivilege", 0 },
    { 5, "SeIncreaseQuotaPrivilege", 0 }, { 8, "SeSecurityPrivilege", 0 }, { 9, "SeTakeOwnershipPrivilege", 0 },
    { 10, "SeLoadDriverPrivilege", 0 }, { 11, "SeSystemProfilePrivilege", 0 }, { 12, "SeSystemtimePrivilege", 0 },
    { 13, "SeProfileSingleProcessPrivilege", 0 }, { 14, "SeIncreaseBasePriorityPrivilege", 0 }, { 15, "SeCreatePagefilePrivilege", 0 },
    { 17, "SeBackupPrivilege", 0 }, { 18, "SeRestorePrivilege", 0 }, { 20, "SeDebugPrivilege", 0 },
    { 22, "SeSystemEnvironmentPrivilege", 0 }, { 24, "SeRemoteShutdownPrivilege", 0 }, { 28, "SeManageVolumePrivilege", 0 },
    { 29, "SeImpersonatePrivilege", 3 }, { 30, "SeCreateGlobalPrivilege", 3 }, { 35, "SeCreateSymbolicLinkPrivilege", 0 },
    { 36, "SeDelegateSessionUserImpersonatePrivilege", 0 },
};
constexpr int STANDARD_PRIVS = 5;
int npriv(void) { return tt_elevated ? (int)(sizeof privs / sizeof privs[0]) : STANDARD_PRIVS; }
struct priv_range { priv *b, *e; priv *begin() const { return b; } priv *end() const { return e; } };
priv_range held_privs(void) { return { privs, privs + npriv() }; }
const char *const priv_names[] = { NULL, NULL, "SeCreateTokenPrivilege", "SeAssignPrimaryTokenPrivilege", "SeLockMemoryPrivilege",
    "SeIncreaseQuotaPrivilege", "SeMachineAccountPrivilege", "SeTcbPrivilege", "SeSecurityPrivilege", "SeTakeOwnershipPrivilege",
    "SeLoadDriverPrivilege", "SeSystemProfilePrivilege", "SeSystemtimePrivilege", "SeProfileSingleProcessPrivilege",
    "SeIncreaseBasePriorityPrivilege", "SeCreatePagefilePrivilege", "SeCreatePermanentPrivilege", "SeBackupPrivilege",
    "SeRestorePrivilege", "SeShutdownPrivilege", "SeDebugPrivilege", "SeAuditPrivilege", "SeSystemEnvironmentPrivilege",
    "SeChangeNotifyPrivilege", "SeRemoteShutdownPrivilege", "SeUndockPrivilege", "SeSyncAgentPrivilege",
    "SeEnableDelegationPrivilege", "SeManageVolumePrivilege", "SeImpersonatePrivilege", "SeCreateGlobalPrivilege",
    "SeTrustedCredManAccessPrivilege", "SeRelabelPrivilege", "SeIncreaseWorkingSetPrivilege", "SeTimeZonePrivilege",
    "SeCreateSymbolicLinkPrivilege", "SeDelegateSessionUserImpersonatePrivilege" };
pthread_mutex_t priv_lock = PTHREAD_MUTEX_INITIALIZER;

struct group_def { sid_buf sid; DWORD attrs; };
int token_groups(group_def *out)
{
    int n = 0;
    out[n++] = { none_group_sid(), 7 };
    out[n++] = { make_sid(1, { 0 }), 7 };                 /* Everyone */
    out[n++] = { make_sid(5, { 32, 545 }), 7 };           /* BUILTIN\Users */
    out[n++] = { make_sid(5, { 4 }), 7 };                 /* INTERACTIVE */
    out[n++] = { make_sid(5, { 11 }), 7 };                /* Authenticated Users */
    out[n++] = { make_sid(5, { 15 }), 7 };                /* This Organization */
    out[n++] = { make_sid(2, { 0 }), 7 };                 /* LOCAL */
    out[n++] = { make_sid(5, { 5, 0, 0x10000 + (DWORD)(getpid() & 0xffff) }), 0xC0000007 };   /* logon SID */
    /* BUILTIN\Administrators: the user is an administrator under UAC, like the default account of
     * Wine and Proton. Elevated: enabled (mandatory, default, enabled, owner); the filtered token of
     * a non-elevated process keeps it for deny only, as Windows does. */
    out[n++] = { make_sid(5, { 32, 544 }), tt_elevated ? 0xFu : 0x10u /* SE_GROUP_USE_FOR_DENY_ONLY */ };
    out[n++] = { make_sid(16, { tt_elevated ? 12288u : 8192u }), 0x60 };   /* High / Medium Mandatory Level (SE_GROUP_INTEGRITY|ENABLED) */
    return n;
}
bool is_token(HANDLE h)
{
    if (h == (HANDLE)(LONG_PTR)-4 || h == (HANDLE)(LONG_PTR)-6) return true;   /* GetCurrentProcessToken / EffectiveToken */
    tt::Ref r = tt::handle(h, TT_OBJ_CUSTOM);
    return r && r->u.custom.kind == 'K';
}
void nodestroy(void *) {}
HANDLE new_token(void)
{
    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    o->u.custom.kind = 'K'; o->u.custom.destroy = nodestroy;
    return tt_handle_alloc(o);
}

/* serialize "struct + trailing SIDs" results */
struct out_buf { uint8_t *p; DWORD cap, len; };
void *reserve(out_buf &o, DWORD n, DWORD align = 8)
{
    o.len = (o.len + align - 1) & ~(align - 1);
    void *r = o.len + n <= o.cap && o.p ? o.p + o.len : nullptr;
    o.len += n;
    return r;
}
void *put_sid(out_buf &o, const sid_buf &s)
{
    DWORD l = sid_len(s.b);
    void *d = reserve(o, l, 4);
    if (d) memcpy(d, s.b, l);
    return d;
}
DWORD finish(out_buf &o, DWORD *ret)
{
    if (ret) *ret = o.len;
    if (!o.p || o.len > o.cap) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    return TRUE;
}

} // namespace

/* ------------------------------------------------------------------ tokens */

static WINAPI BOOL tt_OpenProcessToken(HANDLE p, DWORD access, HANDLE *t)
{
    (void)p; (void)access;
    if (!t) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    *t = new_token();
    return TRUE;
}
/* no impersonation: a thread has no token of its own */
static WINAPI BOOL tt_OpenThreadToken(HANDLE th, DWORD access, BOOL self, HANDLE *t)
{
    (void)th; (void)access; (void)self;
    if (t) *t = NULL;
    tt_set_last_error(1008 /* ERROR_NO_TOKEN */);
    return FALSE;
}
static WINAPI BOOL tt_DuplicateTokenEx(HANDLE src, DWORD access, void *sa, int level, int type, HANDLE *out)
{
    (void)access; (void)sa; (void)level; (void)type;
    if (!is_token(src) || !out) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    *out = new_token();
    return TRUE;
}
static WINAPI BOOL tt_DuplicateToken(HANDLE src, int level, HANDLE *out) { return tt_DuplicateTokenEx(src, 0, NULL, level, 2, out); }
static WINAPI BOOL tt_ImpersonateSelf(int level) { (void)level; return TRUE; }
static WINAPI BOOL tt_RevertToSelf(void) { return TRUE; }
static WINAPI BOOL tt_SetThreadToken(HANDLE *th, HANDLE t) { (void)th; (void)t; return TRUE; }
static WINAPI BOOL tt_ImpersonateLoggedOnUser(HANDLE t) { (void)t; return TRUE; }

static WINAPI BOOL tt_GetTokenInformation(HANDLE t, int cls, void *info, DWORD len, DWORD *ret)
{
    if (!is_token(t)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    out_buf o = { (uint8_t *)info, len, 0 };
    switch (cls) {
    case 1: {   /* TokenUser: { SID_AND_ATTRIBUTES } */
        void **hdr = (void **)reserve(o, 2 * sizeof(void *));
        void *s = put_sid(o, user_sid());
        if (hdr && s) { hdr[0] = s; *(DWORD *)&hdr[1] = 0; }
        return finish(o, ret);
    }
    case 2: case 28: case 11: {   /* TokenGroups / TokenLogonSid / TokenRestrictedSids: { count, SID_AND_ATTRIBUTES[] } */
        group_def g[16]; int n = cls == 2 ? token_groups(g) : 0;
        if (cls == 28) { group_def all[16]; int k = token_groups(all); for (int i = 0; i < k; i++) if (all[i].attrs & 0xC0000000) g[n++] = all[i]; }
        /* { DWORD count; SID_AND_ATTRIBUTES { PSID; DWORD } [] } at pointer alignment: 8 + 16n on x64, 4 + 8n on x86 */
        DWORD *count = (DWORD *)reserve(o, sizeof(void *) + 2 * sizeof(void *) * n);
        void **slots = count ? (void **)((BYTE *)count + sizeof(void *)) : nullptr;
        for (int i = 0; i < n; i++) {
            void *s = put_sid(o, g[i].sid);
            if (slots && s) { slots[2 * i] = s; ((DWORD *)&slots[2 * i + 1])[0] = g[i].attrs; }
        }
        if (count) *count = (DWORD)n;
        return finish(o, ret);
    }
    case 3: {   /* TokenPrivileges: { count, LUID_AND_ATTRIBUTES[] (12 bytes each) } */
        int n = npriv();
        DWORD *p = (DWORD *)reserve(o, 4 + 12 * n, 4);
        if (p) { tt::ScopedLock l(priv_lock); p[0] = (DWORD)n; for (int i = 0; i < n; i++) { p[1 + 3 * i] = privs[i].luid; p[2 + 3 * i] = 0; p[3 + 3 * i] = privs[i].attrs; } }
        return finish(o, ret);
    }
    case 4: case 5: {   /* TokenOwner / TokenPrimaryGroup: { PSID } */
        void **hdr = (void **)reserve(o, sizeof(void *));
        void *s = put_sid(o, cls == 4 ? user_sid() : none_group_sid());
        if (hdr && s) *hdr = s;
        return finish(o, ret);
    }
    case 6: {   /* TokenDefaultDacl: { PACL } -> ACL allowing the user and SYSTEM full access */
        sid_buf u = user_sid(), sys = make_sid(5, { 18 });
        DWORD ul = sid_len(u.b), sl = sid_len(sys.b), size = 8 + (8 + ul) + (8 + sl);
        void **hdr = (void **)reserve(o, sizeof(void *));
        BYTE *acl = (BYTE *)reserve(o, size, 4);
        if (hdr && acl) {
            *hdr = acl;
            acl[0] = 2; acl[1] = 0; *(WORD *)(acl + 2) = (WORD)size; *(WORD *)(acl + 4) = 2; *(WORD *)(acl + 6) = 0;
            BYTE *a = acl + 8;
            for (int i = 0; i < 2; i++) {
                const sid_buf &s = i ? sys : u; DWORD l = i ? sl : ul;
                a[0] = 0; a[1] = 0; *(WORD *)(a + 2) = (WORD)(8 + l); *(DWORD *)(a + 4) = 0x10000000; memcpy(a + 8, s.b, l);
                a += 8 + l;
            }
        }
        return finish(o, ret);
    }
    case 7: {   /* TokenSource */
        BYTE *s = (BYTE *)reserve(o, 16, 4);
        if (s) { memcpy(s, "User32  ", 8); memset(s + 8, 0, 8); s[8] = 0x7a; }
        return finish(o, ret);
    }
    case 8: { DWORD *v = (DWORD *)reserve(o, 4, 4); if (v) *v = 1; return finish(o, ret); }        /* TokenType: TokenPrimary */
    case 9: tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;                              /* only for impersonation tokens */
    case 10: {   /* TokenStatistics */
        BYTE *s = (BYTE *)reserve(o, 56, 8);
        if (s) {
            memset(s, 0, 56);
            *(DWORD *)s = 0x1234 + (DWORD)getpid(); *(DWORD *)(s + 8) = 0x3e7 + 0x1000; *(int64_t *)(s + 16) = INT64_MAX;
            *(DWORD *)(s + 24) = 1; group_def g[16]; *(DWORD *)(s + 40) = (DWORD)token_groups(g); *(DWORD *)(s + 44) = (DWORD)npriv();
        }
        return finish(o, ret);
    }
    case 12: { DWORD *v = (DWORD *)reserve(o, 4, 4); if (v) *v = 1; return finish(o, ret); }       /* TokenSessionId */
    case 17: { DWORD *v = (DWORD *)reserve(o, 8, 4); if (v) { v[0] = 0x3e7; v[1] = 0; } return finish(o, ret); }   /* TokenOrigin */
    case 18: { DWORD *v = (DWORD *)reserve(o, 4, 4); if (v) *v = tt_elevated ? 2 : 3; return finish(o, ret); }   /* TokenElevationType: Full / Limited (an admin under UAC) */
    case 19: { HANDLE *v = (HANDLE *)reserve(o, sizeof(HANDLE)); if (v) *v = new_token(); return finish(o, ret); }   /* TokenLinkedToken: the other half of the split token */
    case 20: { DWORD *v = (DWORD *)reserve(o, 4, 4); if (v) *v = tt_elevated; return finish(o, ret); }   /* TokenElevation */
    case 21: case 23: case 24: case 26: case 29: case 32: {                               /* Elevation, HasRestrictions, Virtualization*, UIAccess, IsAppContainer, AppContainerNumber */
        DWORD *v = (DWORD *)reserve(o, 4, 4); if (v) *v = 0; return finish(o, ret);
    }
    case 27: { DWORD *v = (DWORD *)reserve(o, 4, 4); if (v) *v = 1; return finish(o, ret); }       /* TokenMandatoryPolicy: NO_WRITE_UP */
    case 25: {   /* TokenIntegrityLevel: TOKEN_MANDATORY_LABEL */
        void **hdr = (void **)reserve(o, 2 * sizeof(void *));
        void *s = put_sid(o, make_sid(16, { tt_elevated ? 12288u : 8192u }));
        if (hdr && s) { hdr[0] = s; *(DWORD *)&hdr[1] = 0x60; }
        return finish(o, ret);
    }
    case 31: { void **v = (void **)reserve(o, sizeof(void *)); if (v) *v = NULL; return finish(o, ret); }       /* TokenAppContainerSid: none */
    default:
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
}
static WINAPI BOOL tt_SetTokenInformation(HANDLE t, int cls, void *info, DWORD len) { (void)cls; (void)info; (void)len; return is_token(t) ? TRUE : FALSE; }
static WINAPI BOOL tt_CheckTokenMembership(HANDLE t, const void *sid, BOOL *is)
{
    (void)t;
    if (!is || !sid_valid(sid)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    *is = FALSE;
    sid_buf u = user_sid();
    if (sid_eq(sid, u.b)) { *is = TRUE; return TRUE; }
    group_def g[16]; int n = token_groups(g);
    for (int i = 0; i < n; i++) if ((g[i].attrs & 0x4 /* ENABLED */) && sid_eq(sid, g[i].sid.b)) *is = TRUE;
    return TRUE;
}

/* ------------------------------------------------------------------ privileges */

static WINAPI BOOL tt_LookupPrivilegeValueW(const WCHAR *sys, const WCHAR *name, DWORD *luid)
{
    (void)sys;
    if (!name || !luid) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    char *n = tt_w2u(name, -1);
    for (DWORD i = 2; i < sizeof priv_names / sizeof priv_names[0]; i++)
        if (!strcasecmp(n, priv_names[i])) { free(n); luid[0] = i; luid[1] = 0; return TRUE; }
    free(n);
    tt_set_last_error(1313 /* ERROR_NO_SUCH_PRIVILEGE */);
    return FALSE;
}
static WINAPI BOOL tt_LookupPrivilegeValueA(const char *sys, const char *name, DWORD *luid)
{
    WCHAR *s = sys ? tt_u2w(sys, -1) : NULL, *n = name ? tt_u2w(name, -1) : NULL;
    BOOL r = tt_LookupPrivilegeValueW(s, n, luid); free(s); free(n); return r;
}
static WINAPI BOOL tt_LookupPrivilegeNameW(const WCHAR *sys, const DWORD *luid, WCHAR *name, DWORD *len)
{
    (void)sys;
    if (!luid || !len || luid[1] || luid[0] < 2 || luid[0] >= sizeof priv_names / sizeof priv_names[0]) { tt_set_last_error(1313); return FALSE; }
    const char *n = priv_names[luid[0]]; DWORD l = (DWORD)strlen(n);
    if (*len < l + 1 || !name) { *len = l + 1; tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    for (DWORD i = 0; i <= l; i++) name[i] = (WCHAR)n[i];
    *len = l;
    return TRUE;
}
/* only privileges the token holds can change; others give ERROR_NOT_ALL_ASSIGNED with TRUE */
static WINAPI BOOL tt_AdjustTokenPrivileges(HANDLE t, BOOL disable_all, const DWORD *state, DWORD buflen, DWORD *prev, DWORD *retlen)
{
    if (!is_token(t)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    tt::ScopedLock l(priv_lock);
    int n = npriv();
    if (prev) { DWORD need = 4 + 12 * (DWORD)n; if (retlen) *retlen = need; if (buflen >= need) { prev[0] = (DWORD)n; for (int i = 0; i < n; i++) { prev[1 + 3 * i] = privs[i].luid; prev[2 + 3 * i] = 0; prev[3 + 3 * i] = privs[i].attrs; } } }
    bool all = true;
    if (disable_all) { for (auto &p : held_privs()) p.attrs &= ~2u; }
    else if (state) {
        for (DWORD k = 0; k < state[0]; k++) {
            DWORD luid = state[1 + 3 * k], attr = state[3 + 3 * k]; bool held = false;
            for (auto &p : held_privs()) if (p.luid == luid && !state[2 + 3 * k]) { held = true; if (attr & 0x4 /* REMOVED */) p.attrs = 0; else p.attrs = (p.attrs & ~2u) | (attr & 2u); }
            if (!held) all = false;
        }
    }
    tt_set_last_error(all ? 0 : 1300 /* ERROR_NOT_ALL_ASSIGNED */);
    return TRUE;
}
static WINAPI BOOL tt_PrivilegeCheck(HANDLE t, DWORD *set, BOOL *result)
{
    (void)t;
    if (!set || !result) return FALSE;
    tt::ScopedLock l(priv_lock);
    bool need_all = set[1] & 1, any = false, every = true;
    for (DWORD k = 0; k < set[0]; k++) {
        bool on = false;
        for (auto &p : held_privs()) if (p.luid == set[2 + 3 * k] && (p.attrs & 2)) on = true;
        if (on) { any = true; set[4 + 3 * k] |= 0x80000000u; } else every = false;
    }
    *result = need_all ? every : any;
    return TRUE;
}

/* ------------------------------------------------------------------ SIDs */

static WINAPI BOOL tt_AllocateAndInitializeSid(const BYTE *auth, BYTE count, DWORD s0, DWORD s1, DWORD s2, DWORD s3, DWORD s4, DWORD s5, DWORD s6, DWORD s7, void **out)
{
    if (!auth || !out || count > 8) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    BYTE *s = (BYTE *)tt_heap_alloc(8 + 4 * count, true);
    s[0] = 1; s[1] = count; memcpy(s + 2, auth, 6);
    DWORD v[8] = { s0, s1, s2, s3, s4, s5, s6, s7 };
    memcpy(s + 8, v, 4 * count);
    *out = s;
    return TRUE;
}
static WINAPI void *tt_FreeSid(void *s) { tt_heap_free(s); return NULL; }
static WINAPI BOOL tt_InitializeSid(BYTE *s, const BYTE *auth, BYTE count) { if (!s || !auth || count > 15) return FALSE; s[0] = 1; s[1] = count; memcpy(s + 2, auth, 6); memset(s + 8, 0, 4 * count); return TRUE; }
static WINAPI DWORD tt_GetSidLengthRequired(BYTE count) { return 8 + 4 * count; }
static WINAPI DWORD tt_GetLengthSid(const void *s) { return sid_valid(s) ? sid_len(s) : 0; }
static WINAPI BOOL tt_IsValidSid(const void *s) { return sid_valid(s); }
static WINAPI BOOL tt_EqualSid(const void *a, const void *b) { tt_set_last_error(0); return sid_eq(a, b); }
static WINAPI BOOL tt_EqualPrefixSid(const void *a, const void *b)
{
    const BYTE *x = (const BYTE *)a, *y = (const BYTE *)b;
    if (!sid_valid(a) || !sid_valid(b) || x[1] != y[1]) return FALSE;
    return !memcmp(x + 2, y + 2, 6) && (!x[1] || !memcmp(x + 8, y + 8, 4 * (x[1] - 1)));
}
static WINAPI BOOL tt_CopySid(DWORD len, void *dst, const void *src)
{
    if (!sid_valid(src) || len < sid_len(src)) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    memcpy(dst, src, sid_len(src));
    return TRUE;
}
static WINAPI DWORD *tt_GetSidSubAuthority(void *s, DWORD i) { tt_set_last_error(0); return (DWORD *)((BYTE *)s + 8 + 4 * i); }
static WINAPI BYTE *tt_GetSidSubAuthorityCount(void *s) { tt_set_last_error(0); return (BYTE *)s + 1; }
static WINAPI void *tt_GetSidIdentifierAuthority(void *s) { tt_set_last_error(0); return (BYTE *)s + 2; }
static WINAPI BOOL tt_IsWellKnownSid(const void *s, int type)
{
    for (const wk &w : known) if (w.type == type) { sid_buf b = wk_sid(w); return sid_eq(s, b.b); }
    return FALSE;
}
static WINAPI BOOL tt_CreateWellKnownSid(int type, const void *domain, void *sid, DWORD *len)
{
    (void)domain;
    if (!len) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    for (const wk &w : known) if (w.type == type) {
        sid_buf b = wk_sid(w); DWORD l = sid_len(b.b);
        if (!sid || *len < l) { *len = l; tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
        memcpy(sid, b.b, l); *len = l;
        return TRUE;
    }
    tt_set_last_error(ERROR_INVALID_PARAMETER);
    return FALSE;
}
static char *sid_string(const void *s)
{
    const BYTE *b = (const BYTE *)s;
    uint64_t auth = 0; for (int i = 0; i < 6; i++) auth = (auth << 8) | b[2 + i];
    char buf[256]; int o = auth >> 32 ? snprintf(buf, sizeof buf, "S-1-0x%012llx", (unsigned long long)auth) : snprintf(buf, sizeof buf, "S-1-%llu", (unsigned long long)auth);
    for (int i = 0; i < b[1]; i++) { DWORD v; memcpy(&v, b + 8 + 4 * i, 4); o += snprintf(buf + o, sizeof buf - o, "-%u", v); }
    return strdup(buf);
}
static WINAPI BOOL tt_ConvertSidToStringSidW(const void *s, WCHAR **out)
{
    if (!sid_valid(s) || !out) { tt_set_last_error(ERROR_INVALID_SID); return FALSE; }
    char *a = sid_string(s); size_t n = strlen(a);
    WCHAR *w = (WCHAR *)tt_local_alloc((n + 1) * 2, false);
    for (size_t i = 0; i <= n; i++) w[i] = (WCHAR)a[i];
    free(a); *out = w;
    return TRUE;
}
static WINAPI BOOL tt_ConvertSidToStringSidA(const void *s, char **out)
{
    if (!sid_valid(s) || !out) { tt_set_last_error(ERROR_INVALID_SID); return FALSE; }
    char *a = sid_string(s); size_t n = strlen(a);
    char *r = (char *)tt_local_alloc(n + 1, false); memcpy(r, a, n + 1); free(a);
    *out = r;
    return TRUE;
}
static bool parse_sid(const char *s, sid_buf *out)
{
    for (const wk &w : known) if (w.alias && !strcasecmp(s, w.alias)) { *out = wk_sid(w); return true; }
    if (strncasecmp(s, "S-1-", 4)) return false;
    char *e; uint64_t auth = strtoull(s + 4, &e, 0);
    std::initializer_list<DWORD> none = {};
    *out = make_sid(auth, none);
    int n = 0;
    while (*e == '-' && n < 15) { DWORD v = (DWORD)strtoul(e + 1, &e, 10); memcpy(out->b + 8 + 4 * n, &v, 4); n++; }
    out->b[1] = (BYTE)n;
    return *e == 0;
}
static WINAPI BOOL tt_ConvertStringSidToSidA(const char *s, void **out)
{
    sid_buf b;
    if (!s || !out || !parse_sid(s, &b)) { tt_set_last_error(ERROR_INVALID_SID); return FALSE; }
    DWORD l = sid_len(b.b);
    *out = tt_local_alloc(l, false); memcpy(*out, b.b, l);
    return TRUE;
}
static WINAPI BOOL tt_ConvertStringSidToSidW(const WCHAR *s, void **out)
{
    if (!s) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    char *a = tt_w2u(s, -1); BOOL r = tt_ConvertStringSidToSidA(a, out); free(a); return r;
}

/* ------------------------------------------------------------------ account lookup */

static int put_name(const char *src, WCHAR *dst, DWORD *len, bool &small)
{
    DWORD n = (DWORD)strlen(src);
    if (!dst || *len < n + 1) { *len = n + 1; small = true; return 0; }
    for (DWORD i = 0; i <= n; i++) dst[i] = (WCHAR)(unsigned char)src[i];
    *len = n;
    return 1;
}
static WINAPI BOOL tt_LookupAccountSidW(const WCHAR *sys, const void *sid, WCHAR *name, DWORD *nlen, WCHAR *dom, DWORD *dlen, int *use)
{
    (void)sys;
    if (!sid_valid(sid) || !nlen || !dlen) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    char user[256] = "user", host[256] = "TITANIA";
    const char *u = getenv("USER"); if (u) snprintf(user, sizeof user, "%s", u);
    if (!gethostname(host, sizeof host)) for (char *p = host; *p; p++) *p = (char)toupper((unsigned char)*p);
    const char *n = NULL, *d = NULL; int t = 0;
    sid_buf us = user_sid(), ng = none_group_sid();
    if (sid_eq(sid, us.b)) { n = user; d = host; t = 1; }
    else if (sid_eq(sid, ng.b)) { n = "None"; d = host; t = 2; }
    else for (const wk &w : known) { sid_buf b = wk_sid(w); if (sid_eq(sid, b.b)) { n = w.name; d = w.domain; t = w.use; break; } }
    if (!n) { tt_set_last_error(1332 /* ERROR_NONE_MAPPED */); return FALSE; }
    bool small = false;
    put_name(n, name, nlen, small); put_name(d, dom, dlen, small);
    if (small) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    if (use) *use = t;
    return TRUE;
}
static WINAPI BOOL tt_LookupAccountSidA(const char *sys, const void *sid, char *name, DWORD *nlen, char *dom, DWORD *dlen, int *use)
{
    (void)sys;
    WCHAR wn[256], wd[256]; DWORD a = 256, b = 256;
    if (!tt_LookupAccountSidW(NULL, sid, wn, &a, wd, &b, use)) return FALSE;
    char *un = tt_w2u(wn, -1), *ud = tt_w2u(wd, -1);
    DWORD ln = (DWORD)strlen(un), ld = (DWORD)strlen(ud); bool small = false;
    if (!name || *nlen < ln + 1) { *nlen = ln + 1; small = true; } else { memcpy(name, un, ln + 1); *nlen = ln; }
    if (!dom || *dlen < ld + 1) { *dlen = ld + 1; small = true; } else { memcpy(dom, ud, ld + 1); *dlen = ld; }
    free(un); free(ud);
    if (small) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_LookupAccountNameW(const WCHAR *sys, const WCHAR *acct, void *sid, DWORD *slen, WCHAR *dom, DWORD *dlen, int *use)
{
    (void)sys;
    if (!acct || !slen || !dlen) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    char *a = tt_w2u(acct, -1), *bs = strrchr(a, '\\');
    const char *name = bs ? bs + 1 : a;
    const char *u = getenv("USER");
    sid_buf s; const char *d = "TITANIA"; int t = 1; bool ok = false;
    if (u && !strcasecmp(name, u)) { s = user_sid(); ok = true; }
    else for (const wk &w : known) if (!strcasecmp(name, w.name)) { s = wk_sid(w); d = w.domain; t = w.use; ok = true; break; }
    free(a);
    if (!ok) { tt_set_last_error(1332); return FALSE; }
    DWORD l = sid_len(s.b); bool small = false;
    if (!sid || *slen < l) { *slen = l; small = true; } else { memcpy(sid, s.b, l); *slen = l; }
    put_name(d, dom, dlen, small);
    if (small) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    if (use) *use = t;
    return TRUE;
}

/* ------------------------------------------------------------------ security descriptors and ACLs */
/* absolute SECURITY_DESCRIPTOR (x64): Revision, Sbz1, Control, Owner, Group, Sacl, Dacl */
struct SD_ { BYTE Revision, Sbz1; WORD Control; void *Owner, *Group, *Sacl, *Dacl; };
struct ACL_ { BYTE AclRevision, Sbz1; WORD AclSize, AceCount, Sbz2; };
static WINAPI BOOL tt_InitializeSecurityDescriptor(SD_ *sd, DWORD rev) { if (!sd || rev != 1) return FALSE; memset(sd, 0, sizeof *sd); sd->Revision = 1; return TRUE; }
static WINAPI BOOL tt_IsValidSecurityDescriptor(const SD_ *sd) { return sd && sd->Revision == 1; }
static WINAPI DWORD tt_GetSecurityDescriptorLength(const SD_ *sd)
{
    if (!sd) return 0;
    if (sd->Control & 0x8000) {   /* SE_SELF_RELATIVE: offsets */
        const BYTE *b = (const BYTE *)sd; DWORD end = 20;
        const DWORD *off = (const DWORD *)(b + 4);
        for (int i = 0; i < 4; i++) if (off[i]) { DWORD l = i < 2 ? sid_len(b + off[i]) : ((const ACL_ *)(b + off[i]))->AclSize; if (off[i] + l > end) end = off[i] + l; }
        return end;
    }
    DWORD n = sizeof(SD_);
    if (sd->Owner) n += sid_len(sd->Owner);
    if (sd->Group) n += sid_len(sd->Group);
    if (sd->Dacl) n += ((ACL_ *)sd->Dacl)->AclSize;
    if (sd->Sacl) n += ((ACL_ *)sd->Sacl)->AclSize;
    return n;
}
static WINAPI BOOL tt_SetSecurityDescriptorDacl(SD_ *sd, BOOL present, void *dacl, BOOL defaulted)
{
    if (!sd) return FALSE;
    sd->Control = (WORD)((sd->Control & ~0x000Cu) | (present ? 0x4 : 0) | (defaulted ? 0x8 : 0));
    sd->Dacl = present ? dacl : NULL;
    return TRUE;
}
static WINAPI BOOL tt_SetSecurityDescriptorOwner(SD_ *sd, void *owner, BOOL def) { if (!sd) return FALSE; sd->Owner = owner; sd->Control = (WORD)((sd->Control & ~1u) | (def ? 1 : 0)); return TRUE; }
static WINAPI BOOL tt_SetSecurityDescriptorGroup(SD_ *sd, void *grp, BOOL def) { if (!sd) return FALSE; sd->Group = grp; sd->Control = (WORD)((sd->Control & ~2u) | (def ? 2 : 0)); return TRUE; }
static WINAPI BOOL tt_SetSecurityDescriptorSacl(SD_ *sd, BOOL present, void *sacl, BOOL def) { if (!sd) return FALSE; sd->Sacl = present ? sacl : NULL; sd->Control = (WORD)((sd->Control & ~0x30u) | (present ? 0x10 : 0) | (def ? 0x20 : 0)); return TRUE; }
static WINAPI BOOL tt_InitializeAcl(ACL_ *acl, DWORD len, DWORD rev)
{
    if (!acl || len < sizeof(ACL_) || (rev != 2 && rev != 4)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    acl->AclRevision = (BYTE)rev; acl->Sbz1 = 0; acl->AclSize = (WORD)len; acl->AceCount = 0; acl->Sbz2 = 0;
    return TRUE;
}
static BYTE *acl_end(ACL_ *acl) { BYTE *p = (BYTE *)(acl + 1); for (WORD i = 0; i < acl->AceCount; i++) p += *(WORD *)(p + 2); return p; }
static BOOL add_ace(ACL_ *acl, BYTE type, BYTE flags, DWORD mask, const void *sid)
{
    if (!acl || !sid_valid(sid)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    BYTE *e = acl_end(acl); DWORD l = 8 + sid_len(sid);
    if ((size_t)(e - (BYTE *)acl) + l > acl->AclSize) { tt_set_last_error(1344 /* ERROR_ALLOTTED_SPACE_EXCEEDED */); return FALSE; }
    e[0] = type; e[1] = flags; *(WORD *)(e + 2) = (WORD)l; *(DWORD *)(e + 4) = mask; memcpy(e + 8, sid, sid_len(sid));
    acl->AceCount++;
    return TRUE;
}
static WINAPI BOOL tt_AddAccessAllowedAce(ACL_ *acl, DWORD rev, DWORD mask, void *sid) { (void)rev; return add_ace(acl, 0, 0, mask, sid); }
static WINAPI BOOL tt_AddAccessAllowedAceEx(ACL_ *acl, DWORD rev, DWORD flags, DWORD mask, void *sid) { (void)rev; return add_ace(acl, 0, (BYTE)flags, mask, sid); }
static WINAPI BOOL tt_AddAccessDeniedAce(ACL_ *acl, DWORD rev, DWORD mask, void *sid) { (void)rev; return add_ace(acl, 1, 0, mask, sid); }
static WINAPI BOOL tt_AddMandatoryAce(ACL_ *acl, DWORD rev, DWORD flags, DWORD policy, void *sid) { (void)rev; return add_ace(acl, 0x11, (BYTE)flags, policy, sid); }
static WINAPI BOOL tt_GetAce(ACL_ *acl, DWORD i, void **ace)
{
    if (!acl || i >= acl->AceCount || !ace) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    BYTE *p = (BYTE *)(acl + 1);
    for (DWORD k = 0; k < i; k++) p += *(WORD *)(p + 2);
    *ace = p;
    return TRUE;
}
static WINAPI BOOL tt_IsValidAcl(const ACL_ *acl) { return acl && (acl->AclRevision == 2 || acl->AclRevision == 4); }
/* Get/SetSecurityInfo on files and kernel objects: the owner is the user, access is not restricted */
static void *sid_copy_local(const sid_buf &s) { DWORD l = sid_len(s.b); void *p = tt_local_alloc(l, false); memcpy(p, s.b, l); return p; }
static WINAPI DWORD tt_GetSecurityInfo(HANDLE h, int type, DWORD what, void **owner, void **group, void **dacl, void **sacl, void **sd)
{
    (void)h; (void)type;
    SD_ *d = (SD_ *)tt_local_alloc(sizeof(SD_) + 160, true);
    d->Revision = 1; d->Control = 0x8004 & ~0x8000;   /* absolute, DACL present (NULL = everyone) */
    if ((what & 1) && owner) *owner = d->Owner = sid_copy_local(user_sid());
    if ((what & 2) && group) *group = d->Group = sid_copy_local(none_group_sid());
    if ((what & 4) && dacl) *dacl = NULL;
    if ((what & 8) && sacl) *sacl = NULL;
    if (sd) *sd = d; else tt_heap_free(d);
    return 0;
}
static WINAPI DWORD tt_GetNamedSecurityInfoW(const WCHAR *n, int type, DWORD what, void **o, void **g, void **d, void **s, void **sd) { (void)n; return tt_GetSecurityInfo(NULL, type, what, o, g, d, s, sd); }
static WINAPI DWORD tt_GetNamedSecurityInfoA(const char *n, int type, DWORD what, void **o, void **g, void **d, void **s, void **sd) { (void)n; return tt_GetSecurityInfo(NULL, type, what, o, g, d, s, sd); }
static WINAPI DWORD tt_SetSecurityInfo(HANDLE h, int type, DWORD what, void *o, void *g, void *d, void *s) { (void)h; (void)type; (void)what; (void)o; (void)g; (void)d; (void)s; return 0; }
static WINAPI DWORD tt_SetNamedSecurityInfoW(WCHAR *n, int type, DWORD what, void *o, void *g, void *d, void *s) { (void)n; return tt_SetSecurityInfo(NULL, type, what, o, g, d, s); }
static WINAPI BOOL tt_SetKernelObjectSecurity(HANDLE h, DWORD what, void *sd) { (void)h; (void)what; (void)sd; return TRUE; }
static WINAPI BOOL tt_SetFileSecurityW(const WCHAR *f, DWORD what, void *sd) { (void)f; (void)what; (void)sd; return TRUE; }
/* GetFileSecurity: what GetSecurityInfo reports (the user owns it, a NULL DACL), self-relative */
static BOOL file_security(const char *path, DWORD what, BYTE *sd, DWORD len, DWORD *need)
{
    (void)what;
    char *u = path ? tt_win_to_unix(path) : nullptr;
    struct stat st;
    bool ok = u && !stat(u, &st);
    free(u);
    if (!ok) { tt_set_last_error(2 /* ERROR_FILE_NOT_FOUND */); return FALSE; }
    sid_buf us = user_sid(); DWORD ul = sid_len(us.b), total = 20 + ul;
    if (need) *need = total;
    if (!sd || len < total) { tt_set_last_error(122 /* ERROR_INSUFFICIENT_BUFFER */); return FALSE; }
    memset(sd, 0, total);
    sd[0] = 1; *(WORD *)(sd + 2) = 0x8000 | 0x4;   /* SE_SELF_RELATIVE | SE_DACL_PRESENT (NULL DACL) */
    *(DWORD *)(sd + 4) = 20; memcpy(sd + 20, us.b, ul);
    return TRUE;
}
static WINAPI BOOL tt_GetFileSecurityW(const WCHAR *f, DWORD what, BYTE *sd, DWORD len, DWORD *need)
{ char *p = f ? tt_w2u(f, -1) : nullptr; BOOL r = file_security(p, what, sd, len, need); free(p); return r; }
static WINAPI BOOL tt_GetFileSecurityA(const char *f, DWORD what, BYTE *sd, DWORD len, DWORD *need) { return file_security(f, what, sd, len, need); }
/* SDDL strings: a self-relative descriptor with the owner and a DACL present but empty of restrictions */
static WINAPI BOOL tt_ConvertStringSecurityDescriptorToSecurityDescriptorW(const WCHAR *s, DWORD rev, void **out, DWORD *len)
{
    (void)s;
    if (rev != 1 || !out) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    sid_buf u = user_sid(); DWORD ul = sid_len(u.b), total = 20 + ul;
    BYTE *b = (BYTE *)tt_local_alloc(total, true);
    b[0] = 1; *(WORD *)(b + 2) = 0x8000 | 0x4;   /* SE_SELF_RELATIVE | SE_DACL_PRESENT, DACL offset 0 = NULL DACL */
    *(DWORD *)(b + 4) = 20; memcpy(b + 20, u.b, ul);
    *out = b; if (len) *len = total;
    return TRUE;
}
static WINAPI BOOL tt_ConvertStringSecurityDescriptorToSecurityDescriptorA(const char *s, DWORD rev, void **out, DWORD *len) { (void)s; return tt_ConvertStringSecurityDescriptorToSecurityDescriptorW(NULL, rev, out, len); }

/* ------------------------------------------------------------------ descriptor parts (absolute or self-relative) */

static void sd_parts(const SD_ *sd, void **owner, void **group, void **sacl, void **dacl)
{
    if (sd->Control & 0x8000) {   /* SECURITY_DESCRIPTOR_RELATIVE: DWORD offsets Owner, Group, Sacl, Dacl */
        const BYTE *b = (const BYTE *)sd; const DWORD *off = (const DWORD *)(b + 4);
        void *p[4]; for (int i = 0; i < 4; i++) p[i] = off[i] ? (void *)(b + off[i]) : NULL;
        if (owner) *owner = p[0]; if (group) *group = p[1]; if (sacl) *sacl = p[2]; if (dacl) *dacl = p[3];
    } else {
        if (owner) *owner = sd->Owner; if (group) *group = sd->Group; if (sacl) *sacl = sd->Sacl; if (dacl) *dacl = sd->Dacl;
    }
}
static WINAPI BOOL tt_GetSecurityDescriptorDacl(SD_ *sd, BOOL *present, void **dacl, BOOL *defaulted)
{
    if (!sd || !present || !dacl || !defaulted) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    *present = (sd->Control & 0x4) != 0; *defaulted = (sd->Control & 0x8) != 0;
    sd_parts(sd, NULL, NULL, NULL, dacl);
    if (!*present) *dacl = NULL;
    return TRUE;
}
static WINAPI BOOL tt_GetSecurityDescriptorSacl(SD_ *sd, BOOL *present, void **sacl, BOOL *defaulted)
{
    if (!sd || !present || !sacl || !defaulted) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    *present = (sd->Control & 0x10) != 0; *defaulted = (sd->Control & 0x20) != 0;
    sd_parts(sd, NULL, NULL, sacl, NULL);
    if (!*present) *sacl = NULL;
    return TRUE;
}
static WINAPI BOOL tt_GetSecurityDescriptorOwner(SD_ *sd, void **owner, BOOL *defaulted)
{
    if (!sd || !owner || !defaulted) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    sd_parts(sd, owner, NULL, NULL, NULL); *defaulted = (sd->Control & 1) != 0;
    return TRUE;
}
static WINAPI BOOL tt_GetSecurityDescriptorGroup(SD_ *sd, void **group, BOOL *defaulted)
{
    if (!sd || !group || !defaulted) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    sd_parts(sd, NULL, group, NULL, NULL); *defaulted = (sd->Control & 2) != 0;
    return TRUE;
}
static WINAPI BOOL tt_GetSecurityDescriptorControl(SD_ *sd, WORD *control, DWORD *rev)
{
    if (!sd || !control || !rev) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    *control = sd->Control; *rev = sd->Revision;
    return TRUE;
}
static WINAPI BOOL tt_SetSecurityDescriptorControl(SD_ *sd, WORD mask, WORD bits)
{
    if (!sd || (mask & 0x8000)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    sd->Control = (WORD)((sd->Control & ~mask) | (bits & mask));
    return TRUE;
}
/* header, then owner, group, SACL, DACL */
static BYTE *make_self_relative(SD_ *sd, DWORD *size)
{
    void *p[4]; sd_parts(sd, &p[0], &p[1], &p[2], &p[3]);
    DWORD len[4], total = 20;
    for (int i = 0; i < 4; i++) { len[i] = !p[i] ? 0 : i < 2 ? sid_len(p[i]) : ((ACL_ *)p[i])->AclSize; total += len[i]; }
    *size = total;
    BYTE *b = (BYTE *)tt_local_alloc(total, true);
    if (!b) return NULL;
    b[0] = 1; *(WORD *)(b + 2) = (WORD)(sd->Control | 0x8000);
    DWORD at = 20;
    for (int i = 0; i < 4; i++) if (p[i]) { ((DWORD *)(b + 4))[i] = at; memcpy(b + at, p[i], len[i]); at += len[i]; }
    return b;
}
static WINAPI BOOL tt_MakeSelfRelativeSD(SD_ *abs, void *rel, DWORD *len)
{
    if (!abs || !len) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    DWORD n; BYTE *b = make_self_relative(abs, &n);
    if (!b) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    bool fits = rel && *len >= n;
    if (fits) memcpy(rel, b, n);
    *len = n; tt_heap_free(b);
    if (!fits) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    return TRUE;
}

/* ------------------------------------------------------------------ trustees and explicit access (aclapi) */

struct TRUSTEE_W_ { TRUSTEE_W_ *pMultipleTrustee; int MultipleTrusteeOperation, TrusteeForm, TrusteeType; WCHAR *ptstrName; };
struct EXPLICIT_ACCESS_W_ { DWORD grfAccessPermissions; int grfAccessMode; DWORD grfInheritance; TRUSTEE_W_ Trustee; };
TT_ASSERT64(sizeof(TRUSTEE_W_) == 32 && sizeof(EXPLICIT_ACCESS_W_) == 48, "aclapi layouts");
enum { TRUSTEE_IS_SID = 0, TRUSTEE_IS_NAME = 1 };
enum { NOT_USED_ACCESS, GRANT_ACCESS, SET_ACCESS, DENY_ACCESS, REVOKE_ACCESS, SET_AUDIT_SUCCESS, SET_AUDIT_FAILURE };

static WINAPI void tt_BuildTrusteeWithSidW(TRUSTEE_W_ *t, void *sid)
{
    if (!t) return;
    t->pMultipleTrustee = NULL; t->MultipleTrusteeOperation = 0; t->TrusteeForm = TRUSTEE_IS_SID; t->TrusteeType = 0; t->ptstrName = (WCHAR *)sid;
}
static WINAPI void tt_BuildTrusteeWithNameW(TRUSTEE_W_ *t, WCHAR *name)
{
    if (!t) return;
    t->pMultipleTrustee = NULL; t->MultipleTrusteeOperation = 0; t->TrusteeForm = TRUSTEE_IS_NAME; t->TrusteeType = 0; t->ptstrName = name;
}
static WINAPI void tt_BuildExplicitAccessWithNameW(EXPLICIT_ACCESS_W_ *e, WCHAR *name, DWORD perms, int mode, DWORD inherit)
{
    if (!e) return;
    e->grfAccessPermissions = perms; e->grfAccessMode = mode; e->grfInheritance = inherit;
    tt_BuildTrusteeWithNameW(&e->Trustee, name);
}
static WINAPI int tt_GetTrusteeFormW(TRUSTEE_W_ *t) { return t ? t->TrusteeForm : 2 /* TRUSTEE_BAD_FORM */; }
static WINAPI WCHAR *tt_GetTrusteeNameW(TRUSTEE_W_ *t) { return t ? t->ptstrName : NULL; }
/* the SID a trustee names: a SID, "CURRENT_USER", or an account name */
static bool trustee_sid(const TRUSTEE_W_ *t, sid_buf &out)
{
    if (!t || !t->ptstrName) return false;
    if (t->TrusteeForm == TRUSTEE_IS_SID) {
        if (!sid_valid(t->ptstrName)) return false;
        memcpy(out.b, t->ptstrName, sid_len(t->ptstrName));
        return true;
    }
    if (t->TrusteeForm != TRUSTEE_IS_NAME) return false;
    static const WCHAR cu[] = { 'C','U','R','R','E','N','T','_','U','S','E','R',0 };
    bool is_cu = true;
    for (int i = 0; cu[i] || t->ptstrName[i]; i++) if (cu[i] != t->ptstrName[i]) { is_cu = false; break; }
    if (is_cu) { out = user_sid(); return true; }
    DWORD sl = sizeof out.b, dl = 0; WCHAR dom[64]; int use; dl = 64;
    return tt_LookupAccountNameW(NULL, t->ptstrName, out.b, &sl, dom, &dl, &use);
}
/* Windows' merge: REVOKE and SET drop the trustee's existing explicit ACEs; new denies go first,
 * then the kept explicit ACEs, new grants, and finally the inherited ACEs */
static WINAPI DWORD tt_SetEntriesInAclW(ULONG n, EXPLICIT_ACCESS_W_ *entries, ACL_ *old, ACL_ **out)
{
    if (!out || (n && !entries)) return ERROR_INVALID_PARAMETER;
    *out = NULL;
    std::vector<sid_buf> sids(n);
    for (ULONG i = 0; i < n; i++)
        if (entries[i].grfAccessMode != NOT_USED_ACCESS && !trustee_sid(&entries[i].Trustee, sids[i])) return 1332;   /* ERROR_NONE_MAPPED */
    struct ace { BYTE type, flags; DWORD mask; const void *sid; };
    std::vector<ace> deny, keep, grant, inherited;
    if (old) {
        BYTE *p = (BYTE *)(old + 1);
        for (WORD i = 0; i < old->AceCount; i++, p += *(WORD *)(p + 2)) {
            ace a = { p[0], p[1], *(DWORD *)(p + 4), p + 8 };
            if (a.flags & 0x10 /* INHERITED_ACE */) { inherited.push_back(a); continue; }
            bool drop = false;
            for (ULONG k = 0; k < n && !drop; k++)
                if ((entries[k].grfAccessMode == SET_ACCESS || entries[k].grfAccessMode == REVOKE_ACCESS) && sid_eq(sids[k].b, a.sid)) drop = true;
            if (!drop) keep.push_back(a);
        }
    }
    for (ULONG i = 0; i < n; i++) {
        BYTE flags = (BYTE)(entries[i].grfInheritance & 0x1F);
        ace a = { 0, flags, entries[i].grfAccessPermissions, sids[i].b };
        switch (entries[i].grfAccessMode) {
        case GRANT_ACCESS: case SET_ACCESS: grant.push_back(a); break;
        case DENY_ACCESS: a.type = 1; deny.push_back(a); break;
        case SET_AUDIT_SUCCESS: case SET_AUDIT_FAILURE: a.type = 2; a.flags |= entries[i].grfAccessMode == SET_AUDIT_SUCCESS ? 0x40 : 0x80; grant.push_back(a); break;
        default: break;
        }
    }
    DWORD size = sizeof(ACL_);
    for (auto *v : { &deny, &keep, &grant, &inherited }) for (const ace &a : *v) size += 8 + sid_len(a.sid);
    ACL_ *acl = (ACL_ *)tt_local_alloc(size, true);
    if (!acl) return ERROR_NOT_ENOUGH_MEMORY;
    tt_InitializeAcl(acl, size, old ? old->AclRevision : 2);
    for (auto *v : { &deny, &keep, &grant, &inherited }) for (const ace &a : *v) add_ace(acl, a.type, a.flags, a.mask, a.sid);
    *out = acl;
    return 0;
}
static WINAPI DWORD tt_BuildSecurityDescriptorW(TRUSTEE_W_ *owner, TRUSTEE_W_ *group, ULONG nacc, EXPLICIT_ACCESS_W_ *acc,
                                                 ULONG naud, EXPLICIT_ACCESS_W_ *aud, SD_ *old, ULONG *size, void **out)
{
    if (!size || !out) return ERROR_INVALID_PARAMETER;
    SD_ sd; tt_InitializeSecurityDescriptor(&sd, 1);
    void *oo = NULL, *og = NULL, *os = NULL, *od = NULL;
    if (old) { sd_parts(old, &oo, &og, &os, &od); sd.Control = (WORD)(old->Control & ~0x8000); }
    sid_buf ow, gr;
    if (owner) { if (!trustee_sid(owner, ow)) return 1332; sd.Owner = ow.b; } else sd.Owner = oo;
    if (group) { if (!trustee_sid(group, gr)) return 1332; sd.Group = gr.b; } else sd.Group = og;
    ACL_ *dacl = NULL, *sacl = NULL;
    DWORD e = tt_SetEntriesInAclW(nacc, acc, (ACL_ *)od, &dacl);
    if (!e && naud) e = tt_SetEntriesInAclW(naud, aud, (ACL_ *)os, &sacl);
    if (e) { if (dacl) tt_heap_free(dacl); return e; }
    sd.Dacl = dacl; sd.Control |= 0x4;
    if (sacl) { sd.Sacl = sacl; sd.Control |= 0x10; } else sd.Sacl = os;
    DWORD n; BYTE *b = make_self_relative(&sd, &n);
    tt_heap_free(dacl); if (sacl) tt_heap_free(sacl);
    if (!b) return ERROR_NOT_ENOUGH_MEMORY;
    *out = b; *size = n;
    return 0;
}

/* ------------------------------------------------------------------ access checks */

struct GENERIC_MAPPING_ { DWORD GenericRead, GenericWrite, GenericExecute, GenericAll; };
static WINAPI void tt_MapGenericMask(DWORD *mask, const GENERIC_MAPPING_ *m)
{
    if (!mask || !m) return;
    if (*mask & 0x80000000) *mask |= m->GenericRead;
    if (*mask & 0x40000000) *mask |= m->GenericWrite;
    if (*mask & 0x20000000) *mask |= m->GenericExecute;
    if (*mask & 0x10000000) *mask |= m->GenericAll;
    *mask &= 0x0FFFFFFF;
}
/* DACL evaluation in ACE order against the token's user and groups (CheckTokenMembership) */
static WINAPI BOOL tt_AccessCheck(SD_ *sd, HANDLE token, DWORD desired, const GENERIC_MAPPING_ *map, void *privs, DWORD *privlen,
                                  DWORD *granted, BOOL *status)
{
    (void)privs;
    if (!sd || !map || !granted || !status) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (privlen && *privlen < 20) { *privlen = 20; tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    void *owner = NULL, *dacl = NULL; sd_parts(sd, &owner, NULL, NULL, &dacl);
    if (!owner) { tt_set_last_error(1338 /* ERROR_INVALID_SECURITY_DESCR */); return FALSE; }
    bool max = desired & 0x02000000;
    tt_MapGenericMask(&desired, map);
    desired &= ~0x02000000u;
    DWORD allowed = 0, denied = 0;
    if (!(sd->Control & 0x4) || !dacl) allowed = map->GenericAll | 0x001F0000;   /* no DACL: everything */
    else {
        ACL_ *acl = (ACL_ *)dacl; BYTE *p = (BYTE *)(acl + 1);
        for (WORD i = 0; i < acl->AceCount; i++, p += *(WORD *)(p + 2)) {
            if (p[1] & 0x08 /* INHERIT_ONLY_ACE */) continue;
            if (p[0] != 0 && p[0] != 1) continue;
            BOOL member = FALSE;
            if (!tt_CheckTokenMembership(token, p + 8, &member) || !member) continue;
            DWORD m = *(DWORD *)(p + 4); tt_MapGenericMask(&m, map);
            if (p[0] == 1) denied |= m & ~allowed; else allowed |= m & ~denied;
        }
    }
    /* the owner may always read and change the DACL */
    BOOL is_owner = FALSE;
    if (tt_CheckTokenMembership(token, owner, &is_owner) && is_owner) allowed |= 0x00060000 /* READ_CONTROL | WRITE_DAC */ & ~denied;
    if (max) { *granted = allowed; *status = allowed != 0; }
    else { *granted = (desired & ~allowed) ? 0 : desired; *status = !(desired & ~allowed); }
    if (!*status) tt_set_last_error(ERROR_ACCESS_DENIED);
    return TRUE;
}
/* conditional ACEs need the binary condition encoding, which is not implemented */
static WINAPI BOOL tt_AddConditionalAce(ACL_ *acl, DWORD rev, DWORD flags, UCHAR type, DWORD mask, void *sid, WCHAR *cond, DWORD *rlen)
{
    (void)acl; (void)rev; (void)flags; (void)type; (void)mask; (void)sid; (void)cond; (void)rlen;
    tt_set_last_error(50 /* ERROR_NOT_SUPPORTED */);
    return FALSE;
}

/* ------------------------------------------------------------------ restricted tokens, impersonation, logons */

/* Titania does not enforce access checks between objects of the one user, so a restricted token
 * is a copy of the original: restrictions requested by sandboxes are recorded nowhere. */
static WINAPI BOOL tt_CreateRestrictedToken(HANDLE token, DWORD flags, DWORD ndis, void *dis, DWORD ndel, void *del, DWORD nres, void *res, HANDLE *out)
{
    (void)flags; (void)ndis; (void)dis; (void)ndel; (void)del; (void)nres; (void)res;
    return tt_DuplicateTokenEx(token, 0x2000000 /* MAXIMUM_ALLOWED */, NULL, 2 /* SecurityImpersonation */, 1 /* TokenPrimary */, out);
}
static WINAPI BOOL tt_ImpersonateAnonymousToken(HANDLE thread) { (void)thread; return TRUE; }
static WINAPI BOOL tt_ImpersonateNamedPipeClient(HANDLE pipe) { (void)pipe; return TRUE; }   /* the client is the same user */
static WINAPI BOOL tt_LogonUserW(const WCHAR *user, const WCHAR *dom, const WCHAR *pw, DWORD type, DWORD prov, HANDLE *tok)
{
    (void)user; (void)dom; (void)pw; (void)type; (void)prov;
    if (tok) *tok = NULL;
    tt_set_last_error(1326 /* ERROR_LOGON_FAILURE */);
    return FALSE;
}
/* the token is the current user's, so these are CreateProcessW */
typedef BOOL (WINAPI *create_process_w_t)(const WCHAR *, WCHAR *, void *, void *, BOOL, DWORD, void *, const WCHAR *, void *, void *);
static BOOL create_process_w(const WCHAR *app, WCHAR *cmd, void *pa, void *ta, BOOL inh, DWORD flags, void *env, const WCHAR *dir, void *si, void *pi)
{
    create_process_w_t cp = (create_process_w_t)tt_builtin_lookup("kernel32", "CreateProcessW");
    if (!cp) { tt_set_last_error(50 /* ERROR_NOT_SUPPORTED */); return FALSE; }
    return cp(app, cmd, pa, ta, inh, flags, env, dir, si, pi);
}
static WINAPI BOOL tt_CreateProcessAsUserW(HANDLE tok, const WCHAR *app, WCHAR *cmd, void *pa, void *ta, BOOL inh, DWORD flags, void *env, const WCHAR *dir, void *si, void *pi)
{ (void)tok; return create_process_w(app, cmd, pa, ta, inh, flags, env, dir, si, pi); }
static WINAPI BOOL tt_CreateProcessWithTokenW(HANDLE tok, DWORD logon, const WCHAR *app, WCHAR *cmd, DWORD flags, void *env, const WCHAR *dir, void *si, void *pi)
{ (void)tok; (void)logon; return create_process_w(app, cmd, NULL, NULL, FALSE, flags, env, dir, si, pi); }

/* ------------------------------------------------------------------ service control manager */

/* The standard Windows services programs look for, read-only: Titania has no service processes,
 * but installers and launchers refuse to run when, say, Secondary Logon (CreateProcessWithTokenW)
 * or WMI looks missing or disabled. Demand-start services report "running" once started. */
namespace {
struct svc_info { const char *name, *display; DWORD type, start; bool running; const char *binary; };
const svc_info services[] = {
    { "seclogon", "Secondary Logon", 0x20, 3, true, "C:\\windows\\system32\\svchost.exe -k netsvcs -p" },
    { "Winmgmt", "Windows Management Instrumentation", 0x20, 2, true, "C:\\windows\\system32\\svchost.exe -k netsvcs -p" },
    { "RpcSs", "Remote Procedure Call (RPC)", 0x20, 2, true, "C:\\windows\\system32\\svchost.exe -k rpcss -p" },
    { "EventLog", "Windows Event Log", 0x20, 2, true, "C:\\windows\\System32\\svchost.exe -k LocalServiceNetworkRestricted -p" },
    { "Audiosrv", "Windows Audio", 0x20, 2, true, "C:\\windows\\System32\\svchost.exe -k LocalServiceNetworkRestricted -p" },
    { "Schedule", "Task Scheduler", 0x20, 2, true, "C:\\windows\\system32\\svchost.exe -k netsvcs -p" },
    { "BITS", "Background Intelligent Transfer Service", 0x20, 3, true, "C:\\windows\\System32\\svchost.exe -k netsvcs -p" },
    { "wuauserv", "Windows Update", 0x20, 3, false, "C:\\windows\\system32\\svchost.exe -k netsvcs -p" },
    { "CryptSvc", "Cryptographic Services", 0x20, 2, true, "C:\\windows\\system32\\svchost.exe -k NetworkService -p" },
    { "Dnscache", "DNS Client", 0x20, 2, true, "C:\\windows\\system32\\svchost.exe -k NetworkService -p" },
    { "Dhcp", "DHCP Client", 0x20, 2, true, "C:\\windows\\system32\\svchost.exe -k LocalServiceNetworkRestricted -p" },
    { "nsi", "Network Store Interface Service", 0x20, 2, true, "C:\\windows\\system32\\svchost.exe -k LocalService -p" },
    { "LanmanWorkstation", "Workstation", 0x20, 2, true, "C:\\windows\\System32\\svchost.exe -k NetworkService -p" },
    { "W32Time", "Windows Time", 0x20, 3, true, "C:\\windows\\system32\\svchost.exe -k LocalService" },
    { "Themes", "Themes", 0x20, 2, true, "C:\\windows\\System32\\svchost.exe -k netsvcs -p" },
    { "ProfSvc", "User Profile Service", 0x20, 2, true, "C:\\windows\\system32\\svchost.exe -k netsvcs -p" },
    { "PlugPlay", "Plug and Play", 0x20, 3, true, "C:\\windows\\system32\\svchost.exe -k DcomLaunch -p" },
    { "Power", "Power", 0x20, 2, true, "C:\\windows\\system32\\svchost.exe -k DcomLaunch -p" },
};
constexpr int NSERVICES = sizeof services / sizeof services[0];
bool started[NSERVICES];
int find_service(const std::string &n) { for (int i = 0; i < NSERVICES; i++) if (!strcasecmp(services[i].name, n.c_str())) return i; return -1; }
DWORD svc_state(int i) { return services[i].running || started[i] ? 4 /* RUNNING */ : 1 /* STOPPED */; }
DWORD svc_pid(int i) { return svc_state(i) == 4 ? 900 + (DWORD)i * 4 : 0; }   /* a stable fake svchost PID */
std::string w8(const WCHAR *w) { if (!w) return ""; tt::U8 s(w); return s.c_str() ? s.c_str() : ""; }
}
static void scm_destroy(void *p) { (void)p; }
static HANDLE scm_handle(int kind, intptr_t data = 0)
{
    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    o->u.custom.kind = kind; o->u.custom.destroy = scm_destroy; o->u.custom.data = (void *)data;
    return tt_handle_alloc(o);
}
static bool is_scm(HANDLE h) { tt::Ref r = tt::handle(h, TT_OBJ_CUSTOM); return r && r->u.custom.kind == 'M'; }
static int service_of(HANDLE h) { tt::Ref r = tt::handle(h, TT_OBJ_CUSTOM); return r && r->u.custom.kind == 'S' ? (int)(intptr_t)r->u.custom.data : -1; }
static WINAPI HANDLE tt_OpenSCManagerW(const WCHAR *machine, const WCHAR *db, DWORD access) { (void)machine; (void)db; (void)access; return scm_handle('M'); }
static WINAPI HANDLE tt_OpenSCManagerA(const char *machine, const char *db, DWORD access) { (void)machine; (void)db; (void)access; return scm_handle('M'); }
static HANDLE open_service(HANDLE scm, const std::string &name)
{
    if (!is_scm(scm)) { tt_set_last_error(ERROR_INVALID_HANDLE); return NULL; }
    int i = find_service(name);
    if (i < 0) { TT_TRACE("OpenService(%s): no such service\n", name.c_str()); tt_set_last_error(1060 /* ERROR_SERVICE_DOES_NOT_EXIST */); return NULL; }
    return scm_handle('S', i);
}
static WINAPI HANDLE tt_OpenServiceW(HANDLE scm, const WCHAR *name, DWORD access) { (void)access; return open_service(scm, w8(name)); }
static WINAPI HANDLE tt_OpenServiceA(HANDLE scm, const char *name, DWORD access) { (void)access; return open_service(scm, name ? name : ""); }
static WINAPI HANDLE tt_CreateServiceW(HANDLE scm, const WCHAR *n, const WCHAR *d, DWORD a, DWORD t, DWORD s, DWORD e, const WCHAR *p, const WCHAR *g, DWORD *tag, const WCHAR *dep, const WCHAR *u, const WCHAR *pw)
{
    (void)scm; (void)n; (void)d; (void)a; (void)t; (void)s; (void)e; (void)p; (void)g; (void)tag; (void)dep; (void)u; (void)pw;
    tt_set_last_error(ERROR_ACCESS_DENIED);   /* installing services needs administrator rights */
    return NULL;
}
static WINAPI BOOL tt_CloseServiceHandle(HANDLE h)
{
    typedef BOOL (WINAPI *ch_t)(HANDLE);
    static ch_t ch = (ch_t)tt_builtin_lookup("kernel32", "CloseHandle");
    if (!tt::handle(h, TT_OBJ_CUSTOM)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    return ch(h);
}
static void fill_status(int i, DWORD *st)   /* SERVICE_STATUS: type, state, controls, exit codes, checkpoint, wait hint */
{
    st[0] = services[i].type; st[1] = svc_state(i); st[2] = st[1] == 4 ? 1 /* ACCEPT_STOP */ : 0;
    st[3] = 0; st[4] = 0; st[5] = 0; st[6] = 0;
}
static WINAPI BOOL tt_QueryServiceStatus(HANDLE svc, DWORD *st)
{
    int i = service_of(svc);
    if (i < 0) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!st) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    fill_status(i, st);
    return TRUE;
}
static WINAPI BOOL tt_QueryServiceStatusEx(HANDLE svc, int level, BYTE *buf, DWORD size, DWORD *need)
{
    int i = service_of(svc);
    if (i < 0) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (level != 0 /* SC_STATUS_PROCESS_INFO */) { tt_set_last_error(124 /* ERROR_INVALID_LEVEL */); return FALSE; }
    if (need) *need = 36;
    if (!buf || size < 36) { tt_set_last_error(122 /* ERROR_INSUFFICIENT_BUFFER */); return FALSE; }
    DWORD *st = (DWORD *)buf;
    fill_status(i, st);
    st[7] = svc_pid(i); st[8] = 0;   /* dwProcessId, dwServiceFlags */
    return TRUE;
}
/* QUERY_SERVICE_CONFIG(A/W): fixed part, then the strings in the same buffer */
template <class C> static BOOL query_config(HANDLE svc, BYTE *buf, DWORD size, DWORD *need)
{
    int i = service_of(svc);
    if (i < 0) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    const svc_info &s = services[i];
    const char *strs[5] = { s.binary, "", "", "LocalSystem", s.display };   /* path, group, dependencies (double NUL), account, display */
    struct qsc { DWORD type, start, error; void *binary, *group; DWORD tag; void *deps, *account, *display; };
    size_t fixed = sizeof(qsc);
    size_t total = fixed;
    for (int k = 0; k < 5; k++) total += (strlen(strs[k]) + 1 + (k == 2 ? 1 : 0)) * sizeof(C);
    if (need) *need = (DWORD)total;
    if (!buf || size < total) { tt_set_last_error(122); return FALSE; }
    memset(buf, 0, total);
    C *p = (C *)(buf + fixed);
    C *ptrs[5];
    for (int k = 0; k < 5; k++) {
        ptrs[k] = p;
        if (sizeof(C) == 1) { strcpy((char *)p, strs[k]); p += strlen(strs[k]) + 1; }
        else { tt::U16 w(strs[k]); size_t n = tt_wcslen(w.c_str()); memcpy(p, w.c_str(), (n + 1) * 2); p += n + 1; }
        if (k == 2) *p++ = 0;
    }
    qsc *q = (qsc *)buf;
    q->type = s.type; q->start = s.start; q->error = 1 /* SERVICE_ERROR_NORMAL */;
    q->binary = ptrs[0]; q->group = ptrs[1]; q->tag = 0; q->deps = ptrs[2]; q->account = ptrs[3]; q->display = ptrs[4];
    return TRUE;
}
static WINAPI BOOL tt_QueryServiceConfigW(HANDLE svc, BYTE *buf, DWORD size, DWORD *need) { return query_config<WCHAR>(svc, buf, size, need); }
static WINAPI BOOL tt_QueryServiceConfigA(HANDLE svc, BYTE *buf, DWORD size, DWORD *need) { return query_config<char>(svc, buf, size, need); }
static WINAPI BOOL tt_QueryServiceConfig2W(HANDLE svc, DWORD level, BYTE *buf, DWORD size, DWORD *need)
{
    int i = service_of(svc);
    if (i < 0) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (level == 1 /* SERVICE_CONFIG_DESCRIPTION */) {
        tt::U16 w(services[i].display);
        size_t n = (tt_wcslen(w.c_str()) + 1) * 2, total = sizeof(void *) + n;
        if (need) *need = (DWORD)total;
        if (!buf || size < total) { tt_set_last_error(122); return FALSE; }
        WCHAR *str = (WCHAR *)(buf + sizeof(void *));
        memcpy(str, w.c_str(), n);
        *(WCHAR **)buf = str;
        return TRUE;
    }
    tt_set_last_error(124);
    return FALSE;
}
static WINAPI BOOL tt_StartServiceW(HANDLE svc, DWORD argc, const WCHAR **argv)
{
    (void)argc; (void)argv;
    int i = service_of(svc);
    if (i < 0) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (svc_state(i) == 4) { tt_set_last_error(1056 /* ERROR_SERVICE_ALREADY_RUNNING */); return FALSE; }
    started[i] = true;
    return TRUE;
}
static WINAPI BOOL tt_StartServiceA(HANDLE svc, DWORD argc, const char **argv) { (void)argv; return tt_StartServiceW(svc, argc, nullptr); }
static WINAPI BOOL tt_ControlService(HANDLE svc, DWORD code, DWORD *st)
{
    int i = service_of(svc);
    if (i < 0) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (st) fill_status(i, st);
    if (code == 4 /* SERVICE_CONTROL_INTERROGATE */) return TRUE;
    tt_set_last_error(ERROR_ACCESS_DENIED);   /* system services: not ours to stop */
    return FALSE;
}
template <class C> static BOOL name_lookup(HANDLE scm, const std::string &in, C *out, DWORD *len, bool display)
{
    if (!is_scm(scm)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    int i = -1;
    for (int k = 0; k < NSERVICES; k++) if (!strcasecmp(display ? services[k].name : services[k].display, in.c_str())) i = k;
    if (i < 0) { tt_set_last_error(1060); return FALSE; }
    std::string r = display ? services[i].display : services[i].name;
    if (!len) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!out || *len < r.size() + 1) { *len = (DWORD)r.size(); tt_set_last_error(122); return FALSE; }
    for (size_t k = 0; k <= r.size(); k++) out[k] = (C)(unsigned char)r[k];
    *len = (DWORD)r.size();
    return TRUE;
}
static WINAPI BOOL tt_GetServiceDisplayNameW(HANDLE scm, const WCHAR *n, WCHAR *out, DWORD *len) { return name_lookup(scm, w8(n), out, len, true); }
static WINAPI BOOL tt_GetServiceDisplayNameA(HANDLE scm, const char *n, char *out, DWORD *len) { return name_lookup(scm, n ? n : "", out, len, true); }
static WINAPI BOOL tt_GetServiceKeyNameW(HANDLE scm, const WCHAR *n, WCHAR *out, DWORD *len) { return name_lookup(scm, w8(n), out, len, false); }
static WINAPI BOOL tt_GetServiceKeyNameA(HANDLE scm, const char *n, char *out, DWORD *len) { return name_lookup(scm, n ? n : "", out, len, false); }
/* ENUM_SERVICE_STATUS_PROCESSW array, strings after it */
static WINAPI BOOL tt_EnumServicesStatusExW(HANDLE scm, int level, DWORD type, DWORD state, BYTE *buf, DWORD size, DWORD *need, DWORD *count, DWORD *resume, const WCHAR *group)
{
    (void)group;
    if (!is_scm(scm) || !need || !count) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (level != 0) { tt_set_last_error(124); return FALSE; }
    std::vector<int> pick;
    for (int i = 0; i < NSERVICES; i++) {
        if (!(services[i].type & type)) continue;
        bool active = svc_state(i) == 4;
        if ((state == 1 && !active) || (state == 2 && active)) pick.push_back(i);   /* SERVICE_ACTIVE / SERVICE_INACTIVE */
        else if (state == 3) pick.push_back(i);
    }
    size_t entry = sizeof(void *) * 2 + 36;
    entry = (entry + sizeof(void *) - 1) & ~(sizeof(void *) - 1);
    size_t total = entry * pick.size();
    for (int i : pick) total += (strlen(services[i].name) + strlen(services[i].display) + 2) * 2;
    *count = 0; if (resume) *resume = 0;
    if (!buf || size < total) { *need = (DWORD)total; tt_set_last_error(234 /* ERROR_MORE_DATA */); return FALSE; }
    *need = 0;
    WCHAR *str = (WCHAR *)(buf + entry * pick.size());
    for (size_t k = 0; k < pick.size(); k++) {
        int i = pick[k];
        BYTE *e = buf + entry * k;
        auto put = [&](const char *s) { WCHAR *start = str; for (const char *c = s; *c; c++) *str++ = (WCHAR)*c; *str++ = 0; return start; };
        WCHAR *n = put(services[i].name), *d = put(services[i].display);
        memcpy(e, &n, sizeof n); memcpy(e + sizeof n, &d, sizeof d);
        DWORD *st = (DWORD *)(e + 2 * sizeof(void *));
        fill_status(i, st); st[7] = svc_pid(i); st[8] = 0;
    }
    *count = (DWORD)pick.size();
    return TRUE;
}

/* ------------------------------------------------------------------ LSA policy */

static WINAPI LONG tt_LsaOpenPolicy(void *system, void *attrs, DWORD access, HANDLE *out)
{
    (void)system; (void)attrs; (void)access;
    if (!out) return (LONG)0xC000000D;   /* STATUS_INVALID_PARAMETER */
    *out = scm_handle('L');
    return 0;
}
static WINAPI LONG tt_LsaClose(HANDLE h) { tt_CloseServiceHandle(h); return 0; }
static WINAPI LONG tt_LsaFreeMemory(void *p) { if (p) tt_heap_free(p); return 0; }
static WINAPI LONG tt_LsaAddAccountRights(HANDLE pol, void *sid, void *rights, ULONG n) { (void)pol; (void)sid; (void)rights; (void)n; return (LONG)0xC0000022; /* STATUS_ACCESS_DENIED */ }
static WINAPI LONG tt_LsaRemoveAccountRights(HANDLE pol, void *sid, BOOLEAN all, void *rights, ULONG n) { (void)pol; (void)sid; (void)all; (void)rights; (void)n; return (LONG)0xC0000022; }
static WINAPI LONG tt_LsaEnumerateAccountRights(HANDLE pol, void *sid, void **rights, ULONG *n) { (void)pol; (void)sid; if (rights) *rights = NULL; if (n) *n = 0; return (LONG)0xC0000034; /* STATUS_OBJECT_NAME_NOT_FOUND: no rights */ }
static WINAPI ULONG tt_LsaNtStatusToWinError(LONG st)
{
    typedef ULONG (WINAPI *conv_t)(LONG);
    static conv_t conv = (conv_t)tt_builtin_lookup("ntdll", "RtlNtStatusToDosError");
    return conv ? conv(st) : (st ? 317 /* ERROR_MR_MID_NOT_FOUND */ : 0);
}

/* ------------------------------------------------------------------ event log (A variants; messages go to the debug log) */

static WINAPI HANDLE tt_RegisterEventSourceA(const char *server, const char *source) { (void)server; (void)source; return scm_handle('E'); }
static WINAPI BOOL tt_ReportEventA(HANDLE h, WORD type, WORD cat, DWORD id, void *sid, WORD n, DWORD dlen, const char **strs, void *data)
{
    (void)h; (void)cat; (void)sid; (void)dlen; (void)data;
    if (tt_debug) for (WORD i = 0; i < n && strs; i++) tt_log("event log (type %u, id %#x): %s\n", type, id, strs[i] ? strs[i] : "");
    return TRUE;
}

/* ------------------------------------------------------------------ ETW (no trace sessions) */

static WINAPI ULONG tt_EventWrite(ULONGLONG h, const void *desc, ULONG n, void *data) { (void)h; (void)desc; (void)n; (void)data; return 0; }
static WINAPI ULONG tt_EventWriteEx(ULONGLONG h, const void *d, ULONG64 f, ULONG o, const GUID *a, const GUID *r, ULONG n, void *data) { (void)h; (void)d; (void)f; (void)o; (void)a; (void)r; (void)n; (void)data; return 0; }
static WINAPI ULONG tt_EventWriteString(ULONGLONG h, BYTE lvl, ULONGLONG kw, const WCHAR *s) { (void)h; (void)lvl; (void)kw; (void)s; return 0; }
static WINAPI ULONG tt_EventActivityIdControl(ULONG code, GUID *id) { if (id && (code == 1 || code == 3)) memset(id, 0, sizeof *id); return 0; }
static WINAPI ULONG tt_RegisterTraceGuidsW(void *cb, void *ctx, const GUID *g, ULONG n, void *reg, const WCHAR *f, const WCHAR *r, ULONG64 *h) { (void)cb; (void)ctx; (void)g; (void)n; (void)reg; (void)f; (void)r; if (h) *h = 1; return 0; }
static WINAPI ULONG tt_RegisterTraceGuidsA(void *cb, void *ctx, const GUID *g, ULONG n, void *reg, const char *f, const char *r, ULONG64 *h) { (void)cb; (void)ctx; (void)g; (void)n; (void)reg; (void)f; (void)r; if (h) *h = 1; return 0; }
static WINAPI ULONG tt_UnregisterTraceGuids(ULONG64 h) { (void)h; return 0; }
static WINAPI ULONG tt_TraceEvent(ULONG64 s, void *hdr) { (void)s; (void)hdr; return 0; }
static WINAPI ULONG64 tt_GetTraceLoggerHandle(void *buf) { (void)buf; tt_set_last_error(ERROR_INVALID_HANDLE); return (ULONG64)-1; }
static WINAPI ULONG tt_GetTraceEnableFlags(ULONG64 h) { (void)h; return 0; }
static WINAPI UCHAR tt_GetTraceEnableLevel(ULONG64 h) { (void)h; return 0; }

TT_EXPORTS("advapi32", security,
    TT_X(GetSecurityDescriptorSacl), TT_X(GetSecurityDescriptorOwner), TT_X(GetSecurityDescriptorGroup), TT_X(GetSecurityDescriptorControl), TT_X(SetSecurityDescriptorControl), TT_X(MakeSelfRelativeSD), TT_X(BuildTrusteeWithSidW), TT_X(BuildTrusteeWithNameW), TT_X(BuildExplicitAccessWithNameW), TT_X(GetTrusteeFormW), TT_X(GetTrusteeNameW), TT_X(BuildSecurityDescriptorW), TT_X(MapGenericMask), TT_X(AccessCheck), TT_X(AddConditionalAce), TT_X(CreateRestrictedToken), TT_X(ImpersonateAnonymousToken), TT_X(ImpersonateNamedPipeClient), TT_X(LogonUserW), TT_X(CreateProcessAsUserW), TT_X(CreateProcessWithTokenW), TT_X(OpenSCManagerW), TT_X(OpenSCManagerA), TT_X(OpenServiceW), TT_X(OpenServiceA), TT_X(CreateServiceW), TT_X(CloseServiceHandle), TT_X(QueryServiceStatus), TT_X(QueryServiceStatusEx), TT_X(QueryServiceConfigW), TT_X(QueryServiceConfigA), TT_X(QueryServiceConfig2W), TT_X(StartServiceW), TT_X(StartServiceA), TT_X(ControlService), TT_X(GetServiceDisplayNameW), TT_X(GetServiceDisplayNameA), TT_X(GetServiceKeyNameW), TT_X(GetServiceKeyNameA), TT_X(EnumServicesStatusExW), TT_X(LsaOpenPolicy), TT_X(LsaClose), TT_X(LsaFreeMemory), TT_X(LsaAddAccountRights), TT_X(LsaRemoveAccountRights), TT_X(LsaEnumerateAccountRights), TT_X(LsaNtStatusToWinError), TT_X(RegisterEventSourceA), TT_X(ReportEventA),
    TT_X(OpenProcessToken), TT_X(OpenThreadToken), TT_X(DuplicateTokenEx), TT_X(DuplicateToken), TT_X(ImpersonateSelf),
    TT_X(RevertToSelf), TT_X(SetThreadToken), TT_X(ImpersonateLoggedOnUser), TT_X(GetTokenInformation), TT_X(SetTokenInformation),
    TT_X(CheckTokenMembership), TT_X(LookupPrivilegeValueW), TT_X(LookupPrivilegeValueA), TT_X(LookupPrivilegeNameW),
    TT_X(AdjustTokenPrivileges), TT_X(PrivilegeCheck), TT_X(AllocateAndInitializeSid), TT_X(FreeSid), TT_X(InitializeSid),
    TT_X(GetSidLengthRequired), TT_X(GetLengthSid), TT_X(IsValidSid), TT_X(EqualSid), TT_X(EqualPrefixSid), TT_X(CopySid),
    TT_X(GetSidSubAuthority), TT_X(GetSidSubAuthorityCount), TT_X(GetSidIdentifierAuthority), TT_X(IsWellKnownSid),
    TT_X(CreateWellKnownSid), TT_X(ConvertSidToStringSidW), TT_X(ConvertSidToStringSidA), TT_X(ConvertStringSidToSidW),
    TT_X(ConvertStringSidToSidA), TT_X(LookupAccountSidW), TT_X(LookupAccountSidA), TT_X(LookupAccountNameW),
    TT_X(InitializeSecurityDescriptor), TT_X(IsValidSecurityDescriptor), TT_X(GetSecurityDescriptorLength),
    TT_X(SetSecurityDescriptorDacl), TT_X(GetSecurityDescriptorDacl), TT_X(SetSecurityDescriptorOwner),
    TT_X(SetSecurityDescriptorGroup), TT_X(SetSecurityDescriptorSacl), TT_X(InitializeAcl), TT_X(AddAccessAllowedAce),
    TT_X(AddAccessAllowedAceEx), TT_X(AddAccessDeniedAce), TT_X(AddMandatoryAce), TT_X(GetAce), TT_X(IsValidAcl),
    TT_X(GetSecurityInfo), TT_X(GetNamedSecurityInfoW), TT_X(GetNamedSecurityInfoA), TT_X(SetSecurityInfo),
    TT_X(SetNamedSecurityInfoW), TT_X(SetKernelObjectSecurity), TT_X(SetFileSecurityW), TT_X(GetFileSecurityW), TT_X(GetFileSecurityA),
    TT_X(ConvertStringSecurityDescriptorToSecurityDescriptorW), TT_X(ConvertStringSecurityDescriptorToSecurityDescriptorA),
    TT_X(SetEntriesInAclW), TT_X(EventWrite), TT_X(EventWriteEx), TT_X(EventWriteString), TT_X(EventActivityIdControl),
    TT_X(RegisterTraceGuidsW), TT_X(RegisterTraceGuidsA), TT_X(UnregisterTraceGuids), TT_X(TraceEvent),
    TT_X(GetTraceLoggerHandle), TT_X(GetTraceEnableFlags), TT_X(GetTraceEnableLevel))
/* the pseudo-handle versions in kernelbase */
static WINAPI HANDLE tt_GetCurrentProcessToken(void) { return (HANDLE)(LONG_PTR)-4; }
static WINAPI HANDLE tt_GetCurrentThreadEffectiveToken(void) { return (HANDLE)(LONG_PTR)-6; }
TT_EXPORTS("kernel32", security_k32, TT_X(GetCurrentProcessToken), TT_X(GetCurrentThreadEffectiveToken))
