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
    { 81, NULL, 2, { 1 }, 1, "CONSOLE LOGON", "", 5 },
    { 3, "CO", 3, { 0 }, 1, "CREATOR OWNER", "", 5 },
    { 4, "CG", 3, { 1 }, 1, "CREATOR GROUP", "", 5 },
    { 71, "OW", 3, { 4 }, 1, "OWNER RIGHTS", "", 5 },
    { 7, NULL, 5, { 0 }, 0, "NT AUTHORITY", "", 3 },
    { 9, "NU", 5, { 2 }, 1, "NETWORK", "NT AUTHORITY", 5 },
    { 11, "IU", 5, { 4 }, 1, "INTERACTIVE", "NT AUTHORITY", 5 },
    { 12, "SU", 5, { 6 }, 1, "SERVICE", "NT AUTHORITY", 5 },
    { 13, "AN", 5, { 7 }, 1, "ANONYMOUS LOGON", "NT AUTHORITY", 5 },
    { 15, "ED", 5, { 9 }, 1, "ENTERPRISE DOMAIN CONTROLLERS", "NT AUTHORITY", 5 },
    { 16, "PS", 5, { 10 }, 1, "SELF", "NT AUTHORITY", 5 },
    { 17, "AU", 5, { 11 }, 1, "Authenticated Users", "NT AUTHORITY", 5 },
    { 18, "RC", 5, { 12 }, 1, "RESTRICTED", "NT AUTHORITY", 5 },
    { 54, NULL, 5, { 15 }, 1, "This Organization", "NT AUTHORITY", 5 },
    { 22, "SY", 5, { 18 }, 1, "SYSTEM", "NT AUTHORITY", 5 },
    { 23, "LS", 5, { 19 }, 1, "LOCAL SERVICE", "NT AUTHORITY", 5 },
    { 24, "NS", 5, { 20 }, 1, "NETWORK SERVICE", "NT AUTHORITY", 5 },
    { 70, "WR", 5, { 33 }, 1, "WRITE RESTRICTED", "NT AUTHORITY", 5 },
    { 105, NULL, 5, { 113 }, 1, "Local account", "NT AUTHORITY", 5 },
    { 106, NULL, 5, { 114 }, 1, "Local account and member of Administrators group", "NT AUTHORITY", 5 },
    { 25, NULL, 5, { 32 }, 1, "BUILTIN", "", 3 },
    { 26, "BA", 5, { 32, 544 }, 2, "Administrators", "BUILTIN", 4 },
    { 27, "BU", 5, { 32, 545 }, 2, "Users", "BUILTIN", 4 },
    { 28, "BG", 5, { 32, 546 }, 2, "Guests", "BUILTIN", 4 },
    { 29, "PU", 5, { 32, 547 }, 2, "Power Users", "BUILTIN", 4 },
    { 30, "AO", 5, { 32, 548 }, 2, "Account Operators", "BUILTIN", 4 },
    { 31, "SO", 5, { 32, 549 }, 2, "Server Operators", "BUILTIN", 4 },
    { 32, "PO", 5, { 32, 550 }, 2, "Print Operators", "BUILTIN", 4 },
    { 33, "BO", 5, { 32, 551 }, 2, "Backup Operators", "BUILTIN", 4 },
    { 34, "RE", 5, { 32, 552 }, 2, "Replicator", "BUILTIN", 4 },
    { 35, "RU", 5, { 32, 554 }, 2, "Pre-Windows 2000 Compatible Access", "BUILTIN", 4 },
    { 36, "RD", 5, { 32, 555 }, 2, "Remote Desktop Users", "BUILTIN", 4 },
    { 37, "NO", 5, { 32, 556 }, 2, "Network Configuration Operators", "BUILTIN", 4 },
    { 57, "MU", 5, { 32, 558 }, 2, "Performance Monitor Users", "BUILTIN", 4 },
    { 58, "LU", 5, { 32, 559 }, 2, "Performance Log Users", "BUILTIN", 4 },
    { 61, NULL, 5, { 32, 562 }, 2, "Distributed COM Users", "BUILTIN", 4 },
    { 62, "IS", 5, { 32, 568 }, 2, "IIS_IUSRS", "BUILTIN", 4 },
    { 64, "CY", 5, { 32, 569 }, 2, "Cryptographic Operators", "BUILTIN", 4 },
    { 76, "ER", 5, { 32, 573 }, 2, "Event Log Readers", "BUILTIN", 4 },
    { 78, "CD", 5, { 32, 574 }, 2, "Certificate Service DCOM Access", "BUILTIN", 4 },
    { 95, "RA", 5, { 32, 575 }, 2, "RDS Remote Access Servers", "BUILTIN", 4 },
    { 96, "ES", 5, { 32, 576 }, 2, "RDS Endpoint Servers", "BUILTIN", 4 },
    { 97, "MS", 5, { 32, 577 }, 2, "RDS Management Servers", "BUILTIN", 4 },
    { 99, "HA", 5, { 32, 578 }, 2, "Hyper-V Administrators", "BUILTIN", 4 },
    { 101, "AA", 5, { 32, 579 }, 2, "Access Control Assistance Operators", "BUILTIN", 4 },
    { 102, "RM", 5, { 32, 580 }, 2, "Remote Management Users", "BUILTIN", 4 },
    { 65, NULL, 16, { 0 }, 1, "Untrusted Mandatory Level", "Mandatory Label", 10 },
    { 66, "LW", 16, { 4096 }, 1, "Low Mandatory Level", "Mandatory Label", 10 },
    { 67, "ME", 16, { 8192 }, 1, "Medium Mandatory Level", "Mandatory Label", 10 },
    { 79, "MP", 16, { 8448 }, 1, "Medium Plus Mandatory Level", "Mandatory Label", 10 },
    { 68, "HI", 16, { 12288 }, 1, "High Mandatory Level", "Mandatory Label", 10 },
    { 69, "SI", 16, { 16384 }, 1, "System Mandatory Level", "Mandatory Label", 10 },
    { 103, "AS", 18, { 1 }, 1, "Authentication authority asserted identity", "", 5 },
    { 104, "SS", 18, { 2 }, 1, "Service asserted identity", "", 5 },
    { 84, "AC", 15, { 2, 1 }, 2, "ALL APPLICATION PACKAGES", "APPLICATION PACKAGE AUTHORITY", 5 },
    /* bug: WinCapabilityInternetClientSid (85) is S-1-15-3-1; it was listed as type 86 */
    { 85, NULL, 15, { 3, 1 }, 2, "Your Internet connection", "APPLICATION PACKAGE AUTHORITY", 5 },
    { 86, NULL, 15, { 3, 2 }, 2, "Your Internet connection, including incoming connections from the Internet", "APPLICATION PACKAGE AUTHORITY", 5 },
    { 87, NULL, 15, { 3, 3 }, 2, "Your home or work networks", "APPLICATION PACKAGE AUTHORITY", 5 },
};
/* SDDL aliases of SIDs relative to the computer's account domain (only the RID is fixed) */
const struct { const char *alias; DWORD rid; } domain_rids[] = {
    { "LA", 500 }, { "LG", 501 }, { "DA", 512 }, { "DU", 513 }, { "DG", 514 }, { "DC", 515 }, { "DD", 516 },
    { "CA", 517 }, { "SA", 518 }, { "EA", 519 }, { "PA", 520 }, { "CN", 522 }, { "AP", 525 }, { "KA", 526 },
    { "EK", 527 }, { "RO", 498 }, { "RS", 553 },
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
/* is a privilege (by LUID) held and enabled in the process token */
bool tt_privilege_enabled(DWORD luid)
{
    tt::ScopedLock l(priv_lock);
    for (auto &p : held_privs()) if (p.luid == luid) return (p.attrs & 2) != 0;
    return false;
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
/* the computer's account domain S-1-5-21-x-y-z (the user's SID without its RID) */
static sid_buf account_domain_sid(void) { return make_sid(5, { 21, machine_part(0), machine_part(1), machine_part(2) }); }
/* account SIDs (WinAccount*Sid) are the given domain SID plus a fixed RID */
static DWORD account_rid(int type)
{
    static const DWORD rids[] = { 500, 501, 502, 512, 513, 514, 515, 516, 517, 518, 519, 520, 553 };   /* types 38..50 */
    if (type >= 38 && type <= 50) return rids[type - 38];
    switch (type) {
    case 75: return 521;    /* WinAccountReadonlyControllersSid */
    case 100: return 522;   /* WinAccountCloneableControllersSid */
    case 107: return 525;   /* WinAccountProtectedUsersSid */
    case 113: return 526;   /* WinAccountKeyAdminsSid */
    case 114: return 527;   /* WinAccountEnterpriseKeyAdminsSid */
    }
    return 0;
}
static WINAPI BOOL tt_CreateWellKnownSid(int type, const void *domain, void *sid, DWORD *len)
{
    if (!len) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    sid_buf b;
    bool found = false;
    if (DWORD rid = account_rid(type)) {
        /* needs the domain SID (S-1-5-21-...); Windows takes its prefix up to four sub-authorities */
        const BYTE *d = (const BYTE *)domain;
        if (!sid_valid(d) || d[1] < 1 || d[1] > 14) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        memcpy(b.b, d, sid_len(d));
        memcpy(b.b + 8 + 4 * d[1], &rid, 4); b.b[1] = (BYTE)(d[1] + 1);
        found = true;
    }
    else for (const wk &w : known) if (w.type == type) { b = wk_sid(w); found = true; break; }
    if (!found) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    DWORD l = sid_len(b.b);
    if (!sid || *len < l) { *len = l; tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    memcpy(sid, b.b, l); *len = l;
    return TRUE;
}
static char *sid_string(const void *s)
{
    const BYTE *b = (const BYTE *)s;
    uint64_t auth = 0; for (int i = 0; i < 6; i++) auth = (auth << 8) | b[2 + i];
    char buf[256]; int o = auth >> 32 ? snprintf(buf, sizeof buf, "S-1-0x%012llX", (unsigned long long)auth) : snprintf(buf, sizeof buf, "S-1-%llu", (unsigned long long)auth);
    for (int i = 0; i < b[1]; i++) { DWORD v; memcpy(&v, b + 8 + 4 * i, 4); o += snprintf(buf + o, sizeof buf - o, "-%u", v); }
    return strdup(buf);
}
static WINAPI BOOL tt_ConvertSidToStringSidW(const void *s, WCHAR **out)
{
    if (!out) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!sid_valid(s)) { tt_set_last_error(ERROR_INVALID_SID); return FALSE; }
    char *a = sid_string(s); size_t n = strlen(a);
    WCHAR *w = (WCHAR *)tt_local_alloc((n + 1) * 2, false);
    for (size_t i = 0; i <= n; i++) w[i] = (WCHAR)a[i];
    free(a); *out = w;
    return TRUE;
}
static WINAPI BOOL tt_ConvertSidToStringSidA(const void *s, char **out)
{
    if (!out) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!sid_valid(s)) { tt_set_last_error(ERROR_INVALID_SID); return FALSE; }
    char *a = sid_string(s); size_t n = strlen(a);
    char *r = (char *)tt_local_alloc(n + 1, false); memcpy(r, a, n + 1); free(a);
    *out = r;
    return TRUE;
}

/* ------------------------------------------------------------------ SDDL */

#ifndef ERROR_INVALID_ACL
#define ERROR_INVALID_ACL 1336
#endif

/* a number as wcstoul(base 0) reads it: 0x... hex, 0... octal, else decimal; saturates at ULONG_MAX */
static bool sddl_num(const char *&p, uint64_t *v, uint64_t max)
{
    if (!isdigit((unsigned char)*p)) return false;
    int base = 10;
    if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X') && isxdigit((unsigned char)p[2])) { base = 16; p += 2; }
    else if (p[0] == '0') base = 8;
    uint64_t r = 0;
    for (;; p++) {
        int d = isdigit((unsigned char)*p) ? *p - '0' : isxdigit((unsigned char)*p) ? (tolower(*p) - 'a' + 10) : 99;
        if (d >= base) break;
        r = r * base + d;
        if (r > max) r = max + 1;
    }
    *v = r > max ? max : r;
    return true;
}
/* one SID: "S-R-I-S..." (numbers decimal or 0x hex) or a two-letter alias (any case). p moves past it. */
static bool sddl_sid(const char *&p, sid_buf *out)
{
    if ((p[0] == 'S' || p[0] == 's') && p[1] == '-') {
        const char *q = p + 2;
        uint64_t rev, auth, v;
        if (!sddl_num(q, &rev, 0xFFFFFFFFu) || rev != 1 || *q != '-') return false;
        q++;
        if (!sddl_num(q, &auth, 0xFFFFFFFFFFFFull)) return false;
        *out = make_sid(auth, {});
        int n = 0;
        while (q[0] == '-' && isdigit((unsigned char)q[1])) {
            if (n == 15) return false;
            q++; sddl_num(q, &v, 0xFFFFFFFFu);
            DWORD d = (DWORD)v; memcpy(out->b + 8 + 4 * n++, &d, 4);
        }
        if (!n) return false;   /* "S-1-5": no sub-authority */
        out->b[1] = (BYTE)n;
        p = q;
        return true;
    }
    if (!isalpha((unsigned char)p[0]) || !isalpha((unsigned char)p[1])) return false;
    for (const wk &w : known) if (w.alias && !strncasecmp(p, w.alias, 2)) { *out = wk_sid(w); p += 2; return true; }
    for (auto &d : domain_rids) if (!strncasecmp(p, d.alias, 2)) {
        *out = account_domain_sid();
        memcpy(out->b + 8 + 4 * out->b[1], &d.rid, 4); out->b[1]++;
        p += 2;
        return true;
    }
    return false;
}
static WINAPI BOOL tt_ConvertStringSidToSidA(const char *s, void **out)
{
    if (!s || !out) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    sid_buf b;
    const char *p = s;
    if (!sddl_sid(p, &b) || *p) { tt_set_last_error(ERROR_INVALID_SID); return FALSE; }
    DWORD l = sid_len(b.b);
    *out = tt_local_alloc(l, false); memcpy(*out, b.b, l);
    return TRUE;
}
static WINAPI BOOL tt_ConvertStringSidToSidW(const WCHAR *s, void **out)
{
    if (!s || !out) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    char *a = tt_w2u(s, -1); BOOL r = tt_ConvertStringSidToSidA(a, out); free(a); return r;
}

/* access rights by SDDL name; exact combined values first, then single bits */
static const struct { char n[3]; DWORD v; } sddl_rights[] = {
    { "GA", 0x10000000 }, { "GR", 0x80000000 }, { "GW", 0x40000000 }, { "GX", 0x20000000 },
    { "RC", 0x00020000 }, { "SD", 0x00010000 }, { "WD", 0x00040000 }, { "WO", 0x00080000 },
    { "RP", 0x10 }, { "WP", 0x20 }, { "CC", 0x1 }, { "DC", 0x2 }, { "LC", 0x4 }, { "SW", 0x8 }, { "LO", 0x80 },
    { "DT", 0x40 }, { "CR", 0x100 },
    { "FA", 0x1F01FF }, { "FR", 0x120089 }, { "FW", 0x120116 }, { "FX", 0x1200A0 },
    { "KA", 0xF003F }, { "KR", 0x20019 }, { "KW", 0x20006 }, { "KX", 0x20019 },
    { "NR", 0x2 }, { "NW", 0x1 }, { "NX", 0x4 },   /* mandatory label policy (SYSTEM_MANDATORY_LABEL_NO_*_UP) */
};
static const struct { char n[3]; BYTE v; } sddl_ace_flags[] = {   /* in the order Windows prints them */
    { "OI", 0x01 }, { "CI", 0x02 }, { "NP", 0x04 }, { "IO", 0x08 }, { "ID", 0x10 }, { "SA", 0x40 }, { "FA", 0x80 },
};
static const struct { const char *n; BYTE v; } sddl_ace_types[] = {   /* longest names first */
    { "AL", 3 }, { "AU", 2 }, { "ML", 0x11 }, { "OA", 5 }, { "OD", 6 }, { "OU", 7 }, { "OL", 8 }, { "A", 0 }, { "D", 1 },
};
static bool is_object_ace_type(BYTE t) { return t >= 5 && t <= 8; }
static void skip_sp(const char *&p, const char *e) { while (p < e && *p == ' ') p++; }
static bool sddl_guid(const char *p, BYTE *g)
{
    static const int dash[] = { 8, 13, 18, 23 };
    for (int i = 0; i < 36; i++) {
        bool d = i == dash[0] || i == dash[1] || i == dash[2] || i == dash[3];
        if (d ? p[i] != '-' : !isxdigit((unsigned char)p[i])) return false;
    }
    unsigned v[11];
    sscanf(p, "%8x-%4x-%4x-%2x%2x-%2x%2x%2x%2x%2x%2x", &v[0], &v[1], &v[2], &v[3], &v[4], &v[5], &v[6], &v[7], &v[8], &v[9], &v[10]);
    DWORD d1 = v[0]; WORD d2 = (WORD)v[1], d3 = (WORD)v[2];
    memcpy(g, &d1, 4); memcpy(g + 4, &d2, 2); memcpy(g + 6, &d3, 2);
    for (int i = 0; i < 8; i++) g[8 + i] = (BYTE)v[3 + i];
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
        else return ERROR_INVALID_ACL;
        skip_sp(p, e);
    }
    acl.assign(8, 0);
    BYTE rev = 2;
    WORD count = 0;
    while (p < e && *p == '(') {
        p++;
        skip_sp(p, e);
        int t = -1;
        for (auto &at : sddl_ace_types) { size_t l = strlen(at.n); if ((size_t)(e - p) >= l && !strncmp(p, at.n, l)) { t = at.v; p += l; break; } }
        if (t < 0 || p >= e || *p != ';') return ERROR_INVALID_ACL;
        p++;
        BYTE flags = 0;
        skip_sp(p, e);
        while (p < e && *p != ';') {
            bool ok = false;
            for (auto &f : sddl_ace_flags) if (e - p >= 2 && !strncmp(p, f.n, 2)) { flags |= f.v; p += 2; ok = true; break; }
            if (!ok) return ERROR_INVALID_ACL;
        }
        if (p >= e) return ERROR_INVALID_ACL;
        p++;
        DWORD mask = 0;
        skip_sp(p, e);
        while (p < e && *p != ';') {
            uint64_t v;
            if (sddl_num(p, &v, 0xFFFFFFFFu)) { mask |= (DWORD)v; continue; }
            bool ok = false;
            for (auto &r : sddl_rights) if (e - p >= 2 && !strncmp(p, r.n, 2)) { mask |= r.v; p += 2; ok = true; break; }
            if (!ok) return ERROR_INVALID_ACL;
        }
        if (p >= e) return ERROR_INVALID_ACL;
        p++;
        BYTE guids[2][16]; bool has[2] = { false, false };
        for (int g = 0; g < 2; g++) {
            skip_sp(p, e);
            if (p < e && *p != ';') {
                if (!is_object_ace_type((BYTE)t) || e - p < 36 || !sddl_guid(p, guids[g])) return ERROR_INVALID_ACL;
                has[g] = true; p += 36;
                skip_sp(p, e);
            }
            if (p >= e || *p != ';') return ERROR_INVALID_ACL;
            p++;
        }
        skip_sp(p, e);
        sid_buf sid;
        if (!sddl_sid(p, &sid) || p > e) return ERROR_INVALID_ACL;
        skip_sp(p, e);
        if (p >= e || *p != ')') return ERROR_INVALID_ACL;
        p++;
        size_t at = acl.size(), sl = sid_len(sid.b);
        size_t l = 8 + (is_object_ace_type((BYTE)t) ? 4 + 16 * (has[0] + has[1]) : 0) + sl;
        if (at + l > 0xFFFF) return ERROR_INVALID_ACL;
        acl.resize(at + l);
        BYTE *a = &acl[at];
        a[0] = (BYTE)t; a[1] = flags; *(WORD *)(a + 2) = (WORD)l; memcpy(a + 4, &mask, 4);
        BYTE *q = a + 8;
        if (is_object_ace_type((BYTE)t)) {
            DWORD of = (has[0] ? 1 : 0) | (has[1] ? 2 : 0);   /* ACE_OBJECT_TYPE_PRESENT, ACE_INHERITED_OBJECT_TYPE_PRESENT */
            memcpy(q, &of, 4); q += 4;
            for (int g = 0; g < 2; g++) if (has[g]) { memcpy(q, guids[g], 16); q += 16; }
            rev = 4;   /* ACL_REVISION_DS */
        }
        memcpy(q, sid.b, sl);
        count++;
        skip_sp(p, e);
    }
    if (p != e || (*null_acl && count)) return ERROR_INVALID_ACL;
    acl[0] = rev; *(WORD *)&acl[2] = (WORD)acl.size(); *(WORD *)&acl[4] = count;
    return 0;
}
/* the whole descriptor: "O:sid", "G:sid", "D:acl", "S:acl" in any order, each at most once.
 * The result is self-relative, the parts in the order the string has them. */
static DWORD sddl_parse(const char *s, std::vector<BYTE> &sd)
{
    sd.assign(20, 0);
    sd[0] = 1;
    WORD ctrl = 0x8000;   /* SE_SELF_RELATIVE */
    DWORD off[4] = {};    /* owner, group, SACL, DACL */
    unsigned seen = 0;
    while (*s == ' ') s++;
    while (*s) {
        char kind = *s;
        if (s[1] != ':') return ERROR_INVALID_PARAMETER;
        s += 2;
        const char *e = strchr(s, ':');
        e = e ? e - 1 : s + strlen(s);
        if (e < s) return ERROR_INVALID_PARAMETER;
        int slot = kind == 'O' ? 0 : kind == 'G' ? 1 : kind == 'S' ? 2 : kind == 'D' ? 3 : -1;
        if (slot < 0 || (seen & (1u << slot))) return ERROR_INVALID_PARAMETER;
        seen |= 1u << slot;
        if (slot < 2) {
            const char *p = s;
            skip_sp(p, e);
            sid_buf sid;
            if (!sddl_sid(p, &sid) || p > e) return ERROR_INVALID_SID;
            skip_sp(p, e);
            if (p != e) return ERROR_INVALID_SID;
            off[slot] = (DWORD)sd.size();
            sd.insert(sd.end(), sid.b, sid.b + sid_len(sid.b));
        } else {
            std::vector<BYTE> acl;
            bool null_acl;
            if (DWORD err = sddl_acl(s, e, slot == 2, acl, &ctrl, &null_acl)) return err;
            ctrl |= slot == 2 ? 0x10 : 0x4;   /* SE_SACL_PRESENT / SE_DACL_PRESENT */
            if (!null_acl) { off[slot] = (DWORD)sd.size(); sd.insert(sd.end(), acl.begin(), acl.end()); }
        }
        s = e;
    }
    *(WORD *)&sd[2] = ctrl;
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
    *out = b;
    if (len) *len = (ULONG)sd.size();
    return TRUE;
}
static WINAPI BOOL tt_ConvertStringSecurityDescriptorToSecurityDescriptorA(const char *s, DWORD rev, void **out, ULONG *len) { return sddl_to_sd(s, rev, out, len); }
static WINAPI BOOL tt_ConvertStringSecurityDescriptorToSecurityDescriptorW(const WCHAR *s, DWORD rev, void **out, ULONG *len)
{
    char *a = s ? tt_w2u(s, -1) : nullptr;
    BOOL r = sddl_to_sd(a, rev, out, len);
    free(a);
    return r;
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
static WINAPI BOOL tt_AddAccessDeniedAceEx(ACL_ *acl, DWORD rev, DWORD flags, DWORD mask, void *sid) { (void)rev; return add_ace(acl, 1, (BYTE)flags, mask, sid); }
/* SYSTEM_AUDIT_ACE: SUCCESSFUL_ACCESS_ACE_FLAG / FAILED_ACCESS_ACE_FLAG say which accesses are audited */
static WINAPI BOOL tt_AddAuditAccessAceEx(ACL_ *acl, DWORD rev, DWORD flags, DWORD mask, void *sid, BOOL success, BOOL failure)
{ (void)rev; return add_ace(acl, 2, (BYTE)((flags & 0x1F) | (success ? 0x40 : 0) | (failure ? 0x80 : 0)), mask, sid); }
static WINAPI BOOL tt_AddAuditAccessAce(ACL_ *acl, DWORD rev, DWORD mask, void *sid, BOOL success, BOOL failure)
{ return tt_AddAuditAccessAceEx(acl, rev, 0, mask, sid, success, failure); }
static WINAPI BOOL tt_AddMandatoryAce(ACL_ *acl, DWORD rev, DWORD flags, DWORD policy, void *sid) { (void)rev; return add_ace(acl, 0x11, (BYTE)flags, policy, sid); }
static WINAPI BOOL tt_GetAce(ACL_ *acl, DWORD i, void **ace)
{
    if (!acl || i >= acl->AceCount || !ace) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    BYTE *p = (BYTE *)(acl + 1);
    for (DWORD k = 0; k < i; k++) p += *(WORD *)(p + 2);
    *ace = p;
    return TRUE;
}
/* AddAce (RtlAddAce): copies a list of ready-made ACEs in before index `start` (past the end:
 * appended). Object ACE types (5-8) need ACL_REVISION_DS, compound ACEs (4) revision 3; the ACL's
 * revision is raised to the one given. */
static WINAPI BOOL tt_AddAce(ACL_ *acl, DWORD rev, DWORD start, void *list, DWORD list_len)
{
    if (!acl || acl->AclRevision < 2 || acl->AclRevision > 4 || rev > 4 || !list) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    BYTE *l = (BYTE *)list, *p = l;
    WORD n = 0;
    while (p < l + list_len) {
        if (p + 4 > l + list_len || *(WORD *)(p + 2) < 4) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        BYTE type = p[0];
        if ((type >= 5 && type <= 8 && rev < 4) || (type == 4 && rev < 3)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        p += *(WORD *)(p + 2); n++;
    }
    if (p != l + list_len) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    BYTE *end = acl_end(acl);
    if ((size_t)(end - (BYTE *)acl) + list_len > acl->AclSize) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    BYTE *at = (BYTE *)(acl + 1);
    for (DWORD i = 0; i < start && i < acl->AceCount; i++) at += *(WORD *)(at + 2);
    memmove(at + list_len, at, (size_t)(end - at));
    memcpy(at, list, list_len);
    acl->AceCount = (WORD)(acl->AceCount + n);
    if (acl->AclRevision < rev) acl->AclRevision = (BYTE)rev;
    return TRUE;
}
static WINAPI BOOL tt_IsValidAcl(const ACL_ *acl) { return acl && (acl->AclRevision == 2 || acl->AclRevision == 4); }
/* Get/SetSecurityInfo on files and kernel objects: the owner is the user, access is not restricted */
static void *sid_copy_local(const sid_buf &s) { DWORD l = sid_len(s.b); void *p = tt_local_alloc(l, false); memcpy(p, s.b, l); return p; }
/* the security of a registry key as Windows reports it for HKLM\SOFTWARE: owned by Administrators,
 * group SYSTEM, a DACL with SYSTEM and Administrators full control and Users read access. Keys are
 * not access-controlled here; installers check these (MicrosoftEdgeUpdate.exe rolled its install
 * back when the key's owner was the user and its DACL NULL). Self-relative, only the parts asked for. */
std::vector<BYTE> tt_key_security(DWORD what)
{
    sid_buf admins = make_sid(5, { 32, 544 }), system = make_sid(5, { 18 }), users = make_sid(5, { 32, 545 });
    std::vector<BYTE> acl;
    if (what & 4) {
        const struct { const sid_buf *sid; DWORD mask; } aces[] = { { &system, 0xF003F /* KEY_ALL_ACCESS */ }, { &admins, 0xF003F }, { &users, 0x20019 /* KEY_READ */ } };
        acl.assign(8, 0);
        for (auto &a : aces) {
            DWORD l = 8 + sid_len(a.sid->b);
            size_t at = acl.size(); acl.resize(at + l);
            acl[at] = 0; acl[at + 1] = 2 /* CONTAINER_INHERIT_ACE */; *(WORD *)&acl[at + 2] = (WORD)l; *(DWORD *)&acl[at + 4] = a.mask;
            memcpy(&acl[at + 8], a.sid->b, sid_len(a.sid->b));
        }
        acl[0] = 2; *(WORD *)&acl[2] = (WORD)acl.size(); *(WORD *)&acl[4] = 3;
    }
    std::vector<BYTE> sd(20, 0);
    sd[0] = 1;
    WORD control = 0x8000 | ((what & 4) ? 0x4 : 0);   /* SE_SELF_RELATIVE, SE_DACL_PRESENT */
    *(WORD *)&sd[2] = control;
    auto put = [&](int slot, const BYTE *p, size_t n) { *(DWORD *)&sd[4 + 4 * slot] = (DWORD)sd.size(); sd.insert(sd.end(), p, p + n); };
    if (what & 1) put(0, admins.b, sid_len(admins.b));
    if (what & 2) put(1, system.b, sid_len(system.b));
    if (what & 4) put(3, acl.data(), acl.size());
    return sd;
}
static WINAPI DWORD tt_GetSecurityInfo(HANDLE h, int type, DWORD what, void **owner, void **group, void **dacl, void **sacl, void **sd)
{
    (void)h;
    if (type == 4 /* SE_REGISTRY_KEY */ || type == 12 /* SE_REGISTRY_WOW64_32KEY */ || type == 13 /* SE_REGISTRY_WOW64_64KEY */) {
        std::vector<BYTE> k = tt_key_security(what & 7);
        BYTE *b = (BYTE *)tt_local_alloc(k.size(), false);
        memcpy(b, k.data(), k.size());
        const DWORD *off = (const DWORD *)(b + 4);
        if ((what & 1) && owner) *owner = off[0] ? b + off[0] : NULL;
        if ((what & 2) && group) *group = off[1] ? b + off[1] : NULL;
        if ((what & 4) && dacl) *dacl = off[3] ? b + off[3] : NULL;
        if ((what & 8) && sacl) *sacl = NULL;
        if (sd) *sd = b;   /* without sd the owner/DACL still point into b: native leaks it too */
        return 0;
    }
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
/* EFS: Titania's drives are Linux directories without the Encrypting File System, so no file is ever
 * encrypted. DecryptFile on a file or directory that exists succeeds with nothing to do, as on an
 * unencrypted NTFS file (WiX Burn calls it on every file it caches); FileEncryptionStatus reports
 * FILE_SYSTEM_NOT_SUPPORT. */
static BOOL efs_target(const char *f)
{
    if (!f || !*f) { tt_set_last_error(f ? 3 /* ERROR_PATH_NOT_FOUND */ : ERROR_INVALID_PARAMETER); return FALSE; }
    char *u = tt_win_to_unix(f);
    struct stat st;
    bool ok = u && !stat(u, &st);
    free(u);
    if (!ok) { tt_set_last_error(errno == ENOTDIR ? 3 : 2 /* ERROR_FILE_NOT_FOUND */); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_DecryptFileA(const char *f, DWORD reserved) { (void)reserved; return efs_target(f); }
static WINAPI BOOL tt_DecryptFileW(const WCHAR *f, DWORD reserved)
{ char *p = f ? tt_w2u(f, -1) : nullptr; BOOL r = efs_target(p); free(p); (void)reserved; return r; }
static WINAPI BOOL tt_FileEncryptionStatusA(const char *f, DWORD *status)
{
    if (!status) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!efs_target(f)) return FALSE;
    *status = 6;   /* FILE_SYSTEM_NOT_SUPPORT */
    return TRUE;
}
static WINAPI BOOL tt_FileEncryptionStatusW(const WCHAR *f, DWORD *status)
{ char *p = f ? tt_w2u(f, -1) : nullptr; BOOL r = tt_FileEncryptionStatusA(p, status); free(p); return r; }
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
/* MakeAbsoluteSD: a self-relative descriptor split into the header and its four parts; any buffer
 * that is too small makes all sizes report what they need */
static WINAPI BOOL tt_MakeAbsoluteSD(SD_ *rel, SD_ *abs, DWORD *abs_len, void *dacl, DWORD *dacl_len, void *sacl, DWORD *sacl_len,
                                     void *owner, DWORD *owner_len, void *group, DWORD *group_len)
{
    if (!rel || !abs_len || !dacl_len || !sacl_len || !owner_len || !group_len) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (rel->Revision != 1 || !(rel->Control & 0x8000)) { tt_set_last_error(1361 /* ERROR_BAD_DESCRIPTOR_FORMAT */); return FALSE; }
    void *p[4]; sd_parts(rel, &p[0], &p[1], &p[2], &p[3]);
    if (!(rel->Control & 0x4)) p[3] = NULL;
    if (!(rel->Control & 0x10)) p[2] = NULL;
    DWORD need[5] = { (DWORD)sizeof(SD_), p[0] ? sid_len(p[0]) : 0, p[1] ? sid_len(p[1]) : 0,
                      p[2] ? ((ACL_ *)p[2])->AclSize : 0u, p[3] ? ((ACL_ *)p[3])->AclSize : 0u };
    DWORD *have[5] = { abs_len, owner_len, group_len, sacl_len, dacl_len };
    void *buf[5] = { abs, owner, group, sacl, dacl };
    bool fits = true;
    for (int i = 0; i < 5; i++) if (*have[i] < need[i] || (need[i] && !buf[i])) fits = false;
    if (!fits) { for (int i = 0; i < 5; i++) *have[i] = need[i]; tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    for (int i = 1; i < 5; i++) if (need[i]) memcpy(buf[i], p[i - 1], need[i]);
    abs->Revision = 1; abs->Sbz1 = rel->Sbz1; abs->Control = (WORD)(rel->Control & ~0x8000);
    abs->Owner = need[1] ? owner : NULL; abs->Group = need[2] ? group : NULL;
    abs->Sacl = need[3] ? sacl : NULL; abs->Dacl = need[4] ? dacl : NULL;
    for (int i = 0; i < 5; i++) *have[i] = need[i];
    return TRUE;
}
/* GetAclInformation: AclRevisionInformation (1) or AclSizeInformation (2) */
static WINAPI BOOL tt_GetAclInformation(ACL_ *acl, void *info, DWORD len, int cls)
{
    if (!acl || !info) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (cls == 1) {
        if (len < 4) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
        *(DWORD *)info = acl->AclRevision;
        return TRUE;
    }
    if (cls == 2) {
        if (len < 12) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
        DWORD used = (DWORD)(acl_end(acl) - (BYTE *)acl);
        DWORD *o = (DWORD *)info; o[0] = acl->AceCount; o[1] = used; o[2] = acl->AclSize > used ? acl->AclSize - used : 0;
        return TRUE;
    }
    tt_set_last_error(ERROR_INVALID_PARAMETER);
    return FALSE;
}

/* ------------------------------------------------------------------ descriptor -> SDDL */

static void sddl_put_sid(std::string &o, const void *sid)
{
    for (const wk &w : known) if (w.alias) { sid_buf b = wk_sid(w); if (sid_eq(sid, b.b)) { o += w.alias; return; } }
    char *n = sid_string(sid); o += n; free(n);
}
static void sddl_put_rights(std::string &o, DWORD mask, bool label)
{
    if (!mask) return;
    if (label && !(mask & ~7u)) {   /* mandatory label policy */
        if (mask & 2) o += "NR";
        if (mask & 1) o += "NW";
        if (mask & 4) o += "NX";
        return;
    }
    for (auto &r : sddl_rights) if (r.v == mask && strcmp(r.n, "NR") && strcmp(r.n, "NW") && strcmp(r.n, "NX")) { o += r.n; return; }
    static const char *const bits[32] = { "CC", "DC", "LC", "SW", "RP", "WP", "DT", "LO", "CR", 0, 0, 0, 0, 0, 0, 0,
                                          "SD", "RC", "WD", "WO", 0, 0, 0, 0, 0, 0, 0, 0, "GA", "GX", "GW", "GR" };
    for (int i = 0; i < 32; i++) if ((mask & (1u << i)) && !bits[i]) { char b[16]; snprintf(b, sizeof b, "0x%x", mask); o += b; return; }
    for (int i = 0; i < 32; i++) if (mask & (1u << i)) o += bits[i];
}
static bool sddl_put_acl(std::string &o, const ACL_ *acl, WORD ctrl, bool sacl)
{
    if (ctrl & (sacl ? 0x2000 : 0x1000)) o += "P";
    if (ctrl & (sacl ? 0x0200 : 0x0100)) o += "AR";
    if (ctrl & (sacl ? 0x0800 : 0x0400)) o += "AI";
    if (!acl) { o += "NO_ACCESS_CONTROL"; return true; }
    if (acl->AclRevision < 2 || acl->AclRevision > 4 || acl->AclSize < sizeof(ACL_)) return false;
    const BYTE *p = (const BYTE *)(acl + 1), *end = (const BYTE *)acl + acl->AclSize;
    for (WORD i = 0; i < acl->AceCount; i++) {
        if (end - p < 4) return false;
        WORD size = *(const WORD *)(p + 2);
        BYTE type = p[0], flags = p[1];
        if (size < 16 || size > end - p) return false;
        const char *tn = NULL;
        for (auto &t : sddl_ace_types) if (t.v == type) tn = t.n;
        if (!tn) return false;   /* callback/conditional and resource attribute ACEs */
        const BYTE *sid = p + 8;
        const BYTE *guid[2] = { NULL, NULL };
        if (is_object_ace_type(type)) {
            DWORD of; memcpy(&of, p + 8, 4); sid = p + 12;
            if (of & 1) { guid[0] = sid; sid += 16; }
            if (of & 2) { guid[1] = sid; sid += 16; }
        }
        if (sid + 8 > p + size || !sid_valid(sid) || sid + sid_len(sid) > p + size) return false;
        o += "("; o += tn; o += ";";
        for (auto &f : sddl_ace_flags) if (flags & f.v) o += f.n;
        o += ";";
        DWORD mask; memcpy(&mask, p + 4, 4);
        sddl_put_rights(o, mask, type == 0x11);
        o += ";";
        for (int g = 0; g < 2; g++) {
            if (guid[g]) {
                DWORD d1; WORD d2, d3; memcpy(&d1, guid[g], 4); memcpy(&d2, guid[g] + 4, 2); memcpy(&d3, guid[g] + 6, 2);
                const BYTE *q = guid[g] + 8;
                char b[40];
                snprintf(b, sizeof b, "%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x", d1, d2, d3, q[0], q[1], q[2], q[3], q[4], q[5], q[6], q[7]);
                o += b;
            }
            o += ";";
        }
        sddl_put_sid(o, sid);
        o += ")";
        p += size;
    }
    return true;
}
static bool sd_to_sddl(const SD_ *sd, DWORD what, std::string &o, DWORD *err)
{
    void *part[4]; sd_parts(sd, &part[0], &part[1], &part[2], &part[3]);
    if ((what & 1) && part[0]) { if (!sid_valid(part[0])) { *err = ERROR_INVALID_SID; return false; } o += "O:"; sddl_put_sid(o, part[0]); }
    if ((what & 2) && part[1]) { if (!sid_valid(part[1])) { *err = ERROR_INVALID_SID; return false; } o += "G:"; sddl_put_sid(o, part[1]); }
    if ((what & 4) && (sd->Control & 0x4)) { o += "D:"; if (!sddl_put_acl(o, (const ACL_ *)part[3], sd->Control, false)) { *err = ERROR_INVALID_ACL; return false; } }
    if ((what & 8) && (sd->Control & 0x10)) { o += "S:"; if (!sddl_put_acl(o, (const ACL_ *)part[2], sd->Control, true)) { *err = ERROR_INVALID_ACL; return false; } }
    return true;
}
static bool sd_to_sddl_checked(const SD_ *sd, DWORD rev, DWORD what, const void *out, std::string &o)
{
    if (!sd || !out) { tt_set_last_error(ERROR_INVALID_PARAMETER); return false; }
    if (rev != 1) { tt_set_last_error(1305 /* ERROR_UNKNOWN_REVISION */); return false; }
    if (sd->Revision != 1) { tt_set_last_error(1338 /* ERROR_INVALID_SECURITY_DESCR */); return false; }
    DWORD err = 0;
    if (!sd_to_sddl(sd, what, o, &err)) { tt_set_last_error(err); return false; }
    return true;
}
static WINAPI BOOL tt_ConvertSecurityDescriptorToStringSecurityDescriptorW(const SD_ *sd, DWORD rev, DWORD what, WCHAR **out, ULONG *len)
{
    std::string o;
    if (!sd_to_sddl_checked(sd, rev, what, out, o)) return FALSE;
    WCHAR *w = (WCHAR *)tt_local_alloc((o.size() + 1) * 2, false);
    if (!w) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    for (size_t i = 0; i <= o.size(); i++) w[i] = (WCHAR)(BYTE)o.c_str()[i];
    *out = w;
    if (len) *len = (ULONG)o.size() + 1;
    return TRUE;
}
static WINAPI BOOL tt_ConvertSecurityDescriptorToStringSecurityDescriptorA(const SD_ *sd, DWORD rev, DWORD what, char **out, ULONG *len)
{
    std::string o;
    if (!sd_to_sddl_checked(sd, rev, what, out, o)) return FALSE;
    char *a = (char *)tt_local_alloc(o.size() + 1, false);
    if (!a) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    memcpy(a, o.c_str(), o.size() + 1);
    *out = a;
    if (len) *len = (ULONG)o.size() + 1;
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
static WINAPI DWORD tt_GetExplicitEntriesFromAclW(ACL_ *acl, ULONG *count, EXPLICIT_ACCESS_W_ **out)
{
    if (!count || !out) return ERROR_INVALID_PARAMETER;
    *count = 0; *out = NULL;
    if (!acl) return 0;   /* a NULL DACL: no entries */
    std::vector<BYTE *> aces;
    size_t sidbytes = 0;
    BYTE *p = (BYTE *)(acl + 1);
    for (WORD i = 0; i < acl->AceCount; i++, p += *(WORD *)(p + 2)) {
        if (p[1] & 0x10 /* INHERITED_ACE */) continue;
        if (p[0] > 3) continue;   /* allowed, denied, audit, alarm: the SID follows the mask */
        aces.push_back(p);
        sidbytes += (sid_len(p + 8) + 7) & ~7u;
    }
    if (aces.empty()) return 0;
    BYTE *block = (BYTE *)tt_local_alloc(sizeof(EXPLICIT_ACCESS_W_) * aces.size() + sidbytes, true);
    if (!block) return 8 /* ERROR_NOT_ENOUGH_MEMORY */;
    EXPLICIT_ACCESS_W_ *e = (EXPLICIT_ACCESS_W_ *)block;
    BYTE *sids = block + sizeof(EXPLICIT_ACCESS_W_) * aces.size();
    for (size_t i = 0; i < aces.size(); i++) {
        BYTE *a = aces[i];
        DWORD l = sid_len(a + 8);
        memcpy(sids, a + 8, l);
        e[i].grfAccessPermissions = *(DWORD *)(a + 4);
        e[i].grfAccessMode = a[0] == 0 ? GRANT_ACCESS : a[0] == 1 ? DENY_ACCESS : (a[1] & 0x40) ? SET_AUDIT_SUCCESS : SET_AUDIT_FAILURE;
        e[i].grfInheritance = a[1] & 0x1F;
        e[i].Trustee.TrusteeForm = TRUSTEE_IS_SID; e[i].Trustee.TrusteeType = 0 /* TRUSTEE_IS_UNKNOWN */;
        e[i].Trustee.ptstrName = (WCHAR *)sids;
        sids += (l + 7) & ~7u;
    }
    *count = (ULONG)aces.size(); *out = e;
    return 0;
}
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

/* ------------------------------------------------------------------ handles for LSA policies and event sources */

static void scm_destroy(void *p) { (void)p; }
static HANDLE scm_handle(int kind, intptr_t data = 0)
{
    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    o->u.custom.kind = kind; o->u.custom.destroy = scm_destroy; o->u.custom.data = (void *)data;
    return tt_handle_alloc(o);
}
static BOOL close_custom(HANDLE h)
{
    typedef BOOL (WINAPI *ch_t)(HANDLE);
    if (!tt::handle(h, TT_OBJ_CUSTOM)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    return ((ch_t)tt_builtin_lookup("kernel32", "CloseHandle"))(h);
}

/* ------------------------------------------------------------------ LSA policy */

static WINAPI LONG tt_LsaOpenPolicy(void *system, void *attrs, DWORD access, HANDLE *out)
{
    (void)system; (void)attrs; (void)access;
    if (!out) return (LONG)0xC000000D;   /* STATUS_INVALID_PARAMETER */
    *out = scm_handle('L');
    return 0;
}
static WINAPI LONG tt_LsaClose(HANDLE h) { close_custom(h); return 0; }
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

/* ------------------------------------------------------------------ ETW controllers and consumers
 * Titania keeps no trace sessions (no kernel logger, no autologgers, nothing to start one into):
 * listing sessions finds none, controlling or opening a session by name finds no such instance,
 * handles to sessions are never valid, and starting one is not supported. Arguments are checked
 * first, in the order Windows checks them. (Chromium/CEF and its elevated tracing service import
 * these; an unresolved import returned 0 = ERROR_SUCCESS with an unset session handle.) */
#ifndef ERROR_WMI_INSTANCE_NOT_FOUND
#define ERROR_WMI_INSTANCE_NOT_FOUND 4201
#endif
#ifndef ERROR_BAD_LENGTH
#define ERROR_BAD_LENGTH 24
#endif
#ifndef ERROR_NOT_SUPPORTED
#define ERROR_NOT_SUPPORTED 50
#endif
static const DWORD ETP_SIZE = 120;   /* sizeof(EVENT_TRACE_PROPERTIES): WNODE_HEADER (48) + 72 */
static ULONG trace_props_check(const void *props)
{
    if (!props) return ERROR_INVALID_PARAMETER;
    DWORD size; memcpy(&size, props, 4);   /* Wnode.BufferSize */
    return size < ETP_SIZE ? ERROR_BAD_LENGTH : 0;
}
static WINAPI ULONG tt_StartTraceW(ULONG64 *h, const WCHAR *name, void *props)
{
    if (!h || !name || !*name) return ERROR_INVALID_PARAMETER;
    if (ULONG e = trace_props_check(props)) return e;
    *h = 0;
    return ERROR_NOT_SUPPORTED;
}
static WINAPI ULONG tt_StartTraceA(ULONG64 *h, const char *name, void *props)
{
    if (!h || !name || !*name) return ERROR_INVALID_PARAMETER;
    if (ULONG e = trace_props_check(props)) return e;
    *h = 0;
    return ERROR_NOT_SUPPORTED;
}
/* EVENT_TRACE_CONTROL_QUERY 0, STOP 1, UPDATE 2, FLUSH 3, INCREMENT_FILE 4, CONVERT_TO_REALTIME 5 */
static ULONG control_trace(ULONG64 h, bool named, void *props, ULONG code)
{
    if (code > 5) return ERROR_INVALID_PARAMETER;
    if (ULONG e = trace_props_check(props)) return e;
    if (!h && !named) return ERROR_INVALID_PARAMETER;
    return ERROR_WMI_INSTANCE_NOT_FOUND;   /* no session has that handle or name */
}
static WINAPI ULONG tt_ControlTraceW(ULONG64 h, const WCHAR *name, void *props, ULONG code) { return control_trace(h, name && *name, props, code); }
static WINAPI ULONG tt_ControlTraceA(ULONG64 h, const char *name, void *props, ULONG code) { return control_trace(h, name && *name, props, code); }
static WINAPI ULONG tt_QueryTraceW(ULONG64 h, const WCHAR *name, void *props) { return tt_ControlTraceW(h, name, props, 0); }
static WINAPI ULONG tt_QueryTraceA(ULONG64 h, const char *name, void *props) { return tt_ControlTraceA(h, name, props, 0); }
static WINAPI ULONG tt_StopTraceW(ULONG64 h, const WCHAR *name, void *props) { return tt_ControlTraceW(h, name, props, 1); }
static WINAPI ULONG tt_StopTraceA(ULONG64 h, const char *name, void *props) { return tt_ControlTraceA(h, name, props, 1); }
static WINAPI ULONG tt_UpdateTraceW(ULONG64 h, const WCHAR *name, void *props) { return tt_ControlTraceW(h, name, props, 2); }
static WINAPI ULONG tt_UpdateTraceA(ULONG64 h, const char *name, void *props) { return tt_ControlTraceA(h, name, props, 2); }
static WINAPI ULONG tt_FlushTraceW(ULONG64 h, const WCHAR *name, void *props) { return tt_ControlTraceW(h, name, props, 3); }
static WINAPI ULONG tt_FlushTraceA(ULONG64 h, const char *name, void *props) { return tt_ControlTraceA(h, name, props, 3); }
/* QueryAllTraces: every slot must be a properties block; the answer is "no sessions" */
static ULONG query_all_traces(void **props, ULONG count, ULONG *ret)
{
    if (!props || !count || count > 64 || !ret) return ERROR_INVALID_PARAMETER;
    for (ULONG i = 0; i < count; i++) if (ULONG e = trace_props_check(props[i])) return e;
    *ret = 0;
    return 0;
}
static WINAPI ULONG tt_QueryAllTracesW(void **props, ULONG count, ULONG *ret) { return query_all_traces(props, count, ret); }
static WINAPI ULONG tt_QueryAllTracesA(void **props, ULONG count, ULONG *ret) { return query_all_traces(props, count, ret); }
/* EnableTrace(Ex/Ex2): the session handle comes from StartTrace, so none is valid */
static ULONG enable_trace(const GUID *provider, ULONG64 session)
{
    if (!provider || !session) return ERROR_INVALID_PARAMETER;
    return ERROR_INVALID_HANDLE;
}
static WINAPI ULONG tt_EnableTrace(ULONG enable, ULONG flags, ULONG level, const GUID *g, ULONG64 session) { (void)flags; (void)level; return enable > 1 ? ERROR_INVALID_PARAMETER : enable_trace(g, session); }
static WINAPI ULONG tt_EnableTraceEx(const GUID *g, const GUID *src, ULONG64 session, ULONG enable, UCHAR level, ULONG64 any, ULONG64 all, ULONG prop, void *filter)
{ (void)src; (void)level; (void)any; (void)all; (void)prop; (void)filter; return enable > 2 ? ERROR_INVALID_PARAMETER : enable_trace(g, session); }
static WINAPI ULONG tt_EnableTraceEx2(ULONG64 session, const GUID *g, ULONG control, UCHAR level, ULONG64 any, ULONG64 all, ULONG timeout, void *params)
{ (void)level; (void)any; (void)all; (void)timeout; (void)params; return control > 3 ? ERROR_INVALID_PARAMETER : enable_trace(g, session); }
/* consumers: EVENT_TRACE_LOGFILE starts with LogFileName, LoggerName, CurrentTime, BuffersRead, ProcessTraceMode */
struct trace_logfile_ { void *file, *logger; LONGLONG time; ULONG read, mode; };
static const ULONG64 INVALID_PROCESSTRACE = ~0ull;
static ULONG64 open_trace(const trace_logfile_ *lf, bool has_file, const char *file_u)
{
    if (!lf) { tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_PROCESSTRACE; }
    if (lf->mode & 0x100 /* PROCESS_TRACE_MODE_REAL_TIME */) {
        tt_set_last_error(lf->logger ? ERROR_WMI_INSTANCE_NOT_FOUND : ERROR_INVALID_PARAMETER);
        return INVALID_PROCESSTRACE;
    }
    if (!has_file) { tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_PROCESSTRACE; }
    char *u = file_u ? tt_win_to_unix(file_u) : nullptr;
    struct stat st;
    bool exists = u && !stat(u, &st) && S_ISREG(st.st_mode);
    free(u);
    /* reading .etl files is not implemented */
    tt_set_last_error(exists ? ERROR_NOT_SUPPORTED : 2 /* ERROR_FILE_NOT_FOUND */);
    return INVALID_PROCESSTRACE;
}
static WINAPI ULONG64 tt_OpenTraceW(trace_logfile_ *lf)
{
    char *f = lf && lf->file ? tt_w2u((const WCHAR *)lf->file, -1) : nullptr;
    ULONG64 r = open_trace(lf, lf && lf->file, f);
    free(f);
    return r;
}
static WINAPI ULONG64 tt_OpenTraceA(trace_logfile_ *lf) { return open_trace(lf, lf && lf->file, lf ? (const char *)lf->file : nullptr); }
static WINAPI ULONG tt_ProcessTrace(ULONG64 *handles, ULONG count, void *start, void *end)
{
    (void)start; (void)end;
    if (!handles || !count || count > 64) return ERROR_INVALID_PARAMETER;
    return ERROR_INVALID_HANDLE;
}
static WINAPI ULONG tt_CloseTrace(ULONG64 h) { (void)h; return ERROR_INVALID_HANDLE; }
/* TraceSetInformation/TraceQueryInformation: session handle 0 addresses the global classes */
static WINAPI ULONG tt_TraceSetInformation(ULONG64 h, int cls, void *info, ULONG len)
{
    if (!info && len) return ERROR_INVALID_PARAMETER;
    (void)cls;
    return h ? ERROR_INVALID_HANDLE : ERROR_NOT_SUPPORTED;
}
static WINAPI ULONG tt_TraceQueryInformation(ULONG64 h, int cls, void *info, ULONG len, ULONG *ret)
{
    if (!info && len) return ERROR_INVALID_PARAMETER;
    (void)cls; if (ret) *ret = 0;
    return h ? ERROR_INVALID_HANDLE : ERROR_NOT_SUPPORTED;
}
/* WPP's TraceMessage writes to the logger handle a provider's enable callback received
 * (GetTraceLoggerHandle); no session ever enables one */
static CDECL ULONG tt_TraceMessage(ULONG64 logger, ULONG flags, const GUID *g, USHORT num) { (void)logger; (void)flags; (void)g; (void)num; return ERROR_INVALID_HANDLE; }
/* cdecl on x86 like TraceMessage (the SDK declares it without WMIAPI) */
static CDECL ULONG tt_TraceMessageVa(ULONG64 logger, ULONG flags, const GUID *g, USHORT num, void *args) { (void)logger; (void)flags; (void)g; (void)num; (void)args; return ERROR_INVALID_HANDLE; }

TT_EXPORTS("advapi32", etw_control,
    TT_X(StartTraceW), TT_X(StartTraceA), TT_X(ControlTraceW), TT_X(ControlTraceA), TT_X(QueryTraceW), TT_X(QueryTraceA),
    TT_X(StopTraceW), TT_X(StopTraceA), TT_X(UpdateTraceW), TT_X(UpdateTraceA), TT_X(FlushTraceW), TT_X(FlushTraceA),
    TT_X(QueryAllTracesW), TT_X(QueryAllTracesA), TT_X(EnableTrace), TT_X(EnableTraceEx), TT_X(EnableTraceEx2),
    TT_X(OpenTraceW), TT_X(OpenTraceA), TT_X(ProcessTrace), TT_X(CloseTrace), TT_X(TraceSetInformation),
    TT_X(TraceQueryInformation), TT_X(TraceMessage), TT_X(TraceMessageVa))

TT_EXPORTS("advapi32", security,
    TT_X(GetSecurityDescriptorSacl), TT_X(GetSecurityDescriptorOwner), TT_X(GetSecurityDescriptorGroup), TT_X(GetSecurityDescriptorControl), TT_X(SetSecurityDescriptorControl), TT_X(MakeSelfRelativeSD), TT_X(BuildTrusteeWithSidW), TT_X(BuildTrusteeWithNameW), TT_X(BuildExplicitAccessWithNameW), TT_X(GetTrusteeFormW), TT_X(GetTrusteeNameW), TT_X(BuildSecurityDescriptorW), TT_X(MapGenericMask), TT_X(AccessCheck), TT_X(AddConditionalAce), TT_X(CreateRestrictedToken), TT_X(ImpersonateAnonymousToken), TT_X(ImpersonateNamedPipeClient), TT_X(LogonUserW), TT_X(CreateProcessAsUserW), TT_X(CreateProcessWithTokenW), TT_X(LsaOpenPolicy), TT_X(LsaClose), TT_X(LsaFreeMemory), TT_X(LsaAddAccountRights), TT_X(LsaRemoveAccountRights), TT_X(LsaEnumerateAccountRights), TT_X(LsaNtStatusToWinError), TT_X(RegisterEventSourceA), TT_X(ReportEventA),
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
    TT_X(AddAccessAllowedAceEx), TT_X(AddAccessDeniedAce), TT_X(AddAccessDeniedAceEx), TT_X(AddAuditAccessAce), TT_X(AddAuditAccessAceEx), TT_X(AddMandatoryAce), TT_X(AddAce), TT_X(GetAce), TT_X(GetAclInformation), TT_X(MakeAbsoluteSD), TT_X(IsValidAcl),
    TT_X(GetSecurityInfo), TT_X(GetNamedSecurityInfoW), TT_X(GetNamedSecurityInfoA), TT_X(SetSecurityInfo),
    TT_X(SetNamedSecurityInfoW), TT_X(SetKernelObjectSecurity), TT_X(GetExplicitEntriesFromAclW), TT_X(SetFileSecurityW), TT_X(GetFileSecurityW), TT_X(GetFileSecurityA),
    TT_X(DecryptFileA), TT_X(DecryptFileW), TT_X(FileEncryptionStatusA), TT_X(FileEncryptionStatusW),
    TT_X(ConvertStringSecurityDescriptorToSecurityDescriptorW), TT_X(ConvertStringSecurityDescriptorToSecurityDescriptorA),
    TT_X(ConvertSecurityDescriptorToStringSecurityDescriptorW), TT_X(ConvertSecurityDescriptorToStringSecurityDescriptorA),
    TT_X(SetEntriesInAclW), TT_X(EventWrite), TT_X(EventWriteEx), TT_X(EventWriteString), TT_X(EventActivityIdControl),
    TT_X(RegisterTraceGuidsW), TT_X(RegisterTraceGuidsA), TT_X(UnregisterTraceGuids), TT_X(TraceEvent),
    TT_X(GetTraceLoggerHandle), TT_X(GetTraceEnableFlags), TT_X(GetTraceEnableLevel))
/* the pseudo-handle versions in kernelbase */
static WINAPI HANDLE tt_GetCurrentProcessToken(void) { return (HANDLE)(LONG_PTR)-4; }
static WINAPI HANDLE tt_GetCurrentThreadEffectiveToken(void) { return (HANDLE)(LONG_PTR)-6; }
TT_EXPORTS("kernel32", security_k32, TT_X(GetCurrentProcessToken), TT_X(GetCurrentThreadEffectiveToken))
