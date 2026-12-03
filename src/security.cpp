/*
 * advapi32 security: access tokens, SIDs, privileges, account lookup, security descriptors and
 * ACLs, and the ETW entry points programs call unconditionally.
 *
 * The process runs as one desktop user: a per-machine user SID S-1-5-21-a-b-c-1000 derived from
 * /etc/machine-id, the usual default groups, and an elevated administrator's token (the default, like
 * Proton) or with TITANIA_UAC=1 UAC's filtered one (see tt_elevated). Tokens are objects with their own
 * privilege state: duplicates are independent, threads impersonate with real token objects.
 * AdjustTokenPrivileges reports ERROR_NOT_ALL_ASSIGNED for privileges a token does not hold.
 */
#include "titania.h"
#include "fingerprint.h"
#include <string>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <vector>
#include "com.h"
#include <ctype.h>
#include <unistd.h>

struct SD_ { BYTE Revision, Sbz1; WORD Control; void *Owner, *Group, *Sacl, *Dacl; };
struct ACL_ { BYTE AclRevision, Sbz1; WORD AclSize, AceCount, Sbz2; };
struct LUID_ { DWORD lo; LONG hi; };
typedef LONG NTSTATUS_S;
struct GENERIC_MAPPING_ { DWORD GenericRead, GenericWrite, GenericExecute, GenericAll; };
static DWORD map_generic(DWORD m, const GENERIC_MAPPING_ *g)
{
    if (m & 0x80000000) m |= g->GenericRead;
    if (m & 0x40000000) m |= g->GenericWrite;
    if (m & 0x20000000) m |= g->GenericExecute;
    if (m & 0x10000000) m |= g->GenericAll;
    return m & 0x0FFFFFFF;
}
#ifndef ERROR_NO_TOKEN
#define ERROR_NO_TOKEN 1008
#endif

/* Two modes (decision 28 of the out-of-process COM review):
 *  - default (TITANIA_UAC unset or 0): like Proton, programs run as an elevated administrator; launchers,
 *    installers and anti-cheat setups insist on it and Wine-based environments always granted it.
 *  - TITANIA_UAC=1: UAC as on Windows for a member of Administrators: programs start with the filtered
 *    token (Administrators for deny only, medium integrity, the standard privileges); a program whose
 *    manifest asks for requireAdministrator or highestAvailable, a "runas" child (ShellExecute) and a
 *    32-bit installer without a requestedExecutionLevel (UAC's installer detection: "setup", "install",
 *    "update" in the file name) start elevated. Windows shows a consent prompt (ShellExecute) or fails
 *    CreateProcess with ERROR_ELEVATION_REQUIRED; with no security boundary between the processes of one
 *    Linux user, Titania approves every request (CreateProcess too, as Wine does).
 * In both modes a child gets its parent's token unless it is elevated as above, Explorer (COM's
 * ShellWindows, how Chromium and WebView2 start a program "as the user") runs with the filtered token, the
 * builtin msiexec always runs elevated (the Installer service's custom actions), and the compatibility
 * layers decide per program as on Windows: AppCompatFlags\Layers (HKCU, then HKLM; the value named after
 * the program's path) or __COMPAT_LAYER holding RUNASADMIN elevates it, RUNASINVOKER keeps a manifest from
 * elevating it and, in the default mode, starts a program not started by another Titania process with
 * the filtered token (as Explorer on Windows would). */
static bool uac_on(void) { const char *u = getenv("TITANIA_UAC"); return u && *u && strcmp(u, "0"); }
bool tt_elevated = !uac_on();
__thread bool tt_spawn_elevate;
__thread bool tt_spawn_deelevate;

/* the requestedExecutionLevel of a manifest: -1 none, 0 asInvoker, 1 highestAvailable, 2 requireAdministrator */
int tt_manifest_run_level(const char *m, size_t len)
{
    if (!m) return -1;
    std::string x(m, len);
    for (char &c : x) c = (char)tolower((unsigned char)c);
    size_t p = x.find("requestedexecutionlevel");
    if (p == std::string::npos) return -1;
    size_t e = x.find('>', p), l = x.find("level", p + 23);
    if (l == std::string::npos || (e != std::string::npos && l > e)) return -1;
    size_t q = x.find_first_of("\"'", l);
    if (q == std::string::npos || (e != std::string::npos && q > e)) return -1;
    size_t v = q + 1;
    while (v < x.size() && isspace((unsigned char)x[v])) v++;
    if (!x.compare(v, 20, "requireadministrator")) return 2;
    if (!x.compare(v, 16, "highestavailable")) return 1;
    return 0;
}
/* the compatibility layers of the program at win_path: __COMPAT_LAYER and AppCompatFlags\Layers, lower case */
static std::string compat_layers(const WCHAR *win_path)
{
    char cl[256] = "";                                      /* the Windows environment (a child's is its parent's block) */
    typedef DWORD (WINAPI *gev_t)(const char *, char *, DWORD);
    DWORD n = ((gev_t)tt_builtin_lookup("kernel32", "GetEnvironmentVariableA"))("__COMPAT_LAYER", cl, sizeof cl);
    std::string layer = n && n < sizeof cl ? cl : "";
    if (win_path && *win_path) {
        typedef LONG (WINAPI *rgv_t)(HANDLE, const WCHAR *, const WCHAR *, DWORD, DWORD *, void *, DWORD *);
        rgv_t rgv = (rgv_t)tt_builtin_lookup("advapi32", "RegGetValueW");
        static const char key[] = "Software\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Layers";
        WCHAR k[sizeof key];
        for (size_t i = 0; i < sizeof key; i++) k[i] = (WCHAR)key[i];
        const HANDLE roots[2] = { (HANDLE)(ULONG_PTR)0x80000001 /* HKCU */, (HANDLE)(ULONG_PTR)0x80000002 /* HKLM */ };
        for (HANDLE r : roots) {
            WCHAR v[512]; DWORD bytes = sizeof v;
            if (rgv && !rgv(r, k, win_path, 0x2 /* RRF_RT_REG_SZ */, nullptr, v, &bytes)) {
                for (const WCHAR *p = v; *p; p++) layer += (char)(*p < 128 ? *p : '_');
                break;
            }
        }
    }
    for (char &c : layer) c = (char)tolower((unsigned char)c);
    return layer;
}
/* whether the program starting in this process is elevated (process.cpp, once the main image is mapped,
 * before any of its code or DLL entry point runs): see the comment at tt_elevated */
void tt_token_main_image(const WCHAR *win_path, const char *manifest, size_t len)
{
    std::string layer = compat_layers(win_path);
    bool invoker = layer.find("runasinvoker") != std::string::npos, admin = layer.find("runasadmin") != std::string::npos;
    extern void tt_token_refresh_elevation(void);
    if (tt_elevated) {                                      /* the default mode, an elevated parent or runas */
        if (invoker && !tt_spawn_info && !uac_on()) {       /* the per-program switch to the user's token */
            TT_TRACE("UAC: RunAsInvoker: the program starts with the filtered token\n");
            tt_elevated = false;
            tt_token_refresh_elevation();
        }
        return;
    }
    if (invoker) return;
    int level = tt_manifest_run_level(manifest, len);
    bool elevate = level >= 1 || admin;
    if (level < 0 && !TT_64 && win_path) {                  /* installer detection: 32-bit programs without a level */
        const WCHAR *b = win_path;
        for (const WCHAR *p = win_path; *p; p++) if (*p == '\\' || *p == '/') b = p + 1;
        std::string n;
        for (const WCHAR *p = b; *p; p++) n += (char)tolower(*p < 128 ? (int)*p : '_');
        elevate = elevate || n.find("setup") != std::string::npos || n.find("install") != std::string::npos || n.find("update") != std::string::npos;
    }
    if (!elevate) return;
    TT_TRACE("UAC: the program starts elevated (run level %d)\n", level);
    tt_elevated = true;
    tt_token_refresh_elevation();
}
/* the builtin msiexec: elevated in either mode */
void tt_token_elevate_process(void)
{
    if (tt_elevated) return;
    extern void tt_token_refresh_elevation(void);
    tt_elevated = true;
    tt_token_refresh_elevation();
}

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
uint32_t machine_part(int i) { return tt_fp::sid_part(i); }   /* from the machine id (src/fingerprint.cpp) */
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

/* ---- tokens ---- */
struct priv { DWORD luid; const char *name; DWORD attrs; };
const priv privs[] = {   /* what a standard user's token holds, then what an elevated administrator's adds */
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
constexpr int STANDARD_PRIVS = 5, MAX_PRIVS = (int)(sizeof privs / sizeof privs[0]);
const char *const priv_names[] = { NULL, NULL, "SeCreateTokenPrivilege", "SeAssignPrimaryTokenPrivilege", "SeLockMemoryPrivilege",
    "SeIncreaseQuotaPrivilege", "SeMachineAccountPrivilege", "SeTcbPrivilege", "SeSecurityPrivilege", "SeTakeOwnershipPrivilege",
    "SeLoadDriverPrivilege", "SeSystemProfilePrivilege", "SeSystemtimePrivilege", "SeProfileSingleProcessPrivilege",
    "SeIncreaseBasePriorityPrivilege", "SeCreatePagefilePrivilege", "SeCreatePermanentPrivilege", "SeBackupPrivilege",
    "SeRestorePrivilege", "SeShutdownPrivilege", "SeDebugPrivilege", "SeAuditPrivilege", "SeSystemEnvironmentPrivilege",
    "SeChangeNotifyPrivilege", "SeRemoteShutdownPrivilege", "SeUndockPrivilege", "SeSyncAgentPrivilege",
    "SeEnableDelegationPrivilege", "SeManageVolumePrivilege", "SeImpersonatePrivilege", "SeCreateGlobalPrivilege",
    "SeTrustedCredManAccessPrivilege", "SeRelabelPrivilege", "SeIncreaseWorkingSetPrivilege", "SeTimeZonePrivilege",
    "SeCreateSymbolicLinkPrivilege", "SeDelegateSessionUserImpersonatePrivilege" };

struct group_def { sid_buf sid; DWORD attrs; };
int base_groups(group_def *out, bool elevated = tt_elevated)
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
    out[n++] = { make_sid(5, { 32, 544 }), elevated ? 0xFu : 0x10u /* SE_GROUP_USE_FOR_DENY_ONLY */ };
    out[n++] = { make_sid(16, { elevated ? 12288u : 8192u }), 0x60 };   /* High / Medium Mandatory Level (SE_GROUP_INTEGRITY|ENABLED) */
    return n;
}
constexpr int MAX_GROUPS = 16;
/* Every token is the process user's. A token object holds what can differ between tokens: its kind,
 * (TOKEN_TYPE << 8) | impersonation level (TokenPrimary 1 / TokenImpersonation 2, SecurityAnonymous..
 * SecurityDelegation 0-3; IMP_ANONYMOUS: ImpersonateAnonymousToken's ANONYMOUS LOGON token), its
 * privileges and their state, the groups CreateRestrictedToken turned into deny-only ones, its
 * restricting SIDs, owner, primary group and default DACL. OpenProcessToken hands out the one
 * process token (AdjustTokenPrivileges on any handle of it changes it for all); DuplicateToken and
 * CreateRestrictedToken make independent copies; SetThreadToken and impersonation put a token on a
 * thread (tt_thread::imp_token holds a reference). */
constexpr DWORD KIND_PRIMARY = 1u << 8, IMP_ANONYMOUS = 0x10000;
DWORD imp_kind(int level) { return (2u << 8) | (DWORD)level; }
struct token {
    int refs;
    DWORD kind;
    LUID_ id, modified;
    pthread_mutex_t lock;
    int nprivs;
    struct { DWORD luid, attrs; } p[MAX_PRIVS];
    uint32_t deny_only;          /* CreateRestrictedToken SidsToDisable: bit i the group i of base_groups(), bit 31 the user */
    int nrestrict;               /* restricting SIDs (any number: Chromium's sandbox restricts by every SID of its token) */
    std::vector<sid_buf> restrict_sids;
    bool filtered;               /* made by CreateRestrictedToken (TokenHasRestrictions) */
    bool elevated;               /* the full administrator token (else UAC's filtered one): groups, integrity, elevation */
    bool owner_admins;           /* TokenOwner is BUILTIN\Administrators (SetTokenInformation), else the user */
    sid_buf group;               /* TokenPrimaryGroup */
    std::vector<BYTE> *dacl;     /* TokenDefaultDacl set by SetTokenInformation (NULL: the built-in one); empty: none */
    int il;                      /* integrity RID set by SetTokenInformation (only ever lowered), -1: by elevation */
};
/* LUIDs for token ids (AllocateLocallyUniqueId's counter lives in kernel32; these only need to differ) */
uint32_t next_luid(void) { static uint32_t n = 0x10000; return __atomic_add_fetch(&n, 1, __ATOMIC_RELAXED); }
token *token_new(DWORD kind)
{
    token *t = new token();
    t->refs = 1; t->kind = kind; t->il = -1;
    t->id = { next_luid(), 0 }; t->modified = t->id;
    pthread_mutex_init(&t->lock, NULL);
    return t;
}
token *proc_tok;   /* the process token: never freed, so never counted */
void token_ref(token *t) { if (t != proc_tok) __atomic_add_fetch(&t->refs, 1, __ATOMIC_RELAXED); }
void token_unref(token *t)
{
    if (t && t != proc_tok && __atomic_sub_fetch(&t->refs, 1, __ATOMIC_ACQ_REL) == 0) { pthread_mutex_destroy(&t->lock); delete t->dacl; delete t; }
}
/* a copy with the source's state (DuplicateToken, CreateRestrictedToken) */
token *token_copy(token *src, DWORD kind)
{
    token *t = token_new(kind);
    tt::ScopedLock l(src->lock);
    t->nprivs = src->nprivs; memcpy(t->p, src->p, sizeof t->p);
    t->deny_only = src->deny_only; t->nrestrict = src->nrestrict; t->restrict_sids = src->restrict_sids;
    t->filtered = src->filtered; t->elevated = src->elevated; t->owner_admins = src->owner_admins; t->group = src->group; t->il = src->il;
    if (src->dacl) t->dacl = new std::vector<BYTE>(*src->dacl);
    return t;
}
pthread_once_t proc_once = PTHREAD_ONCE_INIT;
void proc_init(void)
{
    token *t = token_new(KIND_PRIMARY);
    t->elevated = tt_elevated;
    t->nprivs = tt_elevated ? MAX_PRIVS : STANDARD_PRIVS;
    for (int i = 0; i < t->nprivs; i++) { t->p[i].luid = privs[i].luid; t->p[i].attrs = privs[i].attrs; }
    t->group = none_group_sid();
    __atomic_store_n(&proc_tok, t, __ATOMIC_RELEASE);
}
token *process_token(void)
{
    token *t = __atomic_load_n(&proc_tok, __ATOMIC_ACQUIRE);
    if (__builtin_expect(!t, 0)) { pthread_once(&proc_once, proc_init); t = proc_tok; }
    return t;
}
}
/* the process token made before the program's elevation was known follows it (tt_token_main_image) */
void tt_token_refresh_elevation(void)
{
    token *t = __atomic_load_n(&proc_tok, __ATOMIC_ACQUIRE);
    if (!t) return;
    tt::ScopedLock l(t->lock);
    t->elevated = tt_elevated;
    t->nprivs = tt_elevated ? MAX_PRIVS : STANDARD_PRIVS;
    for (int i = 0; i < t->nprivs; i++) { t->p[i].luid = privs[i].luid; t->p[i].attrs = privs[i].attrs; }
}
namespace {

/* the thread's impersonation token: imp_token is a token* with a reference, swapped under imp_lock
 * so that another thread reading it (OpenThreadToken) never sees a freed one */
pthread_mutex_t imp_lock = PTHREAD_MUTEX_INITIALIZER;
token *thread_token(tt_thread *t)   /* + a reference, or NULL */
{
    if (!t || !__atomic_load_n(&t->imp_token, __ATOMIC_ACQUIRE)) return nullptr;
    tt::ScopedLock l(imp_lock);
    token *k = (token *)t->imp_token;
    if (k) token_ref(k);
    return k;
}
void set_thread_token(tt_thread *t, token *k)   /* takes over the caller's reference to k */
{
    if (!t) { token_unref(k); return; }
    token *old;
    {
        tt::ScopedLock l(imp_lock);
        old = (token *)t->imp_token;
        /* a thread that has ended keeps no token (bug: SetThreadToken parked a reference on it for good) */
        if (__atomic_load_n(&t->finished, __ATOMIC_ACQUIRE) && k) { token *drop = k; k = nullptr; token_unref(drop); }
        __atomic_store_n(&t->imp_token, (void *)k, __ATOMIC_RELEASE);
    }
    token_unref(old);
}

void token_destroy(void *p) { token_unref((token *)p); }
/* token rights: generic ones mapped (TOKEN_READ, TOKEN_WRITE, TOKEN_EXECUTE, TOKEN_ALL_ACCESS) */
DWORD token_access(DWORD a)
{
    if (a & 0x02000000 /* MAXIMUM_ALLOWED */) a |= 0xF01FF;
    if (a & 0x80000000) a |= 0x20008;
    if (a & 0x40000000) a |= 0x200E0;
    if (a & 0x20000000) a |= 0x20000;
    if (a & 0x10000000) a |= 0xF01FF;
    return a & 0x00FFFFFF & ~0x02000000u;
}
} // namespace
DWORD tt_token_rights(DWORD access) { return token_access(access); }   /* DuplicateHandle (sync.cpp) */
namespace {
/* a handle to t (takes a new reference); its granted rights are the mapped `access` */
HANDLE token_handle(token *t, DWORD access)
{
    token_ref(t);
    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    o->u.custom.kind = 'K'; o->u.custom.destroy = token_destroy; o->u.custom.data = t;
    DWORD a = token_access(access);
    HANDLE h = tt_handle_alloc_access(o, a ? a : 0x80000000u /* nothing granted (0 would read as unrestricted) */);
    if (!h) tt_object_release(o);
    return h;
}
/* the token a handle names (+ a reference); -4 GetCurrentProcessToken, -5 GetCurrentThreadToken,
 * -6 GetCurrentThreadEffectiveToken (the thread's token, else the process's). `need`: the rights the
 * call needs (ERROR_ACCESS_DENIED without them; pseudo handles have all). NULL with the error. */
token *token_of(HANDLE h, DWORD need, DWORD *err)
{
    *err = 0;
    if (h == (HANDLE)(LONG_PTR)-4) { token *t = process_token(); token_ref(t); return t; }
    if (h == (HANDLE)(LONG_PTR)-5 || h == (HANDLE)(LONG_PTR)-6) {
        token *t = thread_token(tt_current());
        if (!t && h == (HANDLE)(LONG_PTR)-6) { t = process_token(); token_ref(t); }
        if (!t) *err = ERROR_NO_TOKEN;
        return t;
    }
    tt::Ref r = tt::handle(h, TT_OBJ_CUSTOM);
    if (!r || r->u.custom.kind != 'K') { *err = ERROR_INVALID_HANDLE; return nullptr; }
    DWORD granted = tt_handle_access(h);
    if (need && granted && (granted & need) != need) { *err = ERROR_ACCESS_DENIED; return nullptr; }
    token *t = (token *)r->u.custom.data;
    token_ref(t);
    return t;
}
struct TokRef {   /* scoped token_of */
    token *t; DWORD err;
    TokRef(HANDLE h, DWORD need = 0) : t(token_of(h, need, &err)) {}
    ~TokRef() { token_unref(t); }
    explicit operator bool() const { return t != nullptr; }
    token *operator->() const { return t; }
    bool fail() const { if (!t) tt_set_last_error(err); return !t; }
};
DWORD token_kind(HANDLE h) { TokRef t(h); return t ? t->kind : 0; }
bool is_token(HANDLE h) { return token_kind(h) != 0; }
bool token_type_imp(const token *t) { return (t->kind >> 8 & 0xFF) == 2; }
/* its integrity RID: what SetTokenInformation set, else High (elevated) or Medium */
DWORD token_il(const token *t) { return t->il >= 0 ? (DWORD)t->il : t->elevated ? 12288u : 8192u; }
}
DWORD tt_process_il(void) { token *t = process_token(); tt::ScopedLock l(t->lock); return token_il(t); }
namespace {
sid_buf token_integrity(const token *t) { return make_sid(16, { token_il(t) }); }
/* the token's groups with what CreateRestrictedToken changed */
int token_groups(const token *t, group_def *out)
{
    int n = base_groups(out, t->elevated);
    for (int i = 0; i < n; i++) if (t->deny_only & (1u << i)) out[i].attrs = (out[i].attrs & ~0x7u) | 0x10;   /* SE_GROUP_USE_FOR_DENY_ONLY */
    if (t->il >= 0) for (int i = 0; i < n; i++) if (out[i].attrs & 0x20 /* SE_GROUP_INTEGRITY */) out[i].sid = token_integrity(t);
    return n;
}
int token_groups(group_def *out) { TokRef t((HANDLE)(LONG_PTR)-6); return token_groups(t.t, out); }
int priv_index(token *t, DWORD luid) { for (int i = 0; i < t->nprivs; i++) if (t->p[i].luid == luid) return i; return -1; }
bool token_priv_enabled(token *t, DWORD luid)
{
    tt::ScopedLock l(t->lock);
    int i = priv_index(t, luid);
    return i >= 0 && (t->p[i].attrs & 2 /* SE_PRIVILEGE_ENABLED */);
}
/* is sid the token's user or an enabled group (deny: deny-only groups count too); anonymous tokens
 * are ANONYMOUS LOGON and Everyone. Restricting SIDs are a second check (token_restricted_match). */
bool token_has_sid(const token *t, const void *sid, bool deny)
{
    if (t->kind & IMP_ANONYMOUS) {
        sid_buf an = make_sid(5, { 7 }), wd = make_sid(1, { 0 });
        return sid_eq(sid, an.b) || sid_eq(sid, wd.b);
    }
    sid_buf u = user_sid();
    if (sid_eq(sid, u.b)) return deny || !(t->deny_only & 0x80000000u);
    group_def g[MAX_GROUPS]; int n = token_groups(t, g);
    for (int i = 0; i < n; i++)
        if (sid_eq(sid, g[i].sid.b) && ((g[i].attrs & 0x4 /* ENABLED */) || (deny && (g[i].attrs & 0x10)))) return true;
    return false;
}
sid_buf token_owner_sid(const token *t) { return t->owner_admins ? make_sid(5, { 32, 544 }) : user_sid(); }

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

} // namespace

static bool acl_ok(const struct ACL_ *acl);
/* ------------------------------------------------------------------ tokens */

/* a thread ends: its impersonation token goes (sync.cpp tt_thread_finished) */
void tt_token_thread_exit(tt_thread *t) { if (t && t->imp_token) set_thread_token(t, nullptr); }

#define ERROR_NO_IMPERSONATION_TOKEN_ 1309
#define ERROR_BAD_IMPERSONATION_LEVEL_ 1346
#define ERROR_CANT_OPEN_ANONYMOUS_ 1347
#define ERROR_BAD_TOKEN_TYPE_ 1349
#define ERROR_NOT_ALL_ASSIGNED_ 1300
#define ERROR_INVALID_OWNER_ 1307
#define ERROR_INVALID_PRIMARY_GROUP_ 1308
static WINAPI BOOL tt_OpenProcessToken(HANDLE p, DWORD access, HANDLE *t)
{
    (void)p;
    if (!t) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    *t = token_handle(process_token(), access);
    if (!*t) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    return TRUE;
}
/* the tt_thread a thread handle names (-2: the calling thread) */
/* ref keeps the thread while the caller uses it */
static tt_thread *thread_of(HANDLE th, tt::Ref &ref)
{
    if (th == (HANDLE)(LONG_PTR)-2) return tt_current();
    ref = tt::handle(th, TT_OBJ_THREAD);
    return ref ? ref->u.thread.t : nullptr;
}
/* a child's primary thread (CreateProcess's thread handle; no tt_thread here), else NULL */
static tt_object *remote_thread(HANDLE th, tt::Ref &ref)
{
    if (!th || (intptr_t)th < 0) return nullptr;
    ref = tt::handle(th, TT_OBJ_THREAD);
    return ref && !ref->u.thread.t && ref->u.thread.proc ? ref.get() : nullptr;
}
namespace { uint32_t token_blob(token *t, uint8_t *buf, uint32_t cap); }
/* OpenThreadToken: the thread's impersonation token (the same token object); ERROR_NO_TOKEN when it has none */
static WINAPI BOOL tt_OpenThreadToken(HANDLE th, DWORD access, BOOL self, HANDLE *t)
{
    (void)self;
    if (!t) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    *t = NULL;
    tt::Ref href; tt_thread *thr = thread_of(th, href);
    tt::Ref rref; tt_object *rthr = !thr ? remote_thread(th, rref) : nullptr;
    if (!thr && !rthr) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    token *k;
    if (rthr) {   /* a child's primary thread: the token SetThreadToken gave it */
        tt::ScopedLock l(imp_lock);
        if ((k = (token *)rthr->u.thread.rtoken)) token_ref(k);
    } else k = thread_token(thr);
    if (!k) { tt_set_last_error(ERROR_NO_TOKEN); return FALSE; }
    if ((k->kind & 0xFF) == 0 /* SecurityAnonymous */) { token_unref(k); tt_set_last_error(ERROR_CANT_OPEN_ANONYMOUS_); return FALSE; }
    *t = token_handle(k, access);
    token_unref(k);
    return TRUE;
}
/* DuplicateTokenEx/NtDuplicateToken: an independent copy; effective_only drops the disabled
 * privileges (and groups), as NtDuplicateToken's EffectiveOnly does. 0 or the error. */
static DWORD duplicate_token(HANDLE src, DWORD access, int level, int type, bool effective_only, HANDLE *out)
{
    DWORD err;
    token *s = token_of(src, 0x2 /* TOKEN_DUPLICATE */, &err);
    if (!s) return err;
    struct Unref { token *k; ~Unref() { token_unref(k); } } u = { s };
    DWORD k = s->kind;
    if (!out) return 998;
    if (type != 1 && type != 2) return ERROR_INVALID_PARAMETER;
    if (level < 0 || level > 3) return ERROR_BAD_IMPERSONATION_LEVEL_;
    /* an impersonation token cannot become one with a higher level, nor a primary one below SecurityImpersonation */
    if ((k >> 8 & 0xFF) == 2 && ((type == 2 && level > (int)(k & 0xFF)) || (type == 1 && (k & 0xFF) < 2))) return ERROR_BAD_IMPERSONATION_LEVEL_;
    token *n = token_copy(s, type == 1 ? KIND_PRIMARY | (k & IMP_ANONYMOUS) : imp_kind(level) | (k & IMP_ANONYMOUS));
    if (effective_only) {
        int m = 0;
        for (int i = 0; i < n->nprivs; i++) if (n->p[i].attrs & 2) n->p[m++] = n->p[i];
        n->nprivs = m;
    }
    /* access 0: the source handle's rights, as Windows */
    DWORD have = tt_handle_access(src);
    *out = token_handle(n, access ? access : (have & 0x00FFFFFF) ? have : 0xF01FF);
    token_unref(n);
    return *out ? 0 : ERROR_NOT_ENOUGH_MEMORY;
}
static WINAPI BOOL tt_DuplicateTokenEx(HANDLE src, DWORD access, void *sa, int level, int type, HANDLE *out)
{
    DWORD e = tt_sa_check(sa);
    if (!e) e = duplicate_token(src, access, level, type, false, out);
    if (e) { tt_set_last_error(e); return FALSE; }
    if (sa) {   /* the new token object keeps the descriptor (bug: it was ignored) */
        tt::Ref r = tt::handle(*out, TT_OBJ_CUSTOM);
        tt_object_created(r.get(), sa);
        if (tt_sa_inherit(sa)) tt_handle_set_flags(*out, 1, 1);
    }
    return TRUE;
}
static WINAPI BOOL tt_DuplicateToken(HANDLE src, int level, HANDLE *out)
{
    return tt_DuplicateTokenEx(src, 0x4 | 0x8 /* TOKEN_IMPERSONATE | TOKEN_QUERY */, NULL, level, 2, out);
}
static WINAPI BOOL tt_ImpersonateSelf(int level)
{
    if (level < 0 || level > 3) { tt_set_last_error(ERROR_BAD_IMPERSONATION_LEVEL_); return FALSE; }
    set_thread_token(tt_current(), token_copy(process_token(), imp_kind(level)));
    return TRUE;
}
static WINAPI BOOL tt_RevertToSelf(void) { set_thread_token(tt_current(), nullptr); return TRUE; }
/* SetThreadToken: NULL thread = the calling one, NULL token = stop impersonating; the thread gets
 * the token object itself */
extern DWORD tt_rthread_set_token(tt_object *t, const uint8_t *blob, uint32_t size);   /* spawn.cpp */
static WINAPI BOOL tt_SetThreadToken(HANDLE *th, HANDLE t)
{
    tt::Ref href; tt_thread *thr = th ? thread_of(*th, href) : tt_current();
    tt::Ref rref; tt_object *rthr = th && !thr ? remote_thread(*th, rref) : nullptr;
    if (!thr && !rthr) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    token *k = nullptr;
    if (t) {
        DWORD err;
        k = token_of(t, 0x4 /* TOKEN_IMPERSONATE */, &err);
        if (!k) { tt_set_last_error(err); return FALSE; }
        if (!token_type_imp(k)) { token_unref(k); tt_set_last_error(ERROR_BAD_TOKEN_TYPE_); return FALSE; }
    }
    /* the primary thread of a child that has not started (Chromium's sandbox: its target's initial token). Not checked
     * here: the handle's THREAD_SET_THREAD_TOKEN (OpenThreadToken: THREAD_QUERY_INFORMATION) right, and OpenThreadToken
     * on it keeps giving this token after the child reverted (Windows: ERROR_NO_TOKEN) - enough for Chromium */
    if (rthr) {
        std::vector<uint8_t> blob(k ? token_blob(k, nullptr, 0) : 0);
        if (k) token_blob(k, blob.data(), (uint32_t)blob.size());
        if (DWORD e = tt_rthread_set_token(rthr, blob.data(), (uint32_t)blob.size())) { token_unref(k); tt_set_last_error(e); return FALSE; }
        token *old;
        { tt::ScopedLock l(imp_lock); old = (token *)rthr->u.thread.rtoken; rthr->u.thread.rtoken = k; }
        token_unref(old);
        return TRUE;
    }
    set_thread_token(thr, k);
    return TRUE;
}
/* ImpersonateLoggedOnUser: a primary token is impersonated through a SecurityImpersonation copy */
static WINAPI BOOL tt_ImpersonateLoggedOnUser(HANDLE t)
{
    TokRef k(t, 0x8 /* TOKEN_QUERY */);
    if (k.fail()) return FALSE;
    /* and TOKEN_DUPLICATE for a primary token, TOKEN_IMPERSONATE for an impersonation one (bug: any handle) */
    DWORD granted = tt_handle_access(t), need = token_type_imp(k.t) ? 0x4 : 0x2;
    if (granted && (granted & need) != need) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    token *imp;
    if (token_type_imp(k.t)) { imp = k.t; token_ref(imp); }
    else imp = token_copy(k.t, imp_kind(2) | (k->kind & IMP_ANONYMOUS));
    set_thread_token(tt_current(), imp);
    return TRUE;
}
static WINAPI BOOL tt_ImpersonateAnonymousToken(HANDLE th)
{
    tt::Ref href; tt_thread *thr = thread_of(th, href);
    if (!thr) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    token *k = token_new(imp_kind(2) | IMP_ANONYMOUS);
    k->group = make_sid(5, { 7 });
    set_thread_token(thr, k);
    return TRUE;
}
/* the client of a named pipe runs as the same user: its token is the process's, impersonated */
static WINAPI BOOL tt_ImpersonateNamedPipeClient(HANDLE pipe)
{
    tt::Ref r = tt::handle(pipe, TT_OBJ_FILE);
    if (!r || !r->u.file.pipe) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    set_thread_token(tt_current(), token_copy(process_token(), imp_kind(2)));
    return TRUE;
}
/* the default DACL of a token: the user (or its owner) and SYSTEM full access, the logon session read
 * and execute, as Windows gives a desktop user; or what SetTokenInformation set */
static std::vector<BYTE> token_default_dacl(token *t)
{
    {
        tt::ScopedLock l(t->lock);
        if (t->dacl) return *t->dacl;
    }
    group_def g[MAX_GROUPS]; int n = token_groups(t, g);
    const sid_buf *logon = nullptr;
    for (int i = 0; i < n; i++) if (g[i].attrs & 0xC0000000) logon = &g[i].sid;
    sid_buf owner = token_owner_sid(t), sys = make_sid(5, { 18 });
    std::vector<BYTE> acl(8, 0);
    auto add = [&](const sid_buf &s, DWORD mask) {
        DWORD l = sid_len(s.b); size_t at = acl.size(); acl.resize(at + 8 + l);
        acl[at] = 0; acl[at + 1] = 0; *(WORD *)&acl[at + 2] = (WORD)(8 + l); memcpy(&acl[at + 4], &mask, 4); memcpy(&acl[at + 8], s.b, l);
        (*(WORD *)&acl[4])++;
    };
    add(owner, 0x10000000 /* GENERIC_ALL */);
    add(sys, 0x10000000);
    if (logon) add(*logon, 0xA0000000 /* GENERIC_READ | GENERIC_EXECUTE */);
    acl[0] = 2; *(WORD *)&acl[2] = (WORD)acl.size();
    return acl;
}
/* one information class into o (o.p NULL: only measure) */
static BOOL token_info(token *tk, int cls, out_buf &o)
{
    DWORD kind = tk->kind;
    switch (cls) {
    case 1: {   /* TokenUser: { SID_AND_ATTRIBUTES } */
        void **hdr = (void **)reserve(o, 2 * sizeof(void *));
        void *s = put_sid(o, (kind & IMP_ANONYMOUS) ? make_sid(5, { 7 }) /* ANONYMOUS LOGON */ : user_sid());
        if (hdr && s) { hdr[0] = s; hdr[1] = 0; if (tk->deny_only & 0x80000000u) *(DWORD *)&hdr[1] = 0x10; }
        return TRUE;
    }
    case 2: case 28: case 11: {   /* TokenGroups / TokenLogonSid / TokenRestrictedSids: { count, SID_AND_ATTRIBUTES[] } */
        std::vector<group_def> g(MAX_GROUPS); int n = 0;
        if (cls == 2) n = token_groups(tk, g.data());
        else if (cls == 28) { group_def all[MAX_GROUPS]; int k = token_groups(tk, all); for (int i = 0; i < k; i++) if (all[i].attrs & 0xC0000000) g[n++] = all[i]; }
        else { tt::ScopedLock l(tk->lock); g.resize(tk->nrestrict + 1); for (int i = 0; i < tk->nrestrict; i++) g[n++] = { tk->restrict_sids[i], 7 }; }
        /* { DWORD count; SID_AND_ATTRIBUTES { PSID; DWORD } [] } at pointer alignment: 8 + 16n on x64, 4 + 8n on x86 */
        DWORD *count = (DWORD *)reserve(o, sizeof(void *) + 2 * sizeof(void *) * n);
        void **slots = count ? (void **)((BYTE *)count + sizeof(void *)) : nullptr;
        for (int i = 0; i < n; i++) {
            void *s = put_sid(o, g[i].sid);
            if (slots && s) { slots[2 * i] = s; slots[2 * i + 1] = 0; *(DWORD *)&slots[2 * i + 1] = g[i].attrs; }
        }
        if (count) *count = (DWORD)n;
        return TRUE;
    }
    case 3: {   /* TokenPrivileges: { count, LUID_AND_ATTRIBUTES[] (12 bytes each) } */
        tt::ScopedLock l(tk->lock);
        int n = tk->nprivs;
        DWORD *p = (DWORD *)reserve(o, 4 + 12 * n, 4);
        if (p) { p[0] = (DWORD)n; for (int i = 0; i < n; i++) { p[1 + 3 * i] = tk->p[i].luid; p[2 + 3 * i] = 0; p[3 + 3 * i] = tk->p[i].attrs; } }
        return TRUE;
    }
    case 4: case 5: {   /* TokenOwner / TokenPrimaryGroup: { PSID } */
        sid_buf s;
        { tt::ScopedLock l(tk->lock); s = cls == 4 ? token_owner_sid(tk) : tk->group; }
        void **hdr = (void **)reserve(o, sizeof(void *));
        void *d = put_sid(o, s);
        if (hdr && d) *hdr = d;
        return TRUE;
    }
    case 6: {   /* TokenDefaultDacl: { PACL } (NULL after SetTokenInformation removed it) */
        std::vector<BYTE> acl = token_default_dacl(tk);
        void **hdr = (void **)reserve(o, sizeof(void *));
        BYTE *a = acl.empty() ? nullptr : (BYTE *)reserve(o, (DWORD)acl.size(), 4);
        if (hdr) *hdr = a;
        if (a) memcpy(a, acl.data(), acl.size());
        return TRUE;
    }
    case 7: {   /* TokenSource */
        BYTE *s = (BYTE *)reserve(o, 16, 4);
        if (s) { memcpy(s, "User32  ", 8); memset(s + 8, 0, 8); s[8] = 0x7a; }
        return TRUE;
    }
    case 8: { DWORD *v = (DWORD *)reserve(o, 4, 4); if (v) *v = kind >> 8 & 0xFF; return TRUE; }   /* TokenType */
    case 9:   /* TokenImpersonationLevel: only for impersonation tokens */
        if ((kind >> 8 & 0xFF) != 2) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        { DWORD *v = (DWORD *)reserve(o, 4, 4); if (v) *v = kind & 0xFF; return TRUE; }
    case 10: {   /* TokenStatistics */
        BYTE *s = (BYTE *)reserve(o, 56, 8);
        if (s) {
            group_def g[MAX_GROUPS];
            memset(s, 0, 56);
            tt::ScopedLock l(tk->lock);
            memcpy(s, &tk->id, 8); *(DWORD *)(s + 8) = 0x3e7 + 0x1000; *(int64_t *)(s + 16) = INT64_MAX;
            *(DWORD *)(s + 24) = kind >> 8 & 0xFF; *(DWORD *)(s + 28) = (kind >> 8 & 0xFF) == 2 ? kind & 0xFF : 0;
            *(DWORD *)(s + 40) = (DWORD)token_groups(tk, g); *(DWORD *)(s + 44) = (DWORD)tk->nprivs; memcpy(s + 48, &tk->modified, 8);
        }
        return TRUE;
    }
    case 12: { DWORD *v = (DWORD *)reserve(o, 4, 4); if (v) *v = 1; return TRUE; }       /* TokenSessionId */
    case 17: { DWORD *v = (DWORD *)reserve(o, 8, 4); if (v) { v[0] = 0x3e7; v[1] = 0; } return TRUE; }   /* TokenOrigin */
    case 18: { DWORD *v = (DWORD *)reserve(o, 4, 4); if (v) *v = tk->elevated ? 2 : 3; return TRUE; }   /* TokenElevationType: Full / Limited (an admin under UAC) */
    case 19: {   /* TokenLinkedToken: the other half of the split token, at SecurityIdentification; a primary token for a
                  * caller with SeTcbPrivilege (LocalSystem: here a process the SCM started, TITANIA_SERVICE), as on Windows */
        HANDLE *v = (HANDLE *)reserve(o, sizeof(HANDLE));
        if (v) {   /* a fresh token: privilege changes of this one do not carry over */
            token *n = token_new(tt_service_name ? KIND_PRIMARY : imp_kind(1));
            n->elevated = !tk->elevated;
            n->nprivs = n->elevated ? MAX_PRIVS : STANDARD_PRIVS;
            for (int i = 0; i < n->nprivs; i++) { n->p[i].luid = privs[i].luid; n->p[i].attrs = privs[i].attrs; }
            n->group = none_group_sid();
            *v = token_handle(n, 0xF01FF); token_unref(n);
        }
        return TRUE;
    }
    case 20: { DWORD *v = (DWORD *)reserve(o, 4, 4); if (v) *v = tk->elevated; return TRUE; }   /* TokenElevation */
    case 21: { DWORD *v = (DWORD *)reserve(o, 4, 4); if (v) { tt::ScopedLock l(tk->lock); *v = tk->filtered; } return TRUE; }   /* TokenHasRestrictions */
    case 23: case 24: case 26: case 29: case 32: {                               /* Virtualization allowed/enabled, UIAccess, IsAppContainer, AppContainerNumber */
        DWORD *v = (DWORD *)reserve(o, 4, 4); if (v) *v = 0; return TRUE;
    }
    case 27: { DWORD *v = (DWORD *)reserve(o, 4, 4); if (v) *v = 1; return TRUE; }       /* TokenMandatoryPolicy: NO_WRITE_UP */
    case 25: {   /* TokenIntegrityLevel: TOKEN_MANDATORY_LABEL */
        void **hdr = (void **)reserve(o, 2 * sizeof(void *));
        void *s = put_sid(o, token_integrity(tk));
        if (hdr && s) { hdr[0] = s; hdr[1] = 0; *(DWORD *)&hdr[1] = 0x60; }
        return TRUE;
    }
    case 31: { void **v = (void **)reserve(o, sizeof(void *)); if (v) *v = NULL; return TRUE; }       /* TokenAppContainerSid: none */
    default:
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
}
static WINAPI BOOL tt_GetTokenInformation(HANDLE t, int cls, void *info, DWORD len, DWORD *ret)
{
    TokRef tk(t, cls == 7 ? 0x10 /* TOKEN_QUERY_SOURCE */ : 0x8 /* TOKEN_QUERY */);
    if (tk.fail()) return FALSE;
    /* the DWORD classes programs ask most (elevation checks), without token_info's frame */
    if (cls == 18 || cls == 20 || cls == 8 || cls == 12) {
        DWORD v = cls == 18 ? (tk->elevated ? 2 : 3) : cls == 20 ? tk->elevated : cls == 8 ? (tk->kind >> 8 & 0xFF) : 1;
        if (ret) *ret = 4;
        if (!info || len < 4) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
        *(DWORD *)info = v;
        return TRUE;
    }
    if (cls == 1 && !(tk->kind & IMP_ANONYMOUS)) {   /* TokenUser, the other common one */
        sid_buf u = user_sid();
        DWORD need = 2 * sizeof(void *) + sid_len(u.b);
        if (ret) *ret = need;
        if (!info || len < need) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
        void **hdr = (void **)info;
        memcpy(hdr + 2, u.b, sid_len(u.b));
        hdr[0] = hdr + 2; hdr[1] = 0;
        if (tk->deny_only & 0x80000000u) *(DWORD *)&hdr[1] = 0x10;
        return TRUE;
    }
    /* a buffer too small stays untouched: the classes with a header and trailing SIDs are measured
     * first unless the buffer holds the largest any of them needs; the others write one block that
     * fits or nothing (TokenLinkedToken opens its handle only when it fits) */
    const DWORD P = sizeof(void *), SA = 2 * P + 4 + 68;   /* a SID_AND_ATTRIBUTES and the largest SID, aligned */
    DWORD bound = cls == 1 || cls == 25 ? SA : cls == 4 || cls == 5 ? P + 4 + 68 : cls == 28 ? P + SA : cls == 2 ? P + 10 * (2 * P + 28) /* base_groups: 10 SIDs of at most 28 bytes */ :
                  cls == 11 || cls == 6 ? 0xFFFFFFFF : 0;
    out_buf o = { (uint8_t *)info, info ? len : 0, 0 };
    if (bound && len < bound) {
        out_buf m = { nullptr, 0, 0 };
        if (!token_info(tk.t, cls, m)) return FALSE;
        if (m.len > len || !info) { if (ret) *ret = m.len; tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    }
    if (!token_info(tk.t, cls, o)) return FALSE;
    if (ret) *ret = o.len;
    if (o.len > o.cap) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    return TRUE;
}
/* SetTokenInformation: the owner (the user or a group with SE_GROUP_OWNER), the primary group (the
 * user or one of its groups), the default DACL; the classes Windows refuses to change are
 * ERROR_INVALID_PARAMETER; the integrity level can be lowered (Chromium's sandbox runs its children at
 * Low or Untrusted), raising it needs SeTcbPrivilege; the rest are accepted and have no effect here
 * (session id, origin, virtualization, mandatory policy) */
static WINAPI BOOL tt_SetTokenInformation(HANDLE t, int cls, void *info, DWORD len)
{
    TokRef tk(t, 0x80 /* TOKEN_ADJUST_DEFAULT */);
    if (tk.fail()) return FALSE;
    switch (cls) {
    case 4: case 5: case 6: {   /* TokenOwner, TokenPrimaryGroup, TokenDefaultDacl: { PSID / PACL } */
        if (len < sizeof(void *)) { tt_set_last_error(ERROR_BAD_LENGTH); return FALSE; }
        if (!info) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
        void *p = *(void **)info;
        if (cls == 6) {
            if (p && !acl_ok((const ACL_ *)p)) { tt_set_last_error(1336 /* ERROR_INVALID_ACL */); return FALSE; }
            tt::ScopedLock l(tk->lock);
            delete tk->dacl;
            tk->dacl = p ? new std::vector<BYTE>((BYTE *)p, (BYTE *)p + ((ACL_ *)p)->AclSize) : new std::vector<BYTE>();
            return TRUE;
        }
        if (!sid_valid(p)) { tt_set_last_error(cls == 4 ? ERROR_INVALID_OWNER_ : ERROR_INVALID_PRIMARY_GROUP_); return FALSE; }
        sid_buf u = user_sid(), ba = make_sid(5, { 32, 544 });
        if (cls == 4) {
            /* the owner: the user, or a group the token holds with SE_GROUP_OWNER (enabled Administrators) */
            bool admins = sid_eq(p, ba.b) && tk->elevated && !(tk->deny_only & (1u << 8));
            if (!sid_eq(p, u.b) && !admins) { tt_set_last_error(ERROR_INVALID_OWNER_); return FALSE; }
            tt::ScopedLock l(tk->lock); tk->owner_admins = admins;
            return TRUE;
        }
        group_def g[MAX_GROUPS]; int n = token_groups(tk.t, g); bool ok = sid_eq(p, u.b);
        for (int i = 0; i < n; i++) if (sid_eq(p, g[i].sid.b) && !(g[i].attrs & 0x60 /* integrity */)) ok = true;
        if (!ok) { tt_set_last_error(ERROR_INVALID_PRIMARY_GROUP_); return FALSE; }
        tt::ScopedLock l(tk->lock); memcpy(tk->group.b, p, sid_len(p));
        return TRUE;
    }
    case 25: {   /* TokenIntegrityLevel: TOKEN_MANDATORY_LABEL { { PSID, Attributes } } */
        if (len < 2 * sizeof(void *)) { tt_set_last_error(ERROR_BAD_LENGTH); return FALSE; }
        if (!info) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
        const BYTE *sid = *(BYTE *const *)info;
        /* a mandatory label SID: S-1-16-<rid> (bug: any SID was accepted and the level never changed) */
        if (!sid_valid(sid) || sid[1] != 1 || memcmp(sid + 2, "\0\0\0\0\0\x10", 6)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        DWORD rid = *(const DWORD *)(sid + 8);
        if (rid > 0x7FFFFFFF) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        bool tcb;
        { TokRef eff((HANDLE)(LONG_PTR)-6); tcb = token_priv_enabled(eff.t, 7 /* SeTcbPrivilege */); }
        tt::ScopedLock l(tk->lock);
        if (rid > token_il(tk.t) && !tcb) { tt_set_last_error(1314 /* ERROR_PRIVILEGE_NOT_HELD */); return FALSE; }
        tk->il = (int)rid;
        return TRUE;
    }
    case 1: case 2: case 3: case 7: case 8: case 9: case 10: case 11: case 13: case 14: case 15: case 16: case 18: case 20: case 21: case 22: case 23:
        tt_set_last_error(ERROR_INVALID_PARAMETER);   /* TokenUser, Groups, Privileges, Source, Type, ... cannot be set */
        return FALSE;
    default:
        if (!info && len) { tt_set_last_error(998); return FALSE; }
        return TRUE;
    }
}
/* CheckTokenMembership: NULL = the thread's impersonation token, else the process's; a token
 * handle must be an impersonation token, as on Windows. Deny-only groups are no membership. */
static WINAPI BOOL tt_CheckTokenMembership(HANDLE t, const void *sid, BOOL *is)
{
    if (is) *is = FALSE;   /* cleared on failure too */
    token *k;
    if (t) { DWORD err; k = token_of(t, 0x8, &err); if (!k) { tt_set_last_error(err); return FALSE; } }
    else if (!(k = thread_token(tt_current()))) k = process_token();   /* checked as its impersonation copy would be (no copy made) */
    struct Unref { token *k; ~Unref() { token_unref(k); } } u = { k };
    if (t && !token_type_imp(k)) { tt_set_last_error(ERROR_NO_IMPERSONATION_TOKEN_); return FALSE; }
    if (!is || !sid_valid(sid)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    *is = token_has_sid(k, sid, false);
    return TRUE;
}

/* CheckTokenMembershipEx (kernelbase, Windows 8): CheckTokenMembership with flags. CTMF_INCLUDE_APPCONTAINER (1)
 * and CTMF_INCLUDE_LPAC (2) only widen the check for AppContainer tokens, which Titania does not create; other bits
 * are ERROR_INVALID_PARAMETER.
 * Bug: it was missing; GameInputRedist.dll (32-bit) called the import stub, which cannot know the stdcall argument
 * bytes of a function Wine's specs do not list, so it returned without popping its 16 bytes and the caller ran on
 * with a shifted stack (a NULL read at gameinputredist.dll+0x586e4). */
static WINAPI BOOL tt_CheckTokenMembershipEx(HANDLE t, const void *sid, DWORD flags, BOOL *is)
{
    if (flags & ~3u) { if (is) *is = FALSE; tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return tt_CheckTokenMembership(t, sid, is);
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
    WCHAR *s = sys ? tt_acp2w(sys, -1) : NULL, *n = name ? tt_acp2w(name, -1) : NULL;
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
/* is a privilege (by LUID) held and enabled in the effective token (the thread's, else the process's) */
bool tt_privilege_enabled(DWORD luid)
{
    TokRef t((HANDLE)(LONG_PTR)-6);
    return t && token_priv_enabled(t.t, luid);
}
static bool priv_enabled(DWORD luid) { return tt_privilege_enabled(luid); }
/* AdjustTokenPrivileges on one token: only privileges the token holds change (the others give
 * ERROR_NOT_ALL_ASSIGNED with success); PreviousState lists the privileges whose state changed,
 * and a PreviousState buffer that is too small fails the call before anything changes.
 * Returns 0, ERROR_NOT_ALL_ASSIGNED or an error that fails the call. */
static DWORD adjust_privileges(token *t, bool disable_all, const DWORD *state, DWORD buflen, DWORD *prev, DWORD *retlen)
{
    tt::ScopedLock l(t->lock);
    DWORD newattrs[MAX_PRIVS]; bool removed[MAX_PRIVS] = {};
    for (int i = 0; i < t->nprivs; i++) newattrs[i] = t->p[i].attrs;
    bool all = true;
    if (disable_all) { for (int i = 0; i < t->nprivs; i++) newattrs[i] &= ~2u; }
    else if (state) {
        for (DWORD k = 0; k < state[0]; k++) {
            DWORD luid = state[1 + 3 * k], attr = state[3 + 3 * k];
            int i = state[2 + 3 * k] ? -1 : priv_index(t, luid);
            if (i < 0) { all = false; continue; }
            if (attr & 0x4 /* SE_PRIVILEGE_REMOVED */) removed[i] = true;
            else newattrs[i] = (newattrs[i] & ~2u) | (attr & 2u);
        }
    }
    int changed = 0;
    for (int i = 0; i < t->nprivs; i++) if (removed[i] || (newattrs[i] & 2) != (t->p[i].attrs & 2)) changed++;
    if (prev) {
        DWORD need = 4 + 12 * (DWORD)changed;
        if (retlen) *retlen = need;
        if (buflen < need) return ERROR_INSUFFICIENT_BUFFER;
        prev[0] = 0;
        for (int i = 0; i < t->nprivs; i++)
            if (removed[i] || (newattrs[i] & 2) != (t->p[i].attrs & 2)) { DWORD *e = prev + 1 + 3 * prev[0]++; e[0] = t->p[i].luid; e[1] = 0; e[2] = t->p[i].attrs; }
    }
    int n = 0;
    for (int i = 0; i < t->nprivs; i++) if (!removed[i]) { t->p[n].luid = t->p[i].luid; t->p[n].attrs = newattrs[i]; n++; }
    if (changed) t->modified = { next_luid(), 0 };
    t->nprivs = n;
    return all ? 0 : ERROR_NOT_ALL_ASSIGNED_;
}
static WINAPI BOOL tt_AdjustTokenPrivileges(HANDLE t, BOOL disable_all, const DWORD *state, DWORD buflen, DWORD *prev, DWORD *retlen)
{
    TokRef k(t, 0x20 /* TOKEN_ADJUST_PRIVILEGES */ | (prev ? 0x8 : 0));
    if (k.fail()) return FALSE;
    if (!disable_all && !state) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (prev && !retlen) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    DWORD e = adjust_privileges(k.t, disable_all, state, buflen, prev, retlen);
    if (e && e != ERROR_NOT_ALL_ASSIGNED_) { tt_set_last_error(e); return FALSE; }
    tt_set_last_error(e);
    return TRUE;
}
/* PrivilegeCheck: a primary token or an impersonation token at SecurityIdentification or above
 * (Windows checks primary ones too, whatever the documentation says); each enabled privilege is
 * marked SE_PRIVILEGE_USED_FOR_ACCESS */
static WINAPI BOOL tt_PrivilegeCheck(HANDLE t, DWORD *set, BOOL *result)
{
    TokRef k(t, 0x8);
    if (k.fail()) return FALSE;
    if (token_type_imp(k.t) && (k->kind & 0xFF) < 1) { tt_set_last_error(ERROR_BAD_IMPERSONATION_LEVEL_); return FALSE; }
    if (!set || !result) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    bool need_all = set[1] & 1 /* PRIVILEGE_SET_ALL_NECESSARY */, any = false, every = true;
    for (DWORD i = 0; i < set[0]; i++) {
        bool on = !set[3 + 3 * i] && token_priv_enabled(k.t, set[2 + 3 * i]);
        if (on) { any = true; set[4 + 3 * i] |= 0x80000000u; } else every = false;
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
    if (type == 21 /* WinLogonIdsSid: S-1-5-5-X-Y */) { const BYTE *b = (const BYTE *)s; DWORD r0; return sid_valid(s) && b[1] == 3 && !memcmp(b + 2, "\0\0\0\0\0\5", 6) && (memcpy(&r0, b + 8, 4), r0 == 5); }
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
    if (*len < l) { *len = l; tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    if (!sid) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }   /* a size that fits but no buffer */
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
static bool sddl_num(const char *&p, uint64_t *v, uint64_t max, bool octal = true)
{
    if (!isdigit((unsigned char)*p)) return false;
    int base = 10;
    if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X') && isxdigit((unsigned char)p[2])) { base = 16; p += 2; }
    else if (p[0] == '0' && octal) base = 8;   /* rights only: SID parts with a leading 0 stay decimal */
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
        if (!sddl_num(q, &rev, 0xFFFFFFFFu, false) || rev != 1 || *q != '-') return false;
        q++;
        if (!sddl_num(q, &auth, 0xFFFFFFFFFFFFull, false)) return false;
        *out = make_sid(auth, {});
        int n = 0;
        while (q[0] == '-' && isdigit((unsigned char)q[1])) {
            if (n == 15) return false;
            q++; sddl_num(q, &v, 0xFFFFFFFFu, false);
            DWORD d = (DWORD)v; memcpy(out->b + 8 + 4 * n++, &d, 4);
        }
        if (!n) return false;   /* "S-1-5": no sub-authority */
        out->b[1] = (BYTE)n;
        p = q;
        return true;
    }
    if (!isalpha((unsigned char)p[0]) || !isalpha((unsigned char)p[1])) return false;
    if (!strncasecmp(p, "UD", 2)) { *out = make_sid(5, { 84, 0, 0, 0, 0, 0 }); p += 2; return true; }   /* SDDL_USER_MODE_DRIVERS */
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
    { "AL", 3 }, { "AU", 2 }, { "ML", 0x11 }, { "OA", 5 }, { "OD", 6 }, { "OU", 7 }, { "OL", 8 },
    { "XA", 9 }, { "XD", 0xA }, { "ZA", 0xB }, { "XU", 0xD }, { "A", 0 }, { "D", 1 },   /* XA/XD/ZA/XU: conditional (callback) ACEs */
};
static bool is_object_ace_type(BYTE t) { return (t >= 5 && t <= 8) || t == 0xB; }
static bool is_callback_ace_type(BYTE t) { return t == 9 || t == 0xA || t == 0xB || t == 0xD; }
namespace cond { bool compile(const char *&p, const char *e, std::vector<BYTE> &bin); bool decompile(const BYTE *b, size_t n, std::string &out); }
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
        std::vector<BYTE> condbin;   /* a conditional ACE: ";(condition)" after the SID */
        if (is_callback_ace_type((BYTE)t) && p < e && *p == ';') {
            p++;
            if (!cond::compile(p, e, condbin)) return ERROR_INVALID_ACL;
            skip_sp(p, e);
        }
        if (p >= e || *p != ')') return ERROR_INVALID_ACL;
        p++;
        size_t at = acl.size(), sl = sid_len(sid.b);
        size_t l = 8 + (is_object_ace_type((BYTE)t) ? 4 + 16 * (has[0] + has[1]) : 0) + sl + condbin.size();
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
        if (!condbin.empty()) memcpy(q + sl, condbin.data(), condbin.size());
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
        /* the next part starts at a "X:" outside parentheses and quotes (conditions may hold ':') */
        {
            int depth = 0; bool q = false; const char *c = s, *next = nullptr;
            for (; *c; c++) {
                if (*c == '"') q = !q;
                else if (!q && *c == '(') depth++;
                else if (!q && *c == ')') depth--;
                else if (!q && !depth && *c == ':' && c > s) { next = c - 1; break; }
            }
            e = next ? next : s + strlen(s);
        }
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
    char user[256] = "user", host[256];
    snprintf(user, sizeof user, "%s", tt_user_name());
    snprintf(host, sizeof host, "%s", tt_fp::computer_name().c_str());   /* GetComputerName's (was the live host name, all of it) */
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
    char *un = tt_w2acp(wn, -1), *ud = tt_w2acp(wd, -1);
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
    const char *u = tt_user_name();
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
/* the setters take absolute descriptors only (bug: a self-relative one got a pointer written into
 * its offsets; Windows fails with ERROR_INVALID_SECURITY_DESCR and leaves it alone) */
static bool sd_settable(SD_ *sd)
{
    if (!sd) return false;
    if (sd->Revision != 1 || (sd->Control & 0x8000 /* SE_SELF_RELATIVE */)) { tt_set_last_error(1338 /* ERROR_INVALID_SECURITY_DESCR */); return false; }
    return true;
}
static WINAPI BOOL tt_SetSecurityDescriptorDacl(SD_ *sd, BOOL present, void *dacl, BOOL defaulted)
{
    if (!sd_settable(sd)) return FALSE;
    sd->Control = (WORD)((sd->Control & ~0x000Cu) | (present ? 0x4 : 0) | (defaulted ? 0x8 : 0));
    sd->Dacl = present ? dacl : NULL;
    return TRUE;
}
static WINAPI BOOL tt_SetSecurityDescriptorOwner(SD_ *sd, void *owner, BOOL def) { if (!sd_settable(sd)) return FALSE; sd->Owner = owner; sd->Control = (WORD)((sd->Control & ~1u) | (def ? 1 : 0)); return TRUE; }
static WINAPI BOOL tt_SetSecurityDescriptorGroup(SD_ *sd, void *grp, BOOL def) { if (!sd_settable(sd)) return FALSE; sd->Group = grp; sd->Control = (WORD)((sd->Control & ~2u) | (def ? 2 : 0)); return TRUE; }
static WINAPI BOOL tt_SetSecurityDescriptorSacl(SD_ *sd, BOOL present, void *sacl, BOOL def) { if (!sd_settable(sd)) return FALSE; sd->Sacl = present ? sacl : NULL; sd->Control = (WORD)((sd->Control & ~0x30u) | (present ? 0x10 : 0) | (def ? 0x20 : 0)); return TRUE; }
static WINAPI BOOL tt_InitializeAcl(ACL_ *acl, DWORD len, DWORD rev)
{
    if (!acl || len < sizeof(ACL_) || (rev != 2 && rev != 4)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    acl->AclRevision = (BYTE)rev; acl->Sbz1 = 0; acl->AclSize = (WORD)len; acl->AceCount = 0; acl->Sbz2 = 0;
    return TRUE;
}
static BYTE *acl_end(ACL_ *acl) { BYTE *p = (BYTE *)(acl + 1); for (WORD i = 0; i < acl->AceCount; i++) p += *(WORD *)(p + 2); return p; }
static BOOL add_ace(ACL_ *acl, BYTE type, BYTE flags, DWORD mask, const void *sid, DWORD rev = 0)
{
    if (!acl || !sid_valid(sid)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    /* a higher ACE revision raises the ACL's, as Windows' RtlAdd*Ace do (bug: it stayed) */
    if (rev > acl->AclRevision && rev <= 4) acl->AclRevision = (BYTE)rev;
    BYTE *e = acl_end(acl); DWORD l = 8 + sid_len(sid);
    if ((size_t)(e - (BYTE *)acl) + l > acl->AclSize) { tt_set_last_error(1344 /* ERROR_ALLOTTED_SPACE_EXCEEDED */); return FALSE; }
    e[0] = type; e[1] = flags; *(WORD *)(e + 2) = (WORD)l; *(DWORD *)(e + 4) = mask; memcpy(e + 8, sid, sid_len(sid));
    acl->AceCount++;
    return TRUE;
}
static WINAPI BOOL tt_AddAccessAllowedAce(ACL_ *acl, DWORD rev, DWORD mask, void *sid) { return add_ace(acl, 0, 0, mask, sid, rev); }
static WINAPI BOOL tt_AddAccessAllowedAceEx(ACL_ *acl, DWORD rev, DWORD flags, DWORD mask, void *sid) { return add_ace(acl, 0, (BYTE)flags, mask, sid, rev); }
static WINAPI BOOL tt_AddAccessDeniedAce(ACL_ *acl, DWORD rev, DWORD mask, void *sid) { return add_ace(acl, 1, 0, mask, sid, rev); }
static WINAPI BOOL tt_AddAccessDeniedAceEx(ACL_ *acl, DWORD rev, DWORD flags, DWORD mask, void *sid) { return add_ace(acl, 1, (BYTE)flags, mask, sid, rev); }
/* SYSTEM_AUDIT_ACE: SUCCESSFUL_ACCESS_ACE_FLAG / FAILED_ACCESS_ACE_FLAG say which accesses are audited */
static WINAPI BOOL tt_AddAuditAccessAceEx(ACL_ *acl, DWORD rev, DWORD flags, DWORD mask, void *sid, BOOL success, BOOL failure)
{ return add_ace(acl, 2, (BYTE)((flags & 0x1F) | (success ? 0x40 : 0) | (failure ? 0x80 : 0)), mask, sid, rev); }
static WINAPI BOOL tt_AddAuditAccessAce(ACL_ *acl, DWORD rev, DWORD mask, void *sid, BOOL success, BOOL failure)
{ return tt_AddAuditAccessAceEx(acl, rev, 0, mask, sid, success, failure); }
/* the policy is NO_WRITE_UP | NO_READ_UP | NO_EXECUTE_UP only (bug: anything was added) */
static WINAPI BOOL tt_AddMandatoryAce(ACL_ *acl, DWORD rev, DWORD flags, DWORD policy, void *sid)
{
    if (policy & ~7u) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return add_ace(acl, 0x11, (BYTE)flags, policy, sid, rev);
}
static WINAPI BOOL tt_GetAce(ACL_ *acl, DWORD i, void **ace)
{
    if (!acl || i >= acl->AceCount || !ace) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    BYTE *p = (BYTE *)(acl + 1);
    for (DWORD k = 0; k < i; k++) p += *(WORD *)(p + 2);
    *ace = p;
    return TRUE;
}
/* DeleteAce (RtlDeleteAce): the ACEs after it move up, the freed bytes are zeroed. clr.dll (the .NET
 * Framework 4) imports it and calls it at every start. */
static WINAPI BOOL tt_DeleteAce(ACL_ *acl, DWORD i)
{
    if (!acl || i >= acl->AceCount) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    BYTE *base = (BYTE *)(acl + 1), *end = (BYTE *)acl + acl->AclSize, *p = base, *at = nullptr;
    for (DWORD k = 0; k < acl->AceCount; k++) {
        if (p + 4 > end || *(WORD *)(p + 2) < 4 || p + *(WORD *)(p + 2) > end) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        if (k == i) at = p;
        p += *(WORD *)(p + 2);
    }
    WORD n = *(WORD *)(at + 2);
    memmove(at, at + n, (size_t)(p - (at + n)));
    memset(p - n, 0, n);
    acl->AceCount--;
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
/* ---- the security of files and kernel objects
 * Files keep the descriptor programs set (SetFileSecurity, SetNamedSecurityInfo, SetSecurityInfo,
 * SetKernelObjectSecurity) in the "user.wine.sd" extended attribute in Wine's layout (see
 * parse_wine_sd), so prefixes moved between Wine and Titania keep it. A file system that cannot
 * keep it (no user xattrs, too large, read-only) keeps nothing and the call still succeeds.
 * Parts never set read as the defaults: the user owns everything, the group is the user's
 * primary group, and a NULL DACL (no restriction; Titania does not enforce file ACLs). Reading or
 * writing the SACL needs SeSecurityPrivilege enabled, as on Windows. Other kernel objects report
 * the defaults. */
#ifndef ERROR_INVALID_OWNER
#define ERROR_INVALID_OWNER 1307
#endif
#ifndef ERROR_INVALID_PRIMARY_GROUP
#define ERROR_INVALID_PRIMARY_GROUP 1308
#endif
#ifndef ERROR_PRIVILEGE_NOT_HELD
#define ERROR_PRIVILEGE_NOT_HELD 1314
#endif
#ifndef ERROR_INVALID_SECURITY_DESCR
#define ERROR_INVALID_SECURITY_DESCR 1338
#endif
static void sd_parts(const SD_ *sd, void **owner, void **group, void **sacl, void **dacl);
static const char SD_XATTR[] = "user.wine.sd";
struct sd_view;
static std::vector<BYTE> build_sd(const sd_view &v, DWORD what);
/* an ACL whose ACEs fit in it: each at least an ACE header and a mask (8 bytes), a multiple of 4,
 * object forms at least 12, and for every type that carries a SID (ace_sid_at) the SID inside the
 * ACE. The inheritance and copy code (ace_put, mapped_acl, inherit_aces) reads exactly that. Bug:
 * only types 0-3, 5-8 and 0x11 were looked into, so a callback ACE with a bad SID or a 4-byte ACE
 * of another type corrupted the heap there (from a program's descriptor or a stored xattr). */
static size_t ace_sid_at(const BYTE *ace);
static bool acl_ok(const ACL_ *acl)
{
    if (acl->AclRevision < 2 || acl->AclRevision > 4 || acl->AclSize < sizeof(ACL_)) return false;
    const BYTE *p = (const BYTE *)(acl + 1), *end = (const BYTE *)acl + acl->AclSize;
    for (WORD i = 0; i < acl->AceCount; i++) {
        if (end - p < 8) return false;
        WORD l = *(const WORD *)(p + 2);
        if (l < 8 || (l & 3) || l > end - p) return false;
        BYTE type = p[0];
        bool object = (type >= 5 && type <= 8) || type == 0xB || type == 0xC || type == 0xF || type == 0x10;
        if (object && l < 12) return false;
        size_t at = ace_sid_at(p);
        if (at && (at + 8 > l || !sid_valid(p + at) || at + sid_len(p + at) > l)) return false;
        p += l;
    }
    return true;
}
/* the parts of a descriptor; a self-relative blob of `len` bytes is checked to stay inside it */
struct sd_view { const BYTE *part[4]; WORD ctrl; };   /* owner, group, SACL, DACL */
static bool view_sd(const SD_ *sd, size_t len, sd_view &v, bool *bad_acl = nullptr)
{
    if (bad_acl) *bad_acl = false;
    if (!sd || sd->Revision != 1) return false;
    if ((sd->Control & 0x8000) && len != (size_t)-1) {
        if (len < 20) return false;
        const DWORD *off = (const DWORD *)((const BYTE *)sd + 4);
        for (int i = 0; i < 4; i++) {
            if (!off[i]) continue;
            if (off[i] < 20 || (size_t)off[i] + 8 > len) return false;   /* size_t: no 32-bit wrap-around */
            const BYTE *q = (const BYTE *)sd + off[i];
            size_t l = i < 2 ? (sid_valid(q) ? sid_len(q) : (size_t)-1) : ((const ACL_ *)q)->AclSize;
            if (l == (size_t)-1 || (size_t)off[i] + l > len) return false;
        }
    }
    void *p[4]; sd_parts(sd, &p[0], &p[1], &p[2], &p[3]);
    for (int i = 0; i < 4; i++) v.part[i] = (const BYTE *)p[i];
    v.ctrl = sd->Control;
    if (!(v.ctrl & 0x4)) v.part[3] = NULL;
    if (!(v.ctrl & 0x10)) v.part[2] = NULL;
    for (int i = 0; i < 2; i++) if (v.part[i] && !sid_valid(v.part[i])) return false;
    for (int i = 2; i < 4; i++) if (v.part[i] && !acl_ok((const ACL_ *)v.part[i])) { if (bad_acl) *bad_acl = true; return false; }
    return true;
}
/* control bits that belong to each part */
/* the SECURITY_INFORMATION bit of each part (owner, group, SACL, DACL) */
static DWORD info_bit(int i) { static const DWORD b[4] = { 1, 2, 8, 4 }; return b[i]; }
static const WORD part_ctrl[4] = { 0x0001, 0x0002, 0x0010 | 0x0020 | 0x0200 | 0x0800 | 0x2000, 0x0004 | 0x0008 | 0x0100 | 0x0400 | 0x1000 };
/* self-relative: header, owner, group, SACL, DACL; only the parts in `what` */
static std::vector<BYTE> build_sd(const sd_view &v, DWORD what)
{
    std::vector<BYTE> sd(20, 0);
    sd[0] = 1;
    WORD ctrl = 0x8000;
    for (int i = 0; i < 4; i++) {
        if (!(what & info_bit(i))) continue;
        ctrl |= v.ctrl & part_ctrl[i];
        const BYTE *p = v.part[i];
        if (!p) continue;
        size_t l = i < 2 ? sid_len(p) : ((const ACL_ *)p)->AclSize;
        *(DWORD *)&sd[4 + 4 * i] = (DWORD)sd.size();
        sd.insert(sd.end(), p, p + l);
    }
    *(WORD *)&sd[2] = ctrl;
    return sd;
}
/* Wine's "user.wine.sd" (server/file.c set_xattr_sd/get_xattr_sd): the bytes { 1, 0 }, then
 * struct security_descriptor { DWORD control, owner_len, group_len, sacl_len, dacl_len }, then the
 * owner, group, SACL and DACL back to back. The attribute is untrusted input: every length and
 * every part is checked before use. Returns the descriptor self-relative, or empty. */
static std::vector<BYTE> parse_wine_sd(const BYTE *b, size_t n, bool *dyn = nullptr)
{
    if (n < 22 || b[0] != 1 || b[1] != 0) return {};
    DWORD hdr[5]; memcpy(hdr, b + 2, sizeof hdr);
    uint64_t total = 22;
    for (int i = 1; i < 5; i++) total += hdr[i];
    if (total > n) return {};
    sd_view v = { { NULL, NULL, NULL, NULL }, (WORD)(hdr[0] & ~0x8000u) };
    size_t at = 22;
    for (int i = 0; i < 4; i++) {   /* the header's order is owner, group, SACL, DACL, as sd_view's */
        DWORD l = hdr[1 + i];
        const BYTE *q = b + at;
        at += l;
        if (!l) continue;
        if (i < 2) { if (l < 8 || !sid_valid(q) || sid_len(q) > l) return {}; }
        else if (l < sizeof(ACL_) || ((const ACL_ *)q)->AclSize > l || !acl_ok((const ACL_ *)q)) return {};
        v.part[i] = q;
    }
    if (!(v.ctrl & 0x10)) v.part[2] = NULL;
    if (!(v.ctrl & 0x4)) v.part[3] = NULL;
    if (dyn) *dyn = (hdr[0] & 0x10000u /* TT_SD_DYNAMIC */) && (v.ctrl & 0x4);
    return build_sd(v, 0xF);
}
static std::vector<BYTE> wine_sd_bytes(const sd_view &v, bool dyn)
{
    std::vector<BYTE> out(22, 0);
    out[0] = 1;
    DWORD hdr[5] = { (DWORD)(v.ctrl & ~0x8000u) | (dyn ? 0x10000u /* TT_SD_DYNAMIC: Titania's own bit above Windows' 16 */ : 0) };
    for (int i = 0; i < 4; i++) {
        const BYTE *p = v.part[i];
        if (!p) continue;
        size_t l = i < 2 ? sid_len(p) : ((const ACL_ *)p)->AclSize;
        hdr[1 + i] = (DWORD)l;
        out.insert(out.end(), p, p + l);
    }
    memcpy(&out[2], hdr, sizeof hdr);
    return out;
}
/* ---- descriptors of new objects and inheritance (SeAssignSecurity)
 * An object made with a descriptor gets the creator's owner and group (else the token's), the
 * creator's DACL when it is present and not defaulted (generic rights mapped to the object's
 * rights), else the ACEs it inherits from its parent, else the token's default DACL. Inheritance
 * as Windows computes it: a non-container child takes the OBJECT_INHERIT ACEs as effective ACEs;
 * a container takes CONTAINER_INHERIT ACEs as effective and still inheritable ones (only effective
 * with NO_PROPAGATE_INHERIT), OBJECT_INHERIT-only ACEs as inherit-only ones; an ACE for CREATOR
 * OWNER / CREATOR GROUP or with generic rights is split into an effective ACE (the owner/group SID,
 * mapped rights) and an inherit-only ACE that keeps passing the original on. Inherited ACEs carry
 * INHERITED_ACE and follow the explicit ones.
 * Files, directories and keys keep their inherited part live: a DACL a program set through
 * SetSecurityInfo/SetNamedSecurityInfo (TT_SD_DYNAMIC in the stored control) or one never set
 * at all is its explicit ACEs plus what the parent passes on now, so a change to a directory's
 * DACL reaches its children as SetNamedSecurityInfo's propagation does on Windows. A DACL set
 * through SetFileSecurity/SetKernelObjectSecurity, protected, or given at creation stays as it was
 * set. Above the topmost stored descriptor a drive looks like a Windows user profile: SYSTEM,
 * Administrators and the user with full control, inherited by everything below. */
#define TT_SD_DYNAMIC 0x10000u
static const GENERIC_MAPPING_ file_mapping = { 0x120089, 0x120116, 0x1200A0, 0x1F01FF };
static const GENERIC_MAPPING_ key_mapping = { 0x20019, 0x20006, 0x20019, 0xF003F };
/* the generic mapping of a kernel object type */
static const GENERIC_MAPPING_ *object_mapping(const tt_object *o)
{
    static const GENERIC_MAPPING_ event = { 0x20001, 0x20002, 0x120000, 0x1F0003 }, mutant = { 0x20001, 0x20000, 0x120000, 0x1F0001 },
        sem = { 0x20001, 0x20002, 0x120000, 0x1F0003 }, timer = { 0x20001, 0x20002, 0x120000, 0x1F0003 },
        section = { 0x20005, 0x20002, 0x20008, 0xF001F }, process = { 0x20410, 0x20B2A, 0x121000, 0x1FFFFF },
        thread = { 0x20048, 0x20037, 0x121800, 0x1FFFFF }, job = { 0x20004, 0x2000B, 0x120000, 0x1F003F }, token = { 0x20008, 0x200E0, 0x20000, 0xF01FF },
        generic = { 0x20000, 0x20000, 0x20000, 0x1F0000 };
    if (!o) return &generic;
    switch (o->type) {
    case TT_OBJ_FILE: return &file_mapping;
    case TT_OBJ_EVENT: return &event;
    case TT_OBJ_MUTEX: return &mutant;
    case TT_OBJ_SEMAPHORE: return &sem;
    case TT_OBJ_TIMER: return &timer;
    case TT_OBJ_MAPPING: return &section;
    case TT_OBJ_PROCESS: return &process;
    case TT_OBJ_THREAD: return &thread;
    case TT_OBJ_KEY: return &key_mapping;
    case TT_OBJ_CUSTOM: return o->u.custom.kind == 'K' ? &token : o->u.custom.kind == 'J' ? &job : &generic;
    default: return &generic;
    }
}
/* where an ACE keeps its SID (0: a type without one) */
static size_t ace_sid_at(const BYTE *ace)
{
    BYTE t = ace[0];
    if (t <= 3 || t == 9 || t == 0xA || t == 0xD || t == 0xE || (t >= 0x11 && t <= 0x14)) return 8;
    if ((t >= 5 && t <= 8) || t == 0xB || t == 0xC || t == 0xF || t == 0x10) {   /* object ACEs: flags, then the GUIDs they announce */
        DWORD of; memcpy(&of, ace + 8, 4);
        return 12 + ((of & 1) ? 16 : 0) + ((of & 2) ? 16 : 0);
    }
    return 0;
}
/* an ACE like `ace` with other flags, mask and (sid: non-NULL) SID */
/* an ACL or ACE that would pass 64 KB while ACLs are built (inheritance doubles generic and
 * CREATOR OWNER ACEs; substituted SIDs lengthen ACEs): set instead of truncating the size (bug:
 * AclSize wrapped and walkers read past the block). Cleared and checked by the callers. */
static __thread bool acl_overflow;
static void ace_put(std::vector<BYTE> &out, WORD &n, const BYTE *ace, BYTE flags, DWORD mask, const BYTE *sid)
{
    WORD len = *(const WORD *)(ace + 2);
    size_t at = ace_sid_at(ace);
    if (!at || !sid) { size_t o = out.size(); out.insert(out.end(), ace, ace + len); out[o + 1] = flags; memcpy(&out[o + 4], &mask, 4); n++; return; }
    const BYTE *old = ace + at;
    if (at + sid_len(old) > len) { size_t o = out.size(); out.insert(out.end(), ace, ace + len); out[o + 1] = flags; n++; return; }   /* acl_ok keeps this out */
    size_t tail = len - at - sid_len(old);   /* callback ACEs: application data after the SID */
    size_t nl = (at + sid_len(sid) + tail + 3) & ~(size_t)3;
    if (nl > 0xFFFF) { acl_overflow = true; return; }
    size_t o = out.size();
    out.resize(o + nl, 0);
    memcpy(&out[o], ace, at);
    out[o + 1] = flags; *(WORD *)&out[o + 2] = (WORD)nl; memcpy(&out[o + 4], &mask, 4);
    memcpy(&out[o + at], sid, sid_len(sid));
    memcpy(&out[o + at + sid_len(sid)], old + sid_len(old), tail);
    n++;
}
static std::vector<BYTE> make_acl(const std::vector<BYTE> &aces, WORD n, BYTE rev = 2)
{
    if (aces.size() > 0xFFFF - 8) { acl_overflow = true; return std::vector<BYTE>(8, 0); }   /* an empty ACL, never used: the caller fails */
    std::vector<BYTE> acl(8, 0);
    acl.insert(acl.end(), aces.begin(), aces.end());
    acl[0] = rev; *(WORD *)&acl[2] = (WORD)acl.size(); *(WORD *)&acl[4] = n;
    return acl;
}
static BYTE acl_rev(const ACL_ *a) { return a && a->AclRevision > 2 ? a->AclRevision : 2; }
/* ACL copy with generic rights mapped in the ACEs that apply to the object (inherit-only ones keep
 * them for their children); drop_inherited: without the INHERITED_ACE ones; clear_inherited: those
 * become explicit */
static std::vector<BYTE> mapped_acl(const ACL_ *acl, const GENERIC_MAPPING_ *map, bool drop_inherited = false, bool clear_inherited = false)
{
    std::vector<BYTE> aces; WORD n = 0;
    const BYTE *p = (const BYTE *)(acl + 1);
    for (WORD i = 0; i < acl->AceCount; i++, p += *(const WORD *)(p + 2)) {
        BYTE f = p[1];
        if ((f & 0x10) && drop_inherited) continue;
        if (clear_inherited) f &= ~0x10;
        DWORD m = *(const DWORD *)(p + 4);
        if (!(f & 0x08) && ace_sid_at(p) && p[0] != 0x11) m = map_generic(m, map) | (m & 0x0FFFFFFF);
        ace_put(aces, n, p, f, m, nullptr);
    }
    return make_acl(aces, n, acl_rev(acl));
}
/* the ACEs a child inherits from its parent's ACL */
static void inherit_aces(const ACL_ *parent, bool container, const BYTE *owner, const BYTE *group, const GENERIC_MAPPING_ *map,
                         std::vector<BYTE> &out, WORD &n)
{
    sid_buf co = make_sid(3, { 0 }), cg = make_sid(3, { 1 });
    const BYTE *p = (const BYTE *)(parent + 1);
    for (WORD i = 0; i < parent->AceCount; i++, p += *(const WORD *)(p + 2)) {
        BYTE f = p[1];
        size_t at = ace_sid_at(p);
        if (!(f & 0x03 /* OBJECT_INHERIT | CONTAINER_INHERIT */) || !at) continue;
        BYTE keep = f & 0xC0;   /* SUCCESSFUL_ACCESS / FAILED_ACCESS of audit ACEs */
        const BYTE *sid = p + at;
        bool creator = sid_eq(sid, co.b) || sid_eq(sid, cg.b);
        const BYTE *sub = sid_eq(sid, co.b) ? owner : sid_eq(sid, cg.b) ? group : sid;
        if (!sub) sub = sid;
        DWORD mask = *(const DWORD *)(p + 4), mapped = p[0] == 0x11 ? mask : map_generic(mask, map) | (mask & 0x0FFFFFFF);
        if (!container) {
            if (f & 0x01) ace_put(out, n, p, keep | 0x10, mapped, sub);
            continue;
        }
        if (!(f & 0x02)) {   /* OBJECT_INHERIT only: inherit-only on a container, for its objects */
            if (!(f & 0x04 /* NO_PROPAGATE */)) ace_put(out, n, p, (f & (0x01 | 0xC0)) | 0x08 | 0x10, mask, nullptr);
            continue;
        }
        if (f & 0x04) { ace_put(out, n, p, keep | 0x10, mapped, sub); continue; }
        if (creator || (mask & 0xF0000000)) {
            ace_put(out, n, p, keep | 0x10, mapped, sub);
            ace_put(out, n, p, (f & (0x03 | 0xC0)) | 0x08 | 0x10, mask, nullptr);
        } else ace_put(out, n, p, (f & (0x03 | 0xC0)) | 0x10, mask, nullptr);
    }
}
/* a DACL as an object has it: NULL DACL, or an ACL; ctrl: its SE_DACL_AUTO_INHERITED/PROTECTED */
struct eff_dacl { bool null = false; std::vector<BYTE> acl; WORD ctrl = 0; };
/* the token's default DACL with the object's rights */
static eff_dacl default_dacl(const GENERIC_MAPPING_ *map)
{
    TokRef t((HANDLE)(LONG_PTR)-6);
    std::vector<BYTE> d = token_default_dacl(t.t);
    eff_dacl e;
    if (d.empty()) { e.null = true; return e; }
    e.acl = mapped_acl((const ACL_ *)d.data(), map);
    return e;
}
/* the DACL of an object from what it has stored and (when that is not final) its parent's */
static bool dacl_final(const BYTE *dacl, bool present, WORD ctrl, bool dyn) { return present && (!dacl || !dyn || (ctrl & 0x1000)); }
static eff_dacl compose_dacl(const BYTE *dacl, bool present, WORD ctrl, bool dyn, const eff_dacl *parent, bool container,
                             const BYTE *owner, const BYTE *group, const GENERIC_MAPPING_ *map)
{
    eff_dacl e;
    if (dacl_final(dacl, present, ctrl, dyn)) {
        e.ctrl = ctrl & 0x1400;
        if (!dacl) e.null = true; else e.acl.assign(dacl, dacl + ((const ACL_ *)dacl)->AclSize);
        return e;
    }
    std::vector<BYTE> aces; WORD n = 0;
    if (present) {   /* the explicit part of a DACL set with SetSecurityInfo */
        const ACL_ *a = (const ACL_ *)dacl; const BYTE *p = (const BYTE *)(a + 1);
        for (WORD i = 0; i < a->AceCount; i++, p += *(const WORD *)(p + 2)) if (!(p[1] & 0x10)) ace_put(aces, n, p, p[1], *(const DWORD *)(p + 4), nullptr);
    }
    WORD explicit_n = n;
    if (parent && !parent->null && !parent->acl.empty()) inherit_aces((const ACL_ *)parent->acl.data(), container, owner, group, map, aces, n);
    if (!present && n == explicit_n) return default_dacl(map);   /* nothing inherited: the creator's default */
    e.acl = make_acl(aces, n, present ? acl_rev((const ACL_ *)dacl) : 2);
    e.ctrl = 0x0400 /* SE_DACL_AUTO_INHERITED */;
    return e;
}
/* the top of every drive: what a Windows user profile directory has */
static eff_dacl profile_root(void)
{
    sid_buf sids[3] = { make_sid(5, { 18 }), make_sid(5, { 32, 544 }), user_sid() };
    std::vector<BYTE> aces; WORD n = 0;
    for (const sid_buf &s : sids) {
        BYTE ace[8 + 68] = { 0, 0x03 /* OBJECT_INHERIT | CONTAINER_INHERIT */ };
        DWORD l = sid_len(s.b), m = 0x1F01FF;
        *(WORD *)(ace + 2) = (WORD)(8 + l); memcpy(ace + 4, &m, 4); memcpy(ace + 8, s.b, l);
        ace_put(aces, n, ace, 0x03, m, nullptr);
    }
    eff_dacl e; e.acl = make_acl(aces, n); e.ctrl = 0x1000;
    return e;
}
/* what a file has stored (empty: nothing); dyn: its DACL's inherited part is live (TT_SD_DYNAMIC) */
struct stored_t { std::vector<BYTE> sd; bool dyn = false; };
static stored_t stored_sd(int fd, const char *upath)
{
    stored_t r;
    BYTE small[512];
    std::vector<BYTE> big;
    BYTE *b = small; size_t cap = sizeof small;
    ssize_t n = fd >= 0 ? fgetxattr(fd, SD_XATTR, b, cap) : getxattr(upath, SD_XATTR, b, cap);
    if (n < 0 && errno == ERANGE) {
        n = fd >= 0 ? fgetxattr(fd, SD_XATTR, NULL, 0) : getxattr(upath, SD_XATTR, NULL, 0);
        if (n > 0 && n <= 65536) { big.resize((size_t)n); b = big.data(); cap = big.size(); n = fd >= 0 ? fgetxattr(fd, SD_XATTR, b, cap) : getxattr(upath, SD_XATTR, b, cap); }
    }
    if (n <= 0 || (size_t)n > cap) return r;
    r.sd = parse_wine_sd(b, (size_t)n, &r.dyn);
    return r;
}
/* writes a file's descriptor in Wine's layout; 0 or the error (a file system that cannot keep it:
 * 0, nothing kept, an older stored descriptor dropped) */
static uint64_t sd_gen;   /* bumped by every descriptor this process stores (the directory DACL cache below) */
static DWORD write_sd(int fd, const char *upath, const sd_view &v, bool dyn)
{
    std::vector<BYTE> out = wine_sd_bytes(v, dyn);
    __atomic_add_fetch(&sd_gen, 1, __ATOMIC_ACQ_REL);   /* cached directory DACLs may be stale now */
    auto put = [&]() { return fd >= 0 ? fsetxattr(fd, SD_XATTR, out.data(), out.size(), 0) : setxattr(upath, SD_XATTR, out.data(), out.size(), 0); };
    int r = put();
    if (r && errno == EACCES) {
        /* user.* xattrs need write permission, which a read-only file (FILE_ATTRIBUTE_READONLY drops
         * the w bits) lacks; on Windows READONLY does not stop WRITE_DAC. The owner lends itself u+w. */
        struct stat st;
        if (!(fd >= 0 ? fstat(fd, &st) : stat(upath, &st)) && st.st_uid == geteuid() && S_ISREG(st.st_mode) && !(st.st_mode & S_IWUSR)) {
            mode_t m = st.st_mode & 07777;
            if (!(fd >= 0 ? fchmod(fd, m | S_IWUSR) : chmod(upath, m | S_IWUSR))) {
                r = put();
                int e = errno;
                if (fd >= 0) fchmod(fd, m); else chmod(upath, m);
                errno = e;
            }
        }
    }
    if (!r) return 0;
    int e = errno;
    switch (e) {
    case ENOTSUP: case EPERM: case EACCES: case ENOSPC: case E2BIG: case ERANGE: case EROFS: case EDQUOT: {
        static int warned;
        if (!warned++) tt_log("security: cannot keep a file's security descriptor (%s); it is not stored\n", strerror(e));
        if (fd >= 0) fremovexattr(fd, SD_XATTR); else removexattr(upath, SD_XATTR);
        return 0;
    }
    }
    return tt_errno_to_win(e);
}
/* the final descriptor from its parts: only those in `what`. LABEL_SECURITY_INFORMATION (0x10)
 * without the SACL: a SACL of only the mandatory label ACEs, or none; `label` gives the label of a
 * token (its creator's integrity, NO_WRITE_UP) */
static std::vector<BYTE> finish_sd(sd_view v, DWORD what, const sid_buf *label)
{
    std::vector<BYTE> lab;
    if ((what & 0x10) && (!(what & 8) || label)) {
        bool had = !label && (v.ctrl & 0x10) && v.part[2];   /* a SACL without labels reads as present and empty */
        lab.assign(8, 0);
        WORD n = 0;
        auto add = [&](const BYTE *ace, size_t l) { lab.insert(lab.end(), ace, ace + l); n++; };
        if (label) {
            BYTE ace[8 + 68] = { 0x11 /* SYSTEM_MANDATORY_LABEL_ACE_TYPE */, 0 };
            DWORD sl = sid_len(label->b), mask = 1 /* SYSTEM_MANDATORY_LABEL_NO_WRITE_UP */;
            *(WORD *)(ace + 2) = (WORD)(8 + sl); memcpy(ace + 4, &mask, 4); memcpy(ace + 8, label->b, sl);
            add(ace, 8 + sl);
        } else if (const ACL_ *sacl = (const ACL_ *)v.part[2]) {
            const BYTE *p = (const BYTE *)(sacl + 1);
            for (WORD i = 0; i < sacl->AceCount; i++, p += *(const WORD *)(p + 2)) if (p[0] == 0x11) add(p, *(const WORD *)(p + 2));
        }
        lab[0] = had || (v.part[2] && !label) ? acl_rev((const ACL_ *)v.part[2]) : 2; *(WORD *)&lab[2] = (WORD)lab.size(); *(WORD *)&lab[4] = n;
        v.ctrl &= (WORD)~part_ctrl[2];
        if (n || had) { v.part[2] = lab.data(); v.ctrl |= label ? 0x810 /* + SE_SACL_AUTO_INHERITED, as Windows labels tokens */ : 0x10; } else v.part[2] = NULL;
        what |= 8;
    }
    return build_sd(v, what);
}
/* ---- files and directories */
static std::string parent_dir(const std::string &p)
{
    size_t s = p.find_last_of('/');
    if (s == std::string::npos || p == "/") return "";
    return s ? p.substr(0, s) : "/";
}
/* the root of a drive: where the profile-like default sits (bug: the walk went on through the
 * prefix and $HOME to "/", so a user.wine.sd on a host directory changed every file of the drive).
 * C: is <prefix>/drive_c, other drives <prefix>/dosdevices/x:, Z: and paths outside "/". */
static bool drive_root(const std::string &p)
{
    static char *real_prefix;   /* the prefix with its symlinks resolved, for paths read back from /proc */
    if (!__atomic_load_n(&real_prefix, __ATOMIC_ACQUIRE)) {
        char *r = realpath(tt_prefix, NULL);
        if (!r) r = strdup(tt_prefix);
        char *exp = NULL;
        if (!__atomic_compare_exchange_n(&real_prefix, &exp, r, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) free(r);
    }
    if (p == "/") return true;
    for (const char *pre : { (const char *)tt_prefix, (const char *)real_prefix }) {
        size_t l = strlen(pre);
        if (p.compare(0, l, pre) || (p.size() > l && p[l] != '/')) continue;
        const char *rest = p.c_str() + l;
        if (!*rest || !strcmp(rest, "/drive_c")) return true;
        if (!strncmp(rest, "/dosdevices/", 12) && rest[12] && rest[13] == ':' && !rest[14]) return true;
    }
    return false;
}
/* directories' DACLs as their children see them, cached: a GetFileSecurity deep down reads its own
 * xattr and finds the rest here. An entry holds while this process stored no descriptor since
 * (sd_gen) and for one second (another process's change shows after that). */
struct dir_cache_entry { std::string path; eff_dacl d; uint64_t gen; uint64_t when; };
static pthread_mutex_t dir_cache_lock = PTHREAD_MUTEX_INITIALIZER;
static std::vector<dir_cache_entry> *dir_cache;
static uint64_t now_ms(void) { struct timespec ts; clock_gettime(CLOCK_MONOTONIC_COARSE, &ts); return (uint64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000; }
static bool dir_cache_get(const std::string &p, eff_dacl &out)
{
    uint64_t g = __atomic_load_n(&sd_gen, __ATOMIC_ACQUIRE), t = now_ms();
    tt::ScopedLock l(dir_cache_lock);
    if (!dir_cache) return false;
    for (auto &e : *dir_cache) if (e.path == p) { if (e.gen != g || t - e.when > 1000) return false; out = e.d; return true; }
    return false;
}
static void dir_cache_put(const std::string &p, const eff_dacl &d, uint64_t g)
{
    tt::ScopedLock l(dir_cache_lock);
    if (!dir_cache) dir_cache = new std::vector<dir_cache_entry>();
    for (auto &e : *dir_cache) if (e.path == p) { e.d = d; e.gen = g; e.when = now_ms(); return; }
    if (dir_cache->size() >= 128) dir_cache->erase(dir_cache->begin(), dir_cache->begin() + 64);
    dir_cache->push_back({ p, d, g, now_ms() });
}
static eff_dacl file_dacl(const std::string &path, bool container, const stored_t &st, const BYTE *owner, const BYTE *group, int depth);
/* a directory's DACL as its children see it */
static eff_dacl dir_dacl(const std::string &path, int depth)
{
    eff_dacl d;
    if (dir_cache_get(path, d)) return d;
    uint64_t g = __atomic_load_n(&sd_gen, __ATOMIC_ACQUIRE);
    bool ovf = acl_overflow;
    acl_overflow = false;
    stored_t st = stored_sd(-1, path.c_str());
    sid_buf u = user_sid(), gr = none_group_sid();
    const BYTE *owner = u.b, *group = gr.b;
    sd_view v;
    if (!st.sd.empty() && view_sd((const SD_ *)st.sd.data(), st.sd.size(), v)) { if (v.part[0]) owner = v.part[0]; if (v.part[1]) group = v.part[1]; }
    d = file_dacl(path, true, st, owner, group, depth);
    if (!acl_overflow) dir_cache_put(path, d, g);
    acl_overflow |= ovf;
    return d;
}
static eff_dacl file_dacl(const std::string &path, bool container, const stored_t &st, const BYTE *owner, const BYTE *group, int depth)
{
    const BYTE *dacl = nullptr; bool present = false; WORD ctrl = 0;
    sd_view v;
    if (!st.sd.empty() && view_sd((const SD_ *)st.sd.data(), st.sd.size(), v)) { ctrl = v.ctrl; present = ctrl & 4; dacl = v.part[3]; }
    if (dacl_final(dacl, present, ctrl, st.dyn)) return compose_dacl(dacl, present, ctrl, st.dyn, nullptr, container, owner, group, &file_mapping);
    std::string up = parent_dir(path);
    eff_dacl parent = drive_root(path) || up.empty() || depth > 64 ? profile_root() : dir_dacl(up, depth + 1);
    return compose_dacl(dacl, present, ctrl, st.dyn, &parent, container, owner, group, &file_mapping);
}
/* the Unix path of an open file */
static std::string fd_path(int fd, const char *known)
{
    if (known) return known;
    char l[64], buf[4096];
    snprintf(l, sizeof l, "/proc/self/fd/%d", fd);
    ssize_t n = readlink(l, buf, sizeof buf - 1);
    return n > 0 ? std::string(buf, (size_t)n) : std::string();
}
/* a file's descriptor: what it stored over the defaults (the user owns it, the group is the user's
 * primary group), the DACL computed as described above, the parts in `what` */
static std::vector<BYTE> file_sd(int fd, const char *upath, DWORD what, DWORD *err = nullptr, int is_dir = -1)
{
    acl_overflow = false;
    stored_t st = stored_sd(fd, upath);
    sid_buf owner = user_sid(), group = none_group_sid();
    sd_view v = { { owner.b, group.b, NULL, NULL }, 0x4 };
    sd_view s;
    bool have = !st.sd.empty() && view_sd((const SD_ *)st.sd.data(), st.sd.size(), s);
    if (have) {
        if (s.part[0]) v.part[0] = s.part[0];
        if (s.part[1]) v.part[1] = s.part[1];
        if (s.ctrl & 0x10) { v.part[2] = s.part[2]; v.ctrl |= s.ctrl & part_ctrl[2]; }
    }
    eff_dacl d;
    if (what & 4) {
        std::string path = fd_path(fd, upath);
        while (path.size() > 1 && path.back() == '/') path.pop_back();
        struct stat sb;
        bool dir = is_dir >= 0 ? is_dir : fd >= 0 ? !fstat(fd, &sb) && S_ISDIR(sb.st_mode) : !stat(path.c_str(), &sb) && S_ISDIR(sb.st_mode);   /* known: no second stat */
        d = file_dacl(path, dir, st, v.part[0], v.part[1], 0);
        if (acl_overflow) { if (err) *err = 1336 /* ERROR_INVALID_ACL */; return {}; }
        v.part[3] = d.null ? NULL : d.acl.data();
        v.ctrl |= d.ctrl;
    }
    return finish_sd(v, what, nullptr);
}
/* is the owner one a token may give an object: its user, a group it holds with SE_GROUP_OWNER
 * (Administrators, enabled), or anyone with SeRestorePrivilege enabled */
static bool owner_allowed(const void *sid)
{
    TokRef t((HANDLE)(LONG_PTR)-6);
    if (!t) return true;
    sid_buf u = user_sid(), ba = make_sid(5, { 32, 544 });
    if (sid_eq(sid, u.b) || (sid_eq(sid, ba.b) && token_has_sid(t.t, ba.b, false))) return true;
    return token_priv_enabled(t.t, 18 /* SeRestorePrivilege */);
}
/* a SACL of only mandatory labels needs no SeSecurityPrivilege */
static bool sacl_needs_privilege(const ACL_ *sacl)
{
    if (!sacl) return false;
    const BYTE *p = (const BYTE *)(sacl + 1);
    for (WORD i = 0; i < sacl->AceCount; i++, p += *(const WORD *)(p + 2)) if (p[0] != 0x11) return true;
    return false;
}
/* checks a descriptor a program sets; 0 or the error */
static DWORD check_set_sd(const SD_ *sd, DWORD what, sd_view &v)
{
    bool bad_acl;
    if (!sd || !view_sd(sd, (size_t)-1, v, &bad_acl)) return bad_acl ? 1336 /* ERROR_INVALID_ACL */ : ERROR_INVALID_SECURITY_DESCR;
    if ((what & 1) && !v.part[0]) return ERROR_INVALID_OWNER;
    if ((what & 2) && !v.part[1]) return ERROR_INVALID_PRIMARY_GROUP;
    if ((what & 8) && !priv_enabled(8 /* SeSecurityPrivilege */)) return ERROR_PRIVILEGE_NOT_HELD;
    if ((what & 1) && !owner_allowed(v.part[0])) return ERROR_INVALID_OWNER;   /* bug: any owner was taken */
    return 0;
}
/* the DACL and SACL as they are stored: generic rights mapped; auto (SetSecurityInfo,
 * SetNamedSecurityInfo): the inherited ACEs of the given DACL dropped and the inherited part made
 * live, unless it is protected (then the given ACEs all become explicit) */
struct set_parts { sd_view v; std::vector<BYTE> dacl, sacl; bool dyn = false; };
static void prepare_parts(const sd_view &in, DWORD what, const GENERIC_MAPPING_ *map, bool autoinh, set_parts &out)
{
    out.v = in;
    if ((what & 4) && in.part[3]) {
        bool prot = in.ctrl & 0x1000;
        out.dacl = mapped_acl((const ACL_ *)in.part[3], map, autoinh && !prot, autoinh && prot);
        out.v.part[3] = out.dacl.data();
        if (autoinh) { out.v.ctrl |= 0x0400; out.dyn = !prot; }
    }
    if ((what & 8) && in.part[2]) { out.sacl = mapped_acl((const ACL_ *)in.part[2], map); out.v.part[2] = out.sacl.data(); }
}
/* merges the parts in `what` into what the file has stored */
/* LABEL_SECURITY_INFORMATION: the mandatory label ACEs of `given` replace those of `stored`, its
 * other (audit) ACEs stay; no SeSecurityPrivilege needed */
static std::vector<BYTE> merge_labels(const ACL_ *stored, const ACL_ *given)
{
    std::vector<BYTE> aces; WORD n = 0;
    for (int pass = 0; pass < 2; pass++) {
        const ACL_ *a = pass ? stored : given;
        if (!a) continue;
        const BYTE *p = (const BYTE *)(a + 1);
        for (WORD i = 0; i < a->AceCount; i++, p += *(const WORD *)(p + 2))
            if ((p[0] == 0x11) == !pass) ace_put(aces, n, p, p[1], *(const DWORD *)(p + 4), nullptr);
    }
    return make_acl(aces, n, given ? acl_rev(given) : stored ? acl_rev(stored) : 2);
}
static DWORD store_sd(int fd, const char *upath, DWORD what, const SD_ *sd, bool autoinh)
{
    sd_view in;
    bool label = (what & 0x10) && !(what & 8);   /* bug: LABEL_SECURITY_INFORMATION was dropped */
    what &= 0xF;
    if (DWORD e = check_set_sd(sd, what, in)) return e;
    if (!what && !label) return 0;
    set_parts sp; prepare_parts(in, what, &file_mapping, autoinh, sp);
    stored_t st = stored_sd(fd, upath);
    sd_view v = { { NULL, NULL, NULL, NULL }, 0 };
    bool dyn = st.dyn;
    if (!st.sd.empty()) view_sd((const SD_ *)st.sd.data(), st.sd.size(), v), v.ctrl = ((const SD_ *)st.sd.data())->Control;
    for (int i = 0; i < 4; i++) if (what & info_bit(i)) { v.part[i] = sp.v.part[i]; v.ctrl = (WORD)((v.ctrl & ~part_ctrl[i]) | (sp.v.ctrl & part_ctrl[i])); }
    if (what & 4) dyn = sp.dyn;
    std::vector<BYTE> lab;
    if (label) {
        acl_overflow = false;
        lab = merge_labels((v.ctrl & 0x10) ? (const ACL_ *)v.part[2] : NULL, (in.ctrl & 0x10) ? (const ACL_ *)in.part[2] : NULL);
        if (acl_overflow) return 1336 /* ERROR_INVALID_ACL */;
        v.part[2] = lab.data(); v.ctrl |= 0x10;
    }
    return write_sd(fd, upath, v, dyn);
}
/* ---- kernel objects: tt_object::sd (self-relative, malloc), else the token's defaults */
static pthread_mutex_t objsd_lock = PTHREAD_MUTEX_INITIALIZER;
static const GENERIC_MAPPING_ *pseudo_mapping(HANDLE h, const tt_object *o)
{
    static const GENERIC_MAPPING_ process = { 0x20410, 0x20B2A, 0x121000, 0x1FFFFF }, thread = { 0x20048, 0x20037, 0x121800, 0x1FFFFF };
    if (h == (HANDLE)(LONG_PTR)-1) return &process;
    if (h == (HANDLE)(LONG_PTR)-2) return &thread;
    return object_mapping(o);
}
static std::vector<BYTE> kobj_sd(tt_object *o, const GENERIC_MAPPING_ *map, DWORD what, const sid_buf *label)
{
    TokRef t((HANDLE)(LONG_PTR)-6);
    sid_buf owner = token_owner_sid(t.t), group;
    { tt::ScopedLock l(t->lock); group = t->group; }
    eff_dacl d = default_dacl(map);
    sd_view v = { { owner.b, group.b, NULL, d.null ? NULL : d.acl.data() }, 0x4 };
    std::vector<BYTE> st;
    if (o) { tt::ScopedLock l(objsd_lock); if (o->sd) { DWORD n; memcpy(&n, o->sd, 4); st.assign((BYTE *)o->sd + 4, (BYTE *)o->sd + 4 + n); } }
    sd_view s;
    if (!st.empty() && view_sd((const SD_ *)st.data(), st.size(), s)) {
        for (int i = 0; i < 4; i++) {
            bool has = i == 2 ? (s.ctrl & 0x10) : i == 3 ? (s.ctrl & 0x4) : s.part[i] != NULL;
            if (has) { v.part[i] = s.part[i]; v.ctrl = (WORD)((v.ctrl & ~part_ctrl[i]) | (s.ctrl & part_ctrl[i])); }
        }
    }
    return finish_sd(v, what, label);
}
/* replaces o->sd with v (self-relative copy) */
static void kobj_put(tt_object *o, const sd_view &v)
{
    std::vector<BYTE> b = build_sd(v, 0xF);
    BYTE *n = (BYTE *)malloc(4 + b.size());   /* the length, then the descriptor */
    if (!n) return;
    DWORD sz = (DWORD)b.size(); memcpy(n, &sz, 4); memcpy(n + 4, b.data(), b.size());
    tt::ScopedLock l(objsd_lock);
    free(o->sd);
    o->sd = n;
}
static DWORD kobj_store(tt_object *o, DWORD what, const SD_ *sd)
{
    sd_view in;
    bool label = (what & 0x10) && !(what & 8);
    what &= 0xF;
    if (DWORD e = check_set_sd(sd, what, in)) return e;
    if ((!what && !label) || !o) return 0;
    const GENERIC_MAPPING_ *map = object_mapping(o);
    set_parts sp; prepare_parts(in, what, map, false, sp);
    std::vector<BYTE> cur = kobj_sd(o, map, 0xF, nullptr);
    sd_view v; view_sd((const SD_ *)cur.data(), cur.size(), v);
    for (int i = 0; i < 4; i++) if (what & info_bit(i)) { v.part[i] = sp.v.part[i]; v.ctrl = (WORD)((v.ctrl & ~part_ctrl[i]) | (sp.v.ctrl & part_ctrl[i])); }
    std::vector<BYTE> lab;
    if (label) {   /* LABEL_SECURITY_INFORMATION: the label ACEs replace the object's */
        acl_overflow = false;
        lab = merge_labels((v.ctrl & 0x10) ? (const ACL_ *)v.part[2] : NULL, (in.ctrl & 0x10) ? (const ACL_ *)in.part[2] : NULL);
        if (acl_overflow) return 1336 /* ERROR_INVALID_ACL */;
        v.part[2] = lab.data(); v.ctrl |= 0x10;
    }
    kobj_put(o, v);
    return 0;
}
/* ---- creation: the SECURITY_ATTRIBUTES of CreateFile, CreateDirectory, CreateEvent & co */
struct SA_ { DWORD nLength; SD_ *sd; BOOL inherit; };
static const SD_ *sa_sd(const void *sa) { return sa ? ((const SA_ *)sa)->sd : nullptr; }
/* checks the descriptor a creation call got before anything is made; 0 or the error */
DWORD tt_sa_check(const void *sa)
{
    const SD_ *sd = sa_sd(sa);
    if (!sd) return 0;
    sd_view v;
    bool bad_acl;
    if (!view_sd(sd, (size_t)-1, v, &bad_acl)) return bad_acl ? 1336 /* ERROR_INVALID_ACL */ : ERROR_INVALID_SECURITY_DESCR;
    if (v.part[0] && !owner_allowed(v.part[0])) return ERROR_INVALID_OWNER;
    if (sacl_needs_privilege((const ACL_ *)v.part[2]) && !priv_enabled(8)) return ERROR_PRIVILEGE_NOT_HELD;
    return 0;
}
/* what a new file, directory or key keeps of its creator's descriptor: the owner and group it
 * names, its DACL unless defaulted while the parent passes ACEs on (generic rights mapped;
 * SE_DACL_AUTO_INHERIT_REQ: explicit ACEs plus a live inherited part), its SACL. False: nothing. */
static bool creation_parts(const SD_ *sd, const GENERIC_MAPPING_ *map, bool parent_inherits, set_parts &out)
{
    sd_view in;
    if (!sd || !view_sd(sd, (size_t)-1, in)) return false;
    DWORD what = (in.part[0] ? 1 : 0) | (in.part[1] ? 2 : 0) | ((in.ctrl & 0x10) ? 8 : 0);
    if ((in.ctrl & 4) && !((in.ctrl & 8) && parent_inherits)) what |= 4;
    bool autoinh = (what & 4) && (in.ctrl & 0x0100 /* SE_DACL_AUTO_INHERIT_REQ */) && !(in.ctrl & 0x1000);
    prepare_parts(in, what, map, autoinh, out);
    sd_view &v = out.v;
    WORD keep = 0;
    for (int i = 0; i < 4; i++) { if (!(what & info_bit(i))) v.part[i] = NULL; else keep |= part_ctrl[i]; }
    v.ctrl &= keep;
    v.ctrl &= ~0x0123;   /* not defaulted, no AUTO_INHERIT_REQ */
    return what != 0;
}
static bool inherits_any(const eff_dacl &d, bool container)
{
    if (d.null || d.acl.empty()) return false;
    const ACL_ *a = (const ACL_ *)d.acl.data(); const BYTE *p = (const BYTE *)(a + 1);
    for (WORD i = 0; i < a->AceCount; i++, p += *(const WORD *)(p + 2)) if (p[1] & (container ? 0x03 : 0x01)) return true;
    return false;
}
static void file_created(int fd, const std::string &path, bool dir, const void *sa)
{
    const SD_ *sd = sa_sd(sa);
    if (!sd || path.empty()) return;
    std::string up = parent_dir(path);
    bool pi = (sd->Control & 0xC) == 0xC && inherits_any(up.empty() ? profile_root() : dir_dacl(up, 0), dir);
    set_parts sp;
    if (!creation_parts(sd, &file_mapping, pi, sp)) return;
    write_sd(fd, fd >= 0 ? nullptr : path.c_str(), sp.v, sp.dyn);
}
/* CreateFile made a new file: it keeps what the creator's descriptor says */
void tt_file_created(HANDLE h, const void *sa)
{
    if (!sa_sd(sa)) return;
    tt::Ref r = tt::handle(h, TT_OBJ_FILE);
    if (!r || r->u.file.fd < 0 || r->u.file.pipe || r->u.file.sock) return;
    file_created(r->u.file.fd, fd_path(r->u.file.fd, r->u.file.path), r->u.file.is_dir, sa);
}
void tt_dir_created(const char *upath, const void *sa) { if (sa_sd(sa) && upath) file_created(-1, upath, true, sa); }
/* a new kernel object: the creator's descriptor over the token's defaults */
void tt_object_created(tt_object *o, const void *sa)
{
    const SD_ *sd = sa_sd(sa);
    if (!o || !sd) return;
    set_parts sp;
    if (!creation_parts(sd, object_mapping(o), false, sp)) return;
    std::vector<BYTE> cur = kobj_sd(nullptr, object_mapping(o), 0xF, nullptr);
    sd_view v; view_sd((const SD_ *)cur.data(), cur.size(), v);
    for (int i = 0; i < 4; i++) {
        bool has = i == 2 ? (sp.v.ctrl & 0x10) : i == 3 ? (sp.v.ctrl & 0x4) : sp.v.part[i] != NULL;
        if (has) { v.part[i] = sp.v.part[i]; v.ctrl = (WORD)((v.ctrl & ~part_ctrl[i]) | (sp.v.ctrl & part_ctrl[i])); }
    }
    kobj_put(o, v);
}
/* a Windows path's file: the Unix path, or the error */
static DWORD file_path(const char *path, char **u, int *is_dir = nullptr)
{
    *u = nullptr;
    if (!path) return ERROR_INVALID_PARAMETER;
    if (!*path) return 3 /* ERROR_PATH_NOT_FOUND */;
    char *p = tt_win_to_unix(path);
    struct stat st;
    if (!p || stat(p, &st)) {
        DWORD e = !p || errno == ENOTDIR ? 3 : errno == ENOENT ? 2 /* ERROR_FILE_NOT_FOUND */ : tt_errno_to_win(errno);
        if (p && e == 2) {   /* a missing directory on the way: ERROR_PATH_NOT_FOUND */
            char *slash = strrchr(p, '/');
            if (slash && slash != p) { *slash = 0; if (stat(p, &st)) e = 3; }
        }
        free(p);
        return e;
    }
    *u = p;
    if (is_dir) *is_dir = S_ISDIR(st.st_mode);
    return 0;
}
/* ---- registry keys (registry.cpp keeps each key's stored descriptor; not written to the hive) */
bool tt_key_sd_chain(HANDLE k, std::vector<std::vector<BYTE>> *sds, std::vector<char> *dyn);   /* registry.cpp: the key's, then its ancestors' */
bool tt_key_sd_put(HANDLE k, const std::vector<BYTE> &sd, bool dyn);
/* a key's descriptor: stored parts over the defaults of tt_key_security; the DACL inherits from
 * the nearest ancestor with a stored DACL (keys are containers), else it is the default */
std::vector<BYTE> tt_key_sd(HANDLE k, DWORD what, DWORD *err)
{
    *err = 0;
    std::vector<std::vector<BYTE>> chain; std::vector<char> dyn;
    if (!tt_key_sd_chain(k, &chain, &dyn)) { *err = ERROR_INVALID_HANDLE; return {}; }
    std::vector<BYTE> def = tt_key_security(7);
    sd_view v; view_sd((const SD_ *)def.data(), def.size(), v);
    sd_view own = {};
    bool have_own = !chain.empty() && !chain[0].empty() && view_sd((const SD_ *)chain[0].data(), chain[0].size(), own);
    if (have_own) {
        if (own.part[0]) v.part[0] = own.part[0];
        if (own.part[1]) v.part[1] = own.part[1];
        if (own.ctrl & 0x10) { v.part[2] = own.part[2]; v.ctrl |= own.ctrl & part_ctrl[2]; }
    }
    eff_dacl d;
    int top = -1;
    for (size_t i = 0; i < chain.size(); i++) if (!chain[i].empty() && (((const SD_ *)chain[i].data())->Control & 4)) top = (int)i;
    if (top >= 0 && (what & 4)) {
        eff_dacl parent; parent.acl.assign(v.part[3], v.part[3] + ((const ACL_ *)v.part[3])->AclSize);
        acl_overflow = false;
        for (int i = top; i >= 0; i--) {
            sd_view s = {}; bool h = !chain[i].empty() && view_sd((const SD_ *)chain[i].data(), chain[i].size(), s);
            const BYTE *o = h && s.part[0] ? s.part[0] : v.part[0], *g = h && s.part[1] ? s.part[1] : v.part[1];
            parent = compose_dacl(h ? s.part[3] : NULL, h && (s.ctrl & 4), h ? s.ctrl : 0, dyn[i], &parent, true, o, g, &key_mapping);
        }
        if (acl_overflow) { *err = 1336 /* ERROR_INVALID_ACL */; return {}; }
        d = parent;
        v.part[3] = d.null ? NULL : d.acl.data();
        v.ctrl = (WORD)((v.ctrl & ~part_ctrl[3]) | 0x4 | d.ctrl);
    }
    return finish_sd(v, what, nullptr);
}
/* merges the parts in `what` into what the key has stored; autoinh as store_sd */
DWORD tt_key_store(HANDLE k, DWORD what, const void *sdp, bool autoinh)
{
    const SD_ *sd = (const SD_ *)sdp;
    sd_view in;
    what &= 0xF;
    if (DWORD e = check_set_sd(sd, what, in)) return e;
    std::vector<std::vector<BYTE>> chain; std::vector<char> dyn;
    if (!tt_key_sd_chain(k, &chain, &dyn)) return ERROR_INVALID_HANDLE;
    if (!what) return 0;
    set_parts sp; prepare_parts(in, what, &key_mapping, autoinh, sp);
    sd_view v = {};
    bool d = !dyn.empty() && dyn[0];
    if (!chain[0].empty()) view_sd((const SD_ *)chain[0].data(), chain[0].size(), v), v.ctrl = ((const SD_ *)chain[0].data())->Control;
    for (int i = 0; i < 4; i++) if (what & info_bit(i)) { v.part[i] = sp.v.part[i]; v.ctrl = (WORD)((v.ctrl & ~part_ctrl[i]) | (sp.v.ctrl & part_ctrl[i])); }
    if (what & 4) d = sp.dyn;
    tt_key_sd_put(k, build_sd(v, 0xF), d);
    return 0;
}
/* RegCreateKeyEx made a new key */
void tt_key_created(HANDLE k, const void *sa)
{
    set_parts sp;
    if (!creation_parts(sa_sd(sa), &key_mapping, true, sp)) return;
    tt_key_sd_put(k, build_sd(sp.v, 0xF), sp.dyn);
}
/* "MACHINE\Software", "CURRENT_USER\...", "CLASSES_ROOT\...", "USERS\..." (GetNamedSecurityInfo's key names) */
static HANDLE open_named_key(const char *n, DWORD *err)
{
    static const struct { const char *p; uintptr_t k; } roots[] = { { "CLASSES_ROOT", 0x80000000 }, { "CURRENT_USER", 0x80000001 }, { "MACHINE", 0x80000002 },
                                                                     { "USERS", 0x80000003 }, { "CURRENT_CONFIG", 0x80000005 } };
    /* n is UTF-8 (the A entry points converted it): RegOpenKeyExW, never the A function (bug: a
     * non-ASCII key name was converted from the ANSI code page a second time) */
    typedef LONG (WINAPI *open_t)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *);
    open_t op = (open_t)tt_builtin_lookup("advapi32", "RegOpenKeyExW");
    for (auto &r : roots) {
        size_t l = strlen(r.p);
        if (strncasecmp(n, r.p, l) || (n[l] && n[l] != '\\')) continue;
        HANDLE h = NULL;
        tt::U16 sub(n[l] ? n + l + 1 : "");
        LONG e = op ? op((HANDLE)(LONG_PTR)(LONG)r.k, sub, 0, 0x20019 /* KEY_READ */, &h) : ERROR_INVALID_FUNCTION;
        if (e) { *err = (DWORD)e; return NULL; }
        return h;
    }
    *err = ERROR_INVALID_PARAMETER;
    return NULL;
}
/* a handle security calls accept: kernel objects, the pseudo-handles, window stations and desktops */
static bool known_handle(HANDLE h)
{
    if (h == (HANDLE)(LONG_PTR)-1 || h == (HANDLE)(LONG_PTR)-2 || is_token(h)) return true;
    if ((uintptr_t)h - 0x4E00 < 64) return true;   /* user32.cpp's window stations and desktops: 0x4E00 + index */
    return (bool)tt::handle(h);
}
/* GetSecurityInfo/GetNamedSecurityInfo: one LocalAlloc block, the part pointers point into it */
static DWORD return_sd(const std::vector<BYTE> &k, DWORD what, void **owner, void **group, void **dacl, void **sacl, void **sd)
{
    if (!sd && (((what & 1) && !owner) || ((what & 2) && !group) || ((what & 4) && !dacl) || ((what & 0x18) && !sacl))) return ERROR_INVALID_PARAMETER;
    BYTE *b = (BYTE *)tt_local_alloc(k.size(), false);
    if (!b) return ERROR_NOT_ENOUGH_MEMORY;
    memcpy(b, k.data(), k.size());
    const DWORD *off = (const DWORD *)(b + 4);
    if ((what & 1) && owner) *owner = off[0] ? b + off[0] : NULL;
    if ((what & 2) && group) *group = off[1] ? b + off[1] : NULL;
    if ((what & 4) && dacl) *dacl = off[3] ? b + off[3] : NULL;
    if ((what & 0x18) && sacl) *sacl = off[2] ? b + off[2] : NULL;   /* SACL or LABEL_SECURITY_INFORMATION */
    if (sd) *sd = b;   /* without sd the parts still point into b: native leaks it too */
    return 0;
}
static bool is_registry_type(int type) { return type == 4 /* SE_REGISTRY_KEY */ || type == 12 /* SE_REGISTRY_WOW64_32KEY */ || type == 13 /* SE_REGISTRY_WOW64_64KEY */; }
static bool is_file_object(const tt::Ref &r) { return r && r->type == TT_OBJ_FILE && r->u.file.fd >= 0 && !r->u.file.pipe && !r->u.file.sock; }
/* the descriptor of a handle's object */
static std::vector<BYTE> sd_for_handle(HANDLE h, int type, DWORD what, DWORD *err)
{
    *err = 0;
    if (is_registry_type(type)) return tt_key_sd(h, what, err);
    tt::Ref r = tt::handle(h);
    if (!r && !known_handle(h)) { *err = ERROR_INVALID_HANDLE; return {}; }
    if (is_file_object(r)) return file_sd(r->u.file.fd, r->u.file.path, what, err, r->u.file.is_dir);
    if (r && r->type == TT_OBJ_KEY) return tt_key_sd(h, what, err);
    if (is_token(h)) { sid_buf il = token_integrity(process_token()); return kobj_sd(r.get(), pseudo_mapping(h, r.get()), what, &il); }   /* a token object's label: the integrity of the process that made it (a linked token too) */
    return kobj_sd(r.get(), pseudo_mapping(h, r.get()), what, nullptr);
}
/* the object types GetSecurityInfo/SetSecurityInfo take for a handle (the WOW64 key views and the
 * directory-service types only by name) */
static bool handle_type_ok(int type) { return (type >= 1 && type <= 7) || type == 11 /* SE_WMIGUID_OBJECT */; }
static WINAPI DWORD tt_GetSecurityInfo(HANDLE h, int type, DWORD what, void **owner, void **group, void **dacl, void **sacl, void **sd)
{
    if (!h) return ERROR_INVALID_HANDLE;
    if (!handle_type_ok(type)) return ERROR_INVALID_PARAMETER;
    if ((what & 8) && !priv_enabled(8)) return ERROR_PRIVILEGE_NOT_HELD;
    DWORD err = 0;
    std::vector<BYTE> k = sd_for_handle(h, type, what & 0x1F, &err);
    if (err) return err;
    return return_sd(k, what, owner, group, dacl, sacl, sd);
}
static DWORD named_security(const char *n, int type, DWORD what, void **o, void **g, void **d, void **s, void **sd)
{
    if (!n) return ERROR_INVALID_PARAMETER;
    if ((what & 8) && !priv_enabled(8)) return ERROR_PRIVILEGE_NOT_HELD;
    std::vector<BYTE> k;
    if (is_registry_type(type)) {
        DWORD e = 0;
        HANDLE key = open_named_key(n, &e);
        if (!key) return e;
        k = tt_key_sd(key, what & 0x1F, &e);
        typedef LONG (WINAPI *close_t)(HANDLE);
        ((close_t)tt_builtin_lookup("advapi32", "RegCloseKey"))(key);
        if (e) return e;
    } else if (type == 1 /* SE_FILE_OBJECT */) {
        char *u = nullptr;
        int dir = -1;
        if (DWORD e = file_path(n, &u, &dir)) return e;
        DWORD e = 0;
        k = file_sd(-1, u, what & 0x1F, &e, dir);
        free(u);
        if (e) return e;
    } else k = kobj_sd(nullptr, object_mapping(nullptr), what & 0x1F, nullptr);
    return return_sd(k, what, o, g, d, s, sd);
}
static WINAPI DWORD tt_GetNamedSecurityInfoW(const WCHAR *n, int type, DWORD what, void **o, void **g, void **d, void **s, void **sd)
{ char *a = n ? tt_w2u(n, -1) : nullptr; DWORD r = named_security(a, type, what, o, g, d, s, sd); free(a); return r; }
static WINAPI DWORD tt_GetNamedSecurityInfoA(const char *n, int type, DWORD what, void **o, void **g, void **d, void **s, void **sd) { return named_security(tt::AU(n), type, what, o, g, d, s, sd); }
/* the parts given separately, as an absolute descriptor; the PROTECTED/UNPROTECTED flags of the
 * SECURITY_INFORMATION set the P control bit */
static SD_ sd_from_parts(DWORD what, void *o, void *g, void *d, void *s)
{
    SD_ sd = {}; sd.Revision = 1;
    sd.Owner = o; sd.Group = g; sd.Dacl = d; sd.Sacl = s;
    if (what & 4) sd.Control |= 0x4;
    if (what & 0x18) sd.Control |= 0x10;   /* the SACL, or its labels (LABEL_SECURITY_INFORMATION) */
    if (what & 0x80000000) sd.Control |= 0x1000;   /* PROTECTED_DACL_SECURITY_INFORMATION */
    if (what & 0x40000000) sd.Control |= 0x2000;   /* PROTECTED_SACL_SECURITY_INFORMATION */
    return sd;
}
/* SetSecurityInfo/SetNamedSecurityInfo (autoinh: they manage inheritance) and
 * SetKernelObjectSecurity/SetFileSecurity (the descriptor as given) on a handle */
static DWORD set_handle_sd(HANDLE h, int type, DWORD what, const SD_ *sd, bool autoinh)
{
    if (!h) return ERROR_INVALID_HANDLE;
    if (is_registry_type(type)) return tt_key_store(h, what, sd, autoinh);
    tt::Ref r = tt::handle(h);
    if (!r && !known_handle(h)) return ERROR_INVALID_HANDLE;
    if (is_file_object(r)) return store_sd(r->u.file.fd, NULL, what, sd, autoinh);
    if (r && r->type == TT_OBJ_KEY) return tt_key_store(h, what, sd, autoinh);
    if (is_token(h)) { sd_view v; return check_set_sd(sd, what & 0xF, v); }   /* a token's descriptor does not change (Windows: success) */
    return kobj_store(r.get(), what, sd);
}
static WINAPI DWORD tt_SetSecurityInfo(HANDLE h, int type, DWORD what, void *o, void *g, void *d, void *s)
{
    if (!h) return ERROR_INVALID_HANDLE;
    if (!handle_type_ok(type)) return ERROR_INVALID_PARAMETER;
    SD_ sd = sd_from_parts(what, o, g, d, s);
    return set_handle_sd(h, type, what, &sd, true);
}
static DWORD set_named_security(const char *n, int type, DWORD what, void *o, void *g, void *d, void *s)
{
    if (!n) return ERROR_INVALID_PARAMETER;
    SD_ sd = sd_from_parts(what, o, g, d, s);
    if (is_registry_type(type)) {
        DWORD e = 0;
        HANDLE key = open_named_key(n, &e);
        if (!key) return e;
        e = tt_key_store(key, what, &sd, true);
        typedef LONG (WINAPI *close_t)(HANDLE);
        ((close_t)tt_builtin_lookup("advapi32", "RegCloseKey"))(key);
        return e;
    }
    if (type != 1) { sd_view v; return check_set_sd(&sd, what & 0xF, v); }
    char *u;
    if (DWORD e = file_path(n, &u)) return e;
    DWORD e = store_sd(-1, u, what, &sd, true);
    free(u);
    return e;
}
static WINAPI DWORD tt_SetNamedSecurityInfoW(WCHAR *n, int type, DWORD what, void *o, void *g, void *d, void *s)
{ char *a = n ? tt_w2u(n, -1) : nullptr; DWORD r = set_named_security(a, type, what, o, g, d, s); free(a); return r; }
static WINAPI DWORD tt_SetNamedSecurityInfoA(char *n, int type, DWORD what, void *o, void *g, void *d, void *s) { return set_named_security(tt::AU(n), type, what, o, g, d, s); }
/* SetFileSecurity/SetKernelObjectSecurity: BOOL with the error in GetLastError */
static BOOL set_file_security(const char *f, DWORD what, const SD_ *sd)
{
    char *u;
    DWORD e = file_path(f, &u);
    if (!e) { e = store_sd(-1, u, what, sd, false); free(u); }
    if (e) { tt_set_last_error(e); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_SetFileSecurityA(const char *f, DWORD what, SD_ *sd) { return set_file_security(tt::AU(f), what, sd); }
static WINAPI BOOL tt_SetFileSecurityW(const WCHAR *f, DWORD what, SD_ *sd) { char *a = f ? tt_w2u(f, -1) : nullptr; BOOL r = set_file_security(a, what, sd); free(a); return r; }
static WINAPI BOOL tt_SetKernelObjectSecurity(HANDLE h, DWORD what, SD_ *sd)
{
    DWORD e = set_handle_sd(h, 6 /* SE_KERNEL_OBJECT */, what, sd, false);
    if (e) { tt_set_last_error(e); return FALSE; }
    return TRUE;
}
/* NtSetSecurityObject / NtQuerySecurityObject */
static NTSTATUS_S win_to_nt(DWORD e)
{
    switch (e) {
    case 0: return 0;
    case ERROR_INVALID_HANDLE: return (NTSTATUS_S)0xC0000008;
    case ERROR_INVALID_OWNER: return (NTSTATUS_S)0xC000005A;
    case ERROR_INVALID_PRIMARY_GROUP: return (NTSTATUS_S)0xC000005B;
    case 1336 /* ERROR_INVALID_ACL */: return (NTSTATUS_S)0xC0000077;   /* STATUS_INVALID_ACL */
    case ERROR_PRIVILEGE_NOT_HELD: return (NTSTATUS_S)0xC0000061;
    case ERROR_INVALID_SECURITY_DESCR: return (NTSTATUS_S)0xC0000079;
    case ERROR_INSUFFICIENT_BUFFER: return (NTSTATUS_S)0xC0000023;
    case ERROR_ACCESS_DENIED: return (NTSTATUS_S)0xC0000022;
    default: return (NTSTATUS_S)0xC000000D;
    }
}
static WINAPI NTSTATUS_S tt_NtSetSecurityObject(HANDLE h, DWORD what, SD_ *sd)
{
    if (!sd) return (NTSTATUS_S)0xC0000005;
    return win_to_nt(set_handle_sd(h, 6, what, sd, false));
}
static WINAPI NTSTATUS_S tt_NtQuerySecurityObject(HANDLE h, DWORD what, BYTE *sd, ULONG len, ULONG *need)
{
    if ((what & 8) && !priv_enabled(8)) return (NTSTATUS_S)0xC0000061;
    DWORD err = 0;
    std::vector<BYTE> k = sd_for_handle(h, 6, what & 0x1F, &err);
    if (err) return win_to_nt(err);
    if (!need) return (NTSTATUS_S)0xC0000005;
    *need = (ULONG)k.size();
    if (!sd || len < k.size()) return (NTSTATUS_S)0xC0000023;
    memcpy(sd, k.data(), k.size());
    return 0;
}
/* GetFileSecurity/GetKernelObjectSecurity: copy into the caller's buffer, *need the size */
static BOOL copy_sd(const std::vector<BYTE> &k, BYTE *sd, DWORD len, DWORD *need)
{
    if (!need) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    *need = (DWORD)k.size();
    if (!sd || len < k.size()) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    memcpy(sd, k.data(), k.size());
    return TRUE;
}
static BOOL file_security(const char *path, DWORD what, BYTE *sd, DWORD len, DWORD *need)
{
    char *u;
    int dir = -1;
    if (DWORD e = file_path(path, &u, &dir)) { tt_set_last_error(e); return FALSE; }
    if ((what & 8) && !priv_enabled(8)) { free(u); tt_set_last_error(ERROR_PRIVILEGE_NOT_HELD); return FALSE; }
    DWORD e = 0;
    std::vector<BYTE> k = file_sd(-1, u, what & 0x1F, &e, dir);
    free(u);
    if (e) { tt_set_last_error(e); return FALSE; }
    return copy_sd(k, sd, len, need);
}
static WINAPI BOOL tt_GetFileSecurityW(const WCHAR *f, DWORD what, BYTE *sd, DWORD len, DWORD *need)
{ char *p = f ? tt_w2u(f, -1) : nullptr; BOOL r = file_security(p, what, sd, len, need); free(p); return r; }
static WINAPI BOOL tt_GetFileSecurityA(const char *f, DWORD what, BYTE *sd, DWORD len, DWORD *need) { return file_security(tt::AU(f), what, sd, len, need); }
static WINAPI BOOL tt_GetKernelObjectSecurity(HANDLE h, DWORD what, BYTE *sd, DWORD len, DWORD *need)
{
    if ((what & 8) && !priv_enabled(8)) { tt_set_last_error(ERROR_PRIVILEGE_NOT_HELD); return FALSE; }
    DWORD err = 0;
    std::vector<BYTE> k = sd_for_handle(h, 6, what & 0x1F, &err);
    if (err) { tt_set_last_error(err); return FALSE; }
    return copy_sd(k, sd, len, need);
}
/* ---- private object security (CreatePrivateObjectSecurity & co, RtlNewSecurityObject): the
 * descriptor of a new object of a program's own from its parent's and its creator's */
#define SEF_DACL_AUTO_INHERIT 0x01
#define SEF_SACL_AUTO_INHERIT 0x02
#define SEF_AVOID_PRIVILEGE_CHECK 0x08
#define SEF_AVOID_OWNER_CHECK 0x10
static DWORD assign_sd(const SD_ *parent, const SD_ *creator, bool container, DWORD flags, HANDLE token, const GENERIC_MAPPING_ *map, std::vector<BYTE> &out)
{
    sd_view p = {}, c = {};
    bool bad_acl;
    if (parent && !view_sd(parent, (size_t)-1, p, &bad_acl)) return bad_acl ? 1336 /* ERROR_INVALID_ACL */ : ERROR_INVALID_SECURITY_DESCR;
    if (creator && !view_sd(creator, (size_t)-1, c, &bad_acl)) return bad_acl ? 1336 : ERROR_INVALID_SECURITY_DESCR;
    if (!map) return ERROR_INVALID_PARAMETER;
    acl_overflow = false;
    TokRef t(token ? token : (HANDLE)(LONG_PTR)-6, 0x8);
    if (!t && (!c.part[0] || !c.part[1])) return t.err ? t.err : ERROR_NO_TOKEN;
    sid_buf to, tg;
    if (t) { to = token_owner_sid(t.t); tt::ScopedLock l(t->lock); tg = t->group; }
    sd_view v = { { c.part[0] ? c.part[0] : to.b, c.part[1] ? c.part[1] : tg.b, NULL, NULL }, 0 };
    if (c.part[0] && !(flags & SEF_AVOID_OWNER_CHECK) && !owner_allowed(c.part[0])) return ERROR_INVALID_OWNER;
    /* the DACL */
    eff_dacl pd; bool pinh = false;
    if (parent && (p.ctrl & 4) && p.part[3]) { pd.acl.assign(p.part[3], p.part[3] + ((const ACL_ *)p.part[3])->AclSize); pinh = inherits_any(pd, container); }
    std::vector<BYTE> dacl, sacl;
    bool cdacl = c.ctrl & 4, cdef = c.ctrl & 8;
    if (cdacl && (!cdef || !pinh)) {
        if (!c.part[3]) v.ctrl |= 4;
        else if ((flags & SEF_DACL_AUTO_INHERIT) && !(c.ctrl & 0x1000) && pinh) {
            eff_dacl e = compose_dacl(c.part[3], true, c.ctrl, true, &pd, container, v.part[0], v.part[1], map);
            std::vector<BYTE> m = mapped_acl((const ACL_ *)e.acl.data(), map);
            dacl = m; v.ctrl |= 4 | 0x400;
        } else { dacl = mapped_acl((const ACL_ *)c.part[3], map); v.ctrl |= 4 | (c.ctrl & 0x1000); if (flags & SEF_DACL_AUTO_INHERIT) v.ctrl |= 0x400; }
    } else if (pinh) {
        std::vector<BYTE> aces; WORD n = 0;
        inherit_aces((const ACL_ *)pd.acl.data(), container, v.part[0], v.part[1], map, aces, n);
        dacl = make_acl(aces, n); v.ctrl |= 4 | ((flags & SEF_DACL_AUTO_INHERIT) ? 0x400 : 0);
    } else if (t) {
        std::vector<BYTE> d = token_default_dacl(t.t);
        if (!d.empty()) { dacl = mapped_acl((const ACL_ *)d.data(), map); v.ctrl |= 4; }
    }
    if (!dacl.empty()) v.part[3] = dacl.data();
    /* the SACL */
    bool psinh = false; eff_dacl ps;
    if (parent && (p.ctrl & 0x10) && p.part[2]) { ps.acl.assign(p.part[2], p.part[2] + ((const ACL_ *)p.part[2])->AclSize); psinh = inherits_any(ps, container); }
    if ((c.ctrl & 0x10) && (!(c.ctrl & 0x20) || !psinh)) {
        if (c.part[2] && sacl_needs_privilege((const ACL_ *)c.part[2]) && !(flags & SEF_AVOID_PRIVILEGE_CHECK) && !(t && token_priv_enabled(t.t, 8))) return ERROR_PRIVILEGE_NOT_HELD;
        if (c.part[2]) { sacl = mapped_acl((const ACL_ *)c.part[2], map); v.part[2] = sacl.data(); }
        v.ctrl |= 0x10 | (c.ctrl & 0x2000);
    } else if (psinh) {
        std::vector<BYTE> aces; WORD n = 0;
        inherit_aces((const ACL_ *)ps.acl.data(), container, v.part[0], v.part[1], map, aces, n);
        sacl = make_acl(aces, n); v.part[2] = sacl.data(); v.ctrl |= 0x10 | ((flags & SEF_SACL_AUTO_INHERIT) ? 0x800 : 0);
    }
    if (acl_overflow) return 1336;   /* ERROR_INVALID_ACL: what the child inherits does not fit an ACL */
    out = build_sd(v, 0xF);
    return 0;
}
static BYTE *heap_copy(const std::vector<BYTE> &b) { BYTE *p = (BYTE *)tt_heap_alloc(b.size(), false); if (p) memcpy(p, b.data(), b.size()); return p; }
static WINAPI BOOL tt_CreatePrivateObjectSecurityEx(SD_ *parent, SD_ *creator, void **out, GUID *type, BOOL container, ULONG flags, HANDLE token, GENERIC_MAPPING_ *map)
{
    (void)type;
    if (!out) { tt_set_last_error(998); return FALSE; }
    std::vector<BYTE> b;
    if (DWORD e = assign_sd(parent, creator, container, flags, token, map, b)) { tt_set_last_error(e); return FALSE; }
    if (!(*out = heap_copy(b))) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_CreatePrivateObjectSecurity(SD_ *parent, SD_ *creator, void **out, BOOL container, HANDLE token, GENERIC_MAPPING_ *map)
{ return tt_CreatePrivateObjectSecurityEx(parent, creator, out, NULL, container, 0, token, map); }
static WINAPI BOOL tt_CreatePrivateObjectSecurityWithMultipleInheritance(SD_ *parent, SD_ *creator, void **out, GUID **types, ULONG ntypes, BOOL container, ULONG flags, HANDLE token, GENERIC_MAPPING_ *map)
{ (void)types; (void)ntypes; return tt_CreatePrivateObjectSecurityEx(parent, creator, out, NULL, container, flags, token, map); }
static WINAPI BOOL tt_DestroyPrivateObjectSecurity(void **sd) { if (sd && *sd) { tt_heap_free(*sd); *sd = NULL; } return TRUE; }
static WINAPI BOOL tt_GetPrivateObjectSecurity(SD_ *obj, DWORD what, BYTE *out, DWORD len, DWORD *need)
{
    sd_view v;
    if (!obj || !view_sd(obj, (size_t)-1, v)) { tt_set_last_error(ERROR_INVALID_SECURITY_DESCR); return FALSE; }
    std::vector<BYTE> k = build_sd(v, what & 0xF);
    return copy_sd(k, out, len, need);
}
static WINAPI BOOL tt_SetPrivateObjectSecurityEx(DWORD what, SD_ *mod, void **obj, ULONG flags, GENERIC_MAPPING_ *map, HANDLE token)
{
    (void)flags; (void)token;
    sd_view in, cur;
    if (!obj || !*obj || !view_sd((const SD_ *)*obj, (size_t)-1, cur)) { tt_set_last_error(ERROR_INVALID_SECURITY_DESCR); return FALSE; }
    if (DWORD e = check_set_sd(mod, what & 0xF, in)) { tt_set_last_error(e); return FALSE; }
    set_parts sp; prepare_parts(in, what & 0xF, map ? map : object_mapping(nullptr), false, sp);
    for (int i = 0; i < 4; i++) if (what & info_bit(i)) { cur.part[i] = sp.v.part[i]; cur.ctrl = (WORD)((cur.ctrl & ~part_ctrl[i]) | (sp.v.ctrl & part_ctrl[i])); }
    BYTE *n = heap_copy(build_sd(cur, 0xF));
    if (!n) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    tt_heap_free(*obj);
    *obj = n;
    return TRUE;
}
static WINAPI BOOL tt_SetPrivateObjectSecurity(DWORD what, SD_ *mod, void **obj, GENERIC_MAPPING_ *map, HANDLE token)
{ return tt_SetPrivateObjectSecurityEx(what, mod, obj, 0, map, token); }
static WINAPI NTSTATUS_S tt_RtlNewSecurityObjectEx(SD_ *parent, SD_ *creator, void **out, GUID *type, BOOLEAN container, ULONG flags, HANDLE token, GENERIC_MAPPING_ *map)
{
    (void)type;
    if (!out) return (NTSTATUS_S)0xC0000005;
    std::vector<BYTE> b;
    if (DWORD e = assign_sd(parent, creator, container, flags, token, map, b)) return e == ERROR_NO_TOKEN ? (NTSTATUS_S)0xC000007C : win_to_nt(e);
    return (*out = heap_copy(b)) ? 0 : (NTSTATUS_S)0xC0000017;
}
static WINAPI NTSTATUS_S tt_RtlNewSecurityObject(SD_ *parent, SD_ *creator, void **out, BOOLEAN container, HANDLE token, GENERIC_MAPPING_ *map)
{ return tt_RtlNewSecurityObjectEx(parent, creator, out, NULL, container, 0, token, map); }
static WINAPI NTSTATUS_S tt_RtlDeleteSecurityObject(void **sd) { tt_DestroyPrivateObjectSecurity(sd); return 0; }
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
static WINAPI BOOL tt_DecryptFileA(const char *f, DWORD reserved) { (void)reserved; return efs_target(tt::AU(f, tt_file_cp())); }
static WINAPI BOOL tt_DecryptFileW(const WCHAR *f, DWORD reserved)
{ char *p = f ? tt_w2u(f, -1) : nullptr; BOOL r = efs_target(p); free(p); (void)reserved; return r; }
static BOOL encryption_status(const char *f, DWORD *status)   /* f: UTF-8 */
{
    if (!status) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!efs_target(f)) return FALSE;
    *status = 6;   /* FILE_SYSTEM_NOT_SUPPORT */
    return TRUE;
}
static WINAPI BOOL tt_FileEncryptionStatusA(const char *f, DWORD *status) { return encryption_status(tt::AU(f, tt_file_cp()), status); }   /* bug: the ANSI name was taken as UTF-8 */
static WINAPI BOOL tt_FileEncryptionStatusW(const WCHAR *f, DWORD *status)
{ char *p = f ? tt_w2u(f, -1) : nullptr; BOOL r = encryption_status(p, status); free(p); return r; }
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
    /* absent: the pointer and the defaulted flag stay as they were (Windows; bug: both were written) */
    *present = (sd->Control & 0x4) != 0;
    if (!*present) return TRUE;
    *defaulted = (sd->Control & 0x8) != 0;
    sd_parts(sd, NULL, NULL, NULL, dacl);
    return TRUE;
}
static WINAPI BOOL tt_GetSecurityDescriptorSacl(SD_ *sd, BOOL *present, void **sacl, BOOL *defaulted)
{
    if (!sd || !present || !sacl || !defaulted) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    *present = (sd->Control & 0x10) != 0;
    if (!*present) return TRUE;
    *defaulted = (sd->Control & 0x20) != 0;
    sd_parts(sd, NULL, NULL, sacl, NULL);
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
    /* only the inheritance bits (and 0x40/0x80, RM bits Windows lets through) change; asking for any
     * other bit, in the mask or among the bits to set, is ERROR_INVALID_PARAMETER (bug: everything
     * but SE_SELF_RELATIVE could be changed) */
    if (!sd || ((mask | bits) & ~0x3FC0u)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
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
    sid_buf ud = make_sid(5, { 84, 0, 0, 0, 0, 0 });
    if (sid_eq(sid, ud.b)) { o += "UD"; return; }
    /* the computer's own administrator and guest accounts (the other domain aliases name a domain's groups) */
    for (DWORD rid : { 500u, 501u }) {
        sid_buf a = account_domain_sid(); memcpy(a.b + 8 + 4 * a.b[1], &rid, 4); a.b[1]++;
        if (sid_eq(sid, a.b)) { o += rid == 500 ? "LA" : "LG"; return; }
    }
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
/* ---- conditional ACE expressions ("artx" binary, MS-DTYP 2.4.4.17): parsed from SDDL into the
 * postfix token stream callback ACEs carry after their SID, and printed back. Tokens: integers
 * (int64 value, sign, base), UTF-16 strings, octet strings, composites, SIDs, attribute names
 * (local, @User., @Resource., @Device.), relational/member/logical operators. */
namespace cond {
struct opdef { const char *name; BYTE tok; int kind; };   /* kind: 2 binary relation, 1 unary prefix (member/exists) */
const opdef ops[] = {
    { "==", 0x80, 2 }, { "!=", 0x81, 2 }, { "<=", 0x83, 2 }, { ">=", 0x85, 2 }, { "<", 0x82, 2 }, { ">", 0x84, 2 },
    { "Not_Contains", 0x8e, 2 }, { "Contains", 0x86, 2 }, { "Not_Any_of", 0x8f, 2 }, { "Any_of", 0x88, 2 },
    { "Not_Exists", 0x8d, 1 }, { "Exists", 0x87, 1 },
    { "Not_Device_Member_of_Any", 0x93, 1 }, { "Not_Device_Member_of", 0x91, 1 }, { "Device_Member_of_Any", 0x8c, 1 }, { "Device_Member_of", 0x8a, 1 },
    { "Not_Member_of_Any", 0x92, 1 }, { "Not_Member_of", 0x90, 1 }, { "Member_of_Any", 0x8b, 1 }, { "Member_of", 0x89, 1 },
};
struct parser {
    const char *p, *e;
    std::vector<BYTE> out;
    bool fail = false;
    int depth = 0;   /* nesting of parentheses, '!' and composites: at most 128 (bug: unbounded recursion) */
    bool deeper() { if (++depth > 128) { fail = true; return false; } return true; }
    void sp() { while (p < e && (*p == ' ' || *p == '\t')) p++; }
    bool lit(const char *s) { size_t l = strlen(s); sp(); if ((size_t)(e - p) >= l && !strncmp(p, s, l)) { p += l; return true; } return false; }
    bool word(const char *s)   /* a keyword not followed by a name character */
    {
        size_t l = strlen(s); sp();
        if ((size_t)(e - p) < l || strncasecmp(p, s, l)) return false;
        if (p + l < e && (isalnum((unsigned char)p[l]) || p[l] == '_')) return false;
        p += l; return true;
    }
    void put32(std::vector<BYTE> &v, DWORD x) { v.insert(v.end(), (BYTE *)&x, (BYTE *)&x + 4); }
    void put_utf16(std::vector<BYTE> &v, BYTE tok, const std::string &s)
    {
        tt::U16 w(s.c_str()); size_t n = tt_wcslen(w.c_str());
        v.push_back(tok); put32(v, (DWORD)(n * 2)); v.insert(v.end(), (const BYTE *)w.c_str(), (const BYTE *)w.c_str() + n * 2);
    }
    /* one literal into v; false: not a literal */
    bool literal(std::vector<BYTE> &v)
    {
        sp();
        if (p >= e) return false;
        if (*p == '"') {
            const char *q = ++p;
            while (p < e && *p != '"') p++;
            if (p >= e) { fail = true; return false; }
            put_utf16(v, 0x10, std::string(q, p)); p++;
            return true;
        }
        if (*p == '#') {   /* octet string */
            const char *q = ++p;
            while (p < e && isxdigit((unsigned char)*p)) p++;
            if ((p - q) & 1) { fail = true; return false; }
            v.push_back(0x18); put32(v, (DWORD)((p - q) / 2));
            for (const char *x = q; x < p; x += 2) { unsigned b; sscanf(x, "%2x", &b); v.push_back((BYTE)b); }
            return true;
        }
        if (word("SID")) {
            sp(); if (p >= e || *p != '(') { fail = true; return false; }
            p++; sp();
            sid_buf s;
            if (!sddl_sid(p, &s)) { fail = true; return false; }
            sp(); if (p >= e || *p != ')') { fail = true; return false; }
            p++;
            v.push_back(0x51); put32(v, sid_len(s.b)); v.insert(v.end(), s.b, s.b + sid_len(s.b));
            return true;
        }
        if (*p == '{') {
            if (!deeper()) return false;
            p++;
            std::vector<BYTE> items;
            sp();
            if (p < e && *p == '}') p++;
            else for (;;) {
                if (!literal(items)) { fail = true; return false; }
                sp();
                if (p < e && *p == ',') { p++; continue; }
                if (p < e && *p == '}') { p++; break; }
                fail = true; return false;
            }
            v.push_back(0x50); put32(v, (DWORD)items.size()); v.insert(v.end(), items.begin(), items.end());
            depth--;
            return true;
        }
        if (isdigit((unsigned char)*p) || ((*p == '-' || *p == '+') && p + 1 < e && isdigit((unsigned char)p[1]))) {
            BYTE sign = *p == '-' ? 2 : *p == '+' ? 1 : 3;
            if (sign != 3) p++;
            BYTE base = 2; int b = 10;
            if (p[0] == '0' && p + 1 < e && (p[1] == 'x' || p[1] == 'X')) { base = 3; b = 16; p += 2; }
            else if (p[0] == '0' && p + 1 < e && isdigit((unsigned char)p[1])) { base = 1; b = 8; }
            uint64_t val = 0;
            while (p < e && isxdigit((unsigned char)*p)) {
                int d = isdigit((unsigned char)*p) ? *p - '0' : tolower(*p) - 'a' + 10;
                if (d >= b) break;
                if (val > (UINT64_MAX - (uint64_t)d) / (uint64_t)b) { fail = true; return false; }   /* bug: wrapped silently */
                val = val * b + d; p++;
            }
            if (val > (sign == 2 ? (uint64_t)INT64_MAX + 1 : (uint64_t)INT64_MAX)) { fail = true; return false; }
            int64_t sv = sign == 2 ? -(int64_t)val : (int64_t)val;
            v.push_back(0x04); v.insert(v.end(), (BYTE *)&sv, (BYTE *)&sv + 8); v.push_back(sign); v.push_back(base);
            return true;
        }
        return false;
    }
    bool attr(std::vector<BYTE> &v)
    {
        sp();
        BYTE tok = 0xf8;
        if (lit("@User.")) tok = 0xf9; else if (lit("@Resource.")) tok = 0xfa; else if (lit("@Device.")) tok = 0xfb;
        else if (p < e && *p == '@') return false;
        const char *q = p;
        while (p < e && (isalnum((unsigned char)*p) || strchr("_:./%", *p))) p++;
        if (p == q) return false;
        put_utf16(v, tok, std::string(q, p));
        return true;
    }
    bool operand(std::vector<BYTE> &v) { return literal(v) || (!fail && attr(v)); }
    bool primary()
    {
        sp();
        if (lit("(")) { if (!deeper() || !expr()) return false; if (!lit(")")) { fail = true; return false; } depth--; return true; }
        for (const opdef &o : ops) if (o.kind == 1 && word(o.name)) {
            if (!operand(out)) { fail = true; return false; }
            out.push_back(o.tok); return true;
        }
        if (!attr(out)) { fail = true; return false; }
        for (const opdef &o : ops) if (o.kind == 2 && (isalpha((unsigned char)o.name[0]) ? word(o.name) : lit(o.name))) {
            if (!operand(out)) { fail = true; return false; }
            out.push_back(o.tok); return true;
        }
        return true;   /* a bare attribute: its truth value */
    }
    bool unary() { if (lit("!")) { if (!deeper() || !unary()) return false; out.push_back(0xa2); depth--; return true; } return primary(); }
    bool and_expr() { if (!unary()) return false; while (lit("&&")) { if (!unary()) return false; out.push_back(0xa0); } return true; }
    bool expr() { if (!and_expr()) return false; while (lit("||")) { if (!and_expr()) return false; out.push_back(0xa1); } return !fail; }
};
/* SDDL condition "(...)" at p (up to e) -> "artx" + tokens, padded to DWORDs; p moves past it */
bool compile(const char *&p, const char *e, std::vector<BYTE> &bin)
{
    parser ps{ p, e };
    ps.sp();
    if (ps.p >= e || *ps.p != '(') return false;
    if (!ps.primary() || ps.fail) return false;
    bin = { 'a', 'r', 't', 'x' };
    bin.insert(bin.end(), ps.out.begin(), ps.out.end());
    while (bin.size() & 3) bin.push_back(0);
    p = ps.p;
    return true;
}
static bool lit_at(const BYTE *b, size_t n, size_t &i, std::string &s, int depth = 0)
{
    if (depth > 128) return false;   /* nested composites */
    auto u32 = [&](DWORD *v) { if (n - i < 4) return false; memcpy(v, b + i, 4); i += 4; return true; };
    if (i >= n) return false;
    BYTE t = b[i++];
    DWORD l;
    if (t >= 1 && t <= 4) {
        if (n - i < 10) return false;
        int64_t v; memcpy(&v, b + i, 8); BYTE sign = b[i + 8], base = b[i + 9]; i += 10;
        char buf[48]; uint64_t mag = v < 0 ? (uint64_t)-v : (uint64_t)v;
        const char *sg = sign == 2 || v < 0 ? "-" : sign == 1 ? "+" : "";
        if (base == 3) snprintf(buf, sizeof buf, "%s0x%llx", sg, (unsigned long long)mag);
        else if (base == 1) snprintf(buf, sizeof buf, "%s0%llo", sg, (unsigned long long)mag);
        else snprintf(buf, sizeof buf, "%s%llu", sg, (unsigned long long)mag);
        s = buf; return true;
    }
    if (!u32(&l) || l > n - i) return false;   /* not i + l: it wraps on i386 (a string length of 0xFFFFFFFE) */
    const BYTE *d = b + i; i += l;
    if (t == 0x10 || (t >= 0xf8 && t <= 0xfb)) {
        if (l & 1) return false;
        std::vector<WCHAR> w(l / 2 + 1, 0); memcpy(w.data(), d, l);
        char *u = tt_w2u(w.data(), -1); std::string str = u ? u : ""; free(u);
        s = t == 0x10 ? "\"" + str + "\"" : t == 0xf9 ? "@User." + str : t == 0xfa ? "@Resource." + str : t == 0xfb ? "@Device." + str : str;
        return true;
    }
    if (t == 0x18) { s = "#"; char h[3]; for (DWORD k = 0; k < l; k++) { snprintf(h, sizeof h, "%02x", d[k]); s += h; } return true; }
    if (t == 0x51) { if (l < 8 || !sid_valid(d) || sid_len(d) > l) return false; std::string x; sddl_put_sid(x, d); s = "SID(" + x + ")"; return true; }
    if (t == 0x50) {
        size_t end = i, save = i - l; i = save;
        s = "{";
        bool first = true;
        while (i < end) { std::string one; if (!lit_at(b, n, i, one, depth + 1)) return false; if (!first) s += ", "; s += one; first = false; }
        s += "}";
        return i == end;
    }
    return false;
}
/* tokens -> SDDL; false: malformed */
bool decompile(const BYTE *b, size_t n, std::string &out)
{
    if (n < 4 || memcmp(b, "artx", 4)) return false;
    std::vector<std::string> st;
    size_t i = 4;
    while (i < n) {
        BYTE t = b[i];
        if (t == 0) { i++; continue; }   /* padding */
        if (t >= 0x80 && t <= 0x93) {
            i++;
            const opdef *o = nullptr;
            for (const opdef &x : ops) if (x.tok == t) o = &x;
            if (!o) return false;
            if (o->kind == 2) { if (st.size() < 2) return false; std::string r = st.back(); st.pop_back(); std::string l = st.back(); st.back() = "(" + l + " " + o->name + " " + r + ")"; }
            else { if (st.empty()) return false; st.back() = "(" + std::string(o->name) + " " + st.back() + ")"; }
            continue;
        }
        if (t == 0xa0 || t == 0xa1) { i++; if (st.size() < 2) return false; std::string r = st.back(); st.pop_back(); st.back() = "(" + st.back() + (t == 0xa0 ? " && " : " || ") + r + ")"; continue; }
        if (t == 0xa2) { i++; if (st.empty()) return false; st.back() = "(!" + st.back() + ")"; continue; }
        std::string s;
        if (!lit_at(b, n, i, s)) return false;
        st.push_back(s);
    }
    if (st.size() != 1) return false;
    out = st[0];
    if (out[0] != '(') out = "(" + out + ")";
    return true;
}
}   /* namespace cond */
static bool sddl_put_acl(std::string &o, const ACL_ *acl, WORD ctrl, bool sacl, bool labels_only = false)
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
        bool callback = is_callback_ace_type(type);
        const char *tn = NULL;
        for (auto &t : sddl_ace_types) if (t.v == type) tn = t.n;
        if (!tn) return false;   /* resource attribute and other ACEs SDDL has no name for here */
        if (labels_only && type != 0x11) { p += size; continue; }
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
        if (callback && sid + sid_len(sid) < p + size) {
            std::string c;
            if (!cond::decompile(sid + sid_len(sid), p + size - (sid + sid_len(sid)), c)) return false;
            o += ";"; o += c;
        }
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
    if ((what & 0x18) && (sd->Control & 0x10)) {   /* the SACL, or only its labels (LABEL_SECURITY_INFORMATION) */
        o += "S:";
        if (!sddl_put_acl(o, (const ACL_ *)part[2], sd->Control, true, !(what & 8))) { *err = ERROR_INVALID_ACL; return false; }
    }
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
/* the A forms: TRUSTEE_A has the same layout with a char * name */
static WINAPI void tt_BuildTrusteeWithSidA(TRUSTEE_W_ *t, void *sid) { tt_BuildTrusteeWithSidW(t, sid); }
static WINAPI void tt_BuildTrusteeWithNameA(TRUSTEE_W_ *t, char *name) { tt_BuildTrusteeWithNameW(t, (WCHAR *)name); }
static WINAPI void tt_BuildExplicitAccessWithNameA(EXPLICIT_ACCESS_W_ *e, char *name, DWORD perms, int mode, DWORD inherit) { tt_BuildExplicitAccessWithNameW(e, (WCHAR *)name, perms, mode, inherit); }
static WINAPI int tt_GetTrusteeFormA(TRUSTEE_W_ *t) { return tt_GetTrusteeFormW(t); }
static WINAPI char *tt_GetTrusteeNameA(TRUSTEE_W_ *t) { return (char *)tt_GetTrusteeNameW(t); }
static WINAPI int tt_GetTrusteeTypeW(TRUSTEE_W_ *t) { return t ? t->TrusteeType : 0 /* TRUSTEE_IS_UNKNOWN */; }
static WINAPI int tt_GetTrusteeTypeA(TRUSTEE_W_ *t) { return tt_GetTrusteeTypeW(t); }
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
    if (!n && !old) return 0;   /* nothing at all: a NULL ACL */
    std::vector<sid_buf> sids(n);
    for (ULONG i = 0; i < n; i++) {
        if (entries[i].grfAccessMode == NOT_USED_ACCESS) continue;
        const TRUSTEE_W_ &t = entries[i].Trustee;
        /* TRUSTEE_BAD_FORM, or a multiple-trustee operation on a name (a SID form ignores the field) */
        if (t.TrusteeForm == 2 || (t.TrusteeForm == TRUSTEE_IS_NAME && t.MultipleTrusteeOperation != 0)) return ERROR_INVALID_PARAMETER;
        if (!trustee_sid(&t, sids[i])) return 1332;   /* ERROR_NONE_MAPPED */
    }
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

/* the A forms: names converted, SIDs passed through (TRUSTEE_A has the same layout) */
static WINAPI DWORD tt_SetEntriesInAclA(ULONG n, EXPLICIT_ACCESS_W_ *entries, ACL_ *old, ACL_ **out)
{
    if (!out || (n && !entries)) return ERROR_INVALID_PARAMETER;
    std::vector<EXPLICIT_ACCESS_W_> w(entries, entries + n);
    std::vector<WCHAR *> names;
    for (EXPLICIT_ACCESS_W_ &e : w)
        if (e.Trustee.TrusteeForm == TRUSTEE_IS_NAME && e.Trustee.ptstrName) {
            e.Trustee.ptstrName = tt_acp2w((const char *)e.Trustee.ptstrName, -1);
            names.push_back(e.Trustee.ptstrName);
        }
    DWORD r = tt_SetEntriesInAclW(n, w.data(), old, out);
    for (WCHAR *x : names) free(x);
    return r;
}
/* GetEffectiveRightsFromAcl: the rights the ACL grants a trustee, ACEs in order (a right denied
 * before it is granted stays denied). The trustee's groups count: Everyone always, the token's
 * groups for the current user. A NULL ACL grants everything. */
static WINAPI DWORD tt_GetEffectiveRightsFromAclW(ACL_ *acl, TRUSTEE_W_ *t, DWORD *mask)
{
    if (!t || !mask) return ERROR_INVALID_PARAMETER;
    sid_buf who;
    if (!trustee_sid(t, who)) return 1332;   /* ERROR_NONE_MAPPED */
    if (!acl) { *mask = 0x1FFFFF; return 0; }   /* STANDARD_RIGHTS_ALL | SPECIFIC_RIGHTS_ALL */
    if (!acl_ok(acl)) return ERROR_INVALID_ACL;
    std::vector<sid_buf> allow_sids{ who, make_sid(1, { 0 }) }, deny_sids{ who, make_sid(1, { 0 }) };
    sid_buf me = user_sid();
    if (sid_eq(who.b, me.b)) {
        group_def g[16]; int ng = token_groups(g);
        for (int i = 0; i < ng; i++) {
            if (g[i].attrs & 0x20) continue;   /* the integrity label is no group */
            if (g[i].attrs & 4) allow_sids.push_back(g[i].sid);   /* SE_GROUP_ENABLED */
            if (g[i].attrs & 0x14) deny_sids.push_back(g[i].sid); /* enabled or deny-only */
        }
    }
    auto in = [](const std::vector<sid_buf> &v, const void *sid) { for (const sid_buf &x : v) if (sid_eq(x.b, sid)) return true; return false; };
    DWORD allowed = 0, denied = 0;
    const BYTE *p = (const BYTE *)(acl + 1);
    for (WORD i = 0; i < acl->AceCount; i++, p += *(const WORD *)(p + 2)) {
        if (p[1] & 0x08) continue;   /* INHERIT_ONLY_ACE: applies to children only */
        if (p[0] > 1 || *(const WORD *)(p + 2) < 16) continue;
        DWORD m; memcpy(&m, p + 4, 4);
        const BYTE *sid = p + 8;
        if (!sid_valid(sid)) continue;
        if (p[0] == 0 && in(allow_sids, sid)) allowed |= m & ~denied;
        else if (p[0] == 1 && in(deny_sids, sid)) denied |= m & ~allowed;
    }
    *mask = allowed;
    return 0;
}
static WINAPI DWORD tt_GetEffectiveRightsFromAclA(ACL_ *acl, TRUSTEE_W_ *t, DWORD *mask)
{
    if (!t || !mask) return ERROR_INVALID_PARAMETER;
    TRUSTEE_W_ w = *t;
    WCHAR *n = nullptr;
    if (w.TrusteeForm == TRUSTEE_IS_NAME && w.ptstrName) w.ptstrName = n = tt_acp2w((const char *)t->ptstrName, -1);
    DWORD r = tt_GetEffectiveRightsFromAclW(acl, &w, mask);
    free(n);
    return r;
}
/* GetWindowsAccountDomainSid: S-1-5-21-a-b-c of an account SID */
static WINAPI BOOL tt_GetWindowsAccountDomainSid(const void *sid, void *dom, DWORD *size)
{
    if (!sid_valid(sid)) { tt_set_last_error(ERROR_INVALID_SID); return FALSE; }
    if (!size) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    const BYTE *b = (const BYTE *)sid;
    static const BYTE nt[6] = { 0, 0, 0, 0, 0, 5 };
    DWORD first; memcpy(&first, b + 8, 4);
    if (b[1] < 4 || memcmp(b + 2, nt, 6) || first != 21) { tt_set_last_error(1257 /* ERROR_NON_ACCOUNT_SID */); return FALSE; }
    if (*size < 24) { *size = 24; tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    if (!dom) { *size = 24; tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    memcpy(dom, b, 24); ((BYTE *)dom)[1] = 4;
    *size = 24;
    return TRUE;
}

/* ------------------------------------------------------------------ access checks */

/* ---- the access check (SeAccessCheck)
 * Order of argument checks as Windows (Wine's conformance tests): the PRIVILEGE_SET length pointer
 * and the buffer it describes are probed first (STATUS_ACCESS_VIOLATION: a NULL set with a zero
 * length passes the probe), then the token (an impersonation token at SecurityIdentification or
 * above), the descriptor (owner and group required), generic rights left in the desired mask
 * (STATUS_GENERIC_NOT_MAPPED) and a length below one PRIVILEGE_SET (STATUS_BUFFER_TOO_SMALL).
 * The evaluation: ACCESS_SYSTEM_SECURITY needs SeSecurityPrivilege and WRITE_OWNER may come from
 * SeTakeOwnershipPrivilege (both are reported in the PRIVILEGE_SET), the owner gets READ_CONTROL
 * and WRITE_DAC unless an OWNER RIGHTS ACE says otherwise, no DACL grants everything, then the ACEs
 * in order (deny ACEs match deny-only groups too; inherit-only ACEs do not apply); a restricted
 * token is checked a second time against its restricting SIDs and gets what both passes grant;
 * a mandatory label above the token's integrity takes the write (read, execute) rights its policy
 * names. MAXIMUM_ALLOWED collects every right the descriptor grants. */
#define ST_ACCESS_DENIED_ ((NTSTATUS_S)0xC0000022)
#define ST_PRIVILEGE_NOT_HELD_ ((NTSTATUS_S)0xC0000061)
typedef LONG NTSTATUS_S;
struct OBJECT_TYPE_LIST_ { WORD Level, Sbz; GUID *ObjectType; };
struct ac_out { DWORD granted; NTSTATUS_S status; int nused; DWORD used[2]; };
/* the ACE applies to the object type being checked: an object ACE naming an ObjectType counts only
 * for that type (types: the GUIDs of the node and its ancestors in an OBJECT_TYPE_LIST, none in a
 * plain AccessCheck) */
static bool ace_type_applies(const BYTE *ace, const GUID *const *types, int ntypes, const BYTE **sid)
{
    BYTE t = ace[0];
    if (t == 5 || t == 6) {   /* ACCESS_ALLOWED/DENIED_OBJECT_ACE: mask, flags, [ObjectType], [InheritedObjectType], SID */
        DWORD of; memcpy(&of, ace + 8, 4);
        const BYTE *p = ace + 12;
        bool match = true;
        if (of & 1) { match = false; for (int i = 0; i < ntypes; i++) if (!memcmp(p, types[i], 16)) match = true; p += 16; }
        if (of & 2) p += 16;
        *sid = p;
        return match;
    }
    *sid = ace + 8;
    return true;
}
/* one pass over the DACL; restricted: match the restricting SIDs instead of the user and groups */
static DWORD dacl_pass(const ACL_ *acl, const token *tk, bool is_owner, bool restricted, const void *self, DWORD want, bool max,
                       const GENERIC_MAPPING_ *map, const GUID *const *types, int ntypes, DWORD granted, bool *denied_out)
{
    sid_buf ownr = make_sid(3, { 4 }) /* OWNER RIGHTS */, ps = make_sid(5, { 10 }) /* PRINCIPAL SELF */;
    DWORD remaining = want & ~granted, denied = 0;
    const BYTE *p = (const BYTE *)(acl + 1);
    auto matches = [&](const BYTE *sid, bool deny) {
        if (sid_eq(sid, ownr.b)) return is_owner;
        if (self && sid_eq(sid, ps.b)) sid = (const BYTE *)self;
        if (!restricted) return token_has_sid(tk, sid, deny);
        for (int i = 0; i < tk->nrestrict; i++) if (sid_eq(sid, tk->restrict_sids[i].b)) return true;
        return false;
    };
    for (WORD i = 0; i < acl->AceCount; i++, p += *(const WORD *)(p + 2)) {
        if (p[1] & 0x08 /* INHERIT_ONLY_ACE */) continue;
        BYTE t = p[0];
        if (t != 0 && t != 1 && t != 5 && t != 6) continue;   /* audit, alarm, label, callback ACEs grant nothing */
        const BYTE *sid;
        if (!ace_type_applies(p, types, ntypes, &sid) || !matches(sid, t == 1 || t == 6)) continue;
        DWORD m = map_generic(*(const DWORD *)(p + 4), map);
        if (t == 1 || t == 6) {
            if (!max && (m & remaining)) { *denied_out = true; return granted; }
            denied |= m & ~granted;
        } else {
            granted |= m & ~denied;
            remaining &= ~m;
            if (!max && !remaining) break;
        }
    }
    *denied_out = !max && remaining;
    return granted;
}
static void access_check(const SD_ *sd, const token *tk, DWORD desired, const GENERIC_MAPPING_ *map, const void *self,
                         const GUID *const *types, int ntypes, ac_out &r)
{
    r = { 0, 0, 0, { 0, 0 } };
    bool max = desired & 0x02000000;
    DWORD want = desired & ~0x02000000u, granted = 0;
    void *owner, *group, *sacl, *dacl; sd_parts(sd, &owner, &group, &sacl, &dacl);
    if (!(sd->Control & 0x10)) sacl = NULL;
    auto priv = [&](DWORD luid) { return token_priv_enabled(const_cast<token *>(tk), luid); };
    if (want & 0x01000000 /* ACCESS_SYSTEM_SECURITY */) {
        if (!priv(8)) { r.status = ST_PRIVILEGE_NOT_HELD_; return; }
        granted |= 0x01000000; r.used[r.nused++] = 8;
    }
    if ((want & 0x00080000 /* WRITE_OWNER */) && priv(9 /* SeTakeOwnershipPrivilege */)) { granted |= 0x00080000; r.used[r.nused++] = 9; }
    bool is_owner = owner && token_has_sid(tk, owner, false);
    const ACL_ *acl = (sd->Control & 0x4) ? (const ACL_ *)dacl : NULL;
    if (!acl) granted |= max ? map->GenericAll | want : want;   /* no DACL: no restriction */
    else {
        /* implicit owner rights, unless an OWNER RIGHTS ACE (S-1-3-4) applies; for the restricted pass
         * the owner must be one of the restricting SIDs */
        sid_buf ownr = make_sid(3, { 4 });
        bool has_ownr = false;
        const BYTE *p = (const BYTE *)(acl + 1);
        for (WORD i = 0; i < acl->AceCount; i++, p += *(const WORD *)(p + 2))
            if (!(p[1] & 0x08) && (p[0] == 0 || p[0] == 1) && sid_eq(p + 8, ownr.b)) has_ownr = true;
        DWORD implicit = has_ownr ? 0 : 0x00060000 /* READ_CONTROL | WRITE_DAC */;
        bool denied = false;
        DWORD g1 = dacl_pass(acl, tk, is_owner, false, self, want, max, map, types, ntypes, granted | (is_owner ? implicit : 0), &denied);
        if (denied) { r.status = ST_ACCESS_DENIED_; return; }
        if (tk->nrestrict) {
            bool r_owner = false;
            for (int i = 0; i < tk->nrestrict && owner; i++) if (sid_eq(owner, tk->restrict_sids[i].b)) r_owner = true;
            DWORD g2 = dacl_pass(acl, tk, r_owner, true, self, want, max, map, types, ntypes, granted | (r_owner ? implicit : 0), &denied);
            if (denied) { r.status = ST_ACCESS_DENIED_; return; }
            g1 &= g2;
        }
        granted = g1;
    }
    /* mandatory integrity: a label above the token's level takes the rights its policy forbids
     * (no label: medium, no write-up) */
    DWORD label = 8192, policy = 1;
    if (const ACL_ *s = (const ACL_ *)sacl) {
        const BYTE *p = (const BYTE *)(s + 1);
        for (WORD i = 0; i < s->AceCount; i++, p += *(const WORD *)(p + 2))
            if (p[0] == 0x11 && !(p[1] & 0x08) && ((const BYTE *)p)[9] >= 1) { memcpy(&policy, p + 4, 4); memcpy(&label, p + 8 + 8 + 4 * (p[9] - 1), 4); break; }
    }
    DWORD level = tk->elevated ? 12288 : 8192;
    if (tk->kind & IMP_ANONYMOUS) level = 0;
    if (label > level) {
        DWORD no = 0;
        if (policy & 1) no |= map->GenericWrite;
        if (policy & 2) no |= map->GenericRead;
        if (policy & 4) no |= map->GenericExecute;
        no &= ~(0x00020000 | 0x00100000);   /* READ_CONTROL and SYNCHRONIZE stay (Windows) */
        granted &= ~no;
    }
    if (want & ~granted) { r.status = ST_ACCESS_DENIED_; r.nused = 0; return; }
    r.granted = max ? granted : want;
    if (!r.granted) { r.status = ST_ACCESS_DENIED_; r.nused = 0; return; }
}
static bool sd_has_owner_group(const SD_ *sd)
{
    if (!sd || sd->Revision != 1) return false;
    void *o, *g; sd_parts(sd, &o, &g, NULL, NULL);
    return sid_valid(o) && sid_valid(g);
}
/* the checks before the evaluation; 0 or the NTSTATUS. *tk gets the token (+ a reference). */
static NTSTATUS_S access_check_args(const SD_ *sd, HANDLE token_h, DWORD desired, const GENERIC_MAPPING_ *map, void *privs, DWORD *privlen, token **tk)
{
    *tk = nullptr;
    if (!privlen || (!privs && *privlen)) return (NTSTATUS_S)0xC0000005;   /* STATUS_ACCESS_VIOLATION */
    DWORD err;
    token *t = token_of(token_h, 0x8 /* TOKEN_QUERY */, &err);
    if (!t) return err == ERROR_ACCESS_DENIED ? ST_ACCESS_DENIED_ : (NTSTATUS_S)0xC0000008;   /* STATUS_INVALID_HANDLE */
    if (!token_type_imp(t)) { token_unref(t); return (NTSTATUS_S)0xC000005C; }   /* STATUS_NO_IMPERSONATION_TOKEN */
    if ((t->kind & 0xFF) < 1) { token_unref(t); return (NTSTATUS_S)0xC00000A5; }   /* STATUS_BAD_IMPERSONATION_LEVEL */
    *tk = t;
    if (!map) return (NTSTATUS_S)0xC0000005;
    if (!sd_has_owner_group(sd)) return (NTSTATUS_S)0xC0000079;   /* STATUS_INVALID_SECURITY_DESCR */
    if (desired & 0xF0000000) return (NTSTATUS_S)0xC00000E6;     /* STATUS_GENERIC_NOT_MAPPED */
    if (*privlen < 20 /* sizeof(PRIVILEGE_SET) */) { *privlen = 20; return (NTSTATUS_S)0xC0000023; }   /* STATUS_BUFFER_TOO_SMALL */
    return 0;
}
/* the PRIVILEGE_SET of the privileges used; false: it does not fit (*privlen gets the size) */
static bool put_privs(const ac_out &r, DWORD *privs, DWORD *privlen)
{
    DWORD need = 8 + 12 * (DWORD)(r.nused ? r.nused : 1);
    if (*privlen < need) { *privlen = need; return false; }
    privs[0] = (DWORD)r.nused; privs[1] = 0;
    for (int i = 0; i < r.nused; i++) { privs[2 + 3 * i] = r.used[i]; privs[3 + 3 * i] = 0; privs[4 + 3 * i] = 0x80000000u /* SE_PRIVILEGE_USED_FOR_ACCESS */; }
    return true;
}
static NTSTATUS_S nt_access_check(const SD_ *sd, HANDLE token_h, DWORD desired, const GENERIC_MAPPING_ *map, const void *self,
                                  const OBJECT_TYPE_LIST_ *list, DWORD nlist, void *privs, DWORD *privlen, DWORD *granted, NTSTATUS_S *status)
{
    token *tk;
    NTSTATUS_S st = access_check_args(sd, token_h, desired, map, privs, privlen, &tk);
    struct Unref { token *k; ~Unref() { token_unref(k); } } u = { tk };
    if (st) return st;
    if (!granted || !status || (nlist && !list)) return (NTSTATUS_S)0xC0000005;
    const GUID *types[1] = {};
    int ntypes = 0;
    if (nlist) {
        if (list[0].Level != 0 || !list[0].ObjectType) return (NTSTATUS_S)0xC000000D;   /* STATUS_INVALID_PARAMETER */
        for (DWORD i = 1; i < nlist; i++) if (!list[i].ObjectType || list[i].Level < 1 || list[i].Level > 4 || list[i].Level > list[i - 1].Level + 1) return (NTSTATUS_S)0xC000000D;
        types[0] = list[0].ObjectType; ntypes = 1;   /* the result is the root's */
    }
    ac_out r;
    access_check(sd, tk, desired, map, self, types, ntypes, r);
    if (!put_privs(r, (DWORD *)privs, privlen)) return (NTSTATUS_S)0xC0000023;
    *granted = r.granted;
    *status = r.status;
    return 0;
}
static DWORD nt_to_win(NTSTATUS_S st)
{
    switch ((DWORD)st) {
    case 0xC0000005: return 998;   /* ERROR_NOACCESS */
    case 0xC0000008: return ERROR_INVALID_HANDLE;
    case 0xC000005C: return 1309;  /* ERROR_NO_IMPERSONATION_TOKEN */
    case 0xC00000A5: return 1346;  /* ERROR_BAD_IMPERSONATION_LEVEL */
    case 0xC0000079: return 1338;  /* ERROR_INVALID_SECURITY_DESCR */
    case 0xC00000E6: return 1360;  /* ERROR_GENERIC_NOT_MAPPED */
    case 0xC0000023: return ERROR_INSUFFICIENT_BUFFER;
    case 0xC0000022: return ERROR_ACCESS_DENIED;
    case 0xC0000061: return 1314;  /* ERROR_PRIVILEGE_NOT_HELD */
    case 0xC000000D: return ERROR_INVALID_PARAMETER;
    default: return 317;
    }
}
/* AccessCheck & co: FALSE for argument errors; TRUE with *status FALSE and the reason in
 * GetLastError when access is denied; the last error is left alone when it is granted */
static BOOL access_check_win(const SD_ *sd, HANDLE token_h, DWORD desired, const GENERIC_MAPPING_ *map, const void *self,
                             const OBJECT_TYPE_LIST_ *list, DWORD nlist, void *privs, DWORD *privlen, DWORD *granted, BOOL *status)
{
    DWORD g; NTSTATUS_S s;
    NTSTATUS_S st = nt_access_check(sd, token_h, desired, map, self, list, nlist, privs, privlen, &g, &s);
    if (st) { tt_set_last_error(nt_to_win(st)); return FALSE; }
    *granted = s ? 0 : g;
    *status = !s;
    if (s) tt_set_last_error(nt_to_win(s));
    return TRUE;
}
static WINAPI void tt_MapGenericMask(DWORD *mask, const GENERIC_MAPPING_ *m)
{
    if (!mask || !m) return;
    *mask = map_generic(*mask, m);
}
static WINAPI BOOL tt_AccessCheck(SD_ *sd, HANDLE token, DWORD desired, const GENERIC_MAPPING_ *map, void *privs, DWORD *privlen,
                                  DWORD *granted, BOOL *status)
{
    return access_check_win(sd, token, desired, map, NULL, NULL, 0, privs, privlen, granted, status);
}
static WINAPI BOOL tt_AccessCheckByType(SD_ *sd, void *self, HANDLE token, DWORD desired, OBJECT_TYPE_LIST_ *list, DWORD nlist,
                                        const GENERIC_MAPPING_ *map, void *privs, DWORD *privlen, DWORD *granted, BOOL *status)
{
    return access_check_win(sd, token, desired, map, self, list, nlist, privs, privlen, granted, status);
}
/* one result per element of the type list; an ACE for an element applies to the elements below it */
static WINAPI BOOL tt_AccessCheckByTypeResultList(SD_ *sd, void *self, HANDLE token, DWORD desired, OBJECT_TYPE_LIST_ *list, DWORD nlist,
                                                  const GENERIC_MAPPING_ *map, void *privs, DWORD *privlen, DWORD *granted, DWORD *status)
{
    if (!list || !nlist) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    DWORD g; BOOL s;
    if (!access_check_win(sd, token, desired, map, self, list, nlist, privs, privlen, &g, &s)) return FALSE;
    if (!granted || !status) { tt_set_last_error(998); return FALSE; }
    TokRef tk(token);
    for (DWORD i = 0; i < nlist; i++) {
        const GUID *types[5]; int n = 0;
        for (DWORD j = i + 1, lvl = list[i].Level + 1; j-- > 0 && n < 5; )   /* the element and its ancestors */
            if (list[j].Level < lvl) { types[n++] = list[j].ObjectType; lvl = list[j].Level; }
        ac_out r;
        access_check(sd, tk.t, desired, map, self, types, n, r);
        granted[i] = r.status ? 0 : r.granted;
        status[i] = r.status ? nt_to_win(r.status) : 0;
    }
    return TRUE;
}
static WINAPI NTSTATUS_S tt_NtAccessCheck(SD_ *sd, HANDLE token, DWORD desired, const GENERIC_MAPPING_ *map, void *privs, DWORD *privlen,
                                          DWORD *granted, NTSTATUS_S *status)
{
    return nt_access_check(sd, token, desired, map, NULL, NULL, 0, privs, privlen, granted, status);
}
static WINAPI NTSTATUS_S tt_NtAccessCheckByType(SD_ *sd, void *self, HANDLE token, DWORD desired, OBJECT_TYPE_LIST_ *list, DWORD nlist,
                                                const GENERIC_MAPPING_ *map, void *privs, DWORD *privlen, DWORD *granted, NTSTATUS_S *status)
{
    return nt_access_check(sd, token, desired, map, self, list, nlist, privs, privlen, granted, status);
}
/* NtPrivilegeCheck: PrivilegeCheck's NTSTATUS form */
static WINAPI NTSTATUS_S tt_NtPrivilegeCheck(HANDLE token, DWORD *set, BOOLEAN *result)
{
    BOOL r = FALSE;
    DWORD saved = tt_get_last_error();
    BOOL ok = tt_PrivilegeCheck(token, set, &r);
    DWORD e = tt_get_last_error();
    tt_set_last_error(saved);
    if (!ok) return e == ERROR_INVALID_HANDLE ? (NTSTATUS_S)0xC0000008 : e == 1346 ? (NTSTATUS_S)0xC00000A5 : e == ERROR_ACCESS_DENIED ? ST_ACCESS_DENIED_ : (NTSTATUS_S)0xC0000005;
    if (result) *result = (BOOLEAN)r;
    return 0;
}
/* AddConditionalAce: a callback ACE with the condition in SDDL form compiled to its binary form;
 * *rlen gets the ACL size it needs when it does not fit */
static WINAPI BOOL tt_AddConditionalAce(ACL_ *acl, DWORD rev, DWORD flags, UCHAR type, DWORD mask, void *sid, WCHAR *cnd, DWORD *rlen)
{
    (void)rev;
    if (!acl || !sid_valid(sid) || !cnd || !(type == 9 || type == 0xA || type == 0xD || type == 0xE) || (flags & ~0xDFu)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    char *u = tt_w2u(cnd, -1);
    std::vector<BYTE> bin;
    const char *p = u, *e = u + strlen(u);
    bool ok = cond::compile(p, e, bin);
    while (ok && p < e && *p == ' ') p++;
    ok = ok && p == e;
    free(u);
    if (!ok) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    BYTE *end = acl_end(acl); DWORD l = 8 + sid_len(sid) + (DWORD)bin.size();
    size_t used = (size_t)(end - (BYTE *)acl);
    if (used + l > acl->AclSize) { if (rlen) *rlen = (DWORD)(used + l); tt_set_last_error(1344 /* ERROR_ALLOTTED_SPACE_EXCEEDED */); return FALSE; }
    end[0] = type; end[1] = (BYTE)flags; *(WORD *)(end + 2) = (WORD)l; memcpy(end + 4, &mask, 4);
    memcpy(end + 8, sid, sid_len(sid)); memcpy(end + 8 + sid_len(sid), bin.data(), bin.size());
    acl->AceCount++;
    return TRUE;
}

/* ------------------------------------------------------------------ restricted tokens, impersonation, logons */

/* CreateRestrictedToken: a copy with the SIDs to disable as deny-only groups, the privileges deleted
 * and the restricting SIDs recorded (AccessCheck checks them in a second pass) */
static WINAPI BOOL tt_CreateRestrictedToken(HANDLE h, DWORD flags, DWORD ndis, void *dis, DWORD ndel, void *del, DWORD nres, void *res, HANDLE *out)
{
    /* the new token keeps the source's type and impersonation level (bug: it was always primary, and
     * an identification-level source failed with ERROR_BAD_IMPERSONATION_LEVEL) */
    TokRef src(h, 0x2 /* TOKEN_DUPLICATE */);
    if (src.fail()) return FALSE;
    if (!out || (ndis && !dis) || (ndel && !del) || (nres && !res)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    token *n = token_copy(src.t, src->kind);
    struct Unref { token *k; ~Unref() { token_unref(k); } } u = { n };
    n->filtered = true;
    const size_t sa = 2 * sizeof(void *);   /* SID_AND_ATTRIBUTES */
    for (DWORD i = 0; i < nres; i++) {
        const void *sid = *(void *const *)((const BYTE *)res + i * sa);
        if (!sid_valid(sid)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        sid_buf b = {}; memcpy(b.b, sid, sid_len(sid));   /* bug: more than 8 failed with ERROR_INVALID_PARAMETER */
        n->restrict_sids.push_back(b); n->nrestrict++;
    }
    /* SidsToDisable: those of the user and its groups become deny-only (unknown SIDs are ignored) */
    group_def g[MAX_GROUPS]; int ng = base_groups(g, n->elevated);
    sid_buf usr = user_sid();
    for (DWORD i = 0; i < ndis; i++) {
        const void *sid = *(void *const *)((const BYTE *)dis + i * sa);
        if (!sid_valid(sid)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        if (sid_eq(sid, usr.b)) n->deny_only |= 0x80000000u;
        for (int k = 0; k < ng; k++) if (sid_eq(sid, g[k].sid.b) && !(g[k].attrs & 0x60 /* integrity label */)) n->deny_only |= 1u << k;
    }
    /* PrivilegesToDelete, or all but SeChangeNotifyPrivilege (DISABLE_MAX_PRIVILEGE) */
    auto drop = [&](DWORD luid) { int k = priv_index(n, luid); if (k >= 0) { memmove(&n->p[k], &n->p[k + 1], sizeof n->p[0] * (n->nprivs - k - 1)); n->nprivs--; } };
    if (flags & 1 /* DISABLE_MAX_PRIVILEGE */) { for (int k = n->nprivs; k-- > 0; ) if (n->p[k].luid != 23) drop(n->p[k].luid); }
    else for (DWORD i = 0; i < ndel; i++) { const DWORD *e = (const DWORD *)((const BYTE *)del + 12 * i); if (!e[1]) drop(e[0]); }
    *out = token_handle(n, 0xF01FF);
    if (!*out) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_LogonUserW(const WCHAR *user, const WCHAR *dom, const WCHAR *pw, DWORD type, DWORD prov, HANDLE *tok)
{
    (void)user; (void)dom; (void)pw; (void)type; (void)prov;
    if (tok) *tok = NULL;
    tt_set_last_error(1326 /* ERROR_LOGON_FAILURE */);
    return FALSE;
}
/* ------------------------------------------------------------------ tokens across CreateProcess */

/* A token travels to a child as a blob in its spawn page (spawn.cpp): the primary token of CreateProcessAsUser
 * (Chromium's sandbox starts its renderer and GPU process with a restricted one), a restricted creator's own
 * token (a child inherits its creator's primary token), and the impersonation token SetThreadToken puts on a
 * suspended child's primary thread before it starts. Every token is the user's: what travels is what can
 * differ (type, privileges, deny-only groups, restricting SIDs, integrity, owner, group, default DACL). */
namespace {
struct tok_blob {
    uint32_t magic, size, kind, flags, deny_only, nprivs, nrestrict, dacl_len;
    int32_t il;
    sid_buf group;
};
constexpr uint32_t TOK_BLOB_MAGIC = 0x424B5454;   /* "TTKB" */
enum { TB_ELEVATED = 1, TB_FILTERED = 2, TB_OWNER_ADMINS = 4, TB_DACL = 8 };
uint32_t token_blob(token *t, uint8_t *buf, uint32_t cap)
{
    tt::ScopedLock l(t->lock);
    uint32_t dl = t->dacl ? (uint32_t)t->dacl->size() : 0;
    uint32_t size = (uint32_t)sizeof(tok_blob) + (uint32_t)t->nprivs * 8 + (uint32_t)t->nrestrict * (uint32_t)sizeof(sid_buf) + dl;
    if (!buf || cap < size) return size;
    tok_blob b = {};
    b.magic = TOK_BLOB_MAGIC; b.size = size; b.kind = t->kind; b.deny_only = t->deny_only;
    b.flags = (t->elevated ? TB_ELEVATED : 0) | (t->filtered ? TB_FILTERED : 0) | (t->owner_admins ? TB_OWNER_ADMINS : 0) | (t->dacl ? TB_DACL : 0);
    b.nprivs = (uint32_t)t->nprivs; b.nrestrict = (uint32_t)t->nrestrict; b.dacl_len = dl; b.il = t->il; b.group = t->group;
    uint8_t *p = buf;
    memcpy(p, &b, sizeof b); p += sizeof b;
    for (int i = 0; i < t->nprivs; i++) { memcpy(p, &t->p[i].luid, 4); memcpy(p + 4, &t->p[i].attrs, 4); p += 8; }
    for (int i = 0; i < t->nrestrict; i++) { memcpy(p, &t->restrict_sids[i], sizeof(sid_buf)); p += sizeof(sid_buf); }
    if (dl) memcpy(p, t->dacl->data(), dl);
    return size;
}
/* the blob's state into t (false: not a valid blob; t unchanged) */
bool token_unblob(token *t, const uint8_t *buf, uint32_t size)
{
    tok_blob b;
    if (!buf || size < sizeof b) return false;
    memcpy(&b, buf, sizeof b);
    if (b.magic != TOK_BLOB_MAGIC || b.size != size || b.nprivs > (uint32_t)MAX_PRIVS || b.nrestrict > 4096 ||
        sizeof b + (uint64_t)b.nprivs * 8 + (uint64_t)b.nrestrict * sizeof(sid_buf) + b.dacl_len != size) return false;
    const uint8_t *p = buf + sizeof b;
    tt::ScopedLock l(t->lock);
    t->nprivs = (int)b.nprivs;
    for (int i = 0; i < t->nprivs; i++) { memcpy(&t->p[i].luid, p, 4); memcpy(&t->p[i].attrs, p + 4, 4); p += 8; }
    t->restrict_sids.resize(b.nrestrict);
    for (uint32_t i = 0; i < b.nrestrict; i++) { memcpy(&t->restrict_sids[i], p, sizeof(sid_buf)); p += sizeof(sid_buf); }
    t->nrestrict = (int)b.nrestrict;
    t->deny_only = b.deny_only; t->il = b.il; t->group = b.group;
    t->elevated = b.flags & TB_ELEVATED; t->filtered = b.flags & TB_FILTERED; t->owner_admins = b.flags & TB_OWNER_ADMINS;
    delete t->dacl; t->dacl = (b.flags & TB_DACL) ? new std::vector<BYTE>(p, p + b.dacl_len) : nullptr;
    return true;
}
/* a token that differs from the default one a child would get: restricted or relabelled */
bool token_restricted(token *t) { tt::ScopedLock l(t->lock); return t->filtered || t->il >= 0; }
} // namespace

static __thread token *spawn_token;   /* CreateProcessAsUser's primary token, around its CreateProcessW */
uint32_t tt_spawn_token_blob(uint8_t *buf, uint32_t cap)
{
    if (spawn_token) return token_blob(spawn_token, buf, cap);
    if (tt_spawn_elevate || tt_spawn_deelevate) return 0;   /* runas, Explorer: the default token of that elevation */
    token *t = process_token();
    return token_restricted(t) ? token_blob(t, buf, cap) : 0;
}
/* the elevation a token blob gives its process: 1, 0, -1 (not a blob) */
int tt_token_blob_elevated(const uint8_t *blob, uint32_t size)
{
    tok_blob b;
    if (!blob || size < sizeof b) return -1;
    memcpy(&b, blob, sizeof b);
    return b.magic != TOK_BLOB_MAGIC ? -1 : (b.flags & TB_ELEVATED) ? 1 : 0;
}
/* the child: its primary token, or (impersonation) its primary thread's token before the program starts */
void tt_token_adopt(const uint8_t *blob, uint32_t size, bool impersonation)
{
    if (!impersonation) {
        token *t = process_token();
        if (!token_unblob(t, blob, size)) { TT_TRACE("spawn: the creator's token blob is not valid: the default token\n"); return; }
        tt::ScopedLock l(t->lock);
        t->kind = KIND_PRIMARY;
        /* the process's elevation is its token's (review 145 F2: an elevated service's CreateProcessAsUser with the
         * user's filtered token gave a child whose token said "not elevated" while IsUserAnAdmin, CreateService and
         * its own children went by the creator's elevation) */
        tt_elevated = t->elevated;
        return;
    }
    token *t = token_new(imp_kind(2));
    if (!token_unblob(t, blob, size)) { TT_TRACE("spawn: the impersonation token blob is not valid\n"); token_unref(t); return; }
    DWORD k = ((const tok_blob *)blob)->kind;
    if ((k >> 8 & 0xFF) == 2) t->kind = imp_kind((int)(k & 0xFF));   /* its impersonation level */
    set_thread_token(tt_current(), t);
}
void tt_token_release(void *t) { token_unref((token *)t); }

typedef BOOL (WINAPI *create_process_w_t)(const WCHAR *, WCHAR *, void *, void *, BOOL, DWORD, void *, const WCHAR *, void *, void *);
static BOOL create_process_w(const WCHAR *app, WCHAR *cmd, void *pa, void *ta, BOOL inh, DWORD flags, void *env, const WCHAR *dir, void *si, void *pi)
{
    create_process_w_t cp = (create_process_w_t)tt_builtin_lookup("kernel32", "CreateProcessW");
    if (!cp) { tt_set_last_error(50 /* ERROR_NOT_SUPPORTED */); return FALSE; }
    return cp(app, cmd, pa, ta, inh, flags, env, dir, si, pi);
}
/* the child starts with tok (NULL: the caller's token, as CreateProcessW): a primary token, opened with
 * TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY; the child gets a copy */
static BOOL create_process_token(HANDLE tok, const WCHAR *app, WCHAR *cmd, void *pa, void *ta, BOOL inh, DWORD flags, void *env, const WCHAR *dir, void *si, void *pi)
{
    if (!tok) return create_process_w(app, cmd, pa, ta, inh, flags, env, dir, si, pi);
    TokRef t(tok, 0x8 | 0x2 | 0x1 /* TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY */);
    if (t.fail()) return FALSE;
    if (token_type_imp(t.t)) { tt_set_last_error(ERROR_BAD_TOKEN_TYPE_); return FALSE; }
    if (tt_debug) {   /* (tests/webview2_sandbox.sh: the browser started its renderers this way) */
        bool restricted = token_restricted(t.t);
        DWORD il; { tt::ScopedLock l(t.t->lock); il = token_il(t.t); }
        TT_TRACE("CreateProcessAsUser: %s token, integrity 0x%x: %s\n", restricted ? "a restricted" : "an unrestricted", (unsigned)il, cmd ? tt::U8(cmd).c_str() : "");
    }
    token *saved = spawn_token;
    spawn_token = t.t;
    BOOL r = create_process_w(app, cmd, pa, ta, inh, flags, env, dir, si, pi);
    spawn_token = saved;
    return r;
}
static WINAPI BOOL tt_CreateProcessAsUserW(HANDLE tok, const WCHAR *app, WCHAR *cmd, void *pa, void *ta, BOOL inh, DWORD flags, void *env, const WCHAR *dir, void *si, void *pi)
{ return create_process_token(tok, app, cmd, pa, ta, inh, flags, env, dir, si, pi); }
static WINAPI BOOL tt_CreateProcessWithTokenW(HANDLE tok, DWORD logon, const WCHAR *app, WCHAR *cmd, DWORD flags, void *env, const WCHAR *dir, void *si, void *pi)
{
    (void)logon;
    if (!tok) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }   /* (no caller's-token form here) */
    return create_process_token(tok, app, cmd, NULL, NULL, FALSE, flags, env, dir, si, pi);
}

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
    static void *conv_slot_; conv_t const conv = (conv_t)tt_cached_builtin(&conv_slot_, "ntdll", "RtlNtStatusToDosError");
    return conv ? conv(st) : (st ? 317 /* ERROR_MR_MID_NOT_FOUND */ : 0);
}

/* ------------------------------------------------------------------ the ntdll token calls (they were unresolved: 0 = success, nothing done) */

typedef LONG NTSTATUS_S;
/* NtDuplicateToken: the level comes from OBJECT_ATTRIBUTES.SecurityQualityOfService (none: anonymous) */
struct obj_attrs_ { ULONG Length; void *root, *name; ULONG attrs; void *sd, *qos; };
static WINAPI NTSTATUS_S tt_NtDuplicateToken(HANDLE src, DWORD access, obj_attrs_ *oa, BOOLEAN effective, int type, HANDLE *out)
{
    if (!out) return (NTSTATUS_S)0xC0000005;   /* STATUS_ACCESS_VIOLATION */
    int level = 0;
    if (oa && oa->qos) level = ((const DWORD *)oa->qos)[1];   /* SECURITY_QUALITY_OF_SERVICE { Length, ImpersonationLevel, ... } */
    if (type == 1 && !(oa && oa->qos)) level = 2;   /* a primary token: the level does not apply */
    DWORD e = duplicate_token(src, access, level, type, effective, out);
    if (!e && oa && (oa->attrs & 2 /* OBJ_INHERIT */)) tt_handle_set_flags(*out, 1, 1);
    switch (e) {
    case 0: return 0;
    case ERROR_INVALID_HANDLE: return (NTSTATUS_S)0xC0000008;
    case ERROR_ACCESS_DENIED: return (NTSTATUS_S)0xC0000022;
    case ERROR_BAD_IMPERSONATION_LEVEL_: return (NTSTATUS_S)0xC00000A5;
    case ERROR_NOT_ENOUGH_MEMORY: return (NTSTATUS_S)0xC000009A;
    default: return (NTSTATUS_S)0xC000000D;
    }
}
/* NtAdjustPrivilegesToken: STATUS_NOT_ALL_ASSIGNED (a success code) when a privilege is not held */
static WINAPI NTSTATUS_S tt_NtAdjustPrivilegesToken(HANDLE t, BOOLEAN disable_all, const DWORD *state, DWORD buflen, DWORD *prev, DWORD *retlen)
{
    DWORD err;
    token *k = token_of(t, 0x20 | (prev ? 0x8 : 0), &err);
    if (!k) return err == ERROR_ACCESS_DENIED ? (NTSTATUS_S)0xC0000022 : err == ERROR_NO_TOKEN ? (NTSTATUS_S)0xC000007C : (NTSTATUS_S)0xC0000008;
    struct Unref { token *k; ~Unref() { token_unref(k); } } u = { k };
    if (!disable_all && !state) return (NTSTATUS_S)0xC000000D;   /* STATUS_INVALID_PARAMETER */
    if (prev && !retlen) return (NTSTATUS_S)0xC0000005;          /* STATUS_ACCESS_VIOLATION */
    DWORD e = adjust_privileges(k, disable_all, state, buflen, prev, retlen);
    return e == ERROR_NOT_ALL_ASSIGNED_ ? (NTSTATUS_S)0x00000106 /* STATUS_NOT_ALL_ASSIGNED */ : e ? (NTSTATUS_S)0xC0000023 /* STATUS_BUFFER_TOO_SMALL */ : 0;
}
/* RtlAdjustPrivilege: one privilege of the process token, or of the thread's (STATUS_NO_TOKEN without one) */
static WINAPI NTSTATUS_S tt_RtlAdjustPrivilege(ULONG luid, BOOLEAN enable, BOOLEAN thread, BOOLEAN *was)
{
    TokRef k(thread ? (HANDLE)(LONG_PTR)-5 : (HANDLE)(LONG_PTR)-4);
    if (!k) return (NTSTATUS_S)0xC000007C;   /* STATUS_NO_TOKEN */
    tt::ScopedLock l(k->lock);
    int i = priv_index(k.t, luid);
    if (i < 0) return (NTSTATUS_S)0xC0000061;   /* STATUS_PRIVILEGE_NOT_HELD */
    if (was) *was = (k->p[i].attrs & 2) != 0;
    DWORD na = enable ? k->p[i].attrs | 2u : k->p[i].attrs & ~2u;
    if (na != k->p[i].attrs) k->modified = { next_luid(), 0 };
    k->p[i].attrs = na;
    return 0;
}
/* RtlAcquirePrivilege / RtlReleasePrivilege: enable privileges for a stretch of code and put everything
 * back afterwards. RTL_ACQUIRE_PRIVILEGE_PROCESS (2) adjusts the process token; otherwise the thread's
 * impersonation token is adjusted in place, or, without one or with RTL_ACQUIRE_PRIVILEGE_REVERT (1), the
 * thread impersonates a copy of the process token (SecurityDelegation) that has them enabled. A privilege
 * the token does not hold fails the call with STATUS_PRIVILEGE_NOT_HELD and changes nothing. */
struct acquire_state {
    token *tok;           /* the token adjusted (a reference) */
    token *old_imp;       /* the thread's token before (a reference, or NULL) */
    bool impersonated;    /* tok is a new impersonation copy: release restores old_imp */
    DWORD prev[1 + 3 * MAX_PRIVS];
};
static void acquire_state_free(acquire_state *a)
{
    if (a->tok) token_unref(a->tok);
    if (a->old_imp) token_unref(a->old_imp);
    free(a);
}
static WINAPI NTSTATUS_S tt_RtlAcquirePrivilege(const ULONG *privs, ULONG count, ULONG flags, void **out)
{
    if (flags & ~3u) return (NTSTATUS_S)0xC000000D;              /* STATUS_INVALID_PARAMETER */
    if (!out || (count && !privs)) return (NTSTATUS_S)0xC0000005; /* STATUS_ACCESS_VIOLATION */
    if (count > MAX_PRIVS) return (NTSTATUS_S)0xC0000061;          /* more than any token holds */
    acquire_state *a = (acquire_state *)calloc(1, sizeof *a);
    if (!a) return (NTSTATUS_S)0xC000009A;                         /* STATUS_NO_MEMORY */
    tt_thread *self = tt_current();
    if (flags & 2) { a->tok = process_token(); token_ref(a->tok); }
    else {
        a->old_imp = thread_token(self);
        if (a->old_imp && !(flags & 1)) { a->tok = a->old_imp; token_ref(a->tok); }
        else {
            a->tok = token_copy(process_token(), imp_kind(3 /* SecurityDelegation */));
            if (!a->tok) { acquire_state_free(a); return (NTSTATUS_S)0xC000009A; }
            a->impersonated = true;
        }
    }
    DWORD state[1 + 3 * MAX_PRIVS];
    state[0] = count;
    for (ULONG i = 0; i < count; i++) { state[1 + 3 * i] = privs[i]; state[2 + 3 * i] = 0; state[3 + 3 * i] = 2 /* SE_PRIVILEGE_ENABLED */; }
    DWORD retlen = 0;
    DWORD e = adjust_privileges(a->tok, false, state, sizeof a->prev, a->prev, &retlen);
    if (e) {
        if (!a->impersonated && e == ERROR_NOT_ALL_ASSIGNED_) adjust_privileges(a->tok, false, a->prev, 0, nullptr, nullptr);
        acquire_state_free(a);
        return e == ERROR_NOT_ALL_ASSIGNED_ ? (NTSTATUS_S)0xC0000061 /* STATUS_PRIVILEGE_NOT_HELD */ : (NTSTATUS_S)0xC000000D;
    }
    if (a->impersonated) { token_ref(a->tok); set_thread_token(self, a->tok); }
    *out = a;
    return 0;
}
/* RtlReleasePrivilege: the impersonation case restores the old token on the calling thread, as Windows
 * (NtSetInformationThread(NtCurrentThread(), ...)); the state keeps no thread pointer (bug: it kept the
 * acquiring thread's, and releasing after that thread had ended wrote to freed memory) */
static WINAPI void tt_RtlReleasePrivilege(void *state)
{
    acquire_state *a = (acquire_state *)state;
    if (!a) return;
    if (a->impersonated) {
        if (a->old_imp) token_ref(a->old_imp);
        set_thread_token(tt_current(), a->old_imp);
    }
    else adjust_privileges(a->tok, false, a->prev, 0, nullptr, nullptr);
    acquire_state_free(a);
}
TT_EXPORTS("ntdll", security_nt, TT_X(NtDuplicateToken), TT_X(NtAdjustPrivilegesToken), TT_X(RtlAdjustPrivilege), TT_X(RtlAcquirePrivilege), TT_X(RtlReleasePrivilege),
    TT_X(NtAccessCheck), TT_X(NtAccessCheckByType), TT_X(NtPrivilegeCheck), TT_X(NtSetSecurityObject), TT_X(NtQuerySecurityObject),
    TT_X(RtlNewSecurityObject), TT_X(RtlNewSecurityObjectEx), TT_X(RtlDeleteSecurityObject),
    { "ZwSetSecurityObject", (void *)tt_NtSetSecurityObject }, { "ZwQuerySecurityObject", (void *)tt_NtQuerySecurityObject }, { "ZwAccessCheck", (void *)tt_NtAccessCheck },
    { "ZwAccessCheckByType", (void *)tt_NtAccessCheckByType }, { "ZwPrivilegeCheck", (void *)tt_NtPrivilegeCheck },
    { "ZwDuplicateToken", (void *)tt_NtDuplicateToken }, { "ZwAdjustPrivilegesToken", (void *)tt_NtAdjustPrivilegesToken })

/* ------------------------------------------------------------------ hardware profile, shutdown */

/* GetCurrentHwProfile: the profile Windows keeps under IDConfigDB (a prefix made by Wine has one);
 * otherwise a GUID derived from the machine id, stable across runs and prefixes like the real one */
struct HW_PROFILE_INFOW_ { DWORD dwDockInfo; WCHAR szHwProfileGuid[39]; WCHAR szHwProfileName[80]; };
struct HW_PROFILE_INFOA_ { DWORD dwDockInfo; char szHwProfileGuid[39]; char szHwProfileName[80]; };
static void hw_profile(HW_PROFILE_INFOW_ *info)
{
    typedef LONG (WINAPI *get_t)(HANDLE, const char16_t *, const char16_t *, DWORD, DWORD *, void *, DWORD *);
    get_t get = (get_t)tt_builtin_lookup("advapi32", "RegGetValueW");
    static const char16_t key[] = u"SYSTEM\\CurrentControlSet\\Control\\IDConfigDB\\Hardware Profiles\\0001";
    HANDLE hklm = (HANDLE)(LONG_PTR)(int)0x80000002;
    memset(info, 0, sizeof *info);
    info->dwDockInfo = 2;   /* DOCKINFO_DOCKED: a desktop */
    DWORD l = sizeof info->szHwProfileGuid;
    if (!get || get(hklm, key, u"HwProfileGuid", 2 /* RRF_RT_REG_SZ */, NULL, info->szHwProfileGuid, &l) || info->szHwProfileGuid[0] != '{') {
        char g[40];
        snprintf(g, sizeof g, "{%08x-%04x-%04x-%04x-%04x%08x}", machine_part(0), machine_part(1) >> 16, (machine_part(1) & 0x0fff) | 0x4000,
                 (machine_part(2) >> 16 & 0x3fff) | 0x8000, machine_part(2) & 0xffff, machine_part(0) ^ machine_part(1) ^ machine_part(2));
        for (int i = 0; i < 39; i++) info->szHwProfileGuid[i] = (WCHAR)g[i];
    }
    l = sizeof info->szHwProfileName;
    if (!get || get(hklm, key, u"FriendlyName", 2, NULL, info->szHwProfileName, &l) || !info->szHwProfileName[0]) {
        static const char n[] = "Profile 1";
        for (size_t i = 0; i < sizeof n; i++) info->szHwProfileName[i] = (WCHAR)n[i];
    }
}
static WINAPI BOOL tt_GetCurrentHwProfileW(HW_PROFILE_INFOW_ *info)
{
    if (!info) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    hw_profile(info);
    return TRUE;
}
static WINAPI BOOL tt_GetCurrentHwProfileA(HW_PROFILE_INFOA_ *info)
{
    if (!info) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    HW_PROFILE_INFOW_ w; hw_profile(&w);
    memset(info, 0, sizeof *info);
    info->dwDockInfo = w.dwDockInfo;
    for (int i = 0; i < 38 && w.szHwProfileGuid[i]; i++) info->szHwProfileGuid[i] = (char)w.szHwProfileGuid[i];
    char *n = tt_w2acp(w.szHwProfileName, -1);
    snprintf(info->szHwProfileName, sizeof info->szHwProfileName, "%s", n ? n : "");
    free(n);
    return TRUE;
}
/* InitiateSystemShutdown(Ex)/InitiateShutdown: like ExitWindowsEx, a Windows program cannot shut the
 * Linux host down. Without SeShutdownPrivilege enabled Windows refuses with ERROR_PRIVILEGE_NOT_HELD;
 * with it the request is refused as not supported. Another machine is not reachable. */
static DWORD shutdown_request(bool remote)
{
    if (remote) return 53;   /* ERROR_BAD_NETPATH */
    if (!priv_enabled(19 /* SeShutdownPrivilege */)) return ERROR_PRIVILEGE_NOT_HELD;
    return ERROR_NOT_SUPPORTED;
}
static bool remote_w(const WCHAR *m) { return m && m[0]; }
static bool remote_a(const char *m) { return m && m[0]; }
static WINAPI BOOL tt_InitiateSystemShutdownExW(WCHAR *m, WCHAR *msg, DWORD timeout, BOOL force, BOOL reboot, DWORD reason)
{ (void)msg; (void)timeout; (void)force; (void)reboot; (void)reason; tt_set_last_error(shutdown_request(remote_w(m))); return FALSE; }
static WINAPI BOOL tt_InitiateSystemShutdownExA(char *m, char *msg, DWORD timeout, BOOL force, BOOL reboot, DWORD reason)
{ (void)msg; (void)timeout; (void)force; (void)reboot; (void)reason; tt_set_last_error(shutdown_request(remote_a(m))); return FALSE; }
static WINAPI BOOL tt_InitiateSystemShutdownW(WCHAR *m, WCHAR *msg, DWORD timeout, BOOL force, BOOL reboot) { return tt_InitiateSystemShutdownExW(m, msg, timeout, force, reboot, 0); }
static WINAPI BOOL tt_InitiateSystemShutdownA(char *m, char *msg, DWORD timeout, BOOL force, BOOL reboot) { return tt_InitiateSystemShutdownExA(m, msg, timeout, force, reboot, 0); }
static WINAPI DWORD tt_InitiateShutdownW(WCHAR *m, WCHAR *msg, DWORD grace, DWORD flags, DWORD reason) { (void)msg; (void)grace; (void)flags; (void)reason; return shutdown_request(remote_w(m)); }
static WINAPI DWORD tt_InitiateShutdownA(char *m, char *msg, DWORD grace, DWORD flags, DWORD reason) { (void)msg; (void)grace; (void)flags; (void)reason; return shutdown_request(remote_a(m)); }
static WINAPI BOOL tt_AbortSystemShutdownW(WCHAR *m) { tt_set_last_error(remote_w(m) ? 53 : 1116 /* ERROR_NO_SHUTDOWN_IN_PROGRESS */); return FALSE; }
static WINAPI BOOL tt_AbortSystemShutdownA(char *m) { tt_set_last_error(remote_a(m) ? 53 : 1116); return FALSE; }
TT_EXPORTS("advapi32", hwprofile_shutdown, TT_X(GetCurrentHwProfileW), TT_X(GetCurrentHwProfileA), TT_X(InitiateSystemShutdownExW),
    TT_X(InitiateSystemShutdownExA), TT_X(InitiateSystemShutdownW), TT_X(InitiateSystemShutdownA), TT_X(InitiateShutdownW),
    TT_X(InitiateShutdownA), TT_X(AbortSystemShutdownW), TT_X(AbortSystemShutdownA))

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
    TT_X(GetSecurityDescriptorSacl), TT_X(GetSecurityDescriptorOwner), TT_X(GetSecurityDescriptorGroup), TT_X(GetSecurityDescriptorControl), TT_X(SetSecurityDescriptorControl), TT_X(MakeSelfRelativeSD), TT_X(BuildTrusteeWithSidW), TT_X(BuildTrusteeWithNameW), TT_X(BuildExplicitAccessWithNameW), TT_X(GetTrusteeFormW), TT_X(GetTrusteeNameW), TT_X(BuildTrusteeWithSidA), TT_X(BuildTrusteeWithNameA), TT_X(BuildExplicitAccessWithNameA), TT_X(GetTrusteeFormA), TT_X(GetTrusteeNameA), TT_X(GetTrusteeTypeW), TT_X(GetTrusteeTypeA), TT_X(BuildSecurityDescriptorW), TT_X(MapGenericMask), TT_X(AccessCheck), TT_X(CreatePrivateObjectSecurity), TT_X(CreatePrivateObjectSecurityEx), TT_X(CreatePrivateObjectSecurityWithMultipleInheritance), TT_X(DestroyPrivateObjectSecurity), TT_X(GetPrivateObjectSecurity), TT_X(SetPrivateObjectSecurity), TT_X(SetPrivateObjectSecurityEx), TT_X(AccessCheckByType), TT_X(AccessCheckByTypeResultList), TT_X(AddConditionalAce), TT_X(CreateRestrictedToken), TT_X(ImpersonateAnonymousToken), TT_X(ImpersonateNamedPipeClient), TT_X(LogonUserW), TT_X(CreateProcessAsUserW), TT_X(CreateProcessWithTokenW), TT_X(LsaOpenPolicy), TT_X(LsaClose), TT_X(LsaFreeMemory), TT_X(LsaAddAccountRights), TT_X(LsaRemoveAccountRights), TT_X(LsaEnumerateAccountRights), TT_X(LsaNtStatusToWinError), TT_X(RegisterEventSourceA), TT_X(ReportEventA),
    TT_X(OpenProcessToken), TT_X(OpenThreadToken), TT_X(DuplicateTokenEx), TT_X(DuplicateToken), TT_X(ImpersonateSelf),
    TT_X(RevertToSelf), TT_X(SetThreadToken), TT_X(ImpersonateLoggedOnUser), TT_X(GetTokenInformation), TT_X(SetTokenInformation),
    TT_X(CheckTokenMembership), TT_X(CheckTokenMembershipEx), TT_X(LookupPrivilegeValueW), TT_X(LookupPrivilegeValueA), TT_X(LookupPrivilegeNameW),
    TT_X(AdjustTokenPrivileges), TT_X(PrivilegeCheck), TT_X(AllocateAndInitializeSid), TT_X(FreeSid), TT_X(InitializeSid),
    TT_X(GetSidLengthRequired), TT_X(GetLengthSid), TT_X(IsValidSid), TT_X(EqualSid), TT_X(EqualPrefixSid), TT_X(CopySid),
    TT_X(GetSidSubAuthority), TT_X(GetSidSubAuthorityCount), TT_X(GetSidIdentifierAuthority), TT_X(IsWellKnownSid),
    TT_X(CreateWellKnownSid), TT_X(ConvertSidToStringSidW), TT_X(ConvertSidToStringSidA), TT_X(ConvertStringSidToSidW),
    TT_X(ConvertStringSidToSidA), TT_X(LookupAccountSidW), TT_X(LookupAccountSidA), TT_X(LookupAccountNameW),
    TT_X(InitializeSecurityDescriptor), TT_X(IsValidSecurityDescriptor), TT_X(GetSecurityDescriptorLength),
    TT_X(SetSecurityDescriptorDacl), TT_X(GetSecurityDescriptorDacl), TT_X(SetSecurityDescriptorOwner),
    TT_X(SetSecurityDescriptorGroup), TT_X(SetSecurityDescriptorSacl), TT_X(InitializeAcl), TT_X(AddAccessAllowedAce),
    TT_X(AddAccessAllowedAceEx), TT_X(AddAccessDeniedAce), TT_X(AddAccessDeniedAceEx), TT_X(AddAuditAccessAce), TT_X(AddAuditAccessAceEx), TT_X(AddMandatoryAce), TT_X(AddAce), TT_X(DeleteAce), TT_X(GetAce), TT_X(GetAclInformation), TT_X(MakeAbsoluteSD), TT_X(IsValidAcl),
    TT_X(GetSecurityInfo), TT_X(GetNamedSecurityInfoW), TT_X(GetNamedSecurityInfoA), TT_X(SetSecurityInfo),
    TT_X(SetNamedSecurityInfoW), TT_X(SetNamedSecurityInfoA), TT_X(SetKernelObjectSecurity), TT_X(GetKernelObjectSecurity), TT_X(SetFileSecurityA), TT_X(GetExplicitEntriesFromAclW),
    { "GetExplicitEntriesFromAclA", (void *)tt_GetExplicitEntriesFromAclW },   /* SID trustees only: the same layout */
    TT_X(SetFileSecurityW), TT_X(GetFileSecurityW), TT_X(GetFileSecurityA),
    TT_X(DecryptFileA), TT_X(DecryptFileW), TT_X(FileEncryptionStatusA), TT_X(FileEncryptionStatusW),
    TT_X(ConvertStringSecurityDescriptorToSecurityDescriptorW), TT_X(ConvertStringSecurityDescriptorToSecurityDescriptorA),
    TT_X(ConvertSecurityDescriptorToStringSecurityDescriptorW), TT_X(ConvertSecurityDescriptorToStringSecurityDescriptorA),
    TT_X(SetEntriesInAclW), TT_X(SetEntriesInAclA), TT_X(GetEffectiveRightsFromAclW), TT_X(GetEffectiveRightsFromAclA), TT_X(GetWindowsAccountDomainSid), TT_X(EventWrite), TT_X(EventWriteEx), TT_X(EventWriteString), TT_X(EventActivityIdControl),
    TT_X(RegisterTraceGuidsW), TT_X(RegisterTraceGuidsA), TT_X(UnregisterTraceGuids), TT_X(TraceEvent),
    TT_X(GetTraceLoggerHandle), TT_X(GetTraceEnableFlags), TT_X(GetTraceEnableLevel))
/* the pseudo-handle versions in kernelbase */
static WINAPI HANDLE tt_GetCurrentProcessToken(void) { return (HANDLE)(LONG_PTR)-4; }
static WINAPI HANDLE tt_GetCurrentThreadEffectiveToken(void) { return (HANDLE)(LONG_PTR)-6; }
TT_EXPORTS("kernel32", security_k32, TT_X(GetCurrentProcessToken), TT_X(GetCurrentThreadEffectiveToken))
