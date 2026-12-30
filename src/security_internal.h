/* security_internal.h: declarations shared by the security*.cpp files (tokens, SIDs, descriptors, see security.cpp) */
#pragma once

#include "titania.h"
#include "fingerprint.h"
#include "util/endian.h"
#include "util/read_once.h"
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
struct OBJECT_TYPE_LIST_ { WORD Level, Sbz; GUID *ObjectType; };
static_assert(sizeof(OBJECT_TYPE_LIST_) == (TT_64 ? 16 : 8), "OBJECT_TYPE_LIST ABI size");
#ifndef ERROR_NO_TOKEN
#define ERROR_NO_TOKEN 1008
#endif
namespace tt_sec {
struct sid_buf { BYTE b[68]; };   /* SECURITY_MAX_SID_SIZE */
/* well-known SIDs by WELL_KNOWN_SID_TYPE and by SDDL alias */
struct wk { int type; const char *alias; uint64_t auth; DWORD subs[3]; int n; const char *name, *domain; int use; };
const wk known[] = {
    { 0, NULL, 0, { 0 }, 1, "NULL SID", "", 5 },
    { 1, "WD", 1, { 0 }, 1, "Everyone", "", 5 },
    { 2, NULL, 2, { 0 }, 1, "LOCAL", "", 5 },
    { 81, NULL, 2, { 1 }, 1, "CONSOLE LOGON", "", 5 },
    { 3, "CO", 3, { 0 }, 1, "CREATOR OWNER", "", 5 },
    { 4, "CG", 3, { 1 }, 1, "CREATOR GROUP", "", 5 },
    { 5, NULL, 3, { 2 }, 1, "CREATOR OWNER SERVER", "", 5 },
    { 6, NULL, 3, { 3 }, 1, "CREATOR GROUP SERVER", "", 5 },
    { 71, "OW", 3, { 4 }, 1, "OWNER RIGHTS", "", 5 },
    { 7, NULL, 5, { 0 }, 0, "NT AUTHORITY", "", 3 },
    { 8, NULL, 5, { 1 }, 1, "DIALUP", "NT AUTHORITY", 5 },
    { 9, "NU", 5, { 2 }, 1, "NETWORK", "NT AUTHORITY", 5 },
    { 10, NULL, 5, { 3 }, 1, "BATCH", "NT AUTHORITY", 5 },
    { 11, "IU", 5, { 4 }, 1, "INTERACTIVE", "NT AUTHORITY", 5 },
    { 12, "SU", 5, { 6 }, 1, "SERVICE", "NT AUTHORITY", 5 },
    { 13, "AN", 5, { 7 }, 1, "ANONYMOUS LOGON", "NT AUTHORITY", 5 },
    { 14, NULL, 5, { 8 }, 1, "PROXY", "NT AUTHORITY", 5 },
    { 15, "ED", 5, { 9 }, 1, "ENTERPRISE DOMAIN CONTROLLERS", "NT AUTHORITY", 5 },
    { 16, "PS", 5, { 10 }, 1, "SELF", "NT AUTHORITY", 5 },
    { 17, "AU", 5, { 11 }, 1, "Authenticated Users", "NT AUTHORITY", 5 },
    { 18, "RC", 5, { 12 }, 1, "RESTRICTED", "NT AUTHORITY", 5 },
    { 19, NULL, 5, { 13 }, 1, "TERMINAL SERVER USER", "NT AUTHORITY", 5 },
    { 20, NULL, 5, { 14 }, 1, "REMOTE INTERACTIVE LOGON", "NT AUTHORITY", 5 },
    { 54, NULL, 5, { 15 }, 1, "This Organization", "NT AUTHORITY", 5 },
    { 63, NULL, 5, { 17 }, 1, "IUSR", "NT AUTHORITY", 5 },
    { 74, NULL, 5, { 22 }, 1, "ENTERPRISE READ-ONLY DOMAIN CONTROLLERS BETA", "NT AUTHORITY", 5 },
    { 51, NULL, 5, { 64, 10 }, 2, "NTLM Authentication", "NT AUTHORITY", 5 },
    { 52, NULL, 5, { 64, 21 }, 2, "Digest Authentication", "NT AUTHORITY", 5 },
    { 53, NULL, 5, { 64, 14 }, 2, "SChannel Authentication", "NT AUTHORITY", 5 },
    { 82, NULL, 5, { 65, 1 }, 2, "This Organization Certificate", "NT AUTHORITY", 5 },
    { 55, NULL, 5, { 1000 }, 1, "Other Organization", "NT AUTHORITY", 5 },
    { 22, "SY", 5, { 18 }, 1, "SYSTEM", "NT AUTHORITY", 5 },
    { 23, "LS", 5, { 19 }, 1, "LOCAL SERVICE", "NT AUTHORITY", 5 },
    { 24, "NS", 5, { 20 }, 1, "NETWORK SERVICE", "NT AUTHORITY", 5 },
    { 70, "WR", 5, { 33 }, 1, "WRITE RESTRICTED", "NT AUTHORITY", 5 },
    { 105, NULL, 5, { 113 }, 1, "Local account", "NT AUTHORITY", 5 },
    { 106, NULL, 5, { 114 }, 1, "Local account and member of Administrators group", "NT AUTHORITY", 5 },
    { 25, NULL, 5, { 32 }, 1, "BUILTIN", "BUILTIN", 3 },   /* a domain SID is its own domain (Win11: LookupAccountSid cchDomain 8) */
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
    { 56, NULL, 5, { 32, 557 }, 2, "Incoming Forest Trust Builders", "BUILTIN", 4 },
    { 57, "MU", 5, { 32, 558 }, 2, "Performance Monitor Users", "BUILTIN", 4 },
    { 58, "LU", 5, { 32, 559 }, 2, "Performance Log Users", "BUILTIN", 4 },
    { 59, NULL, 5, { 32, 560 }, 2, "Windows Authorization Access Group", "BUILTIN", 4 },
    { 60, NULL, 5, { 32, 561 }, 2, "Terminal Server License Servers", "BUILTIN", 4 },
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
    /* the later WELL_KNOWN_SID_TYPEs (bug: CreateWellKnownSid failed them with ERROR_INVALID_PARAMETER) */
    { 88, NULL, 15, { 3, 4 }, 2, "Your pictures library", "APPLICATION PACKAGE AUTHORITY", 5 },
    { 89, NULL, 15, { 3, 5 }, 2, "Your videos library", "APPLICATION PACKAGE AUTHORITY", 5 },
    { 90, NULL, 15, { 3, 6 }, 2, "Your music library", "APPLICATION PACKAGE AUTHORITY", 5 },
    { 91, NULL, 15, { 3, 7 }, 2, "Your documents library", "APPLICATION PACKAGE AUTHORITY", 5 },
    { 93, NULL, 15, { 3, 8 }, 2, "Your Windows credentials", "APPLICATION PACKAGE AUTHORITY", 5 },
    { 92, NULL, 15, { 3, 9 }, 2, "Software and hardware certificates or a smart card", "APPLICATION PACKAGE AUTHORITY", 5 },
    { 94, NULL, 15, { 3, 10 }, 2, "Removable storage", "APPLICATION PACKAGE AUTHORITY", 5 },
    { 108, NULL, 15, { 3, 11 }, 2, "Your Appointments", "APPLICATION PACKAGE AUTHORITY", 5 },
    { 109, NULL, 15, { 3, 12 }, 2, "Your Contacts", "APPLICATION PACKAGE AUTHORITY", 5 },
    { 111, NULL, 5, { 32, 581 }, 2, "System Managed Accounts Group", "BUILTIN", 4 },
    { 112, NULL, 5, { 32, 582 }, 2, "Storage Replica Administrators", "BUILTIN", 4 },
    { 119, NULL, 5, { 32, 583 }, 2, "Device Owners", "BUILTIN", 4 },
    { 120, NULL, 5, { 32, 584 }, 2, "User Mode Hardware Operators", "BUILTIN", 4 },
    { 121, NULL, 5, { 32, 585 }, 2, "OpenSSH Users", "BUILTIN", 4 },
    { 118, NULL, 18, { 3 }, 1, "Fresh public key identity", "", 5 },
    { 115, NULL, 18, { 4 }, 1, "Key trust identity", "", 5 },
    { 116, NULL, 18, { 5 }, 1, "Key property multi-factor authentication", "", 5 },
    { 117, NULL, 18, { 6 }, 1, "Key property attestation", "", 5 },
};
/* SDDL aliases of SIDs relative to the computer's account domain (only the RID is fixed) */
const struct { const char *alias; DWORD rid; } domain_rids[] = {
    { "LA", 500 }, { "LG", 501 }, { "DA", 512 }, { "DU", 513 }, { "DG", 514 }, { "DC", 515 }, { "DD", 516 },
    { "CA", 517 }, { "SA", 518 }, { "EA", 519 }, { "PA", 520 }, { "CN", 522 }, { "AP", 525 }, { "KA", 526 },
    { "EK", 527 }, { "RO", 498 }, { "RS", 553 },
};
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
constexpr int STANDARD_PRIVS = 5, ADMIN_PRIVS = (int)(sizeof privs / sizeof privs[0]), MAX_PRIVS = 32;
struct group_def { sid_buf sid; DWORD attrs; };
constexpr int MAX_GROUPS = 16;
constexpr DWORD KIND_PRIMARY = 1u << 8, IMP_ANONYMOUS = 0x10000;
enum : uint8_t { TOK_ACCT_USER = 0, TOK_ACCT_SYSTEM = 1, TOK_ACCT_LOCAL_SERVICE = 2, TOK_ACCT_NETWORK_SERVICE = 3 };
struct token {
    int refs;
    DWORD kind;
    LUID_ id, modified;
    uint64_t serial;             /* util/token_serial.h: this process's own, never another's */
    pthread_mutex_t lock;
    int nprivs;
    struct { DWORD luid, attrs; } p[MAX_PRIVS];
    uint32_t deny_only;          /* CreateRestrictedToken SidsToDisable: bit i the group i of base_groups(), bit 31 the user */
    int nrestrict;               /* restricting SIDs (any number: Chromium's sandbox restricts by every SID of its token) */
    std::vector<sid_buf> restrict_sids;
    bool filtered;               /* made by CreateRestrictedToken (TokenHasRestrictions) */
    bool write_restricted;       /* WRITE_RESTRICTED: the restricting SIDs count for writing only */
    bool elevated;               /* the full administrator token (else UAC's filtered one): groups, integrity, elevation */
    bool owner_admins;           /* TokenOwner is BUILTIN\Administrators (SetTokenInformation), else the user */
    sid_buf group;               /* TokenPrimaryGroup */
    std::vector<BYTE> *dacl;     /* TokenDefaultDacl set by SetTokenInformation (NULL: the built-in one); empty: none */
    int il;                      /* integrity RID set by SetTokenInformation (only ever lowered), -1: by elevation */
    bool other_session;          /* a token of the session (0, or the console's 1) this process is not in: TokenSessionId. A service
                                  * has the console's from WTSQueryUserToken: CreateProcessAsUser with it starts a session-1 child,
                                  * with any other token a session-0 one */
    bool label_explicit;         /* SetKernelObjectSecurity(LABEL) cleared SE_SACL_AUTO_INHERITED */
    bool primary_in_use;         /* token is already assigned as a process primary token */
    uint8_t acct;                /* TOK_ACCT_USER or NT AUTHORITY\{System,LocalService,NetworkService} */
    bool src_advapi;             /* LogonUser token: TokenSource "Advapi  " instead of "User32 " */
    bool lua;                    /* pure LUA_TOKEN (CreateRestrictedToken / NtFilterToken): elevatable by manifest/msiexec */
    bool appcontainer;           /* NtCreateLowBoxToken / CreateAppContainerToken */
    bool modified_state;         /* privileges/owner/group/dacl mutated (propagated on CreateProcess) */
    sid_buf pkg_sid;             /* TokenAppContainerSid (S-1-15-2-...) when appcontainer */
    std::vector<group_def> caps; /* TokenCapabilities */
};
inline DWORD token_session(const token *tk) { return tk->other_session ? !tt_session_id() : tt_session_id(); }
struct out_buf { uint8_t *p; DWORD cap, len; };
}
using namespace tt_sec;
#define ERROR_NO_IMPERSONATION_TOKEN_ 1309
#define ERROR_BAD_IMPERSONATION_LEVEL_ 1346
#define ERROR_CANT_OPEN_ANONYMOUS_ 1347
#define ERROR_BAD_TOKEN_TYPE_ 1349
#define ERROR_NOT_ALL_ASSIGNED_ 1300
#define ERROR_INVALID_OWNER_ 1307
#define ERROR_INVALID_PRIMARY_GROUP_ 1308
#ifndef ERROR_INVALID_ACL
#define ERROR_INVALID_ACL 1336
#endif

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
namespace cond { bool compile(const char *&p, const char *e, std::vector<BYTE> &bin); bool decompile(const BYTE *b, size_t n, std::string &out); }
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
static const char SD_XATTR[] = "user.wine.sd";
struct sd_view;
/* the parts of a descriptor; a self-relative blob of `len` bytes is checked to stay inside it */
struct sd_view { const BYTE *part[4]; WORD ctrl; };   /* owner, group, SACL, DACL */
/* sd_copy's private copy of a program's descriptor: the parts point into it */
struct sd_snap : sd_view {
    BYTE rev = 0, sbz1 = 0;
    DWORD err = 0;            /* why sd_copy refused it: the Win32 error */
    const BYTE *bad = nullptr;   /* ERROR_NOACCESS: the last byte of what could not be read */
    size_t used = 0;          /* bytes of small, or of big when they do not fit */
    BYTE small[512];
    std::vector<BYTE> big;
    sd_snap() : sd_view{} {}
    sd_snap(const sd_snap &) = delete;
    sd_snap &operator=(const sd_snap &) = delete;
};
static const WORD part_ctrl[4] = { 0x0001, 0x0002, 0x0010 | 0x0020 | 0x0200 | 0x0800 | 0x2000, 0x0004 | 0x0008 | 0x0100 | 0x0400 | 0x1000 };
static const GENERIC_MAPPING_ file_mapping = { 0x120089, 0x120116, 0x1200A0, 0x1F01FF };
static const GENERIC_MAPPING_ key_mapping = { 0x20019, 0x20006, 0x20019, 0xF003F };
/* a DACL as an object has it: NULL DACL, or an ACL; ctrl: its SE_DACL_AUTO_INHERITED/PROTECTED */
struct eff_dacl { bool null = false; std::vector<BYTE> acl; WORD ctrl = 0; };
/* what a file has stored (empty: nothing); dyn: its DACL's inherited part is live (TT_SD_DYNAMIC) */
struct stored_t { std::vector<BYTE> sd; bool dyn = false; };
std::vector<BYTE> tt_key_security(DWORD what, bool user = false);   /* (global namespace, security_sd.cpp) */
/* defined in one security*.cpp file and used by the others */
namespace tt_sec {
sid_buf account_domain_sid(void);
size_t ace_sid_at(const BYTE *ace);
void ace_put(std::vector<BYTE> &out, WORD &n, const BYTE *ace, BYTE flags, DWORD mask, const BYTE *sid);
BYTE *acl_end(ACL_ *acl, ACL_ *hdr);   /* probes the ACL; *hdr: the header it went by */
BYTE *acl_end(ACL_ *acl, const ACL_ &h);
bool acl_ok(const ACL_ *acl, ACL_ h);
static inline bool acl_ok(const ACL_ *acl) { ACL_ h; tt_read_once(h, acl); return acl_ok(acl, h); }
extern __thread bool acl_overflow;
BYTE acl_rev(const ACL_ *a);
BOOL add_ace(ACL_ *acl, BYTE type, BYTE flags, DWORD mask, const void *sid, DWORD rev = 0, bool whole = false);   /* whole: 1336 for a cut access allowed ACE before it */
DWORD adjust_privileges(token *t, bool disable_all, const DWORD *state, DWORD buflen, DWORD *prev, DWORD *retlen, int64_t count_override = -1);
int base_groups(group_def *out, bool elevated = tt_elevated);
int token_base_groups(const token *t, group_def *out);
sid_buf token_user_sid(const token *t);
std::vector<BYTE> build_sd(const sd_view &v, DWORD what);
eff_dacl compose_dacl(const BYTE *dacl, bool present, WORD ctrl, bool dyn, const eff_dacl *parent, bool container,
                             const BYTE *owner, const BYTE *group, const GENERIC_MAPPING_ *map);
bool dacl_final(const BYTE *dacl, bool present, WORD ctrl, bool dyn);
eff_dacl default_dacl(const GENERIC_MAPPING_ *map);
DWORD duplicate_token(HANDLE src, DWORD access, int level, int type, bool effective_only, HANDLE *out);
std::vector<BYTE> finish_sd(sd_view v, DWORD what, const sid_buf *label, bool sacl_autoinh = true);
DWORD imp_kind(int level);
DWORD info_bit(int i);
void inherit_aces(const ACL_ *parent, bool container, const BYTE *owner, const BYTE *group, const GENERIC_MAPPING_ *map,
                         std::vector<BYTE> &out, WORD &n);
bool is_callback_ace_type(BYTE t);
bool is_object_ace_type(BYTE t);
bool is_token(HANDLE h);
uint32_t machine_part(int i);
std::vector<BYTE> make_acl(const std::vector<BYTE> &aces, WORD n, BYTE rev = 2);
sid_buf make_sid(uint64_t auth, std::initializer_list<DWORD> subs);
DWORD map_generic(DWORD m, const GENERIC_MAPPING_ *g);
/* wr_only: what a write-restricted token without a restricting SID is refused (recorded for files and keys; 0: not recorded) */
DWORD object_access(const SD_ *sd, DWORD desired, const GENERIC_MAPPING_ *map, DWORD *granted, DWORD wr_only = 0);   /* a blob of Titania's own */
DWORD object_access_tok(const sd_view &v, DWORD desired, const GENERIC_MAPPING_ *map, DWORD *granted, int tok_mode, bool map_ace = true, DWORD wr_only = 0);
bool dacl_has_owner_rights(const ACL_ *acl, const GUID *const *types = nullptr, int ntypes = 0);
std::vector<BYTE> mapped_acl(const ACL_ *acl, const GENERIC_MAPPING_ *map, bool drop_inherited = false, bool clear_inherited = false);
std::vector<BYTE> merge_labels(const ACL_ *stored, const ACL_ *given);
uint32_t next_luid(void);
void token_changed(token *t);
const GENERIC_MAPPING_ *object_mapping(const tt_object *o);
bool priv_enabled(DWORD luid);
int priv_index(token *t, DWORD luid);
token *process_token(void);
eff_dacl profile_root(void);
bool sddl_sid(const char *&p, sid_buf *out);
extern uint64_t sd_gen;
void sd_parts(const SD_ *sd, void **owner, void **group, void **sacl, void **dacl);
void set_thread_token(tt_thread *t, token *k)   /* takes over the caller's reference to k */;
bool sid_eq(const void *a, const void *b);
DWORD sid_len(const void *s);
char *sid_string(const void *s);
bool sid_valid(const void *s);
static inline bool sid_readable_valid(const void *s)
{
    return s && tt_mem_readable(s, 8) && sid_valid(s) && tt_mem_readable(s, sid_len(s));
}
static inline bool acl_readable_ok(const ACL_ *a, ACL_ *hdr = nullptr)   /* hdr: the header it was checked with */
{
    ACL_ h;
    if (!a || !tt_mem_readable(a, sizeof h)) return false;
    tt_read_once(h, a);
    if (hdr) *hdr = h;
    return h.AclSize >= sizeof h && tt_mem_readable(a, h.AclSize) && acl_ok(a, h);
}
/* A second thread of the program can change a SID, ACL or descriptor between a check and its use, so each length is
 * read once: check, use and store these copies, never the original. False: not readable (*st says why) or not valid
 * (*st 0). Without st they take Titania's own memory too, which on i386 can lie above the program's addresses. */
bool sid_copy(sid_buf &out, const void *sid, NTSTATUS *st = nullptr);
bool acl_copy(std::vector<BYTE> &out, const ACL_ *acl, NTSTATUS *st = nullptr);
/* SD_ANY_SID: the owner and group with any revision and up to 255 sub-authorities. SD_ANY_PART: ACLs without their
 * SE_*_PRESENT bit and parts at odd offsets too (what the Rtl functions look at). SD_ANY_OFFSET: only the latter.
 * SD_UNCHECKED: parts at odd offsets, any revisions, any ACL of 4 bytes and more (RtlMakeSelfRelativeSD judges nothing) */
enum { SD_ANY_SID = 1, SD_ANY_PART = 2, SD_ANY_OFFSET = 4, SD_UNCHECKED = 8 };
bool sd_copy(sd_snap &out, const SD_ *sd, NTSTATUS *st = nullptr, bool *bad_acl = nullptr, unsigned any = 0);
/* the lengths of the owner, group, SACL and DACL from their headers only (expect_rel: 1 self-relative, 0 absolute, -1 either);
 * false: sd_copy decides */
bool sd_measure_headers(const SD_ *sd, int expect_rel, unsigned any, DWORD need[4]);
std::vector<BYTE> parse_wine_sd(const BYTE *b, size_t n, bool *dyn = nullptr);
stored_t stored_sd(int fd, const char *upath);
token *thread_token(tt_thread *t)   /* + a reference, or NULL */;
token *token_copy(token *src, DWORD kind);
void token_of_user(token *t, bool force_user = true);
std::vector<BYTE> token_default_dacl(token *t);
int token_groups(const token *t, group_def *out);
int token_groups(group_def *out);
HANDLE token_handle(token *t, DWORD access, tt::Ref *hold_out = nullptr);
bool token_has_sid(const token *t, const void *sid, bool deny);
void token_deny_sid(token *t, const void *sid);
void token_apply_lua(token *t, bool pure_lua);
bool token_restrict(token *t, ULONG flags, const std::vector<sid_buf> &sids);
DWORD token_il(const token *t);
DWORD token_effective_il_locked(const token *t);
DWORD token_effective_il(const token *t);
sid_buf token_integrity(const token *t);
token *token_new(DWORD kind);
token *token_of(HANDLE h, DWORD need, DWORD *err, DWORD *granted_out = nullptr);
void impersonate_anonymous_on(tt_thread *thr);
token *impersonation_apply_downgrade(token *k, bool copy_on_downgrade);
sid_buf token_owner_sid(const token *t);
bool token_priv_enabled(token *t, DWORD luid);
void token_ref(token *t);
bool token_type_imp(const token *t);
void token_unref(token *t);
sid_buf user_sid(void);
bool view_sd(const SD_ *sd, size_t len, sd_view &v, bool *bad_acl = nullptr, bool check_sids = true);   /* Titania's own memory; a program's: sd_copy */
sid_buf wk_sid(const wk &w);
DWORD write_sd(int fd, const char *upath, const sd_view &v, bool dyn);
sid_buf none_group_sid(void);
WINAPI BOOL tt_InitializeAcl(ACL_ *acl, DWORD len, DWORD rev);
WINAPI BOOL tt_InitializeSecurityDescriptor(SD_ *sd, DWORD rev);
WINAPI BOOL tt_LookupAccountNameW(const WCHAR *sys, const WCHAR *acct, void *sid, DWORD *slen, WCHAR *dom, DWORD *dlen, int *use);
WINAPI NTSTATUS_S tt_NtQuerySecurityObject(HANDLE h, DWORD what, BYTE *sd, ULONG len, ULONG *need);
WINAPI NTSTATUS_S tt_NtSetSecurityObject(HANDLE h, DWORD what, SD_ *sd);
WINAPI BOOL tt_PrivilegeCheck(HANDLE t, DWORD *set, BOOL *result);
WINAPI NTSTATUS_S tt_RtlDeleteSecurityObject(void **sd);
WINAPI NTSTATUS_S tt_RtlNewSecurityObject(SD_ *parent, SD_ *creator, void **out, BOOLEAN container, HANDLE token, GENERIC_MAPPING_ *map);
WINAPI NTSTATUS_S tt_RtlNewSecurityObjectEx(SD_ *parent, SD_ *creator, void **out, GUID *type, BOOLEAN container, ULONG flags, HANDLE token, GENERIC_MAPPING_ *map);
uint32_t token_blob(token *t, uint8_t *buf, uint32_t cap);
}
namespace tt_sec {
struct TokRef {   /* scoped token_of */
    token *t; DWORD err; DWORD granted;
    TokRef(HANDLE h, DWORD need = 0) : t(token_of(h, need, &err, &granted)) {}
    ~TokRef() { token_unref(t); }
    explicit operator bool() const { return t != nullptr; }
    token *operator->() const { return t; }
    bool fail() const { if (!t) tt_set_last_error(err); return !t; }
};
/* Shared variable-length SID/ACL/SECURITY_DESCRIPTOR read probes (defined in security.cpp). */
bool probe_sid_read(const void *sid, NTSTATUS *status);
bool probe_acl_read(const void *acl, NTSTATUS *status);
bool probe_sd_read(const SD_ *sd, NTSTATUS *status);
/* Shared LSA policy/trusted-domain/secret/account handle helpers (defined in security_access.cpp / advapi32_ext.cpp). */
constexpr int LSA_KIND_TRUSTED_DOMAIN = 0x4C534154; /* 'LSAT' */
constexpr int LSA_KIND_SECRET         = 0x4C534153; /* 'LSAS' */
constexpr int LSA_KIND_ACCOUNT        = 0x4C534141; /* 'LSAA' */
LONG lsa_check_policy_ext(HANDLE h, DWORD required, DWORD *granted_out = nullptr);
HANDLE lsa_alloc_custom_handle(int kind, intptr_t data, void (*destroy)(void *) = nullptr, tt::Ref *hold_out = nullptr);
bool lsa_read_rights_for_sid(const std::u16string &subkey, std::vector<std::u16string> &out);
/* Wave ADV-3 (Topic 546) shared hooks across security_access.cpp, advapi32_ext.cpp, credman.cpp, advapi32_lsa_efs_safer.cpp */
BOOL logon_user_u16(const std::u16string &user, bool has_dom, const std::u16string &dom,
                    bool has_pw, const std::u16string &pw, DWORD type, DWORD prov,
                    HANDLE *tok_out, bool allow_null_tok = false);
BOOL cred_rename_u16(const WCHAR *old_target, size_t old_len, const WCHAR *new_target, size_t new_len,
                     DWORD type, DWORD flags);
LONG lsa_td_create_basic(HANDLE pol, const std::u16string &name, const void *sid, DWORD access, HANDLE *dom_out);
LONG lsa_td_open_by_sid(HANDLE pol, const void *sid, DWORD access, HANDLE *dom_out);
LONG lsa_td_query_by_handle(HANDLE td_h, int info_class, void **buf_out);
LONG lsa_td_set_by_handle(HANDLE td_h, int info_class, void *buf);
bool lsa_td_exists_by_name(const std::u16string &name, std::u16string *canonical_lower_out = nullptr);
bool lsa_handle_sd_get(HANDLE h, std::vector<BYTE> &out, DWORD *granted_out);
bool lsa_handle_sd_set(HANDLE h, const std::vector<BYTE> &sd, DWORD *granted_out);
void lsa_account_delete_hook(void *acct_handle_obj);
void lsa_td_forest_trust_erase(const std::u16string &name_lower);
BOOL safer_get_level_info_impl(void *handle, DWORD info_class, void *buf, DWORD bufsz, DWORD *out_size);
BOOL safer_set_policy_info_impl(DWORD scope, DWORD info_class, DWORD bufsz, void *buf, void *reserved);
BOOL safer_level_handle_valid(void *handle, DWORD *level_out = nullptr, DWORD *scope_out = nullptr);
/* Wave 3 security syscall helpers (defined in security_access.cpp / security.cpp). */
NTSTATUS_S token_err_to_nt_ext(HANDLE h, DWORD err);
NTSTATUS_S nt_access_check_result_list(const SD_ *sd, const void *self, HANDLE token_h, DWORD desired,
                                       const OBJECT_TYPE_LIST_ *list, ULONG nlist, const GENERIC_MAPPING_ *map,
                                       void *privs, ULONG *privlen, DWORD *granted_list, NTSTATUS_S *status_list);
NTSTATUS_S nt_create_token_impl(HANDLE *out, DWORD access, const void *oa, int token_type,
                                const LUID_ *auth_id, const int64_t *expire, const void *user,
                                const void *groups, const void *privs, const void *owner,
                                const void *primary_group, const void *default_dacl, const void *source);
NTSTATUS_S nt_filter_token_impl(HANDLE existing, ULONG flags, const void *sids_disable,
                                const void *privs_delete, const void *sids_restrict, HANDLE *out);
}
