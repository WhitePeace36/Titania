/*
 * advapi32_lsa_efs_safer.cpp: Wave ADV-3 (Topic 546) — Final 75 advapi32-only exports
 * bringing advapi32.dll to 100.0% (877/877):
 *
 *   1. LSA Account / TrustedDomain / DomainPolicy / CAP / Security (27):
 *      LsaAddPrivilegesToAccount, LsaCreateAccount, LsaCreateTrustedDomain,
 *      LsaEnumeratePrivileges, LsaEnumeratePrivilegesOfAccount, LsaGetAppliedCAPIDs,
 *      LsaGetQuotasForAccount, LsaGetRemoteUserName, LsaGetSystemAccessAccount,
 *      LsaLookupPrivilegeValue, LsaManageSidNameMapping, LsaOpenAccount,
 *      LsaOpenPolicySce, LsaOpenTrustedDomain, LsaQueryCAPs,
 *      LsaQueryDomainInformationPolicy, LsaQueryForestTrustInformation,
 *      LsaQueryInfoTrustedDomain, LsaQuerySecurityObject,
 *      LsaRemovePrivilegesFromAccount, LsaSetCAPs, LsaSetDomainInformationPolicy,
 *      LsaSetForestTrustInformation, LsaSetInformationTrustedDomain,
 *      LsaSetQuotasForAccount, LsaSetSecurityObject, LsaSetSystemAccessAccount
 *   2. Logon / Cred / MSChap (6):
 *      LogonUserExA, LogonUserExW, CredRenameA, CredRenameW,
 *      MSChapSrvChangePassword, MSChapSrvChangePassword2
 *   3. Safer / CodeAuthz SRP (18):
 *      SaferGetLevelInformation, SaferRecordEventLogEntry, SaferSetPolicyInformation,
 *      CloseCodeAuthzLevel, ComputeAccessTokenFromCodeAuthzLevel, CreateCodeAuthzLevel,
 *      GetInformationCodeAuthzLevelW, GetInformationCodeAuthzPolicyW,
 *      IdentifyCodeAuthzLevelW, SaferiChangeRegistryScope, SaferiCompareTokenLevels,
 *      SaferiIsDllAllowed, SaferiPopulateDefaultsInRegistry, SaferiRecordEventLogEntry,
 *      SaferiReplaceProcessThreadTokens, SaferiSearchMatchingHashRules,
 *      SetInformationCodeAuthzLevelW, SetInformationCodeAuthzPolicyW
 *   4. EFS (18):
 *      AddUsersToEncryptedFile, AddUsersToEncryptedFileEx, DuplicateEncryptionInfoFile,
 *      EncryptedFileKeyInfo, EncryptionDisable, FlushEfsCache,
 *      FreeEncryptedFileKeyInfo, FreeEncryptedFileMetadata,
 *      FreeEncryptionCertificateHashList, GetEncryptedFileMetadata,
 *      QueryRecoveryAgentsOnEncryptedFile, QueryUsersOnEncryptedFile,
 *      RemoveUsersFromEncryptedFile, SetEncryptedFileMetadata,
 *      SetUserFileEncryptionKey, SetUserFileEncryptionKeyEx,
 *      UsePinForEncryptedFilesA, UsePinForEncryptedFilesW
 *   5. AppMgmt (6):
 *      GetLocalManagedApplicationData, GetLocalManagedApplications,
 *      GetManagedApplicationCategories, GetManagedApplications,
 *      InstallApplication, UninstallApplication
 */
#include "security_internal.h"
#include "util/ascii.h"
#include "util/sd_probe.h"
#include "util/file_save.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/handle_rights.h"
#include "util/keep_errno.h"
#include "util/peek_len.h"
#include "util/str_conv.h"
#include "util/try_alloc.h"
#include "util/try_shared.h"
#include <algorithm>
#include <cstdint>
#include <cstring>
#include <errno.h>
#include <fcntl.h>
#include <map>
#include <memory>
#include <new>
#include <pthread.h>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

namespace {

/* ------------------------------------------------------------------ constants & helpers */

constexpr LONG ST_SUCCESS_                   = 0;
constexpr LONG ST_NO_MORE_ENTRIES_           = (LONG)0x8000001Au;
constexpr LONG ST_INVALID_INFO_CLASS_        = (LONG)0xC0000003u;
constexpr LONG ST_ACCESS_VIOLATION_          = (LONG)0xC0000005u;
constexpr LONG ST_INVALID_HANDLE_            = (LONG)0xC0000008u;
constexpr LONG ST_INVALID_PARAMETER_         = (LONG)0xC000000Du;
constexpr LONG ST_NO_MEMORY_                 = (LONG)0xC0000017u;
constexpr LONG ST_ACCESS_DENIED_             = (LONG)0xC0000022u;
constexpr LONG ST_OBJECT_NAME_NOT_FOUND_     = (LONG)0xC0000034u;
constexpr LONG ST_OBJECT_NAME_COLLISION_     = (LONG)0xC0000035u;
constexpr LONG ST_NO_SUCH_PRIVILEGE_         = (LONG)0xC0000060u;
constexpr LONG ST_PRIVILEGE_NOT_HELD_        = (LONG)0xC0000061u;
constexpr LONG ST_INVALID_SECURITY_DESCR_    = (LONG)0xC0000079u;
constexpr LONG ST_INSUFFICIENT_RESOURCES_    = (LONG)0xC000009Au;
constexpr LONG ST_NOT_FOUND_                 = (LONG)0xC0000225u;

constexpr DWORD ERR_SUCCESS_                 = 0;
constexpr DWORD ERR_FILE_NOT_FOUND_          = 2;
constexpr DWORD ERR_PATH_NOT_FOUND_          = 3;
constexpr DWORD ERR_ACCESS_DENIED_           = 5;
constexpr DWORD ERR_INVALID_HANDLE_          = 6;
constexpr DWORD ERR_NOT_ENOUGH_MEMORY_       = 8;
constexpr DWORD ERR_OUTOFMEMORY_             = 14;
constexpr DWORD ERR_NOT_SUPPORTED_           = 50;
constexpr DWORD ERR_INVALID_PARAMETER_       = 87;
constexpr DWORD ERR_CALL_NOT_IMPL_           = 120;
constexpr DWORD ERR_INSUFFICIENT_BUFFER_     = 122;
constexpr DWORD ERR_DIRECTORY_               = 267;
constexpr DWORD ERR_NOACCESS_                = 998;
constexpr DWORD ERR_NOT_FOUND_               = 1168;
constexpr DWORD ERR_NO_SUCH_USER_            = 1317;
constexpr DWORD ERR_WRONG_PASSWORD_          = 1323;
constexpr DWORD ERR_UNKNOWN_PRODUCT_         = 1605;
constexpr DWORD ERR_INSTALL_SOURCE_ABSENT_   = 1612;
constexpr DWORD ERR_FILE_NOT_ENCRYPTED_      = 6007;

constexpr DWORD LSA_POL_VIEW_LOCAL_INFO_     = 0x00000001u;
constexpr DWORD LSA_POL_TRUST_ADMIN_         = 0x00000008u;
constexpr DWORD LSA_POL_CREATE_ACCOUNT_      = 0x00000010u;
constexpr DWORD LSA_POL_SERVER_ADMIN_        = 0x00000400u;
constexpr DWORD LSA_POL_LOOKUP_NAMES_        = 0x00000800u;
constexpr DWORD LSA_POL_READ_                = 0x00020006u;
constexpr DWORD LSA_POL_WRITE_               = 0x000207F8u;
constexpr DWORD LSA_POL_EXECUTE_             = 0x00020801u;
constexpr DWORD LSA_POL_ALL_ACCESS_          = 0x000F0FFFu;

constexpr DWORD ACCOUNT_VIEW_                = 0x00000001u;
constexpr DWORD ACCOUNT_ADJUST_PRIVILEGES_   = 0x00000002u;
constexpr DWORD ACCOUNT_ADJUST_QUOTAS_       = 0x00000004u;
constexpr DWORD ACCOUNT_ADJUST_SYS_ACCESS_   = 0x00000008u;
constexpr DWORD ACCOUNT_ALL_ACCESS_          = 0x000F000Fu;

constexpr DWORD READ_CONTROL_                = 0x00020000u;
constexpr DWORD WRITE_DAC_                   = 0x00040000u;
constexpr DWORD WRITE_OWNER_                 = 0x00080000u;
constexpr DWORD ACCESS_SYSTEM_SECURITY_      = 0x01000000u;

constexpr size_t MAX_PATH_CHARS_             = 0; /* unused; kept 0 while call sites ignore cap */

struct SaveLastError {
    DWORD saved;
    SaveLastError() : saved(tt_get_last_error()) {}
    ~SaveLastError() { tt_set_last_error(saved); }
    SaveLastError(const SaveLastError &) = delete;
    SaveLastError &operator=(const SaveLastError &) = delete;
};

template <typename Fn>
static Fn lookup_api(const char *dll, const char *name)
{
    return reinterpret_cast<Fn>(tt_builtin_lookup(dll, name));
}

static size_t align8(size_t n) { return (n + 7u) & ~(size_t)7u; }
static bool align8_checked(size_t n, size_t *out)
{
    if (n > SIZE_MAX - 7u) return false;
    *out = (n + 7u) & ~(size_t)7u;
    return true;
}

static std::u16string to_lower_u16(const std::u16string &s) { return tt_u16_ascii_lower(s); }

/* ------------------------------------------------------------------ Win32 ABI structures */

struct LSA_US_ {
    WORD   Length;
    WORD   MaximumLength;
    WCHAR *Buffer;
};
static_assert(sizeof(LSA_US_) == (TT_64 ? 16 : 8), "LSA_UNICODE_STRING ABI size");

struct LSA_OBJ_ATTRS_ {
    ULONG Length;
    void *RootDirectory;
    void *ObjectName;
    ULONG Attributes;
    void *SecurityDescriptor;
    void *SecurityQualityOfService;
};
static_assert(sizeof(LSA_OBJ_ATTRS_) == (TT_64 ? 48 : 24), "LSA_OBJECT_ATTRIBUTES ABI size");

struct LSA_TRUST_INFO_ {
    LSA_US_ Name;
    void   *Sid;
};
static_assert(sizeof(LSA_TRUST_INFO_) == (TT_64 ? 24 : 12), "LSA_TRUST_INFORMATION ABI size");

struct LUID_AND_ATTRS_ {
    LUID_ Luid;
    DWORD Attributes;
};
static_assert(sizeof(LUID_AND_ATTRS_) == 12, "LUID_AND_ATTRIBUTES ABI size");

struct PRIVILEGE_SET_HDR_ {
    DWORD PrivilegeCount;
    DWORD Control;
};
static_assert(sizeof(PRIVILEGE_SET_HDR_) == 8, "PRIVILEGE_SET header ABI size");

struct POLICY_PRIV_DEF_ {
    LSA_US_ Name;
    LUID_   LocalValue;
};
static_assert(sizeof(POLICY_PRIV_DEF_) == (TT_64 ? 24 : 16), "POLICY_PRIVILEGE_DEFINITION ABI size");

struct QUOTA_LIMITS_ {
    SIZE_T PagedPoolLimit;
    SIZE_T NonPagedPoolLimit;
    SIZE_T MinimumWorkingSetSize;
    SIZE_T MaximumWorkingSetSize;
    SIZE_T PagefileLimit;
    alignas(8) int64_t TimeLimit;
};
static_assert(sizeof(QUOTA_LIMITS_) == (TT_64 ? 48 : 32), "QUOTA_LIMITS ABI size");

struct POLICY_DOMAIN_EFS_INFO_ {
    ULONG InfoLength;
    BYTE *EfsBlob;
};
static_assert(sizeof(POLICY_DOMAIN_EFS_INFO_) == (TT_64 ? 16 : 8), "POLICY_DOMAIN_EFS_INFO ABI size");

struct POLICY_DOMAIN_KERB_INFO_ {
    ULONG AuthenticationOptions;
    alignas(8) int64_t MaxServiceTicketAge;
    alignas(8) int64_t MaxTicketAge;
    alignas(8) int64_t MaxRenewAge;
    alignas(8) int64_t MaxClockSkew;
    alignas(8) int64_t Reserved;
};
static_assert(sizeof(POLICY_DOMAIN_KERB_INFO_) == 48, "POLICY_DOMAIN_KERBEROS_TICKET_INFO ABI size");

struct LSA_FT_DOMAIN_INFO_ {
    void   *Sid;
    LSA_US_ DnsName;
    LSA_US_ NetbiosName;
};

struct LSA_FT_BINARY_DATA_ {
    ULONG Length;
    BYTE *Buffer;
};

struct LSA_FT_RECORD_ {
    ULONG Flags;
    ULONG ForestTrustType;
    alignas(8) int64_t Time;
    union {
        LSA_US_             TopLevelName;
        LSA_FT_DOMAIN_INFO_ DomainInfo;
        LSA_FT_BINARY_DATA_ Data;
    } ForestTrustData;
};

struct LSA_FT_INFO_ {
    ULONG           RecordCount;
    LSA_FT_RECORD_ **Entries;
};

struct CENTRAL_ACCESS_POLICY_ {
    void   *CAPID;
    LSA_US_ Name;
    LSA_US_ Description;
    LSA_US_ ChangeId;
    ULONG   Flags;
    ULONG   CAPECount;
    void  **CAPEs;
};

struct LSA_SID_NAME_MAP_ADD_IN_ {
    LSA_US_ DomainName;
    LSA_US_ AccountName;
    void   *Sid;
    ULONG   Flags;
};

struct LSA_SID_NAME_MAP_REMOVE_IN_ {
    LSA_US_ DomainName;
    LSA_US_ AccountName;
};

struct LSA_SID_NAME_MAP_ADDMULTI_IN_ {
    ULONG                     NumberOfMappings;
    LSA_SID_NAME_MAP_ADD_IN_ *Mappings;
};

struct LSA_SID_NAME_MAP_GENERIC_OUT_ {
    DWORD ErrorCode;
};

struct EFS_CERT_BLOB_ {
    DWORD cbCertEncodingType;
    DWORD cbData;
    BYTE *pbData;
};

struct EFS_HASH_BLOB_ {
    DWORD cbData;
    BYTE *pbData;
};

struct EFS_CERT_ {
    DWORD          cbTotalLength;
    void          *pUserSid;
    EFS_CERT_BLOB_ *pCertBlob;
};

struct EFS_CERT_LIST_ {
    DWORD       nUsers;
    EFS_CERT_ **pUsers;
};

struct EFS_CERT_HASH_ {
    DWORD          cbTotalLength;
    void          *pUserSid;
    EFS_HASH_BLOB_ *pHash;
    WCHAR         *lpDisplayInformation;
};

struct EFS_CERT_HASH_LIST_ {
    DWORD            nCert_Hash;
    EFS_CERT_HASH_ **pUsers;
};

struct SEC_ATTRS_ {
    DWORD nLength;
    void *lpSecurityDescriptor;
    BOOL  bInheritHandle;
};

struct APPCATEGORYINFO_ {
    DWORD  Locale;
    WCHAR *pszDescription;
    GUID   AppCategoryId;
};

struct APPCATEGORYINFOLIST_ {
    DWORD            cCategory;
    APPCATEGORYINFO_ *pCategoryInfo;
};

struct INSTALLDATA_ {
    DWORD Type;
    union {
        struct {
            WCHAR *Name;
            GUID   GPOId;
        } AppName;
        WCHAR *FileExt;
        WCHAR *ProgId;
        struct {
            GUID  Clsid;
            DWORD ClsCtx;
        } COMClass;
    } Spec;
};

/* ------------------------------------------------------------------ safe readers */

static bool read_lsa_us_val(const LSA_US_ &u, std::u16string &out, bool allow_empty, LONG *st_out)
{
    out.clear();
    if (u.Length == 0) {
        if (allow_empty) return true;
        if (st_out) *st_out = ST_INVALID_PARAMETER_;
        return false;
    }
    if ((u.Length & 1u) != 0 || u.Length > u.MaximumLength || u.Length > 65532u || !u.Buffer) {
        if (st_out) *st_out = ST_INVALID_PARAMETER_;
        return false;
    }
    NTSTATUS pst = 0;
    if (!tt_probe_read_range(u.Buffer, u.Length, &pst)) {
        if (st_out) *st_out = (LONG)pst;
        return false;
    }
    size_t chars = u.Length / 2;
    if (!tt::try_str_reset_resize(out, chars)) {
        if (st_out) *st_out = ST_NO_MEMORY_;
        return false;
    }
    if (!tt_peek_copy(out.data(), u.Buffer, u.Length)) {
        out.clear();
        if (st_out) *st_out = ST_ACCESS_VIOLATION_;
        return false;
    }
    return true;
}

static bool read_lsa_us(const LSA_US_ *us_in, std::u16string &out, bool allow_empty, LONG *st_out)
{
    out.clear();
    if (!us_in) {
        if (allow_empty) return true;
        if (st_out) *st_out = ST_INVALID_PARAMETER_;
        return false;
    }
    NTSTATUS pst = 0;
    if (!tt_probe_read_range(us_in, sizeof(LSA_US_), &pst)) {
        if (st_out) *st_out = (LONG)pst;
        return false;
    }
    LSA_US_ u{};
    if (!tt_peek_copy(&u, us_in, sizeof(u))) {
        if (st_out) *st_out = ST_ACCESS_VIOLATION_;
        return false;
    }
    return read_lsa_us_val(u, out, allow_empty, st_out);
}

static bool safe_read_wstr(const WCHAR *s, size_t, std::u16string &out)
{
    out.clear();
    if (!s) return false;
    size_t len = 0;
    if (!tt_peek_len(s, &len)) return false;
    if (!len) return true;
    size_t bytes = 0;
    if (!tt::checked_mul(len, sizeof(WCHAR), &bytes)) return false;
    if (!tt::try_str_reset_resize(out, len)) return false;
    if (!tt_peek_copy(&out[0], s, bytes)) { out.clear(); return false; }
    return true;
}
static bool safe_read_astr(const char *s, size_t, std::string &out)
{
    out.clear();
    if (!s) return false;
    size_t len = 0;
    if (!tt_peek_len(s, &len)) return false;
    if (!len) return true;
    if (!tt::try_str_reset_resize(out, len)) return false;
    if (!tt_peek_copy(&out[0], s, len)) { out.clear(); return false; }
    return true;
}
static int peek_guest_trybuf(const void *src, size_t n, tt::TryBuf &out)
{
    out = tt::TryBuf{};
    BYTE chunk[2048];
    for (size_t off = 0; off < n; ) {
        size_t take = n - off < sizeof(chunk) ? n - off : sizeof(chunk);
        if (!tt_peek_copy(chunk, (const BYTE *)src + off, take)) { out = tt::TryBuf{}; return -1; }
        if (!out.append(chunk, take)) { out = tt::TryBuf{}; return -2; }
        off += take;
    }
    return 0;
}

static LSA_US_ *alloc_lsa_us(const std::u16string &s)
{
    if (s.size() > 32766) return nullptr;
    size_t bytes = s.size() * sizeof(WCHAR);
    size_t total = align8(sizeof(LSA_US_)) + bytes + sizeof(WCHAR);
    BYTE *blk = (BYTE *)tt_heap_alloc(total, true);
    if (!blk) return nullptr;
    auto *us = (LSA_US_ *)blk;
    WCHAR *wp = (WCHAR *)(blk + align8(sizeof(LSA_US_)));
    if (bytes > 0) memcpy(wp, s.data(), bytes);
    wp[s.size()] = 0;
    us->Length = (WORD)bytes;
    us->MaximumLength = (WORD)(bytes + sizeof(WCHAR));
    us->Buffer = wp;
    return us;
}

/* ------------------------------------------------------------------ privilege table */

struct priv_def_entry {
    DWORD       luid;
    const char *name;
};

static const priv_def_entry g_all_privs[] = {
    {  2, "SeCreateTokenPrivilege" },
    {  3, "SeAssignPrimaryTokenPrivilege" },
    {  4, "SeLockMemoryPrivilege" },
    {  5, "SeIncreaseQuotaPrivilege" },
    {  6, "SeMachineAccountPrivilege" },
    {  7, "SeTcbPrivilege" },
    {  8, "SeSecurityPrivilege" },
    {  9, "SeTakeOwnershipPrivilege" },
    { 10, "SeLoadDriverPrivilege" },
    { 11, "SeSystemProfilePrivilege" },
    { 12, "SeSystemtimePrivilege" },
    { 13, "SeProfileSingleProcessPrivilege" },
    { 14, "SeIncreaseBasePriorityPrivilege" },
    { 15, "SeCreatePagefilePrivilege" },
    { 16, "SeCreatePermanentPrivilege" },
    { 17, "SeBackupPrivilege" },
    { 18, "SeRestorePrivilege" },
    { 19, "SeShutdownPrivilege" },
    { 20, "SeDebugPrivilege" },
    { 21, "SeAuditPrivilege" },
    { 22, "SeSystemEnvironmentPrivilege" },
    { 23, "SeChangeNotifyPrivilege" },
    { 24, "SeRemoteShutdownPrivilege" },
    { 25, "SeUndockPrivilege" },
    { 26, "SeSyncAgentPrivilege" },
    { 27, "SeEnableDelegationPrivilege" },
    { 28, "SeManageVolumePrivilege" },
    { 29, "SeImpersonatePrivilege" },
    { 30, "SeCreateGlobalPrivilege" },
    { 31, "SeTrustedCredManAccessPrivilege" },
    { 32, "SeRelabelPrivilege" },
    { 33, "SeIncreaseWorkingSetPrivilege" },
    { 34, "SeTimeZonePrivilege" },
    { 35, "SeCreateSymbolicLinkPrivilege" },
    { 36, "SeDelegateSessionUserImpersonatePrivilege" },
};
constexpr size_t G_ALL_PRIV_COUNT = sizeof(g_all_privs) / sizeof(g_all_privs[0]);

/* ------------------------------------------------------------------ LSA state tables */

pthread_mutex_t g_lsa3_lock = PTHREAD_MUTEX_INITIALIZER;

struct lsa_account_record {
    uint32_t refs = 1;
    sid_buf sid{};
    DWORD   sid_size = 0;
    std::vector<LUID_AND_ATTRS_> privileges;
    ULONG   system_access = 0;
    QUOTA_LIMITS_ quotas{};
    std::vector<BYTE> sd_blob;
};

struct lsa_acct_ref {
    lsa_account_record *p = nullptr;
    lsa_acct_ref() = default;
    explicit lsa_acct_ref(lsa_account_record *r) : p(r) {}
    lsa_acct_ref(const lsa_acct_ref &o) : p(o.p) { if (p) __atomic_add_fetch(&p->refs, 1, __ATOMIC_RELAXED); }
    lsa_acct_ref(lsa_acct_ref &&o) noexcept : p(o.p) { o.p = nullptr; }
    ~lsa_acct_ref() { reset(); }
    lsa_acct_ref &operator=(const lsa_acct_ref &o) {
        if (this != &o) {
            lsa_account_record *np = o.p;
            if (np) __atomic_add_fetch(&np->refs, 1, __ATOMIC_RELAXED);
            reset(np);
        }
        return *this;
    }
    lsa_acct_ref &operator=(lsa_acct_ref &&o) noexcept {
        if (this != &o) {
            lsa_account_record *np = o.p;
            o.p = nullptr;
            reset(np);
        }
        return *this;
    }
    void reset(lsa_account_record *raw = nullptr) {
        lsa_account_record *old = p;
        p = raw;
        if (old && __atomic_sub_fetch(&old->refs, 1, __ATOMIC_ACQ_REL) == 0) delete old;
    }
    lsa_account_record *operator->() const { return p; }
    explicit operator bool() const { return p != nullptr; }
    bool operator==(const lsa_acct_ref &o) const { return p == o.p; }
};

struct lsa_account_handle_obj {
    lsa_acct_ref rec;
    DWORD granted = 0;
};

std::vector<lsa_acct_ref> g_lsa_accounts;

static void lsa_account_destroy(void *p) { delete (lsa_account_handle_obj *)p; }

static QUOTA_LIMITS_ default_quotas()
{
    QUOTA_LIMITS_ q{};
    q.PagedPoolLimit        = 0;
    q.NonPagedPoolLimit     = 0;
    q.MinimumWorkingSetSize = 204800;
    q.MaximumWorkingSetSize = 1413120;
    q.PagefileLimit         = 0;
    q.TimeLimit             = 0;
    return q;
}

static DWORD map_policy_access(DWORD desired)
{
    DWORD granted = desired & (LSA_POL_ALL_ACCESS_ | ACCESS_SYSTEM_SECURITY_);
    if (desired & 0x80000000u) granted |= LSA_POL_READ_;
    if (desired & 0x40000000u) granted |= LSA_POL_WRITE_;
    if (desired & 0x20000000u) granted |= LSA_POL_EXECUTE_;
    if (desired & 0x10000000u) granted |= LSA_POL_ALL_ACCESS_;
    if (desired & 0x02000000u) granted |= LSA_POL_ALL_ACCESS_;
    return granted;
}

static DWORD map_account_access(DWORD desired)
{
    DWORD granted = desired & (ACCOUNT_ALL_ACCESS_ | ACCESS_SYSTEM_SECURITY_);
    if (desired & 0x80000000u) granted |= (0x00020000u | ACCOUNT_VIEW_);
    if (desired & 0x40000000u) granted |= (0x00020000u | ACCOUNT_ADJUST_PRIVILEGES_ | ACCOUNT_ADJUST_QUOTAS_ | ACCOUNT_ADJUST_SYS_ACCESS_);
    if (desired & 0x20000000u) granted |= 0x00020000u;
    if (desired & 0x10000000u) granted |= ACCOUNT_ALL_ACCESS_;
    if (desired & 0x02000000u) granted |= ACCOUNT_ALL_ACCESS_;
    return granted;
}

static LONG lsa_check_account(HANDLE h, DWORD need, lsa_acct_ref &rec_out, DWORD *granted_out = nullptr)
{
    rec_out.reset();
    if (!h) return ST_INVALID_HANDLE_;
    tt::Ref o = tt::handle(h, TT_OBJ_CUSTOM);
    if (!o || o->u.custom.kind != LSA_KIND_ACCOUNT || !o->u.custom.data)
        return ST_INVALID_HANDLE_;
    auto *hobj = (lsa_account_handle_obj *)o->u.custom.data;
    if (!hobj->rec) return ST_INVALID_HANDLE_;
    if (granted_out) *granted_out = hobj->granted;
    if ((hobj->granted & need) != need) return ST_ACCESS_DENIED_;
    rec_out = hobj->rec;
    return ST_SUCCESS_;
}

/* Domain policy state */
struct lsa_domain_policy_state {
    bool has_efs = false;
    std::shared_ptr<tt::TryBuf> efs_blob;
    POLICY_DOMAIN_KERB_INFO_ kerb = {
        0x00000080u,                    /* POLICY_KERBEROS_VALIDATE_CLIENT */
        -600LL * 60LL * 10000000LL,     /* 600 min */
        -10LL * 3600LL * 10000000LL,    /* 10 hours */
        -7LL * 86400LL * 10000000LL,    /* 7 days */
        -5LL * 60LL * 10000000LL,       /* 5 min */
        0
    };
};
lsa_domain_policy_state g_domain_policy;

/* Forest trust stored records (keyed by lowercase trusted domain name) */
struct stored_ft_record {
    ULONG   flags = 0;
    ULONG   type = 0;
    int64_t time = 0;
    std::u16string tln;
    sid_buf dom_sid{};
    DWORD   dom_sid_len = 0;
    std::u16string dns_name;
    std::u16string netbios_name;
    std::shared_ptr<tt::TryBuf> bin_data;
};
std::map<std::u16string, std::vector<stored_ft_record>> g_forest_trusts;

/* CAP state */
struct cap_entry {
    sid_buf        cap_id{};
    DWORD          cap_id_len = 0;
    std::u16string dn;
};
std::vector<cap_entry> g_applied_caps;

/* SID<->Name custom mapping state */
struct sid_name_mapping {
    std::u16string domain_lower;
    std::u16string account_lower;
    sid_buf        sid{};
    DWORD          sid_len = 0;
    ULONG          flags = 0;
};
std::vector<sid_name_mapping> g_sid_name_maps;

/* LocalSystemAccess / ARSO / AutoLogon state (protected by g_lsa3_lock) */
std::map<std::vector<BYTE>, bool> g_lsa_arso;
std::map<std::vector<BYTE>, ULONG> g_lsa_local_sys_access;
std::u16string g_lsa_autologon_user, g_lsa_autologon_domain;
DWORD g_lsa_autologon_flags = 0;

static bool probe_sid_bytes(const void *sid, std::vector<BYTE> &out, LONG *st_out)
{
    DWORD err = 0;
    if (tt_sid_probe_copy(sid, out, &err)) return true;
    if (err == 87u) *st_out = ST_INVALID_PARAMETER_;
    else if (err == 998u) *st_out = ST_ACCESS_VIOLATION_;
    else *st_out = (LONG)0xC0000078u /* STATUS_INVALID_SID */;
    return false;
}

/* Safer registry scope override state */
pthread_mutex_t g_safer3_lock = PTHREAD_MUTEX_INITIALIZER;
HANDLE g_safer_custom_root = nullptr;

/* EFS user encryption key cache */
pthread_mutex_t g_efs3_lock = PTHREAD_MUTEX_INITIALIZER;
tt::TryBuf g_efs_user_cert_blob;
sid_buf g_efs_user_sid{};
bool g_efs_has_user_key = false;

static void wipe_trybuf(tt::TryBuf &b)
{
    if (b.size()) explicit_bzero(const_cast<char *>(b.data()), b.size());
    b = tt::TryBuf{};
}

static std::vector<BYTE> make_default_lsa_sd()
{
    sid_buf admins = make_sid(5, { 32, 544 });
    sid_buf sys = make_sid(5, { 18 });
    std::vector<BYTE> aces;
    auto push_allow = [&](DWORD mask, const sid_buf &s) {
        DWORD sl = sid_len(s.b);
        WORD sz = (WORD)((8u + sl + 3u) & ~3u);
        size_t o = aces.size();
        aces.resize(o + sz, 0);
        aces[o] = 0; /* ACCESS_ALLOWED_ACE_TYPE */
        aces[o + 1] = 0;
        memcpy(&aces[o + 2], &sz, sizeof(sz));
        memcpy(&aces[o + 4], &mask, sizeof(mask));
        memcpy(&aces[o + 8], s.b, sl);
    };
    push_allow(0x000F0FFFu, admins);
    push_allow(0x000F0FFFu, sys);
    std::vector<BYTE> dacl = make_acl(aces, 2);
    sd_view v{};
    v.part[0] = admins.b;
    v.part[1] = admins.b;
    v.part[3] = dacl.data();
    v.ctrl = 0x0004; /* SE_DACL_PRESENT */
    return build_sd(v, 0x07u /* OWNER|GROUP|DACL */);
}

static bool probe_win_file_exists(const std::u16string &wpath, DWORD *err_out, bool *is_dir_out = nullptr)
{
    if (is_dir_out) *is_dir_out = false;
    if (wpath.empty()) {
        if (err_out) *err_out = ERR_PATH_NOT_FOUND_;
        return false;
    }
    tt::KeepErrno keep_errno;
    char *u8 = tt_w2u((const WCHAR *)wpath.data(), (int)wpath.size());
    if (!u8) {
        if (err_out) *err_out = ERR_OUTOFMEMORY_;
        return false;
    }
    char *upath = tt_win_to_unix(u8);
    free(u8);
    if (!upath) {
        if (err_out) *err_out = ERR_PATH_NOT_FOUND_;
        return false;
    }
    struct stat st{};
    int rc = stat(upath, &st);
    int saved_errno = errno;
    free(upath);
    if (rc != 0) {
        if (err_out) *err_out = (saved_errno == ENOTDIR) ? ERR_PATH_NOT_FOUND_ : ERR_FILE_NOT_FOUND_;
        return false;
    }
    if (is_dir_out) *is_dir_out = S_ISDIR(st.st_mode);
    if (err_out) *err_out = ERR_SUCCESS_;
    return true;
}

} // namespace

namespace tt_sec {
void lsa_account_delete_hook(void *acct_handle_obj)
{
    if (!acct_handle_obj) return;
    auto *hobj = (lsa_account_handle_obj *)acct_handle_obj;
    if (!hobj->rec) return;
    tt::ScopedLock lk(g_lsa3_lock);
    for (size_t i = 0; i < g_lsa_accounts.size(); i++) {
        if (g_lsa_accounts[i] == hobj->rec) {
            g_lsa_accounts.erase(g_lsa_accounts.begin() + (long)i);
            break;
        }
    }
}

void lsa_td_forest_trust_erase(const std::u16string &name_lower)
{
    if (name_lower.empty()) return;
    tt::ScopedLock lk(g_lsa3_lock);
    g_forest_trusts.erase(name_lower);
}
} // namespace tt_sec

/* ==================================================================
 * 1. LSA Account / TrustedDomain / DomainPolicy / CAP / Security (27)
 * ================================================================== */

static WINAPI LONG tt_LsaOpenPolicySce(LSA_US_ *system, LSA_OBJ_ATTRS_ *attrs, DWORD access, HANDLE *out)
{
    SaveLastError save_le;
    if (!out) return ST_INVALID_PARAMETER_;
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(out, sizeof(HANDLE), &pst)) return (LONG)pst;
    if (!tt_poke(out, (HANDLE)nullptr)) return ST_ACCESS_VIOLATION_;
    if (!attrs) return ST_INVALID_PARAMETER_;
    if (!tt_probe_read_range(attrs, sizeof(LSA_OBJ_ATTRS_), &pst)) return (LONG)pst;
    if (system) {
        std::u16string sys;
        LONG st = 0;
        if (!read_lsa_us(system, sys, true, &st)) return st;
    }
    if ((access & ~0xF31F1FFFu) != 0)
        return (LONG)0xC0000022;
    if (!priv_enabled(8 /* SeSecurityPrivilege */))
        return ST_PRIVILEGE_NOT_HELD_;
    DWORD granted = map_policy_access(access);
    HANDLE h = lsa_alloc_custom_handle('L', (intptr_t)(uintptr_t)granted);
    if (!h) return ST_INSUFFICIENT_RESOURCES_;
    tt::Ref hr = tt::handle(h, TT_OBJ_CUSTOM);
    if (!tt_poke(out, h)) {
        if (hr) tt_handle_close_if(h, hr.get());
        return ST_ACCESS_VIOLATION_;
    }
    return ST_SUCCESS_;
}

static bool copy_lsa_sid_param(const void *account_sid, sid_buf *out, DWORD *len_out, LONG *st_out)
{
    if (!account_sid) { *st_out = ST_INVALID_PARAMETER_; return false; }
    NTSTATUS pst = 0;
    if (!tt_probe_read_range(account_sid, 8, &pst)) { *st_out = (LONG)pst; return false; }
    memset(out, 0, sizeof(*out));
    if (!tt_peek_copy(out->b, account_sid, 8)) { *st_out = ST_ACCESS_VIOLATION_; return false; }
    if (out->b[0] != 1u || out->b[1] > 15u) { *st_out = ST_INVALID_PARAMETER_; return false; }
    DWORD slen = 8u + (DWORD)out->b[1] * 4u;
    if (!tt_probe_read_range(account_sid, slen, &pst)) { *st_out = (LONG)pst; return false; }
    if (slen > 8u && !tt_peek_copy(out->b + 8, (const BYTE *)account_sid + 8, slen - 8u)) {
        *st_out = ST_ACCESS_VIOLATION_;
        return false;
    }
    *len_out = slen;
    return true;
}

static WINAPI LONG tt_LsaCreateAccount(HANDLE pol, void *account_sid, DWORD desired_access, HANDLE *acct_out)
{
    SaveLastError save_le;
    if (!acct_out) return ST_INVALID_PARAMETER_;
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(acct_out, sizeof(HANDLE), &pst)) return (LONG)pst;
    if (!tt_poke(acct_out, (HANDLE)nullptr)) return ST_ACCESS_VIOLATION_;

    LONG st = lsa_check_policy_ext(pol, LSA_POL_CREATE_ACCOUNT_);
    if (st) return st;
    sid_buf local_sid{};
    DWORD local_sid_size = 0;
    if (!copy_lsa_sid_param(account_sid, &local_sid, &local_sid_size, &st)) return st;
    if ((desired_access & ACCESS_SYSTEM_SECURITY_) && !priv_enabled(8 /* SeSecurityPrivilege */))
        return ST_PRIVILEGE_NOT_HELD_;

    HANDLE h = nullptr;
    lsa_acct_ref created_rec;
    {
        tt::ScopedLock lk(g_lsa3_lock);
        for (const auto &a : g_lsa_accounts) {
            if (sid_eq(a->sid.b, local_sid.b)) return ST_OBJECT_NAME_COLLISION_;
        }
        if (!tt::try_vec_grow(g_lsa_accounts, g_lsa_accounts.size() + 1u))
            return ST_NO_MEMORY_;
        auto *raw = new (std::nothrow) lsa_account_record();
        if (!raw) return ST_NO_MEMORY_;
        lsa_acct_ref rec(raw);
        rec->sid = local_sid;
        rec->sid_size = local_sid_size;
        rec->quotas = default_quotas();

        auto *hobj = new (std::nothrow) lsa_account_handle_obj{ rec, map_account_access(desired_access) };
        if (!hobj) return ST_NO_MEMORY_;
        h = lsa_alloc_custom_handle(LSA_KIND_ACCOUNT, (intptr_t)hobj, lsa_account_destroy);
        if (!h) { delete hobj; return ST_NO_MEMORY_; }
        created_rec = rec;
        g_lsa_accounts.push_back(std::move(rec));
    }
    tt::Ref hr = tt::handle(h, TT_OBJ_CUSTOM);
    if (!tt_poke(acct_out, h)) {
        {
            tt::ScopedLock lk(g_lsa3_lock);
            for (size_t i = g_lsa_accounts.size(); i-- > 0; ) {
                if (g_lsa_accounts[i] == created_rec) {
                    g_lsa_accounts.erase(g_lsa_accounts.begin() + (long)i);
                    break;
                }
            }
        }
        if (hr) tt_handle_close_if(h, hr.get());
        return ST_ACCESS_VIOLATION_;
    }
    return ST_SUCCESS_;
}

static WINAPI LONG tt_LsaOpenAccount(HANDLE pol, void *account_sid, DWORD desired_access, HANDLE *acct_out)
{
    SaveLastError save_le;
    if (!acct_out) return ST_INVALID_PARAMETER_;
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(acct_out, sizeof(HANDLE), &pst)) return (LONG)pst;
    if (!tt_poke(acct_out, (HANDLE)nullptr)) return ST_ACCESS_VIOLATION_;

    LONG st = lsa_check_policy_ext(pol, 0);
    if (st) return st;
    sid_buf local_sid{};
    DWORD local_sid_size = 0;
    if (!copy_lsa_sid_param(account_sid, &local_sid, &local_sid_size, &st)) return st;
    if ((desired_access & ACCESS_SYSTEM_SECURITY_) && !priv_enabled(8 /* SeSecurityPrivilege */))
        return ST_PRIVILEGE_NOT_HELD_;

    lsa_acct_ref found;
    {
        tt::ScopedLock lk(g_lsa3_lock);
        for (const auto &a : g_lsa_accounts) {
            if (sid_eq(a->sid.b, local_sid.b)) { found = a; break; }
        }
    }
    if (!found) return ST_OBJECT_NAME_NOT_FOUND_;
    auto *hobj = new (std::nothrow) lsa_account_handle_obj{ std::move(found), map_account_access(desired_access) };
    if (!hobj) return ST_NO_MEMORY_;
    HANDLE h = lsa_alloc_custom_handle(LSA_KIND_ACCOUNT, (intptr_t)hobj, lsa_account_destroy);
    if (!h) { delete hobj; return ST_NO_MEMORY_; }
    tt::Ref hr = tt::handle(h, TT_OBJ_CUSTOM);
    if (!tt_poke(acct_out, h)) {
        if (hr) tt_handle_close_if(h, hr.get());
        return ST_ACCESS_VIOLATION_;
    }
    return ST_SUCCESS_;
}

static WINAPI LONG tt_LsaAddPrivilegesToAccount(HANDLE acct_h, void *privileges)
{
    SaveLastError save_le;
    lsa_acct_ref rec;
    LONG st = lsa_check_account(acct_h, ACCOUNT_ADJUST_PRIVILEGES_, rec);
    if (st) return st;
    if (!privileges) return ST_INVALID_PARAMETER_;

    NTSTATUS pst = 0;
    if (!tt_probe_read_range(privileges, sizeof(PRIVILEGE_SET_HDR_), &pst)) return (LONG)pst;
    PRIVILEGE_SET_HDR_ hdr{};
    if (!tt_peek_copy(&hdr, privileges, sizeof(hdr))) return ST_ACCESS_VIOLATION_;
    size_t entries_bytes = 0;
    if (!tt::checked_mul((size_t)hdr.PrivilegeCount, sizeof(LUID_AND_ATTRS_), &entries_bytes))
        return ST_INVALID_PARAMETER_;
    if (entries_bytes > 0 && !tt_probe_read_range((const BYTE *)privileges + sizeof(PRIVILEGE_SET_HDR_), entries_bytes, &pst))
        return (LONG)pst;

    tt::TryBuf incoming_tb;
    if (entries_bytes > 0) {
        int pr = peek_guest_trybuf((const BYTE *)privileges + sizeof(PRIVILEGE_SET_HDR_), entries_bytes, incoming_tb);
        if (pr == -1) return ST_ACCESS_VIOLATION_;
        if (pr == -2) return ST_NO_MEMORY_;
    }
    const auto *incoming = reinterpret_cast<const LUID_AND_ATTRS_ *>(incoming_tb.data());

    tt::ScopedLock lk(g_lsa3_lock);
    size_t add_n = 0;
    for (ULONG idx = 0; idx < hdr.PrivilegeCount; idx++) {
        const auto &in_p = incoming[idx];
        bool dup = false;
        for (const auto &cur : rec->privileges) {
            if (cur.Luid.lo == in_p.Luid.lo && cur.Luid.hi == in_p.Luid.hi) { dup = true; break; }
        }
        if (!dup) {
            for (ULONG j = 0; j < idx; j++) {
                if (incoming[j].Luid.lo == in_p.Luid.lo && incoming[j].Luid.hi == in_p.Luid.hi) { dup = true; break; }
            }
        }
        if (!dup) add_n++;
    }
    size_t need = 0;
    if (add_n && (!tt::checked_add(rec->privileges.size(), add_n, &need) ||
                  !tt::try_vec_grow(rec->privileges, need)))
        return ST_NO_MEMORY_;
    for (ULONG idx = 0; idx < hdr.PrivilegeCount; idx++) {
        const auto &in_p = incoming[idx];
        bool updated = false;
        for (auto &cur : rec->privileges) {
            if (cur.Luid.lo == in_p.Luid.lo && cur.Luid.hi == in_p.Luid.hi) {
                cur.Attributes = in_p.Attributes;
                updated = true;
                break;
            }
        }
        if (!updated) rec->privileges.push_back(in_p);
    }
    return ST_SUCCESS_;
}

static WINAPI LONG tt_LsaRemovePrivilegesFromAccount(HANDLE acct_h, BOOLEAN all_privs, void *privileges)
{
    SaveLastError save_le;
    lsa_acct_ref rec;
    LONG st = lsa_check_account(acct_h, ACCOUNT_ADJUST_PRIVILEGES_, rec);
    if (st) return st;

    if (all_privs) {
        if (privileges != nullptr) return ST_INVALID_PARAMETER_;
        tt::ScopedLock lk(g_lsa3_lock);
        rec->privileges.clear();
        return ST_SUCCESS_;
    }
    if (!privileges) return ST_INVALID_PARAMETER_;
    NTSTATUS pst = 0;
    if (!tt_probe_read_range(privileges, sizeof(PRIVILEGE_SET_HDR_), &pst)) return (LONG)pst;
    PRIVILEGE_SET_HDR_ hdr{};
    if (!tt_peek_copy(&hdr, privileges, sizeof(hdr))) return ST_ACCESS_VIOLATION_;
    size_t entries_bytes = 0;
    if (!tt::checked_mul((size_t)hdr.PrivilegeCount, sizeof(LUID_AND_ATTRS_), &entries_bytes))
        return ST_INVALID_PARAMETER_;
    if (entries_bytes > 0 && !tt_probe_read_range((const BYTE *)privileges + sizeof(PRIVILEGE_SET_HDR_), entries_bytes, &pst))
        return (LONG)pst;

    tt::TryBuf drop_tb;
    if (entries_bytes > 0) {
        int pr = peek_guest_trybuf((const BYTE *)privileges + sizeof(PRIVILEGE_SET_HDR_), entries_bytes, drop_tb);
        if (pr == -1) return ST_ACCESS_VIOLATION_;
        if (pr == -2) return ST_NO_MEMORY_;
    }
    const auto *drop = reinterpret_cast<const LUID_AND_ATTRS_ *>(drop_tb.data());

    tt::ScopedLock lk(g_lsa3_lock);
    size_t wr = 0;
    for (size_t i = 0; i < rec->privileges.size(); i++) {
        bool rm = false;
        for (ULONG idx = 0; idx < hdr.PrivilegeCount; idx++) {
            if (rec->privileges[i].Luid.lo == drop[idx].Luid.lo &&
                rec->privileges[i].Luid.hi == drop[idx].Luid.hi) { rm = true; break; }
        }
        if (!rm) {
            if (wr != i) rec->privileges[wr] = rec->privileges[i];
            wr++;
        }
    }
    rec->privileges.resize(wr);
    return ST_SUCCESS_;
}

static WINAPI LONG tt_LsaEnumeratePrivilegesOfAccount(HANDLE acct_h, void **privs_out)
{
    SaveLastError save_le;
    if (!privs_out) return ST_INVALID_PARAMETER_;
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(privs_out, sizeof(void *), &pst)) return (LONG)pst;
    if (!tt_poke(privs_out, (void *)nullptr)) return ST_ACCESS_VIOLATION_;

    lsa_acct_ref rec;
    LONG st = lsa_check_account(acct_h, ACCOUNT_VIEW_, rec);
    if (st) return st;

    std::vector<LUID_AND_ATTRS_> snap;
    {
        tt::ScopedLock lk(g_lsa3_lock);
        if (!rec->privileges.empty()) {
            if (!tt::try_vec_grow(snap, rec->privileges.size())) return ST_NO_MEMORY_;
            snap.assign(rec->privileges.begin(), rec->privileges.end());
        }
    }
    size_t total = sizeof(PRIVILEGE_SET_HDR_) + snap.size() * sizeof(LUID_AND_ATTRS_);
    BYTE *blk = (BYTE *)tt_heap_alloc(total, true);
    if (!blk) return ST_NO_MEMORY_;
    PRIVILEGE_SET_HDR_ hdr{};
    hdr.PrivilegeCount = (DWORD)snap.size();
    hdr.Control = 0;
    memcpy(blk, &hdr, sizeof(hdr));
    if (!snap.empty())
        memcpy(blk + sizeof(hdr), snap.data(), snap.size() * sizeof(LUID_AND_ATTRS_));
    if (!tt_poke(privs_out, (void *)blk)) {
        tt_heap_free(blk);
        return ST_ACCESS_VIOLATION_;
    }
    return ST_SUCCESS_;
}

static WINAPI LONG tt_LsaEnumeratePrivileges(HANDLE pol, ULONG *ctx, void **buf_out, ULONG pref_max, ULONG *count_out)
{
    SaveLastError save_le;
    if (!ctx || !buf_out || !count_out) return ST_INVALID_PARAMETER_;
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(ctx, sizeof(ULONG), &pst)) return (LONG)pst;
    if (!tt_probe_write_range(buf_out, sizeof(void *), &pst)) return (LONG)pst;
    if (!tt_probe_write_range(count_out, sizeof(ULONG), &pst)) return (LONG)pst;
    if (!tt_poke(buf_out, (void *)nullptr)) return ST_ACCESS_VIOLATION_;
    if (!tt_poke(count_out, (ULONG)0)) return ST_ACCESS_VIOLATION_;

    LONG st = lsa_check_policy_ext(pol, LSA_POL_VIEW_LOCAL_INFO_);
    if (st) return st;

    ULONG start = 0;
    if (!tt_peek_copy(&start, ctx, sizeof(start))) return ST_ACCESS_VIOLATION_;
    if (start >= G_ALL_PRIV_COUNT) return ST_NO_MORE_ENTRIES_;

    size_t take = 0;
    size_t str_bytes = 0;
    for (size_t i = start; i < G_ALL_PRIV_COUNT; i++) {
        size_t slen = strlen(g_all_privs[i].name);
        size_t entry_cost = sizeof(POLICY_PRIV_DEF_) + (slen + 1) * sizeof(WCHAR);
        if (take > 0 && pref_max != 0xFFFFFFFFu && pref_max > 0 &&
            (take * sizeof(POLICY_PRIV_DEF_) + str_bytes + entry_cost) > pref_max)
            break;
        str_bytes += (slen + 1) * sizeof(WCHAR);
        take++;
    }
    size_t arr_bytes = align8(take * sizeof(POLICY_PRIV_DEF_));
    BYTE *blk = (BYTE *)tt_heap_alloc(arr_bytes + str_bytes, true);
    if (!blk) return ST_NO_MEMORY_;

    auto *arr = (POLICY_PRIV_DEF_ *)blk;
    WCHAR *wp = (WCHAR *)(blk + arr_bytes);
    for (size_t i = 0; i < take; i++) {
        const auto &pe = g_all_privs[start + i];
        size_t slen = strlen(pe.name);
        for (size_t j = 0; j < slen; j++) wp[j] = (WCHAR)(unsigned char)pe.name[j];
        wp[slen] = 0;
        arr[i].Name.Length        = (WORD)(slen * sizeof(WCHAR));
        arr[i].Name.MaximumLength = (WORD)((slen + 1) * sizeof(WCHAR));
        arr[i].Name.Buffer        = wp;
        arr[i].LocalValue.lo      = pe.luid;
        arr[i].LocalValue.hi      = 0;
        wp += slen + 1;
    }
    if (!tt_mem_writable(ctx, sizeof(ULONG)) || !tt_mem_writable(buf_out, sizeof(void *)) ||
        !tt_mem_writable(count_out, sizeof(ULONG)) || !tt_poke(count_out, (ULONG)take)) {
        tt_heap_free(blk);
        return ST_ACCESS_VIOLATION_;
    }
    if (!tt_poke(ctx, (ULONG)(start + take))) {
        (void)tt_poke(count_out, (ULONG)0);
        tt_heap_free(blk);
        return ST_ACCESS_VIOLATION_;
    }
    if (!tt_poke(buf_out, (void *)blk)) {
        (void)tt_poke(ctx, start);
        (void)tt_poke(count_out, (ULONG)0);
        tt_heap_free(blk);
        return ST_ACCESS_VIOLATION_;
    }
    return ST_SUCCESS_;
}

static WINAPI LONG tt_LsaLookupPrivilegeValue(HANDLE pol, LSA_US_ *name, LUID_ *value_out)
{
    SaveLastError save_le;
    if (!value_out) return ST_INVALID_PARAMETER_;
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(value_out, sizeof(LUID_), &pst)) return (LONG)pst;
    LUID_ zero{};
    if (!tt_poke_copy(value_out, &zero, sizeof(zero))) return ST_ACCESS_VIOLATION_;

    LONG st = lsa_check_policy_ext(pol, LSA_POL_LOOKUP_NAMES_);
    if (st) return st;

    std::u16string nm;
    if (!read_lsa_us(name, nm, false, &st)) return st;
    std::string ascii;
    if (!nm.empty() && !tt::try_str_reserve(ascii, nm.size())) return ST_NO_MEMORY_;
    for (char16_t c : nm) {
        if (c == 0 || c >= 0x80) return ST_NO_SUCH_PRIVILEGE_;
        ascii.push_back((char)c);
    }
    for (const auto &pe : g_all_privs) {
        if (!strcasecmp(pe.name, ascii.c_str())) {
            LUID_ found{ pe.luid, 0 };
            if (!tt_poke_copy(value_out, &found, sizeof(found))) return ST_ACCESS_VIOLATION_;
            return ST_SUCCESS_;
        }
    }
    return ST_NO_SUCH_PRIVILEGE_;
}

static WINAPI LONG tt_LsaGetQuotasForAccount(HANDLE acct_h, QUOTA_LIMITS_ *quotas_out)
{
    SaveLastError save_le;
    if (!quotas_out) return ST_INVALID_PARAMETER_;
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(quotas_out, sizeof(QUOTA_LIMITS_), &pst)) return (LONG)pst;

    lsa_acct_ref rec;
    LONG st = lsa_check_account(acct_h, ACCOUNT_VIEW_, rec);
    if (st) return st;

    QUOTA_LIMITS_ q{};
    {
        tt::ScopedLock lk(g_lsa3_lock);
        q = rec->quotas;
    }
    if (!tt_poke_copy(quotas_out, &q, sizeof(QUOTA_LIMITS_))) return ST_ACCESS_VIOLATION_;
    return ST_SUCCESS_;
}

static WINAPI LONG tt_LsaSetQuotasForAccount(HANDLE acct_h, QUOTA_LIMITS_ *quotas_in)
{
    SaveLastError save_le;
    if (!quotas_in) return ST_INVALID_PARAMETER_;
    NTSTATUS pst = 0;
    if (!tt_probe_read_range(quotas_in, sizeof(QUOTA_LIMITS_), &pst)) return (LONG)pst;

    lsa_acct_ref rec;
    LONG st = lsa_check_account(acct_h, ACCOUNT_ADJUST_QUOTAS_, rec);
    if (st) return st;

    QUOTA_LIMITS_ q{};
    if (!tt_peek_copy(&q, quotas_in, sizeof(q))) return ST_ACCESS_VIOLATION_;
    if (q.MinimumWorkingSetSize > 0 && q.MaximumWorkingSetSize > 0 &&
        q.MinimumWorkingSetSize > q.MaximumWorkingSetSize)
        return ST_INVALID_PARAMETER_;

    tt::ScopedLock lk(g_lsa3_lock);
    rec->quotas = q;
    return ST_SUCCESS_;
}

static WINAPI LONG tt_LsaGetSystemAccessAccount(HANDLE acct_h, ULONG *access_out)
{
    SaveLastError save_le;
    if (!access_out) return ST_INVALID_PARAMETER_;
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(access_out, sizeof(ULONG), &pst)) return (LONG)pst;

    lsa_acct_ref rec;
    LONG st = lsa_check_account(acct_h, ACCOUNT_VIEW_, rec);
    if (st) return st;

    ULONG access = 0;
    {
        tt::ScopedLock lk(g_lsa3_lock);
        access = rec->system_access;
    }
    if (!tt_poke(access_out, access)) return ST_ACCESS_VIOLATION_;
    return ST_SUCCESS_;
}

static WINAPI LONG tt_LsaSetSystemAccessAccount(HANDLE acct_h, ULONG access)
{
    SaveLastError save_le;
    lsa_acct_ref rec;
    LONG st = lsa_check_account(acct_h, ACCOUNT_ADJUST_SYS_ACCESS_, rec);
    if (st) return st;

    tt::ScopedLock lk(g_lsa3_lock);
    rec->system_access = access;
    return ST_SUCCESS_;
}

static WINAPI LONG tt_LsaCreateTrustedDomain(HANDLE pol, LSA_TRUST_INFO_ *info, DWORD desired_access, HANDLE *dom_out)
{
    SaveLastError save_le;
    if (!info || !dom_out) return ST_INVALID_PARAMETER_;
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(dom_out, sizeof(HANDLE), &pst)) return (LONG)pst;
    if (!tt_poke(dom_out, (HANDLE)nullptr)) return ST_ACCESS_VIOLATION_;
    if (!tt_probe_read_range(info, sizeof(LSA_TRUST_INFO_), &pst)) return (LONG)pst;

    LSA_TRUST_INFO_ ti{};
    if (!tt_peek_copy(&ti, info, sizeof(ti))) return ST_ACCESS_VIOLATION_;
    std::u16string name;
    LONG st = 0;
    if (!read_lsa_us_val(ti.Name, name, false, &st)) return st;
    return lsa_td_create_basic(pol, name, ti.Sid, desired_access, dom_out);
}

static WINAPI LONG tt_LsaOpenTrustedDomain(HANDLE pol, void *sid, DWORD desired_access, HANDLE *dom_out)
{
    SaveLastError save_le;
    return lsa_td_open_by_sid(pol, sid, desired_access, dom_out);
}

static WINAPI LONG tt_LsaQueryInfoTrustedDomain(HANDLE td_h, int info_class, void **buf_out)
{
    SaveLastError save_le;
    return lsa_td_query_by_handle(td_h, info_class, buf_out);
}

static WINAPI LONG tt_LsaSetInformationTrustedDomain(HANDLE td_h, int info_class, void *buf)
{
    SaveLastError save_le;
    return lsa_td_set_by_handle(td_h, info_class, buf);
}

static WINAPI LONG tt_LsaQuerySecurityObject(HANDLE obj_h, DWORD sec_info, void **sd_out)
{
    SaveLastError save_le;
    if (!sd_out) return ST_INVALID_PARAMETER_;
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(sd_out, sizeof(void *), &pst)) return (LONG)pst;
    if (!tt_poke(sd_out, (void *)nullptr)) return ST_ACCESS_VIOLATION_;
    if (!obj_h) return ST_INVALID_HANDLE_;

    std::vector<BYTE> stored;
    DWORD granted = 0;
    bool valid = lsa_handle_sd_get(obj_h, stored, &granted);
    if (!valid) {
        lsa_acct_ref rec;
        LONG st = lsa_check_account(obj_h, 0, rec, &granted);
        if (st) return ST_INVALID_HANDLE_;
        tt::ScopedLock lk(g_lsa3_lock);
        if (!rec->sd_blob.empty()) {
            if (!tt::try_vec_grow(stored, rec->sd_blob.size())) return ST_NO_MEMORY_;
            stored.assign(rec->sd_blob.begin(), rec->sd_blob.end());
        }
    }

    DWORD eff_info = sec_info & 0x1Fu;
    if ((eff_info & 0x17u) && !(granted & READ_CONTROL_))
        return ST_ACCESS_DENIED_;
    if ((eff_info & 0x08u) && !(granted & ACCESS_SYSTEM_SECURITY_))
        return ST_ACCESS_DENIED_;

    if (stored.empty()) stored = make_default_lsa_sd();
    sd_view v{};
    if (!view_sd((const SD_ *)stored.data(), stored.size(), v))
        stored = make_default_lsa_sd();
    view_sd((const SD_ *)stored.data(), stored.size(), v);
    std::vector<BYTE> filtered = finish_sd(v, eff_info, nullptr);
    if (filtered.empty()) return ST_NO_MEMORY_;

    void *blk = tt_heap_alloc(filtered.size(), false);
    if (!blk) return ST_NO_MEMORY_;
    memcpy(blk, filtered.data(), filtered.size());
    if (!tt_poke(sd_out, blk)) {
        tt_heap_free(blk);
        return ST_ACCESS_VIOLATION_;
    }
    return ST_SUCCESS_;
}

static WINAPI LONG tt_LsaSetSecurityObject(HANDLE obj_h, DWORD sec_info, void *sd_in)
{
    SaveLastError save_le;
    if (!obj_h) return ST_INVALID_HANDLE_;
    if (sec_info == 0 || !sd_in) return ST_INVALID_PARAMETER_;

    NTSTATUS pst = 0;
    sd_snap incoming;
    if (!sd_copy(incoming, (const SD_ *)sd_in, &pst)) return pst ? (LONG)pst : ST_INVALID_SECURITY_DESCR_;

    std::vector<BYTE> cur;
    DWORD granted = 0;
    bool is_ext_lsa = lsa_handle_sd_get(obj_h, cur, &granted);
    lsa_acct_ref acct_rec;
    if (!is_ext_lsa) {
        LONG st = lsa_check_account(obj_h, 0, acct_rec, &granted);
        if (st) return ST_INVALID_HANDLE_;
        tt::ScopedLock lk(g_lsa3_lock);
        if (!acct_rec->sd_blob.empty()) {
            if (!tt::try_vec_grow(cur, acct_rec->sd_blob.size())) return ST_NO_MEMORY_;
            cur.assign(acct_rec->sd_blob.begin(), acct_rec->sd_blob.end());
        }
    }

    DWORD need = 0;
    if (sec_info & 0x13u) need |= WRITE_OWNER_;
    if (sec_info & 0x04u) need |= WRITE_DAC_;
    if (sec_info & 0x08u) need |= ACCESS_SYSTEM_SECURITY_;
    if ((granted & need) != need)
        return ST_ACCESS_DENIED_;

    if ((sec_info & 0x01u) && !incoming.part[0]) return (LONG)0xC000005Au; /* STATUS_INVALID_OWNER */
    if ((sec_info & 0x02u) && !incoming.part[1]) return (LONG)0xC000005Bu; /* STATUS_INVALID_PRIMARY_GROUP */
    if (cur.empty()) cur = make_default_lsa_sd();
    sd_view merged{};
    view_sd((const SD_ *)cur.data(), cur.size(), merged);
    if (sec_info & 0x01u) merged.part[0] = incoming.part[0];
    if (sec_info & 0x02u) merged.part[1] = incoming.part[1];
    std::vector<BYTE> lab_sacl;
    if (sec_info & 0x08u) {
        merged.part[2] = incoming.part[2];
        merged.ctrl = (WORD)((merged.ctrl & ~0x2A30u) | (incoming.ctrl & 0x2A30u));
    } else if (sec_info & 0x10u) {
        acl_overflow = false;
        lab_sacl = merge_labels((merged.ctrl & 0x10u) ? (const ACL_ *)merged.part[2] : nullptr,
                                (incoming.ctrl & 0x10u) ? (const ACL_ *)incoming.part[2] : nullptr);
        if (acl_overflow) return (LONG)0xC0000077u; /* STATUS_INVALID_ACL */
        merged.part[2] = lab_sacl.data();
        merged.ctrl |= 0x10u;
    }
    if (sec_info & 0x04u) {
        merged.part[3] = incoming.part[3];
        merged.ctrl = (WORD)((merged.ctrl & ~0x150Cu) | (incoming.ctrl & 0x150Cu));
    }
    std::vector<BYTE> out_sd = build_sd(merged, 0x0Fu);
    if (out_sd.empty()) return ST_INVALID_SECURITY_DESCR_;

    if (is_ext_lsa) {
        if (!lsa_handle_sd_set(obj_h, out_sd, nullptr)) return ST_INVALID_HANDLE_;
    } else {
        tt::ScopedLock lk(g_lsa3_lock);
        acct_rec->sd_blob = std::move(out_sd);
    }
    return ST_SUCCESS_;
}

static WINAPI LONG tt_LsaQueryDomainInformationPolicy(HANDLE pol, int info_class, void **buf_out)
{
    SaveLastError save_le;
    if (!buf_out) return ST_INVALID_PARAMETER_;
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(buf_out, sizeof(void *), &pst)) return (LONG)pst;
    if (!tt_poke(buf_out, (void *)nullptr)) return ST_ACCESS_VIOLATION_;

    LONG st = lsa_check_policy_ext(pol, LSA_POL_VIEW_LOCAL_INFO_);
    if (st) return st;

    if (info_class == 2 /* PolicyDomainEfsInformation */) {
        std::shared_ptr<tt::TryBuf> efs_blob;
        {
            tt::ScopedLock lk(g_lsa3_lock);
            if (!g_domain_policy.has_efs) return ST_OBJECT_NAME_NOT_FOUND_;
            efs_blob = g_domain_policy.efs_blob;
        }
        size_t blen = efs_blob ? efs_blob->size() : 0;
        size_t total = 0;
        if (!tt::checked_add(align8(sizeof(POLICY_DOMAIN_EFS_INFO_)), blen, &total)) return ST_NO_MEMORY_;
        BYTE *blk = (BYTE *)tt_heap_alloc(total, true);
        if (!blk) return ST_NO_MEMORY_;
        auto *info = (POLICY_DOMAIN_EFS_INFO_ *)blk;
        info->InfoLength = (ULONG)blen;
        if (blen > 0) {
            BYTE *dst = blk + align8(sizeof(POLICY_DOMAIN_EFS_INFO_));
            memcpy(dst, efs_blob->data(), blen);
            info->EfsBlob = dst;
        } else {
            info->EfsBlob = nullptr;
        }
        if (!tt_poke(buf_out, (void *)blk)) {
            tt_heap_free(blk);
            return ST_ACCESS_VIOLATION_;
        }
        return ST_SUCCESS_;
    }
    if (info_class == 3 /* PolicyDomainKerberosTicketInformation */) {
        POLICY_DOMAIN_KERB_INFO_ kerb{};
        {
            tt::ScopedLock lk(g_lsa3_lock);
            kerb = g_domain_policy.kerb;
        }
        auto *k = (POLICY_DOMAIN_KERB_INFO_ *)tt_heap_alloc(sizeof(POLICY_DOMAIN_KERB_INFO_), true);
        if (!k) return ST_NO_MEMORY_;
        *k = kerb;
        if (!tt_poke(buf_out, (void *)k)) {
            tt_heap_free(k);
            return ST_ACCESS_VIOLATION_;
        }
        return ST_SUCCESS_;
    }
    return ST_INVALID_INFO_CLASS_;
}

static WINAPI LONG tt_LsaSetDomainInformationPolicy(HANDLE pol, int info_class, void *buf)
{
    SaveLastError save_le;
    LONG st = lsa_check_policy_ext(pol, LSA_POL_SERVER_ADMIN_);
    if (st) return st;

    NTSTATUS pst = 0;
    if (info_class == 2 /* PolicyDomainEfsInformation */) {
        if (!buf) {
            tt::ScopedLock lk(g_lsa3_lock);
            g_domain_policy.has_efs = false;
            g_domain_policy.efs_blob.reset();
            return ST_SUCCESS_;
        }
        if (!tt_probe_read_range(buf, sizeof(POLICY_DOMAIN_EFS_INFO_), &pst)) return (LONG)pst;
        POLICY_DOMAIN_EFS_INFO_ efs{};
        if (!tt_peek_copy(&efs, buf, sizeof(efs))) return ST_ACCESS_VIOLATION_;
        if (efs.InfoLength > 0 && (!efs.EfsBlob || !tt_probe_read_range(efs.EfsBlob, efs.InfoLength, &pst)))
            return efs.EfsBlob ? (LONG)pst : ST_INVALID_PARAMETER_;
        std::shared_ptr<tt::TryBuf> blob;
        if (efs.InfoLength > 0) {
            blob = tt::try_make_shared<tt::TryBuf>();
            if (!blob) return ST_NO_MEMORY_;
            int pr = peek_guest_trybuf(efs.EfsBlob, efs.InfoLength, *blob);
            if (pr == -1) return ST_ACCESS_VIOLATION_;
            if (pr == -2) return ST_NO_MEMORY_;
        }
        tt::ScopedLock lk(g_lsa3_lock);
        g_domain_policy.has_efs = true;
        g_domain_policy.efs_blob = std::move(blob);
        return ST_SUCCESS_;
    }
    if (info_class == 3 /* PolicyDomainKerberosTicketInformation */) {
        if (!buf) return ST_INVALID_PARAMETER_;
        if (!tt_probe_read_range(buf, sizeof(POLICY_DOMAIN_KERB_INFO_), &pst)) return (LONG)pst;
        POLICY_DOMAIN_KERB_INFO_ kerb{};
        if (!tt_peek_copy(&kerb, buf, sizeof(kerb))) return ST_ACCESS_VIOLATION_;
        tt::ScopedLock lk(g_lsa3_lock);
        g_domain_policy.kerb = kerb;
        return ST_SUCCESS_;
    }
    return ST_INVALID_INFO_CLASS_;
}

static WINAPI LONG tt_LsaQueryForestTrustInformation(HANDLE pol, LSA_US_ *td_name, void **ft_info_out)
{
    SaveLastError save_le;
    if (!ft_info_out) return ST_INVALID_PARAMETER_;
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(ft_info_out, sizeof(void *), &pst)) return (LONG)pst;
    if (!tt_poke(ft_info_out, (void *)nullptr)) return ST_ACCESS_VIOLATION_;

    LONG st = lsa_check_policy_ext(pol, LSA_POL_VIEW_LOCAL_INFO_);
    if (st) return st;

    std::u16string nm, canon_key;
    if (!read_lsa_us(td_name, nm, false, &st)) return st;
    if (!lsa_td_exists_by_name(nm, &canon_key)) return ST_OBJECT_NAME_NOT_FOUND_;

    std::vector<stored_ft_record> recs;
    {
        tt::ScopedLock lk(g_lsa3_lock);
        auto it = g_forest_trusts.find(canon_key);
        if (it == g_forest_trusts.end()) return ST_NOT_FOUND_;
        if (!it->second.empty()) {
            if (!tt::try_vec_grow(recs, it->second.size())) return ST_NO_MEMORY_;
            auto copy_u16 = [](const std::u16string &src, std::u16string &dst) -> bool {
                if (src.empty()) return true;
                if (!tt::try_str_reserve(dst, src.size())) return false;
                dst.assign(src.data(), src.size());
                return true;
            };
            for (const auto &r : it->second) {
                stored_ft_record c{};
                c.flags = r.flags;
                c.type = r.type;
                c.time = r.time;
                c.dom_sid = r.dom_sid;
                c.dom_sid_len = r.dom_sid_len;
                c.bin_data = r.bin_data;
                if (!copy_u16(r.tln, c.tln) || !copy_u16(r.dns_name, c.dns_name) ||
                    !copy_u16(r.netbios_name, c.netbios_name))
                    return ST_NO_MEMORY_;
                recs.push_back(std::move(c));
            }
        }
    }

    size_t ptrs_raw = 0, ptrs_sz = 0, recs_sz = 0, total = align8(sizeof(LSA_FT_INFO_));
    if (!tt::checked_mul(recs.size(), sizeof(LSA_FT_RECORD_ *), &ptrs_raw) || !align8_checked(ptrs_raw, &ptrs_sz) ||
        !tt::checked_mul(recs.size(), align8(sizeof(LSA_FT_RECORD_)), &recs_sz) ||
        !tt::checked_add(total, ptrs_sz, &total) || !tt::checked_add(total, recs_sz, &total))
        return ST_NO_MEMORY_;
    auto add_u16_sz = [&](size_t chars) -> bool {
        size_t c1 = 0, nb = 0, na = 0;
        return tt::checked_add(chars, (size_t)1u, &c1) && tt::checked_mul(c1, sizeof(WCHAR), &nb) &&
               align8_checked(nb, &na) && tt::checked_add(total, na, &total);
    };
    for (const auto &r : recs) {
        if (r.type == 0 || r.type == 1) {
            if (!add_u16_sz(r.tln.size())) return ST_NO_MEMORY_;
        } else if (r.type == 2) {
            size_t sid_sz = 0;
            if (!align8_checked(r.dom_sid_len, &sid_sz) || !tt::checked_add(total, sid_sz, &total) ||
                !add_u16_sz(r.dns_name.size()) || !add_u16_sz(r.netbios_name.size()))
                return ST_NO_MEMORY_;
        } else if (r.type == 3) {
            size_t bsz = 0;
            if (!align8_checked(r.bin_data ? r.bin_data->size() : 0, &bsz) ||
                !tt::checked_add(total, bsz, &total))
                return ST_NO_MEMORY_;
        }
    }
    BYTE *blk = (BYTE *)tt_heap_alloc(total, true);
    if (!blk) return ST_NO_MEMORY_;

    auto *hdr = (LSA_FT_INFO_ *)blk;
    BYTE *p = blk + align8(sizeof(LSA_FT_INFO_));
    auto **ptrs = recs.empty() ? nullptr : (LSA_FT_RECORD_ **)p;
    p += align8(recs.size() * sizeof(LSA_FT_RECORD_ *));
    hdr->RecordCount = (ULONG)recs.size();
    hdr->Entries = ptrs;

    auto put_u16 = [&](const std::u16string &s, LSA_US_ &dst) {
        WCHAR *wp = (WCHAR *)p;
        if (!s.empty()) memcpy(wp, s.data(), s.size() * sizeof(WCHAR));
        wp[s.size()] = 0;
        dst.Length        = (WORD)(s.size() * sizeof(WCHAR));
        dst.MaximumLength = (WORD)((s.size() + 1) * sizeof(WCHAR));
        dst.Buffer        = wp;
        p += align8((s.size() + 1) * sizeof(WCHAR));
    };

    for (size_t i = 0; i < recs.size(); i++) {
        auto *rec = (LSA_FT_RECORD_ *)p;
        p += align8(sizeof(LSA_FT_RECORD_));
        ptrs[i] = rec;
        rec->Flags = recs[i].flags;
        rec->ForestTrustType = recs[i].type;
        rec->Time = recs[i].time;
        if (recs[i].type == 0 || recs[i].type == 1) {
            put_u16(recs[i].tln, rec->ForestTrustData.TopLevelName);
        } else if (recs[i].type == 2) {
            if (recs[i].dom_sid_len > 0) {
                memcpy(p, recs[i].dom_sid.b, recs[i].dom_sid_len);
                rec->ForestTrustData.DomainInfo.Sid = p;
                p += align8(recs[i].dom_sid_len);
            }
            put_u16(recs[i].dns_name, rec->ForestTrustData.DomainInfo.DnsName);
            put_u16(recs[i].netbios_name, rec->ForestTrustData.DomainInfo.NetbiosName);
        } else if (recs[i].type == 3) {
            size_t bsz = recs[i].bin_data ? recs[i].bin_data->size() : 0;
            rec->ForestTrustData.Data.Length = (ULONG)bsz;
            if (bsz > 0) {
                memcpy(p, recs[i].bin_data->data(), bsz);
                rec->ForestTrustData.Data.Buffer = p;
                p += align8(bsz);
            }
        }
    }
    if (!tt_poke(ft_info_out, (void *)blk)) {
        tt_heap_free(blk);
        return ST_ACCESS_VIOLATION_;
    }
    return ST_SUCCESS_;
}

static WINAPI LONG tt_LsaSetForestTrustInformation(HANDLE pol, LSA_US_ *td_name, void *ft_info_in,
                                                    BOOLEAN check_only, void **collision_out)
{
    SaveLastError save_le;
    if (!collision_out) return ST_INVALID_PARAMETER_;
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(collision_out, sizeof(void *), &pst)) return (LONG)pst;
    if (!tt_poke(collision_out, (void *)nullptr)) return ST_ACCESS_VIOLATION_;

    LONG st = lsa_check_policy_ext(pol, LSA_POL_TRUST_ADMIN_);
    if (st) return st;

    std::u16string nm;
    if (!read_lsa_us(td_name, nm, false, &st)) return st;
    if (!ft_info_in) return ST_INVALID_PARAMETER_;
    if (!tt_probe_read_range(ft_info_in, sizeof(LSA_FT_INFO_), &pst)) return (LONG)pst;

    LSA_FT_INFO_ hdr{};
    if (!tt_peek_copy(&hdr, ft_info_in, sizeof(hdr))) return ST_ACCESS_VIOLATION_;
    size_t ent_bytes = 0;
    if (hdr.RecordCount > 0 && (!hdr.Entries ||
                                !tt::checked_mul((size_t)hdr.RecordCount, sizeof(LSA_FT_RECORD_ *), &ent_bytes) ||
                                !tt_probe_read_range(hdr.Entries, ent_bytes, &pst)))
        return hdr.Entries && !pst ? ST_INVALID_PARAMETER_ : (pst ? (LONG)pst : ST_INVALID_PARAMETER_);

    std::u16string canon_key;
    if (!lsa_td_exists_by_name(nm, &canon_key)) return ST_OBJECT_NAME_NOT_FOUND_;

    std::vector<stored_ft_record> parsed;
    for (ULONG i = 0; i < hdr.RecordCount; i++) {
        LSA_FT_RECORD_ *rp = nullptr;
        if (!tt_peek_copy(&rp, hdr.Entries + i, sizeof(rp))) return ST_ACCESS_VIOLATION_;
        if (!rp) return ST_INVALID_PARAMETER_;
        if (!tt_probe_read_range(rp, sizeof(LSA_FT_RECORD_), &pst)) return (LONG)pst;
        LSA_FT_RECORD_ r{};
        if (!tt_peek_copy(&r, rp, sizeof(r))) return ST_ACCESS_VIOLATION_;
        stored_ft_record s{};
        s.flags = r.Flags;
        s.type = r.ForestTrustType;
        s.time = r.Time;
        if (r.ForestTrustType == 0 || r.ForestTrustType == 1) {
            if (!read_lsa_us_val(r.ForestTrustData.TopLevelName, s.tln, false, &st)) return st;
        } else if (r.ForestTrustType == 2) {
            if (r.ForestTrustData.DomainInfo.Sid) {
                if (!sid_copy(s.dom_sid, r.ForestTrustData.DomainInfo.Sid, &pst)) return pst ? (LONG)pst : ST_INVALID_PARAMETER_;
                s.dom_sid_len = sid_len(s.dom_sid.b);
            }
            if (!read_lsa_us_val(r.ForestTrustData.DomainInfo.DnsName, s.dns_name, true, &st)) return st;
            if (!read_lsa_us_val(r.ForestTrustData.DomainInfo.NetbiosName, s.netbios_name, true, &st)) return st;
        } else if (r.ForestTrustType == 3) {
            if (r.ForestTrustData.Data.Length > 0) {
                if (!r.ForestTrustData.Data.Buffer) return ST_INVALID_PARAMETER_;
                if (!tt_probe_read_range(r.ForestTrustData.Data.Buffer, r.ForestTrustData.Data.Length, &pst))
                    return (LONG)pst;
                auto tb = tt::try_make_shared<tt::TryBuf>();
                if (!tb) return ST_NO_MEMORY_;
                int pr = peek_guest_trybuf(r.ForestTrustData.Data.Buffer, r.ForestTrustData.Data.Length, *tb);
                if (pr == -1) return ST_ACCESS_VIOLATION_;
                if (pr == -2) return ST_NO_MEMORY_;
                s.bin_data = std::move(tb);
            }
        } else {
            return ST_INVALID_PARAMETER_;
        }
        if (!tt::try_vec_grow(parsed, parsed.size() + 1u)) return ST_NO_MEMORY_;
        parsed.push_back(std::move(s));
    }

    if (!check_only) {
        std::vector<stored_ft_record> old_val;
        tt::ScopedLock lk(g_lsa3_lock);
        auto it = g_forest_trusts.find(canon_key);
        if (it != g_forest_trusts.end()) {
            old_val = std::move(it->second);
            it->second = std::move(parsed);
        } else {
            size_t node_need = sizeof(std::pair<const std::u16string, std::vector<stored_ft_record>>) + 64u;
            if (!tt::try_alloc_probe(node_need)) return ST_NO_MEMORY_;
            g_forest_trusts.emplace(std::move(canon_key), std::move(parsed));
        }
    }
    return ST_SUCCESS_;
}

static WINAPI LONG tt_LsaSetCAPs(LSA_US_ *cap_dns, ULONG count, ULONG flags)
{
    SaveLastError save_le;
    if (flags & ~0x1u /* LSASETCAPS_VALID_FLAG_MASK */) return ST_INVALID_PARAMETER_;
    if (count > 0 && !cap_dns) return ST_INVALID_PARAMETER_;

    NTSTATUS pst = 0;
    size_t cap_bytes = 0;
    if (count > 0 && (!tt::checked_mul((size_t)count, sizeof(LSA_US_), &cap_bytes) ||
                      !tt_probe_read_range(cap_dns, cap_bytes, &pst)))
        return pst ? (LONG)pst : ST_INVALID_PARAMETER_;

    std::vector<cap_entry> next;
    for (ULONG i = 0; i < count; i++) {
        std::u16string dn;
        LONG st = 0;
        if (!read_lsa_us(cap_dns + i, dn, false, &st)) return st;
        cap_entry e{};
        e.dn = std::move(dn);
        /* Deterministic CAP SID: S-1-17-(i+1) */
        e.cap_id = make_sid(17, { i + 1u });
        e.cap_id_len = sid_len(e.cap_id.b);
        if (!tt::try_vec_grow(next, next.size() + 1u)) return ST_NO_MEMORY_;
        next.push_back(std::move(e));
    }

    tt::ScopedLock lk(g_lsa3_lock);
    g_applied_caps = std::move(next);
    return ST_SUCCESS_;
}

static WINAPI LONG tt_LsaGetAppliedCAPIDs(LSA_US_ *system, void ***cap_ids_out, ULONG *count_out)
{
    SaveLastError save_le;
    if (!cap_ids_out || !count_out) return ST_INVALID_PARAMETER_;
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(cap_ids_out, sizeof(void **), &pst)) return (LONG)pst;
    if (!tt_probe_write_range(count_out, sizeof(ULONG), &pst)) return (LONG)pst;
    if (!tt_poke(cap_ids_out, (void **)nullptr)) return ST_ACCESS_VIOLATION_;
    if (!tt_poke(count_out, (ULONG)0)) return ST_ACCESS_VIOLATION_;

    if (system) {
        std::u16string sys;
        LONG st = 0;
        if (!read_lsa_us(system, sys, true, &st)) return st;
    }

    struct cap_sid_snap { sid_buf id; DWORD len; };
    std::vector<cap_sid_snap> snap;
    {
        tt::ScopedLock lk(g_lsa3_lock);
        if (g_applied_caps.empty()) return ST_SUCCESS_;
        if (!tt::try_vec_grow(snap, g_applied_caps.size())) return ST_NO_MEMORY_;
        for (const auto &c : g_applied_caps) snap.push_back({ c.cap_id, c.cap_id_len });
    }

    size_t arr_raw = 0, arr_sz = 0, total = 0;
    if (!tt::checked_mul(snap.size(), sizeof(void *), &arr_raw) || !align8_checked(arr_raw, &arr_sz))
        return ST_NO_MEMORY_;
    total = arr_sz;
    for (const auto &c : snap) {
        size_t sid_sz = 0;
        if (!align8_checked(c.len, &sid_sz) || !tt::checked_add(total, sid_sz, &total))
            return ST_NO_MEMORY_;
    }
    BYTE *blk = (BYTE *)tt_heap_alloc(total, true);
    if (!blk) return ST_NO_MEMORY_;

    void **arr = (void **)blk;
    BYTE *sp = blk + arr_sz;
    for (size_t i = 0; i < snap.size(); i++) {
        memcpy(sp, snap[i].id.b, snap[i].len);
        arr[i] = sp;
        sp += align8(snap[i].len);
    }
    if (!tt_mem_writable(cap_ids_out, sizeof(void **)) || !tt_mem_writable(count_out, sizeof(ULONG)) ||
        !tt_poke(count_out, (ULONG)snap.size())) {
        tt_heap_free(blk);
        return ST_ACCESS_VIOLATION_;
    }
    if (!tt_poke(cap_ids_out, arr)) {
        (void)tt_poke(count_out, (ULONG)0);
        tt_heap_free(blk);
        return ST_ACCESS_VIOLATION_;
    }
    return ST_SUCCESS_;
}

static WINAPI LONG tt_LsaQueryCAPs(void **cap_ids, ULONG cap_id_count, void **caps_out, ULONG *cap_count_out)
{
    SaveLastError save_le;
    if (!caps_out || !cap_count_out) return ST_INVALID_PARAMETER_;
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(caps_out, sizeof(void *), &pst)) return (LONG)pst;
    if (!tt_probe_write_range(cap_count_out, sizeof(ULONG), &pst)) return (LONG)pst;
    if (!tt_poke(caps_out, (void *)nullptr)) return ST_ACCESS_VIOLATION_;
    if (!tt_poke(cap_count_out, (ULONG)0)) return ST_ACCESS_VIOLATION_;

    if (cap_id_count > 0 && !cap_ids) return ST_INVALID_PARAMETER_;
    tt::TryBuf filter_tb;
    if (cap_id_count > 0) {
        size_t cbytes = 0;
        if (!tt::checked_mul((size_t)cap_id_count, sizeof(void *), &cbytes))
            return ST_INVALID_PARAMETER_;
        if (!tt_probe_read_range(cap_ids, cbytes, &pst))
            return (LONG)pst;
        for (ULONG i = 0; i < cap_id_count; i++) {
            void *sp = nullptr;
            if (!tt_peek_copy(&sp, cap_ids + i, sizeof(sp))) return ST_ACCESS_VIOLATION_;
            if (!sp) return ST_INVALID_PARAMETER_;
            sid_buf sb{};
            if (!sid_copy(sb, sp, &pst)) return pst ? (LONG)pst : ST_INVALID_PARAMETER_;
            if (!filter_tb.append(&sb, sizeof(sb))) return ST_NO_MEMORY_;
        }
    }
    const auto *filter_p = reinterpret_cast<const sid_buf *>(filter_tb.data());
    size_t filter_n = filter_tb.size() / sizeof(sid_buf);

    std::vector<cap_entry> matched;
    {
        tt::ScopedLock lk(g_lsa3_lock);
        for (const auto &c : g_applied_caps) {
            bool hit = !filter_n;
            if (!hit) {
                for (size_t fi = 0; fi < filter_n; fi++) {
                    if (sid_eq(c.cap_id.b, filter_p[fi].b)) { hit = true; break; }
                }
            }
            if (!hit) continue;
            if (!tt::try_vec_grow(matched, matched.size() + 1u)) return ST_NO_MEMORY_;
            cap_entry copy{};
            copy.cap_id = c.cap_id;
            copy.cap_id_len = c.cap_id_len;
            if (!c.dn.empty()) {
                if (!tt::try_str_reserve(copy.dn, c.dn.size())) return ST_NO_MEMORY_;
                copy.dn.assign(c.dn.data(), c.dn.size());
            }
            matched.push_back(std::move(copy));
        }
    }
    if (matched.empty()) return ST_SUCCESS_;

    size_t arr_raw = 0, arr_sz = 0, total = 0;
    if (!tt::checked_mul(matched.size(), sizeof(CENTRAL_ACCESS_POLICY_), &arr_raw) ||
        !align8_checked(arr_raw, &arr_sz))
        return ST_NO_MEMORY_;
    total = arr_sz;
    for (const auto &c : matched) {
        size_t cid_sz = 0, dn_chars = 0, dn_bytes = 0, dn_sz = 0;
        if (!align8_checked(c.cap_id_len, &cid_sz) ||
            !tt::checked_add(c.dn.size(), (size_t)1u, &dn_chars) ||
            !tt::checked_mul(dn_chars, sizeof(WCHAR), &dn_bytes) ||
            !align8_checked(dn_bytes, &dn_sz) ||
            !tt::checked_add(total, cid_sz, &total) ||
            !tt::checked_add(total, dn_sz, &total))
            return ST_NO_MEMORY_;
    }
    BYTE *blk = (BYTE *)tt_heap_alloc(total, true);
    if (!blk) return ST_NO_MEMORY_;

    auto *arr = (CENTRAL_ACCESS_POLICY_ *)blk;
    BYTE *p = blk + arr_sz;
    for (size_t i = 0; i < matched.size(); i++) {
        memcpy(p, matched[i].cap_id.b, matched[i].cap_id_len);
        arr[i].CAPID = p;
        p += align8(matched[i].cap_id_len);
        WCHAR *wp = (WCHAR *)p;
        if (!matched[i].dn.empty()) memcpy(wp, matched[i].dn.data(), matched[i].dn.size() * sizeof(WCHAR));
        wp[matched[i].dn.size()] = 0;
        arr[i].Name.Buffer        = wp;
        arr[i].Name.Length        = (WORD)(matched[i].dn.size() * sizeof(WCHAR));
        arr[i].Name.MaximumLength = (WORD)((matched[i].dn.size() + 1) * sizeof(WCHAR));
        p += align8((matched[i].dn.size() + 1) * sizeof(WCHAR));
    }
    if (!tt_mem_writable(caps_out, sizeof(void *)) || !tt_mem_writable(cap_count_out, sizeof(ULONG)) ||
        !tt_poke(cap_count_out, (ULONG)matched.size())) {
        tt_heap_free(blk);
        return ST_ACCESS_VIOLATION_;
    }
    if (!tt_poke(caps_out, (void *)arr)) {
        (void)tt_poke(cap_count_out, (ULONG)0);
        tt_heap_free(blk);
        return ST_ACCESS_VIOLATION_;
    }
    return ST_SUCCESS_;
}

static WINAPI LONG tt_LsaGetRemoteUserName(LSA_US_ *system, LSA_US_ **user_out, LSA_US_ **domain_out)
{
    SaveLastError save_le;
    if (!user_out) return ST_INVALID_PARAMETER_;
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(user_out, sizeof(LSA_US_ *), &pst)) return (LONG)pst;
    if (domain_out && !tt_probe_write_range(domain_out, sizeof(LSA_US_ *), &pst)) return (LONG)pst;
    if (!tt_poke(user_out, (LSA_US_ *)nullptr)) return ST_ACCESS_VIOLATION_;
    if (domain_out && !tt_poke(domain_out, (LSA_US_ *)nullptr)) return ST_ACCESS_VIOLATION_;
    if (system) {
        std::u16string sys;
        LONG st = 0;
        if (!read_lsa_us(system, sys, true, &st)) return st;
    }

    std::u16string uname = tt_utf8_to_u16(tt_user_name());
    LSA_US_ *u_blk = alloc_lsa_us(uname);
    if (!u_blk) return ST_NO_MEMORY_;

    LSA_US_ *d_blk = nullptr;
    if (domain_out) {
        std::string comp = tt_fp::host_computer_name();
        d_blk = alloc_lsa_us(tt_utf8_to_u16(comp));
        if (!d_blk) {
            tt_heap_free(u_blk);
            return ST_NO_MEMORY_;
        }
    }
    if (!tt_mem_writable(user_out, sizeof(LSA_US_ *)) ||
        (domain_out && !tt_mem_writable(domain_out, sizeof(LSA_US_ *)))) {
        if (d_blk) tt_heap_free(d_blk);
        tt_heap_free(u_blk);
        return ST_ACCESS_VIOLATION_;
    }
    if (!tt_poke(user_out, u_blk)) {
        if (d_blk) tt_heap_free(d_blk);
        tt_heap_free(u_blk);
        return ST_ACCESS_VIOLATION_;
    }
    if (domain_out && !tt_poke(domain_out, d_blk)) {
        if (tt_poke(user_out, (LSA_US_ *)nullptr)) tt_heap_free(u_blk);
        tt_heap_free(d_blk);
        return ST_ACCESS_VIOLATION_;
    }
    return ST_SUCCESS_;
}

static WINAPI LONG tt_LsaManageSidNameMapping(ULONG op_type, void *op_input, void **op_output)
{
    SaveLastError save_le;
    if (!op_output) return ST_INVALID_PARAMETER_;
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(op_output, sizeof(void *), &pst)) return (LONG)pst;
    if (!tt_poke(op_output, (void *)nullptr)) return ST_ACCESS_VIOLATION_;
    if (!op_input) return ST_INVALID_PARAMETER_;

    auto alloc_out = [](DWORD code) -> void * {
        auto *o = (LSA_SID_NAME_MAP_GENERIC_OUT_ *)tt_heap_alloc(sizeof(LSA_SID_NAME_MAP_GENERIC_OUT_), true);
        if (o) o->ErrorCode = code;
        return o;
    };

    if (op_type == 0 /* LsaSidNameMappingOperation_Add */) {
        if (!tt_probe_read_range(op_input, sizeof(LSA_SID_NAME_MAP_ADD_IN_), &pst)) return (LONG)pst;
        LSA_SID_NAME_MAP_ADD_IN_ in{};
        if (!tt_peek_copy(&in, op_input, sizeof(in))) return ST_ACCESS_VIOLATION_;
        std::u16string dom, acct;
        LONG st = 0;
        if (!read_lsa_us_val(in.DomainName, dom, false, &st)) return st;
        if (!read_lsa_us_val(in.AccountName, acct, true, &st)) return st;
        if (!in.Sid) return ST_INVALID_PARAMETER_;
        sid_name_mapping nm{};
        if (!sid_copy(nm.sid, in.Sid, &pst)) return pst ? (LONG)pst : ST_INVALID_PARAMETER_;

        std::u16string dl = to_lower_u16(dom), al = to_lower_u16(acct);
        DWORD err_code = 0; /* Success */
        {
            tt::ScopedLock lk(g_lsa3_lock);
            for (const auto &m : g_sid_name_maps) {
                if (m.domain_lower == dl && m.account_lower == al) {
                    err_code = 2; /* LsaSidNameMappingOperation_NameCollision */
                    break;
                }
                if (sid_eq(m.sid.b, nm.sid.b)) {
                    err_code = 3; /* LsaSidNameMappingOperation_SidCollision */
                    break;
                }
            }
            if (err_code == 0) {
                if (!tt::try_vec_grow(g_sid_name_maps, g_sid_name_maps.size() + 1u))
                    return ST_NO_MEMORY_;
                nm.domain_lower = std::move(dl);
                nm.account_lower = std::move(al);
                nm.sid_len = sid_len(nm.sid.b);
                nm.flags = in.Flags;
                g_sid_name_maps.push_back(std::move(nm));
            }
        }
        void *o = alloc_out(err_code);
        if (!o) return ST_NO_MEMORY_;
        if (!tt_poke(op_output, o)) {
            tt_heap_free(o);
            return ST_ACCESS_VIOLATION_;
        }
        return ST_SUCCESS_;
    }

    if (op_type == 1 /* LsaSidNameMappingOperation_Remove */) {
        if (!tt_probe_read_range(op_input, sizeof(LSA_SID_NAME_MAP_REMOVE_IN_), &pst)) return (LONG)pst;
        LSA_SID_NAME_MAP_REMOVE_IN_ in{};
        if (!tt_peek_copy(&in, op_input, sizeof(in))) return ST_ACCESS_VIOLATION_;
        std::u16string dom, acct;
        LONG st = 0;
        if (!read_lsa_us_val(in.DomainName, dom, false, &st)) return st;
        if (!read_lsa_us_val(in.AccountName, acct, true, &st)) return st;

        std::u16string dl = to_lower_u16(dom), al = to_lower_u16(acct);
        DWORD err_code = 6; /* LsaSidNameMappingOperation_MappingNotFound */
        {
            tt::ScopedLock lk(g_lsa3_lock);
            for (size_t i = 0; i < g_sid_name_maps.size(); i++) {
                if (g_sid_name_maps[i].domain_lower == dl && g_sid_name_maps[i].account_lower == al) {
                    g_sid_name_maps.erase(g_sid_name_maps.begin() + (long)i);
                    err_code = 0;
                    break;
                }
            }
        }
        void *o = alloc_out(err_code);
        if (!o) return ST_NO_MEMORY_;
        if (!tt_poke(op_output, o)) {
            tt_heap_free(o);
            return ST_ACCESS_VIOLATION_;
        }
        return ST_SUCCESS_;
    }

    if (op_type == 2 /* LsaSidNameMappingOperation_AddMultiple */) {
        if (!tt_probe_read_range(op_input, sizeof(LSA_SID_NAME_MAP_ADDMULTI_IN_), &pst)) return (LONG)pst;
        LSA_SID_NAME_MAP_ADDMULTI_IN_ in{};
        if (!tt_peek_copy(&in, op_input, sizeof(in))) return ST_ACCESS_VIOLATION_;
        if (in.NumberOfMappings > 0 && !in.Mappings) return ST_INVALID_PARAMETER_;
        size_t map_bytes = 0;
        if (in.NumberOfMappings > 0 &&
            (!tt::checked_mul((size_t)in.NumberOfMappings, sizeof(LSA_SID_NAME_MAP_ADD_IN_), &map_bytes) ||
             !tt_probe_read_range(in.Mappings, map_bytes, &pst)))
            return pst ? (LONG)pst : ST_INVALID_PARAMETER_;

        std::vector<sid_name_mapping> batch;
        for (ULONG i = 0; i < in.NumberOfMappings; i++) {
            LSA_SID_NAME_MAP_ADD_IN_ item{};
            if (!tt_peek_copy(&item, in.Mappings + i, sizeof(item))) return ST_ACCESS_VIOLATION_;
            std::u16string dom, acct;
            LONG st = 0;
            if (!read_lsa_us_val(item.DomainName, dom, false, &st)) return st;
            if (!read_lsa_us_val(item.AccountName, acct, true, &st)) return st;
            if (!item.Sid) return ST_INVALID_PARAMETER_;
            sid_name_mapping nm{};
            if (!sid_copy(nm.sid, item.Sid, &pst)) return pst ? (LONG)pst : ST_INVALID_PARAMETER_;
            nm.domain_lower = to_lower_u16(dom);
            nm.account_lower = to_lower_u16(acct);
            nm.sid_len = sid_len(nm.sid.b);
            nm.flags = item.Flags;
            if (!tt::try_vec_grow(batch, batch.size() + 1u)) return ST_NO_MEMORY_;
            batch.push_back(std::move(nm));
        }

        DWORD err_code = 0;
        for (size_t i = 0; i < batch.size() && err_code == 0; i++) {
            for (size_t j = i + 1; j < batch.size(); j++) {
                if (batch[i].domain_lower == batch[j].domain_lower && batch[i].account_lower == batch[j].account_lower) {
                    err_code = 2; /* NameCollision */
                    break;
                }
                if (sid_eq(batch[i].sid.b, batch[j].sid.b)) {
                    err_code = 3; /* SidCollision */
                    break;
                }
            }
        }
        {
            tt::ScopedLock lk(g_lsa3_lock);
            for (const auto &b : batch) {
                if (err_code != 0) break;
                for (const auto &m : g_sid_name_maps) {
                    if (m.domain_lower == b.domain_lower && m.account_lower == b.account_lower) {
                        err_code = 2; /* NameCollision */
                        break;
                    }
                    if (sid_eq(m.sid.b, b.sid.b)) {
                        err_code = 3; /* SidCollision */
                        break;
                    }
                }
            }
            if (err_code == 0 && !batch.empty()) {
                size_t need = 0;
                if (!tt::checked_add(g_sid_name_maps.size(), batch.size(), &need) ||
                    !tt::try_vec_grow(g_sid_name_maps, need))
                    return ST_NO_MEMORY_;
                for (auto &b : batch) g_sid_name_maps.push_back(std::move(b));
            }
        }
        void *o = alloc_out(err_code);
        if (!o) return ST_NO_MEMORY_;
        if (!tt_poke(op_output, o)) {
            tt_heap_free(o);
            return ST_ACCESS_VIOLATION_;
        }
        return ST_SUCCESS_;
    }

    return ST_INVALID_PARAMETER_;
}

/* ==================================================================
 * 2. Logon / Cred / MSChap (6)
 * ================================================================== */

static BOOL logon_user_ex_u16(const std::u16string &user, bool has_dom, const std::u16string &dom,
                              bool has_pw, const std::u16string &pw, DWORD type, DWORD prov,
                              HANDLE *phToken, void **ppLogonSid, void **ppProfileBuffer,
                              DWORD *pdwProfileLength, QUOTA_LIMITS_ *pQuotaLimits)
{
    if (phToken && !tt_mem_writable(phToken, sizeof(HANDLE))) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    if (ppLogonSid && !tt_mem_writable(ppLogonSid, sizeof(void *))) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    if (ppProfileBuffer && !tt_mem_writable(ppProfileBuffer, sizeof(void *))) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    if (pdwProfileLength && !tt_mem_writable(pdwProfileLength, sizeof(DWORD))) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    if (pQuotaLimits && !tt_mem_writable(pQuotaLimits, sizeof(QUOTA_LIMITS_))) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    if (ppProfileBuffer && !pdwProfileLength) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }

    if (phToken) *phToken = nullptr;
    if (ppLogonSid) *ppLogonSid = nullptr;
    if (ppProfileBuffer) *ppProfileBuffer = nullptr;
    if (pdwProfileLength) *pdwProfileLength = 0;

    HANDLE tok = nullptr;
    if (!logon_user_u16(user, has_dom, dom, has_pw, pw, type, prov, phToken ? &tok : nullptr, true))
        return FALSE;

    void *lsid = nullptr;
    if (ppLogonSid) {
        sid_buf sb = make_sid(5, { 5, 0, 0x10000u });
        DWORD sl = sid_len(sb.b);
        lsid = tt_local_alloc(sl, true);
        if (!lsid) {
            if (tok) {
                auto ch = lookup_api<BOOL (WINAPI *)(HANDLE)>("kernel32", "CloseHandle");
                if (ch) ch(tok);
            }
            tt_set_last_error(ERR_NOT_ENOUGH_MEMORY_);
            return FALSE;
        }
        memcpy(lsid, sb.b, sl);
    }

    void *prof = nullptr;
    DWORD prof_len = 0;
    if (ppProfileBuffer) {
        prof_len = 64;
        prof = tt_local_alloc(prof_len, true);
        if (!prof) {
            if (lsid) tt_heap_free(lsid);
            if (tok) {
                auto ch = lookup_api<BOOL (WINAPI *)(HANDLE)>("kernel32", "CloseHandle");
                if (ch) ch(tok);
            }
            tt_set_last_error(ERR_NOT_ENOUGH_MEMORY_);
            return FALSE;
        }
    }

    if (phToken) *phToken = tok;
    if (ppLogonSid) *ppLogonSid = lsid;
    if (ppProfileBuffer) { *ppProfileBuffer = prof; *pdwProfileLength = prof_len; }
    if (pQuotaLimits) {
        QUOTA_LIMITS_ q = default_quotas();
        memcpy(pQuotaLimits, &q, sizeof(q));
    }
    return TRUE;
}

static WINAPI BOOL tt_LogonUserExW(const WCHAR *user, const WCHAR *dom, const WCHAR *pw,
                                   DWORD type, DWORD prov, HANDLE *phToken, void **ppLogonSid,
                                   void **ppProfileBuffer, DWORD *pdwProfileLength, QUOTA_LIMITS_ *pQuotaLimits)
{
    std::u16string wu, wd, wp;
    if (!safe_read_wstr(user, 513, wu) || wu.empty()) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    if (dom && !safe_read_wstr(dom, 513, wd)) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    if (pw && !safe_read_wstr(pw, 1025, wp)) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    BOOL ok = logon_user_ex_u16(wu, dom != nullptr, wd, pw != nullptr, wp, type, prov,
                                phToken, ppLogonSid, ppProfileBuffer, pdwProfileLength, pQuotaLimits);
    if (!wp.empty()) explicit_bzero(wp.data(), wp.size() * sizeof(char16_t));
    return ok;
}

static WINAPI BOOL tt_LogonUserExA(const char *user, const char *dom, const char *pw,
                                   DWORD type, DWORD prov, HANDLE *phToken, void **ppLogonSid,
                                   void **ppProfileBuffer, DWORD *pdwProfileLength, QUOTA_LIMITS_ *pQuotaLimits)
{
    std::string au, ad, ap;
    if (!safe_read_astr(user, 513, au) || au.empty()) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    if (dom && !safe_read_astr(dom, 513, ad)) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    if (pw && !safe_read_astr(pw, 1025, ap)) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    std::u16string wu, wd, wp;
    if (!tt_acp_to_u16(au, wu) || (dom && !tt_acp_to_u16(ad, wd)) || (pw && !tt_acp_to_u16(ap, wp))) {
        if (!ap.empty()) explicit_bzero(ap.data(), ap.size());
        if (!wp.empty()) explicit_bzero(wp.data(), wp.size() * sizeof(char16_t));
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    if (!ap.empty()) explicit_bzero(ap.data(), ap.size());
    BOOL ok = logon_user_ex_u16(wu, dom != nullptr, wd, pw != nullptr, wp, type, prov,
                                phToken, ppLogonSid, ppProfileBuffer, pdwProfileLength, pQuotaLimits);
    if (!wp.empty()) explicit_bzero(wp.data(), wp.size() * sizeof(char16_t));
    return ok;
}

static WINAPI BOOL tt_CredRenameW(const WCHAR *old_target, const WCHAR *new_target, DWORD type, DWORD flags)
{
    std::u16string o, n;
    if (!safe_read_wstr(old_target, 32768, o) || !safe_read_wstr(new_target, 32768, n)) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    return cred_rename_u16((const WCHAR *)o.data(), o.size(), (const WCHAR *)n.data(), n.size(), type, flags);
}

static WINAPI BOOL tt_CredRenameA(const char *old_target, const char *new_target, DWORD type, DWORD flags)
{
    std::string ao, an;
    if (!safe_read_astr(old_target, 32768, ao) || !safe_read_astr(new_target, 32768, an)) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    std::u16string wo, wn;
    if (!tt_acp_to_u16(ao, wo) || !tt_acp_to_u16(an, wn)) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    return cred_rename_u16((const WCHAR *)wo.data(), wo.size(), (const WCHAR *)wn.data(), wn.size(), type, flags);
}

static WINAPI DWORD tt_MSChapSrvChangePassword(WCHAR *server_name, WCHAR *user_name, BOOLEAN lm_old_present,
                                               void *lm_old_owf, void *lm_new_owf,
                                               void *nt_old_owf, void *nt_new_owf)
{
    SaveLastError save_le;
    std::u16string srv, usr;
    if (server_name && !safe_read_wstr(server_name, 513, srv)) return ERR_INVALID_PARAMETER_;
    if (!safe_read_wstr(user_name, 513, usr) || usr.empty()) return ERR_INVALID_PARAMETER_;
    if (!nt_old_owf || !nt_new_owf) return ERR_INVALID_PARAMETER_;
    if (!tt_mem_readable(nt_old_owf, 16) || !tt_mem_readable(nt_new_owf, 16)) return ERR_NOACCESS_;
    if (lm_old_present) {
        if (!lm_old_owf || !lm_new_owf) return ERR_INVALID_PARAMETER_;
        if (!tt_mem_readable(lm_old_owf, 16) || !tt_mem_readable(lm_new_owf, 16)) return ERR_NOACCESS_;
    }

    std::u16string cur = to_lower_u16(tt_utf8_to_u16(tt_user_name()));
    if (to_lower_u16(usr) != cur) return ERR_NO_SUCH_USER_;
    return ERR_WRONG_PASSWORD_;
}

static WINAPI DWORD tt_MSChapSrvChangePassword2(WCHAR *server_name, WCHAR *user_name,
                                                void *new_pw_enc_old_nt, void *old_nt_enc_new_nt,
                                                BOOLEAN lm_present,
                                                void *new_pw_enc_old_lm, void *old_lm_enc_new)
{
    SaveLastError save_le;
    std::u16string srv, usr;
    if (server_name && !safe_read_wstr(server_name, 513, srv)) return ERR_INVALID_PARAMETER_;
    if (!safe_read_wstr(user_name, 513, usr) || usr.empty()) return ERR_INVALID_PARAMETER_;
    if (!new_pw_enc_old_nt || !old_nt_enc_new_nt) return ERR_INVALID_PARAMETER_;
    if (!tt_mem_readable(new_pw_enc_old_nt, 516) || !tt_mem_readable(old_nt_enc_new_nt, 16))
        return ERR_NOACCESS_;
    if (lm_present) {
        if (!new_pw_enc_old_lm || !old_lm_enc_new) return ERR_INVALID_PARAMETER_;
        if (!tt_mem_readable(new_pw_enc_old_lm, 516) || !tt_mem_readable(old_lm_enc_new, 16))
            return ERR_NOACCESS_;
    }

    std::u16string cur = to_lower_u16(tt_utf8_to_u16(tt_user_name()));
    if (to_lower_u16(usr) != cur) return ERR_NO_SUCH_USER_;
    return ERR_WRONG_PASSWORD_;
}

/* ==================================================================
 * 3. Safer / CodeAuthz SRP (18)
 * ================================================================== */

static WINAPI BOOL tt_SaferGetLevelInformation(void *handle, DWORD info_type, void *buf, DWORD bufsz, DWORD *out_sz)
{
    return safer_get_level_info_impl(handle, info_type, buf, bufsz, out_sz);
}

static WINAPI BOOL tt_SaferSetPolicyInformation(DWORD scope, DWORD info_class, DWORD bufsz, void *buf, void *reserved)
{
    return safer_set_policy_info_impl(scope, info_class, bufsz, buf, reserved);
}

static WINAPI BOOL tt_SaferRecordEventLogEntry(void *handle, const WCHAR *target_path, void *reserved)
{
    if (reserved) { tt_set_last_error(ERR_INVALID_PARAMETER_); return FALSE; }
    if (!safer_level_handle_valid(handle)) { tt_set_last_error(ERR_INVALID_HANDLE_); return FALSE; }
    std::u16string path;
    if (!safe_read_wstr(target_path, MAX_PATH_CHARS_, path) || path.empty()) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_CloseCodeAuthzLevel(void *handle)
{
    auto fn = lookup_api<BOOL (WINAPI *)(void *)>("advapi32", "SaferCloseLevel");
    if (!fn) { tt_set_last_error(ERR_CALL_NOT_IMPL_); return FALSE; }
    return fn(handle);
}

static WINAPI BOOL tt_ComputeAccessTokenFromCodeAuthzLevel(void *handle, HANDLE in_tok, HANDLE *out_tok, DWORD flags, void *reserved)
{
    auto fn = lookup_api<BOOL (WINAPI *)(void *, HANDLE, HANDLE *, DWORD, void *)>("advapi32", "SaferComputeTokenFromLevel");
    if (!fn) { tt_set_last_error(ERR_CALL_NOT_IMPL_); return FALSE; }
    return fn(handle, in_tok, out_tok, flags, reserved);
}

static WINAPI BOOL tt_CreateCodeAuthzLevel(DWORD scope, DWORD level, DWORD open_flags, void **handle_out, void *reserved)
{
    auto fn = lookup_api<BOOL (WINAPI *)(DWORD, DWORD, DWORD, void **, void *)>("advapi32", "SaferCreateLevel");
    if (!fn) { tt_set_last_error(ERR_CALL_NOT_IMPL_); return FALSE; }
    return fn(scope, level, open_flags, handle_out, reserved);
}

static WINAPI BOOL tt_IdentifyCodeAuthzLevelW(DWORD count, void *props, void **handle_out, void *reserved)
{
    auto fn = lookup_api<BOOL (WINAPI *)(DWORD, void *, void **, void *)>("advapi32", "SaferIdentifyLevel");
    if (!fn) { tt_set_last_error(ERR_CALL_NOT_IMPL_); return FALSE; }
    return fn(count, props, handle_out, reserved);
}

static WINAPI BOOL tt_GetInformationCodeAuthzLevelW(void *handle, DWORD info_type, void *buf, DWORD bufsz, DWORD *out_sz)
{
    return safer_get_level_info_impl(handle, info_type, buf, bufsz, out_sz);
}

static WINAPI BOOL tt_SetInformationCodeAuthzLevelW(void *handle, DWORD info_type, void *buf, DWORD bufsz)
{
    auto fn = lookup_api<BOOL (WINAPI *)(void *, DWORD, void *, DWORD)>("advapi32", "SaferSetLevelInformation");
    if (!fn) { tt_set_last_error(ERR_CALL_NOT_IMPL_); return FALSE; }
    return fn(handle, info_type, buf, bufsz);
}

static WINAPI BOOL tt_GetInformationCodeAuthzPolicyW(DWORD scope, DWORD info_class, DWORD bufsz, void *buf, DWORD *req, void *reserved)
{
    auto fn = lookup_api<BOOL (WINAPI *)(DWORD, DWORD, DWORD, void *, DWORD *, void *)>("advapi32", "SaferGetPolicyInformation");
    if (!fn) { tt_set_last_error(ERR_CALL_NOT_IMPL_); return FALSE; }
    return fn(scope, info_class, bufsz, buf, req, reserved);
}

static WINAPI BOOL tt_SetInformationCodeAuthzPolicyW(DWORD scope, DWORD info_class, DWORD bufsz, void *buf, void *reserved)
{
    return safer_set_policy_info_impl(scope, info_class, bufsz, buf, reserved);
}

static WINAPI BOOL tt_SaferiRecordEventLogEntry(void *handle, const WCHAR *target_path, void *reserved)
{
    return tt_SaferRecordEventLogEntry(handle, target_path, reserved);
}

static WINAPI BOOL tt_SaferiChangeRegistryScope(HANDLE hKeyCustomRoot, DWORD dwFlags)
{
    if (dwFlags != 0) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    tt::ScopedLock lk(g_safer3_lock);
    g_safer_custom_root = hKeyCustomRoot;
    return TRUE;
}

static WINAPI BOOL tt_SaferiCompareTokenLevels(HANDLE tok1, HANDLE tok2, DWORD *result_out)
{
    if (!result_out || !tt_mem_writable(result_out, sizeof(DWORD))) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    *result_out = 0;
    TokRef t1(tok1, 0x0008 /* TOKEN_QUERY */);
    if (t1.fail()) return FALSE;
    TokRef t2(tok2, 0x0008 /* TOKEN_QUERY */);
    if (t2.fail()) return FALSE;

    DWORD il1 = 0, il2 = 0;
    bool res1 = false, res2 = false;
    {
        tt::ScopedLock l1(t1->lock);
        il1 = token_effective_il_locked(t1.t);
        res1 = t1->filtered || t1->nrestrict > 0;
    }
    {
        tt::ScopedLock l2(t2->lock);
        il2 = token_effective_il_locked(t2.t);
        res2 = t2->filtered || t2->nrestrict > 0;
    }

    int score1 = (int)il1 - (res1 ? 1000 : 0);
    int score2 = (int)il2 - (res2 ? 1000 : 0);
    *result_out = (score1 < score2) ? (DWORD)-1 : (score1 > score2 ? 1u : 0u);
    return TRUE;
}

static WINAPI LONG tt_SaferiIsDllAllowed(HANDLE file_handle, UNICODE_STRING *dll_name)
{
    SaveLastError save_le;
    NTSTATUS pst = 0;
    if (dll_name) {
        if (!tt_probe_read_range(dll_name, sizeof(UNICODE_STRING), &pst)) return (LONG)pst;
        UNICODE_STRING u{};
        memcpy(&u, dll_name, sizeof(u));
        if (u.Length > 0) {
            if ((u.Length & 1u) != 0 || u.Length > u.MaximumLength || !u.Buffer)
                return ST_INVALID_PARAMETER_;
            if (!tt_probe_read_range(u.Buffer, u.Length, &pst)) return (LONG)pst;
        }
    }
    if (file_handle && file_handle != (HANDLE)(LONG_PTR)-1) {
        if (tt_is_pseudo_handle(file_handle)) return ST_INVALID_HANDLE_;
        tt::Ref o = tt::handle(file_handle, 0);
        if (!o) return ST_INVALID_HANDLE_;
    }
    return ST_SUCCESS_;
}

static WINAPI BOOL tt_SaferiPopulateDefaultsInRegistry(HANDLE hKeyBase, DWORD dwFlags)
{
    if (!hKeyBase || dwFlags != 0) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    return TRUE;
}

namespace tt_sec { extern pthread_mutex_t imp_lock; }
extern NTSTATUS tt_sec_set_process_token(HANDLE proc_h, HANDLE tok_h);
extern DWORD tt_rthread_set_token(tt_object *t, const uint8_t *blob, uint32_t size);

static bool serialize_token_blob(token *tk, std::vector<uint8_t> &blob)
{
    uint32_t cap = token_blob(tk, nullptr, 0);
    for (;;) {
        if (!tt::try_vec_grow(blob, cap)) return false;
        blob.resize(cap);
        uint32_t got = token_blob(tk, blob.data(), cap);
        if (got <= cap) { blob.resize(got); return true; }
        cap = got;
    }
}

static bool safer_token_has_priv(token *t, DWORD luid)
{
    if (!t) return false;
    if (token_type_imp(t) && ((t->kind & 0xFFu) < 2u || (t->kind & IMP_ANONYMOUS)))
        return false;
    return token_priv_enabled(t, luid);
}

static bool safer_token_is_subset(token *cand, token *base)
{
    if (!cand || !base) return false;
    if (cand == base) return true;
    token *lo = cand < base ? cand : base;
    token *hi = cand < base ? base : cand;
    tt::ScopedLock l1(lo->lock), l2(hi->lock);
    if ((base->kind & IMP_ANONYMOUS) && !(cand->kind & IMP_ANONYMOUS)) return false;
    if (cand->acct != base->acct) return false;
    if (!sid_eq(token_user_sid(cand).b, token_user_sid(base).b)) return false;
    if (cand->other_session != base->other_session) return false;
    if (token_effective_il_locked(cand) > token_effective_il_locked(base)) return false;
    if (!base->elevated && cand->elevated) return false;
    if (base->appcontainer) {
        if (!cand->appcontainer) return false;
        if (!sid_eq(base->pkg_sid.b, cand->pkg_sid.b)) {
            static const BYTE kAppAuth[6] = { 0, 0, 0, 0, 0, 15 };
            const BYTE *pb = base->pkg_sid.b, *nb = cand->pkg_sid.b;
            if (pb[0] != 1 || pb[1] != 8 || memcmp(pb + 2, kAppAuth, 6) != 0 || tt_rd32_le(pb + 8) != 2u)
                return false;
            if (nb[0] != 1 || nb[1] != 12 || memcmp(nb + 2, pb + 2, 6 + 8 * 4) != 0)
                return false;
        }
        for (const auto &want : cand->caps) {
            bool have = false;
            for (const auto &bc : base->caps) {
                if (sid_eq(bc.sid.b, want.sid.b)) { have = true; break; }
            }
            if (!have) return false;
        }
    }
    if ((base->deny_only & ~cand->deny_only) != 0) return false;
    if (base->filtered && !cand->filtered) return false;
    if (base->write_restricted && !cand->write_restricted && cand->nrestrict <= 0) return false;
    if (base->nrestrict > 0) {
        if (cand->nrestrict <= 0 || (!base->write_restricted && cand->write_restricted))
            return false;
        for (const sid_buf &cs : cand->restrict_sids) {
            bool in_base = false;
            for (const sid_buf &bs : base->restrict_sids) {
                if (sid_eq(bs.b, cs.b)) { in_base = true; break; }
            }
            if (!in_base) return false;
        }
    }
    for (int i = 0; i < cand->nprivs; i++) {
        int bi = priv_index(base, cand->p[i].luid);
        if (bi < 0) return false;
        if ((cand->p[i].attrs & 2u) && !(base->p[bi].attrs & 2u)) return false;
    }
    return true;
}

static bool safer_imp_needs_downgrade(token *caller, token *target)
{
    if (!caller || !target || caller == target) return false;
    if (target->kind & IMP_ANONYMOUS) return false;
    token *lo = caller < target ? caller : target;
    token *hi = caller < target ? target : caller;
    tt::ScopedLock l1(lo->lock), l2(hi->lock);
    if (token_effective_il_locked(target) > token_effective_il_locked(caller)) return true;
    if (!caller->elevated && target->elevated) return true;
    if (caller->appcontainer) {
        if (!target->appcontainer || !sid_eq(caller->pkg_sid.b, target->pkg_sid.b))
            return true;
        for (const auto &want : target->caps) {
            bool have = false;
            for (const auto &cc : caller->caps) {
                if (sid_eq(cc.sid.b, want.sid.b)) { have = true; break; }
            }
            if (!have) return true;
        }
    }
    if ((caller->deny_only & ~target->deny_only) != 0) return true;
    if (caller->write_restricted && !target->write_restricted && target->nrestrict <= 0) return true;
    if (caller->nrestrict > 0) {
        if (target->nrestrict <= 0 || (!caller->write_restricted && target->write_restricted))
            return true;
        for (const sid_buf &ts : target->restrict_sids) {
            bool in_caller = false;
            for (const sid_buf &cs : caller->restrict_sids) {
                if (sid_eq(cs.b, ts.b)) { in_caller = true; break; }
            }
            if (!in_caller) return true;
        }
    }
    if (caller->filtered && !target->filtered) return true;
    return !sid_eq(token_user_sid(caller).b, token_user_sid(target).b);
}

static WINAPI BOOL tt_SaferiReplaceProcessThreadTokens(HANDLE token_h, HANDLE proc_h, HANDLE thread_h)
{
    TokRef tok(token_h, 0x0001u /* TOKEN_ASSIGN_PRIMARY */);
    if (tok.fail()) return FALSE;
    if (token_type_imp(tok.t)) { tt_set_last_error(ERROR_BAD_TOKEN_TYPE_); return FALSE; }

    bool self_proc = (proc_h == (HANDLE)(LONG_PTR)-1);
    tt::Ref po;
    if (!self_proc) {
        DWORD prights = 0;
        po = tt_ref_rights(proc_h, TT_OBJ_PROCESS, &prights);
        if (!po) { tt_set_last_error(ERR_INVALID_HANDLE_); return FALSE; }
        if (!tt_rights_any(prights, 0x0200u /* PROCESS_SET_INFORMATION */)) {
            tt_set_last_error(ERR_ACCESS_DENIED_);
            return FALSE;
        }
        self_proc = ((pid_t)po->u.process.pid == getpid());
    }

    bool self_thr = (thread_h == (HANDLE)(LONG_PTR)-2);
    tt::Ref to;
    tt_thread *thr = self_thr ? tt_current() : nullptr;
    if (!self_thr) {
        DWORD trights = 0;
        to = tt_ref_rights(thread_h, TT_OBJ_THREAD, &trights);
        if (!to) { tt_set_last_error(ERR_INVALID_HANDLE_); return FALSE; }
        if (!tt_rights_any(trights, 0x0080u /* THREAD_SET_THREAD_TOKEN */)) {
            tt_set_last_error(ERR_ACCESS_DENIED_);
            return FALSE;
        }
        thr = to->u.thread.t;
    }

    if (self_proc) {
        if (!thr) { tt_set_last_error(ERR_INVALID_PARAMETER_); return FALSE; }
    } else {
        if (!to || !to->u.thread.proc || (pid_t)to->u.thread.proc->u.process.pid != (pid_t)po->u.process.pid) {
            tt_set_last_error(ERR_INVALID_PARAMETER_);
            return FALSE;
        }
    }

    /* H46-ABI-02: require SeAssignPrimaryTokenPrivilege (LUID 3) unless tok is a restricted/equal subset of caller's token. */
    TokRef caller_proc((HANDLE)(LONG_PTR)-4);
    TokRef caller_eff((HANDLE)(LONG_PTR)-6);
    if (!caller_proc || !caller_eff) { tt_set_last_error(ERR_ACCESS_DENIED_); return FALSE; }
    if (!safer_token_has_priv(caller_eff.t, 3 /* SeAssignPrimaryTokenPrivilege */)) {
        if (token_type_imp(caller_eff.t) &&
            ((caller_eff.t->kind & 0xFFu) < 2u || (caller_eff.t->kind & IMP_ANONYMOUS))) {
            tt_set_last_error(ERROR_PRIVILEGE_NOT_HELD);
            return FALSE;
        }
        if (!safer_token_is_subset(tok.t, caller_proc.t) ||
            (caller_eff.t != caller_proc.t && !safer_token_is_subset(tok.t, caller_eff.t))) {
            tt_set_last_error(ERROR_PRIVILEGE_NOT_HELD);
            return FALSE;
        }
    }

    /* Compute impersonation downgrade against pre-adopt caller token (SeTokenCanImpersonate). */
    const bool imp_downgrade = !safer_token_has_priv(caller_eff.t, 29 /* SeImpersonatePrivilege */) &&
        (safer_imp_needs_downgrade(caller_proc.t, tok.t) ||
         (caller_eff.t != caller_proc.t && safer_imp_needs_downgrade(caller_eff.t, tok.t)));
    const DWORD imp_k = imp_kind(imp_downgrade ? 1 /* SecurityIdentification */ : 2 /* SecurityImpersonation */)
                      | (tok.t->kind & IMP_ANONYMOUS);

    if (self_proc) {
        std::vector<uint8_t> blob;
        if (!serialize_token_blob(tok.t, blob)) { tt_set_last_error(ERR_NOT_ENOUGH_MEMORY_); return FALSE; }
        /* Pre-allocate replacement impersonation token before mutating process_token() so OOM cannot leave half-mutated state. */
        token *imp = thr ? token_copy(tok.t, imp_k) : nullptr;
        if (thr && !imp) { tt_set_last_error(ERR_NOT_ENOUGH_MEMORY_); return FALSE; }
        tt_token_adopt(blob.data(), (uint32_t)blob.size(), false);
        /* If target local thread already has an impersonation token, replace it so stale higher-privilege impersonation cannot bypass SAFER. */
        if (thr) {
            if (token *cur = thread_token(thr)) {
                token_unref(cur);
                set_thread_token(thr, imp);
                imp = nullptr;
            }
        }
        if (imp) token_unref(imp);
        return TRUE;
    }

    /* Remote/child process: install primary token via tt_sec_set_process_token using a fresh primary duplicate so primary_in_use never collides. */
    token *pdup = token_copy(tok.t, KIND_PRIMARY);
    if (!pdup) { tt_set_last_error(ERR_NOT_ENOUGH_MEMORY_); return FALSE; }
    tt::Ref ph_ref;
    HANDLE ph = token_handle(pdup, 0x0001u /* TOKEN_ASSIGN_PRIMARY */, &ph_ref);
    token_unref(pdup);
    if (!ph) { tt_set_last_error(ERR_NOT_ENOUGH_MEMORY_); return FALSE; }
    NTSTATUS st = tt_sec_set_process_token(proc_h, ph);
    if (ph_ref) tt_handle_close_if(ph, ph_ref.get());
    if (st != 0) {
        DWORD we = (st == (NTSTATUS)0xC0000022u) ? ERR_ACCESS_DENIED_ :
                   (st == (NTSTATUS)0xC0000061u) ? ERROR_PRIVILEGE_NOT_HELD :
                   (st == (NTSTATUS)0xC0000008u) ? ERR_INVALID_HANDLE_ :
                   (st == (NTSTATUS)0xC0000017u) ? ERR_NOT_ENOUGH_MEMORY_ : ERR_INVALID_PARAMETER_;
        tt_set_last_error(we);
        return FALSE;
    }

    /* Also push impersonation token to a suspended child's primary thread so ResumeThread executes under the SAFER token. */
    {
        token *imp = token_copy(tok.t, imp_k);
        if (!imp) { tt_set_last_error(ERR_NOT_ENOUGH_MEMORY_); return FALSE; }
        std::vector<uint8_t> imp_blob;
        if (!serialize_token_blob(imp, imp_blob)) {
            token_unref(imp);
            tt_set_last_error(ERR_NOT_ENOUGH_MEMORY_);
            return FALSE;
        }
        DWORD rerr = tt_rthread_set_token(to.get(), imp_blob.data(), (uint32_t)imp_blob.size());
        if (rerr != 0) {
            token_unref(imp);
            tt_set_last_error(rerr);
            return FALSE;
        }
        token *old = nullptr;
        { tt::ScopedLock l(tt_sec::imp_lock); old = (token *)to->u.thread.rtoken; to->u.thread.rtoken = imp; }
        token_unref(old);
    }
    return TRUE;
}

static WINAPI BOOL tt_SaferiSearchMatchingHashRules(DWORD hash_alg, BYTE *hash_bytes, DWORD hash_size,
                                                    DWORD orig_img_size, DWORD *found_level, DWORD *safer_flags)
{
    (void)hash_alg;
    (void)orig_img_size;
    if (!hash_bytes || hash_size == 0 || hash_size > 64 || !tt_mem_readable(hash_bytes, hash_size) ||
        !found_level || !tt_mem_writable(found_level, sizeof(DWORD)) ||
        !safer_flags || !tt_mem_writable(safer_flags, sizeof(DWORD))) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    *found_level = 0;
    *safer_flags = 0;
    tt_set_last_error(ERR_NOT_FOUND_);
    return FALSE;
}

/* ==================================================================
 * 4. EFS (18)
 * ================================================================== */

static DWORD probe_cert_list(const void *pUsers)
{
    if (!pUsers) return ERR_INVALID_PARAMETER_;
    if (!tt_mem_readable(pUsers, sizeof(EFS_CERT_LIST_))) return ERR_NOACCESS_;
    EFS_CERT_LIST_ lst{};
    memcpy(&lst, pUsers, sizeof(lst));
    if (lst.nUsers == 0 || !lst.pUsers) return ERR_INVALID_PARAMETER_;
    size_t ubytes = 0;
    if (!tt::checked_mul((size_t)lst.nUsers, sizeof(EFS_CERT_ *), &ubytes) || !tt_mem_readable(lst.pUsers, ubytes))
        return ERR_NOACCESS_;
    for (DWORD i = 0; i < lst.nUsers; i++) {
        EFS_CERT_ *cp = nullptr;
        memcpy(&cp, lst.pUsers + i, sizeof(cp));
        if (!cp) return ERR_INVALID_PARAMETER_;
        if (!tt_mem_readable(cp, sizeof(EFS_CERT_))) return ERR_NOACCESS_;
        EFS_CERT_ c{};
        memcpy(&c, cp, sizeof(c));
        if (!c.pCertBlob) return ERR_INVALID_PARAMETER_;
        if (!tt_mem_readable(c.pCertBlob, sizeof(EFS_CERT_BLOB_))) return ERR_NOACCESS_;
        EFS_CERT_BLOB_ cb{};
        memcpy(&cb, c.pCertBlob, sizeof(cb));
        if (cb.cbData == 0 || !cb.pbData) return ERR_INVALID_PARAMETER_;
        if (!tt_mem_readable(cb.pbData, cb.cbData)) return ERR_NOACCESS_;
    }
    return ERR_SUCCESS_;
}

static WINAPI DWORD tt_AddUsersToEncryptedFile(const WCHAR *filename, void *pUsers)
{
    SaveLastError save_le;
    std::u16string path;
    if (!safe_read_wstr(filename, MAX_PATH_CHARS_, path) || path.empty()) return ERR_INVALID_PARAMETER_;
    DWORD cerr = probe_cert_list(pUsers);
    if (cerr) return cerr;
    DWORD ferr = 0;
    if (!probe_win_file_exists(path, &ferr)) return ferr;
    return ERR_FILE_NOT_ENCRYPTED_;
}

static WINAPI DWORD tt_AddUsersToEncryptedFileEx(const WCHAR *filename, void *pUsers, DWORD flags, void *reserved)
{
    SaveLastError save_le;
    if (reserved != nullptr || (flags & ~0x06u)) return ERR_INVALID_PARAMETER_;
    std::u16string path;
    if (!safe_read_wstr(filename, MAX_PATH_CHARS_, path) || path.empty()) return ERR_INVALID_PARAMETER_;
    DWORD cerr = probe_cert_list(pUsers);
    if (cerr) return cerr;
    DWORD ferr = 0;
    if (!probe_win_file_exists(path, &ferr)) return ferr;
    return ERR_FILE_NOT_ENCRYPTED_;
}

static WINAPI DWORD tt_DuplicateEncryptionInfoFile(const WCHAR *src, const WCHAR *dst,
                                                   DWORD creation_disp, DWORD attrs, const void *sec_attrs)
{
    SaveLastError save_le;
    (void)attrs;
    std::u16string spath, dpath;
    if (!safe_read_wstr(src, MAX_PATH_CHARS_, spath) || spath.empty() ||
        !safe_read_wstr(dst, MAX_PATH_CHARS_, dpath) || dpath.empty())
        return ERR_INVALID_PARAMETER_;
    if (creation_disp < 1 || creation_disp > 5) return ERR_INVALID_PARAMETER_;
    if (sec_attrs) {
        if (!tt_mem_readable(sec_attrs, sizeof(SEC_ATTRS_))) return ERR_NOACCESS_;
        SEC_ATTRS_ sa{};
        memcpy(&sa, sec_attrs, sizeof(sa));
        NTSTATUS pst = 0;
        if (sa.lpSecurityDescriptor && !probe_sd_read((const SD_ *)sa.lpSecurityDescriptor, &pst))
            return ERR_NOACCESS_;
    }
    DWORD ferr = 0;
    if (!probe_win_file_exists(spath, &ferr)) return ferr;
    return ERR_FILE_NOT_ENCRYPTED_;
}

static WINAPI DWORD tt_EncryptedFileKeyInfo(const WCHAR *filename, DWORD info_class, void **key_info_out)
{
    SaveLastError save_le;
    if (!key_info_out || !tt_mem_writable(key_info_out, sizeof(void *))) return ERR_INVALID_PARAMETER_;
    *key_info_out = nullptr;
    std::u16string path;
    if (!safe_read_wstr(filename, MAX_PATH_CHARS_, path) || path.empty()) return ERR_INVALID_PARAMETER_;
    if (info_class == 0 || (info_class & ~0x3Fu)) return ERR_INVALID_PARAMETER_;
    DWORD ferr = 0;
    if (!probe_win_file_exists(path, &ferr)) return ferr;
    return ERR_FILE_NOT_ENCRYPTED_;
}

static std::string update_desktop_ini_encryption(const std::string &orig, BOOL disable)
{
    std::string disable_line = disable ? "Disable=1" : "Disable=0";
    std::vector<std::string> lines;
    size_t pos = 0;
    while (pos < orig.size()) {
        size_t nl = orig.find('\n', pos);
        size_t end = (nl == std::string::npos) ? orig.size() : nl;
        std::string ln = orig.substr(pos, end - pos);
        if (!ln.empty() && ln.back() == '\r') ln.pop_back();
        lines.push_back(std::move(ln));
        if (nl == std::string::npos) break;
        pos = nl + 1;
    }

    auto trim = [](const std::string &s) -> std::string {
        size_t a = 0, b = s.size();
        while (a < b && (s[a] == ' ' || s[a] == '\t')) a++;
        while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\t')) b--;
        return s.substr(a, b - a);
    };

    bool in_enc = false, found_enc = false, wrote_disable = false;
    std::vector<std::string> out_lines;
    out_lines.reserve(lines.size() + 3);
    for (const auto &ln : lines) {
        std::string t = trim(ln);
        if (t.size() >= 2 && t.front() == '[' && t.back() == ']') {
            if (in_enc && !wrote_disable) {
                out_lines.push_back(disable_line);
                wrote_disable = true;
            }
            std::string sec = trim(t.substr(1, t.size() - 2));
            in_enc = (strcasecmp(sec.c_str(), "Encryption") == 0);
            if (in_enc) found_enc = true;
            out_lines.push_back(ln);
            continue;
        }
        if (in_enc) {
            size_t eq = t.find('=');
            if (eq != std::string::npos && strcasecmp(trim(t.substr(0, eq)).c_str(), "Disable") == 0) {
                if (!wrote_disable) {
                    out_lines.push_back(disable_line);
                    wrote_disable = true;
                }
                continue;
            }
        }
        out_lines.push_back(ln);
    }
    if (in_enc && !wrote_disable) {
        out_lines.push_back(disable_line);
        wrote_disable = true;
    }
    if (!found_enc) {
        out_lines.push_back("[Encryption]");
        out_lines.push_back(disable_line);
    }

    std::string res;
    for (const auto &ln : out_lines) {
        res += ln;
        res += "\r\n";
    }
    return res;
}

static WINAPI BOOL tt_EncryptionDisable(const WCHAR *dir_path, BOOL disable)
{
    tt::KeepErrno keep_errno;
    std::u16string path;
    if (!safe_read_wstr(dir_path, MAX_PATH_CHARS_, path) || path.empty()) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    char *u8 = tt_w2u((const WCHAR *)path.data(), (int)path.size());
    if (!u8) { tt_set_last_error(ERR_OUTOFMEMORY_); return FALSE; }
    char *upath = tt_win_to_unix(u8);
    free(u8);
    if (!upath) { tt_set_last_error(ERR_PATH_NOT_FOUND_); return FALSE; }

    struct stat st{};
    if (stat(upath, &st) != 0) {
        free(upath);
        tt_set_last_error(ERR_PATH_NOT_FOUND_);
        return FALSE;
    }
    if (!S_ISDIR(st.st_mode)) {
        free(upath);
        tt_set_last_error(ERR_DIRECTORY_);
        return FALSE;
    }

    std::string ini_path(upath);
    free(upath);
    if (!ini_path.empty() && ini_path.back() != '/') ini_path.push_back('/');
    ini_path += "desktop.ini";

    std::string existing;
    int rfd;
    do { rfd = open(ini_path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK); } while (rfd < 0 && errno == EINTR);
    if (rfd >= 0) {
        struct stat rst{};
        if (fstat(rfd, &rst) != 0 || !S_ISREG(rst.st_mode)) {
            close(rfd);
            tt_set_last_error(ERR_ACCESS_DENIED_);
            return FALSE;
        }
        char buf[2048];
        for (;;) {
            ssize_t n = read(rfd, buf, sizeof(buf));
            if (n < 0 && errno == EINTR) continue;
            if (n < 0) {   /* not the end: what follows would be lost */
                tt_set_last_error(tt_errno_to_win(errno));
                close(rfd);
                return FALSE;
            }
            if (n == 0) break;
            if (existing.size() + (size_t)n > 256u * 1024u) {
                close(rfd);
                tt_set_last_error(ERR_ACCESS_DENIED_);
                return FALSE;
            }
            existing.append(buf, (size_t)n);
        }
        close(rfd);
    } else if (errno != ENOENT) {
        tt_set_last_error(ERR_ACCESS_DENIED_);
        return FALSE;
    }

    std::string updated = update_desktop_ini_encryption(existing, disable);
    std::u16string ini_win = path + u"\\desktop.ini";
    DWORD e = tt_save_file((const WCHAR *)ini_win.c_str(), updated.data(), updated.size());
    if (e) tt_set_last_error(e);   /* (inferred) */
    return !e;
}

static WINAPI DWORD tt_FlushEfsCache(const WCHAR *server_name)
{
    SaveLastError save_le;
    if (server_name) {
        std::u16string srv;
        if (!safe_read_wstr(server_name, 513, srv)) return ERR_INVALID_PARAMETER_;
    }
    tt::ScopedLock lk(g_efs3_lock);
    wipe_trybuf(g_efs_user_cert_blob);
    g_efs_has_user_key = false;
    return ERR_SUCCESS_;
}

static WINAPI void tt_FreeEncryptedFileKeyInfo(void *key_info)
{
    SaveLastError save_le;
    if (key_info && tt_heap_size(key_info) != (size_t)-1) tt_heap_free(key_info);
}

static WINAPI void tt_FreeEncryptedFileMetadata(BYTE *metadata)
{
    SaveLastError save_le;
    if (metadata && tt_heap_size(metadata) != (size_t)-1) tt_heap_free(metadata);
}

static WINAPI void tt_FreeEncryptionCertificateHashList(void *hashes)
{
    SaveLastError save_le;
    if (hashes && tt_heap_size(hashes) != (size_t)-1) tt_heap_free(hashes);
}

static WINAPI DWORD tt_GetEncryptedFileMetadata(const WCHAR *filename, DWORD *pcb_meta, BYTE **ppb_meta)
{
    SaveLastError save_le;
    if (!pcb_meta || !ppb_meta ||
        !tt_mem_writable(pcb_meta, sizeof(DWORD)) || !tt_mem_writable(ppb_meta, sizeof(BYTE *)))
        return ERR_INVALID_PARAMETER_;
    *pcb_meta = 0;
    *ppb_meta = nullptr;
    std::u16string path;
    if (!safe_read_wstr(filename, MAX_PATH_CHARS_, path) || path.empty()) return ERR_INVALID_PARAMETER_;
    DWORD ferr = 0;
    if (!probe_win_file_exists(path, &ferr)) return ferr;
    return ERR_FILE_NOT_ENCRYPTED_;
}

static WINAPI DWORD tt_QueryRecoveryAgentsOnEncryptedFile(const WCHAR *filename, void **agents_out)
{
    SaveLastError save_le;
    if (!agents_out || !tt_mem_writable(agents_out, sizeof(void *))) return ERR_INVALID_PARAMETER_;
    *agents_out = nullptr;
    std::u16string path;
    if (!safe_read_wstr(filename, MAX_PATH_CHARS_, path) || path.empty()) return ERR_INVALID_PARAMETER_;
    DWORD ferr = 0;
    if (!probe_win_file_exists(path, &ferr)) return ferr;
    return ERR_FILE_NOT_ENCRYPTED_;
}

static WINAPI DWORD tt_QueryUsersOnEncryptedFile(const WCHAR *filename, void **users_out)
{
    SaveLastError save_le;
    if (!users_out || !tt_mem_writable(users_out, sizeof(void *))) return ERR_INVALID_PARAMETER_;
    *users_out = nullptr;
    std::u16string path;
    if (!safe_read_wstr(filename, MAX_PATH_CHARS_, path) || path.empty()) return ERR_INVALID_PARAMETER_;
    DWORD ferr = 0;
    if (!probe_win_file_exists(path, &ferr)) return ferr;
    return ERR_FILE_NOT_ENCRYPTED_;
}

static DWORD probe_cert_hash_list(const void *hashes)
{
    if (!hashes) return ERR_INVALID_PARAMETER_;
    if (!tt_mem_readable(hashes, sizeof(EFS_CERT_HASH_LIST_))) return ERR_NOACCESS_;
    EFS_CERT_HASH_LIST_ hl{};
    memcpy(&hl, hashes, sizeof(hl));
    if (hl.nCert_Hash == 0 || !hl.pUsers) return ERR_INVALID_PARAMETER_;
    size_t hbytes = 0;
    if (!tt::checked_mul((size_t)hl.nCert_Hash, sizeof(EFS_CERT_HASH_ *), &hbytes) || !tt_mem_readable(hl.pUsers, hbytes))
        return ERR_NOACCESS_;
    for (DWORD i = 0; i < hl.nCert_Hash; i++) {
        EFS_CERT_HASH_ *hp = nullptr;
        memcpy(&hp, hl.pUsers + i, sizeof(hp));
        if (!hp) return ERR_INVALID_PARAMETER_;
        if (!tt_mem_readable(hp, sizeof(EFS_CERT_HASH_))) return ERR_NOACCESS_;
        EFS_CERT_HASH_ h{};
        memcpy(&h, hp, sizeof(h));
        if (h.pUserSid) {
            NTSTATUS pst = 0;
            sid_buf sb;
            if (!sid_copy(sb, h.pUserSid, &pst)) return pst ? ERR_NOACCESS_ : ERR_INVALID_PARAMETER_;
        }
        if (!h.pHash) return ERR_INVALID_PARAMETER_;
        if (!tt_mem_readable(h.pHash, sizeof(EFS_HASH_BLOB_))) return ERR_NOACCESS_;
        EFS_HASH_BLOB_ hb{};
        memcpy(&hb, h.pHash, sizeof(hb));
        if (hb.cbData == 0 || !hb.pbData) return ERR_INVALID_PARAMETER_;
        if (!tt_mem_readable(hb.pbData, hb.cbData)) return ERR_NOACCESS_;
        if (h.lpDisplayInformation) {
            std::u16string disp;
            if (!safe_read_wstr(h.lpDisplayInformation, 4096, disp)) return ERR_NOACCESS_;
        }
    }
    return ERR_SUCCESS_;
}

static WINAPI DWORD tt_RemoveUsersFromEncryptedFile(const WCHAR *filename, void *hashes)
{
    SaveLastError save_le;
    std::u16string path;
    if (!safe_read_wstr(filename, MAX_PATH_CHARS_, path) || path.empty()) return ERR_INVALID_PARAMETER_;
    DWORD herr = probe_cert_hash_list(hashes);
    if (herr) return herr;
    DWORD ferr = 0;
    if (!probe_win_file_exists(path, &ferr)) return ferr;
    return ERR_FILE_NOT_ENCRYPTED_;
}

static WINAPI DWORD tt_SetEncryptedFileMetadata(const WCHAR *filename, BYTE *old_meta, BYTE *new_meta,
                                                 void *owner_hash, DWORD op, void *certs_added)
{
    SaveLastError save_le;
    (void)op;
    std::u16string path;
    if (!safe_read_wstr(filename, MAX_PATH_CHARS_, path) || path.empty()) return ERR_INVALID_PARAMETER_;
    if (!new_meta || !tt_mem_readable(new_meta, 4)) return new_meta ? ERR_NOACCESS_ : ERR_INVALID_PARAMETER_;
    if (old_meta && !tt_mem_readable(old_meta, 4)) return ERR_NOACCESS_;
    if (owner_hash && !tt_mem_readable(owner_hash, sizeof(EFS_CERT_HASH_))) return ERR_NOACCESS_;
    if (certs_added) {
        DWORD herr = probe_cert_hash_list(certs_added);
        if (herr) return herr;
    }
    DWORD ferr = 0;
    if (!probe_win_file_exists(path, &ferr)) return ferr;
    return ERR_FILE_NOT_ENCRYPTED_;
}

static WINAPI DWORD tt_SetUserFileEncryptionKey(void *enc_cert)
{
    SaveLastError save_le;
    if (!enc_cert) {
        tt::ScopedLock lk(g_efs3_lock);
        wipe_trybuf(g_efs_user_cert_blob);
        g_efs_user_sid = user_sid();
        g_efs_has_user_key = true;
        return ERR_SUCCESS_;
    }
    if (!tt_mem_readable(enc_cert, sizeof(EFS_CERT_))) return ERR_NOACCESS_;
    EFS_CERT_ c{};
    memcpy(&c, enc_cert, sizeof(c));
    if (c.cbTotalLength < sizeof(EFS_CERT_) || !c.pCertBlob) return ERR_INVALID_PARAMETER_;
    if (!tt_mem_readable(c.pCertBlob, sizeof(EFS_CERT_BLOB_))) return ERR_NOACCESS_;
    EFS_CERT_BLOB_ cb{};
    memcpy(&cb, c.pCertBlob, sizeof(cb));
    if (cb.cbData == 0 || !cb.pbData) return ERR_INVALID_PARAMETER_;
    if (!tt_mem_readable(cb.pbData, cb.cbData)) return ERR_NOACCESS_;

    sid_buf sb = user_sid();
    if (c.pUserSid) {
        NTSTATUS pst = 0;
        if (!sid_copy(sb, c.pUserSid, &pst)) return pst ? ERR_NOACCESS_ : ERR_INVALID_PARAMETER_;
    }

    tt::TryBuf blob;
    int pr = peek_guest_trybuf(cb.pbData, cb.cbData, blob);
    if (pr == -1) return ERR_NOACCESS_;
    if (pr == -2) return ERR_NOT_ENOUGH_MEMORY_;
    tt::ScopedLock lk(g_efs3_lock);
    wipe_trybuf(g_efs_user_cert_blob);
    g_efs_user_cert_blob = std::move(blob);
    g_efs_user_sid = sb;
    g_efs_has_user_key = true;
    return ERR_SUCCESS_;
}

static WINAPI DWORD tt_SetUserFileEncryptionKeyEx(void *enc_cert, DWORD caps, DWORD flags, void *reserved)
{
    SaveLastError save_le;
    (void)caps;
    (void)flags;
    if (reserved != nullptr) return ERR_INVALID_PARAMETER_;
    return tt_SetUserFileEncryptionKey(enc_cert);
}

static WINAPI DWORD tt_UsePinForEncryptedFilesW(HANDLE hProvOrWnd, const WCHAR *pin_or_desc, DWORD flags)
{
    SaveLastError save_le;
    (void)hProvOrWnd;
    (void)flags;
    if (pin_or_desc) {
        std::u16string s;
        if (!safe_read_wstr(pin_or_desc, 1024, s)) return ERR_INVALID_PARAMETER_;
        if (!s.empty()) explicit_bzero(s.data(), s.size() * sizeof(char16_t));
    }
    return ERR_NOT_SUPPORTED_;
}

static WINAPI DWORD tt_UsePinForEncryptedFilesA(HANDLE hProvOrWnd, const char *pin_or_desc, DWORD flags)
{
    SaveLastError save_le;
    (void)hProvOrWnd;
    (void)flags;
    if (pin_or_desc) {
        std::string s;
        if (!safe_read_astr(pin_or_desc, 1024, s)) return ERR_INVALID_PARAMETER_;
        if (!s.empty()) explicit_bzero(s.data(), s.size());
    }
    return ERR_NOT_SUPPORTED_;
}

/* ==================================================================
 * 5. AppMgmt (6)
 * ================================================================== */

static WINAPI void tt_GetLocalManagedApplicationData(WCHAR *product_code, WCHAR **display_name, WCHAR **support_url)
{
    SaveLastError save_le;
    if (display_name && tt_mem_writable(display_name, sizeof(WCHAR *))) *display_name = nullptr;
    if (support_url && tt_mem_writable(support_url, sizeof(WCHAR *))) *support_url = nullptr;
    std::u16string pc;
    if (product_code) safe_read_wstr(product_code, 256, pc);
}

static WINAPI DWORD tt_GetLocalManagedApplications(BOOL user_apps, DWORD *pdw_apps, void **prg_local_apps)
{
    SaveLastError save_le;
    (void)user_apps;
    if (!pdw_apps || !prg_local_apps ||
        !tt_mem_writable(pdw_apps, sizeof(DWORD)) || !tt_mem_writable(prg_local_apps, sizeof(void *)))
        return ERR_INVALID_PARAMETER_;
    *pdw_apps = 0;
    *prg_local_apps = nullptr;
    return ERR_SUCCESS_;
}

static WINAPI DWORD tt_GetManagedApplicationCategories(DWORD reserved, APPCATEGORYINFOLIST_ *cat_out)
{
    SaveLastError save_le;
    if (reserved != 0 || !cat_out || !tt_mem_writable(cat_out, sizeof(APPCATEGORYINFOLIST_)))
        return ERR_INVALID_PARAMETER_;
    cat_out->cCategory = 0;
    cat_out->pCategoryInfo = nullptr;
    return ERR_SUCCESS_;
}

static WINAPI DWORD tt_GetManagedApplications(GUID *category, DWORD query_flags, DWORD info_level,
                                              DWORD *pdw_apps, void **prg_apps)
{
    SaveLastError save_le;
    if (!pdw_apps || !prg_apps ||
        !tt_mem_writable(pdw_apps, sizeof(DWORD)) || !tt_mem_writable(prg_apps, sizeof(void *)))
        return ERR_INVALID_PARAMETER_;
    *pdw_apps = 0;
    *prg_apps = nullptr;
    if (info_level != 0x10000u /* MANAGED_APPS_INFOLEVEL_DEFAULT */)
        return ERR_INVALID_PARAMETER_;
    if (query_flags == 0 || (query_flags & ~0x3u))
        return ERR_INVALID_PARAMETER_;
    if (query_flags & 0x2u /* MANAGED_APPS_FROMCATEGORY */) {
        if (!category || !tt_mem_readable(category, sizeof(GUID)))
            return ERR_INVALID_PARAMETER_;
    }
    return ERR_SUCCESS_;
}

static WINAPI DWORD tt_InstallApplication(INSTALLDATA_ *install_info)
{
    SaveLastError save_le;
    if (!install_info || !tt_mem_readable(install_info, sizeof(INSTALLDATA_)))
        return ERR_INVALID_PARAMETER_;
    INSTALLDATA_ id{};
    memcpy(&id, install_info, sizeof(id));
    std::u16string s;
    switch (id.Type) {
    case 1: /* APPNAME */
        if (!safe_read_wstr(id.Spec.AppName.Name, MAX_PATH_CHARS_, s) || s.empty())
            return ERR_INVALID_PARAMETER_;
        break;
    case 2: /* FILEEXT */
        if (!safe_read_wstr(id.Spec.FileExt, 256, s) || s.empty())
            return ERR_INVALID_PARAMETER_;
        break;
    case 3: /* PROGID */
        if (!safe_read_wstr(id.Spec.ProgId, 256, s) || s.empty())
            return ERR_INVALID_PARAMETER_;
        break;
    case 4: /* COMCLASS */
        break;
    default:
        return ERR_INVALID_PARAMETER_;
    }
    return ERR_INSTALL_SOURCE_ABSENT_;
}

static WINAPI DWORD tt_UninstallApplication(WCHAR *product_code, DWORD status)
{
    SaveLastError save_le;
    (void)status;
    std::u16string pc;
    if (!safe_read_wstr(product_code, 256, pc) || pc.empty())
        return ERR_INVALID_PARAMETER_;
    return ERR_UNKNOWN_PRODUCT_;
}

/* ---- Windows 10/11/26100 LSA & RemoteReg completion (17 exports) ---- */

static WINAPI LONG tt_LsaQueryForestTrustInformation2(HANDLE pol, LSA_US_ *td_name, ULONG highest_record_type, void **ft_info_out)
{
    if (ft_info_out && tt_mem_writable(ft_info_out, sizeof(void *))) *ft_info_out = nullptr;
    if (highest_record_type > 4u /* ForestTrustScannerInfo */) return ST_INVALID_PARAMETER_;
    return tt_LsaQueryForestTrustInformation(pol, td_name, ft_info_out);
}

static WINAPI LONG tt_LsaSetForestTrustInformation2(HANDLE pol, LSA_US_ *td_name, ULONG highest_record_type, void *ft_info_in,
                                                    BOOLEAN check_only, void **collision_out)
{
    if (collision_out && tt_mem_writable(collision_out, sizeof(void *))) *collision_out = nullptr;
    if (highest_record_type > 4u /* ForestTrustScannerInfo */) return ST_INVALID_PARAMETER_;
    return tt_LsaSetForestTrustInformation(pol, td_name, ft_info_in, check_only, collision_out);
}

static WINAPI LONG tt_LsaValidateProcUniqueLuid(const void *luid)
{
    SaveLastError save_le;
    if (!luid) return ST_INVALID_PARAMETER_;
    NTSTATUS pst = 0;
    if (!tt_probe_read_range(luid, 8, &pst)) return (LONG)pst;
    uint64_t v = 0;
    memcpy(&v, luid, sizeof v);
    return v != 0 ? ST_SUCCESS_ : ST_INVALID_PARAMETER_;
}

static WINAPI LONG tt_LsaConfigureAutoLogonCredentials(const WCHAR *user, const WCHAR *domain, const WCHAR *password, DWORD flags)
{
    SaveLastError save_le;
    std::u16string u, d;
    if (user) {
        if (!safe_read_wstr(user, 0, u)) return ST_ACCESS_VIOLATION_;
    }
    if (domain) {
        if (!safe_read_wstr(domain, 0, d)) return ST_ACCESS_VIOLATION_;
    }
    if (password) {
        size_t n = 0;
        if (!tt_peek_len(password, &n)) return ST_ACCESS_VIOLATION_;
    }
    tt::ScopedLock lk(g_lsa3_lock);
    g_lsa_autologon_user = std::move(u);
    g_lsa_autologon_domain = std::move(d);
    g_lsa_autologon_flags = flags;
    return ST_SUCCESS_;
}

static LONG lsa_set_user_arso(const void *sid, bool enable)
{
    SaveLastError save_le;
    std::vector<BYTE> key; LONG st = 0;
    if (!probe_sid_bytes(sid, key, &st)) return st;
    tt::ScopedLock lk(g_lsa3_lock);
    auto it = g_lsa_arso.find(key);
    if (it != g_lsa_arso.end()) {
        it->second = enable;
    } else {
        if (!tt::try_alloc_probe(sizeof(std::pair<const std::vector<BYTE>, bool>) + 64u))
            return ST_NO_MEMORY_;
        g_lsa_arso.emplace(std::move(key), enable);
    }
    return ST_SUCCESS_;
}

static WINAPI LONG tt_LsaEnableUserArso(const void *sid) { return lsa_set_user_arso(sid, true); }

static WINAPI LONG tt_LsaDisableUserArso(const void *sid) { return lsa_set_user_arso(sid, false); }

static WINAPI LONG tt_LsaIsUserArsoAllowed(BOOLEAN *allowed)
{
    SaveLastError save_le;
    if (!allowed) return ST_INVALID_PARAMETER_;
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(allowed, sizeof(BOOLEAN), &pst)) return (LONG)pst;
    BOOLEAN out_v = TRUE;
    if (!tt_poke_copy(allowed, &out_v, sizeof out_v)) return ST_ACCESS_VIOLATION_;
    return ST_SUCCESS_;
}

static WINAPI LONG tt_LsaIsUserArsoEnabled(const void *sid, BOOLEAN *enabled)
{
    SaveLastError save_le;
    if (!enabled) return ST_INVALID_PARAMETER_;
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(enabled, sizeof(BOOLEAN), &pst)) return (LONG)pst;
    BOOLEAN en = FALSE;
    if (!tt_poke_copy(enabled, &en, sizeof(en))) return ST_ACCESS_VIOLATION_;
    std::vector<BYTE> key; LONG st = 0;
    if (!probe_sid_bytes(sid, key, &st)) return st;
    {
        tt::ScopedLock lk(g_lsa3_lock);
        auto it = g_lsa_arso.find(key);
        en = (it != g_lsa_arso.end() && it->second) ? TRUE : FALSE;
    }
    if (!tt_poke_copy(enabled, &en, sizeof(en))) return ST_ACCESS_VIOLATION_;
    return ST_SUCCESS_;
}

static WINAPI LONG tt_LsaGetDeviceRegistrationInfo(void **info_out)
{
    SaveLastError save_le;
    if (!info_out) return ST_INVALID_PARAMETER_;
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(info_out, sizeof(void *), &pst)) return (LONG)pst;
    if (!tt_poke(info_out, (void *)nullptr)) return ST_ACCESS_VIOLATION_;
    return ST_OBJECT_NAME_NOT_FOUND_;   /* not Entra/AAD device-registered */
}

static WINAPI LONG tt_LsaInvokeTrustScanner(HANDLE pol, DWORD flags, void *a3, void *a4)
{
    SaveLastError save_le;
    (void)flags; (void)a3; (void)a4;
    LONG st = lsa_check_policy_ext(pol, LSA_POL_TRUST_ADMIN_);
    return st ? st : ST_SUCCESS_;
}

static WINAPI LONG tt_LsaProfileDeleted(const void *sid)
{
    SaveLastError save_le;
    std::vector<BYTE> key; LONG st = 0;
    if (!probe_sid_bytes(sid, key, &st)) return st;
    tt::ScopedLock lk(g_lsa3_lock);
    g_lsa_arso.erase(key);
    g_lsa_local_sys_access.erase(key);
    return ST_SUCCESS_;
}

static WINAPI LONG tt_LsaPurgeLocalSystemAccessTable(void)
{
    SaveLastError save_le;
    tt::ScopedLock lk(g_lsa3_lock);
    g_lsa_local_sys_access.clear();
    return ST_SUCCESS_;
}

static WINAPI LONG tt_LsaSetLocalSystemAccess(const void *sid, ULONG access)
{
    SaveLastError save_le;
    std::vector<BYTE> key; LONG st = 0;
    if (!probe_sid_bytes(sid, key, &st)) return st;
    tt::ScopedLock lk(g_lsa3_lock);
    if (access == 0) {
        g_lsa_local_sys_access.erase(key);
    } else {
        auto it = g_lsa_local_sys_access.find(key);
        if (it != g_lsa_local_sys_access.end()) {
            it->second = access;
        } else {
            if (!tt::try_alloc_probe(sizeof(std::pair<const std::vector<BYTE>, ULONG>) + 64u))
                return ST_NO_MEMORY_;
            g_lsa_local_sys_access.emplace(std::move(key), access);
        }
    }
    return ST_SUCCESS_;
}

static WINAPI LONG tt_LsaQueryLocalSystemAccess(const void *sid, ULONG *access_out)
{
    SaveLastError save_le;
    if (!access_out) return ST_INVALID_PARAMETER_;
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(access_out, sizeof(ULONG), &pst)) return (LONG)pst;
    if (!tt_poke(access_out, (ULONG)0)) return ST_ACCESS_VIOLATION_;
    std::vector<BYTE> key; LONG st = 0;
    if (!probe_sid_bytes(sid, key, &st)) return st;
    ULONG access = 0;
    {
        tt::ScopedLock lk(g_lsa3_lock);
        auto it = g_lsa_local_sys_access.find(key);
        if (it == g_lsa_local_sys_access.end()) return ST_OBJECT_NAME_NOT_FOUND_;
        access = it->second;
    }
    if (!tt_poke(access_out, access)) return ST_ACCESS_VIOLATION_;
    return ST_SUCCESS_;
}

static WINAPI LONG tt_LsaQueryLocalSystemAccessAll(ULONG *count_out, void **entries_out)
{
    SaveLastError save_le;
    if (!count_out || !entries_out) return ST_INVALID_PARAMETER_;
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(count_out, sizeof(ULONG), &pst)) return (LONG)pst;
    if (!tt_probe_write_range(entries_out, sizeof(void *), &pst)) return (LONG)pst;
    if (!tt_poke(count_out, (ULONG)0)) return ST_ACCESS_VIOLATION_;
    if (!tt_poke(entries_out, (void *)nullptr)) return ST_ACCESS_VIOLATION_;
    std::vector<std::pair<std::vector<BYTE>, ULONG>> snap;
    {
        tt::ScopedLock lk(g_lsa3_lock);
        if (!g_lsa_local_sys_access.empty()) {
            if (!tt::try_vec_grow(snap, g_lsa_local_sys_access.size())) return ST_NO_MEMORY_;
            for (const auto &kv : g_lsa_local_sys_access) {
                std::vector<BYTE> kc;
                if (!kv.first.empty()) {
                    if (!tt::try_vec_grow(kc, kv.first.size())) return ST_NO_MEMORY_;
                    kc.assign(kv.first.begin(), kv.first.end());
                }
                snap.emplace_back(std::move(kc), kv.second);
            }
        }
    }
    if (snap.empty()) return ST_SUCCESS_;
    struct LSA_LSA_ENTRY_ { void *Sid; ULONG Access; };
    size_t arr_raw = 0, arr_sz = 0, total = 0;
    if (!tt::checked_mul(snap.size(), sizeof(LSA_LSA_ENTRY_), &arr_raw) ||
        !align8_checked(arr_raw, &arr_sz))
        return ST_NO_MEMORY_;
    total = arr_sz;
    for (const auto &kv : snap) {
        size_t sid_sz = 0;
        if (!align8_checked(kv.first.size(), &sid_sz) || !tt::checked_add(total, sid_sz, &total))
            return ST_NO_MEMORY_;
    }
    BYTE *blk = (BYTE *)tt_heap_alloc(total, true);
    if (!blk) return ST_NO_MEMORY_;
    auto *arr = (LSA_LSA_ENTRY_ *)blk;
    BYTE *p = blk + arr_sz;
    for (size_t i = 0; i < snap.size(); i++) {
        memcpy(p, snap[i].first.data(), snap[i].first.size());
        arr[i].Sid = p;
        arr[i].Access = snap[i].second;
        p += align8(snap[i].first.size());
    }
    if (!tt_mem_writable(count_out, sizeof(ULONG)) || !tt_mem_writable(entries_out, sizeof(void *)) ||
        !tt_poke(count_out, (ULONG)snap.size())) {
        tt_heap_free(blk);
        return ST_ACCESS_VIOLATION_;
    }
    if (!tt_poke(entries_out, (void *)blk)) {
        (void)tt_poke(count_out, (ULONG)0);
        tt_heap_free(blk);
        return ST_ACCESS_VIOLATION_;
    }
    return ST_SUCCESS_;
}

static WINAPI DWORD tt_RemoteRegQueryMultipleValuesWrapper(HANDLE hKey, void *val_list, DWORD num_vals,
                                                           WCHAR *lpValueBuf, DWORD *ldwTotsize)
{
    static void *s_rqmv;
    typedef LONG (WINAPI *fn_t)(HANDLE, void *, DWORD, WCHAR *, DWORD *);
    auto pFn = (fn_t)tt_cached_builtin(&s_rqmv, "advapi32", "RegQueryMultipleValuesW");
    if (!pFn) return ERR_INVALID_PARAMETER_;
    return (DWORD)pFn(hKey, val_list, num_vals, lpValueBuf, ldwTotsize);
}

static WINAPI DWORD tt_RemoteRegQueryMultipleValues2Wrapper(HANDLE hKey, void *val_list, DWORD num_vals,
                                                            WCHAR *lpValueBuf, DWORD *ldwTotsize, DWORD *ldwRequiredSize)
{
    if (ldwRequiredSize) {
        NTSTATUS pst = 0;
        if (!tt_probe_write_range(ldwRequiredSize, sizeof(DWORD), &pst)) return 998u /* ERROR_NOACCESS */;
        *ldwRequiredSize = 0;
    }
    DWORD rc = tt_RemoteRegQueryMultipleValuesWrapper(hKey, val_list, num_vals, lpValueBuf, ldwTotsize);
    if (ldwRequiredSize && ldwTotsize && tt_mem_readable(ldwTotsize, sizeof(DWORD))) {
        DWORD sz = 0;
        memcpy(&sz, ldwTotsize, sizeof sz);
        *ldwRequiredSize = sz;
    }
    return rc;
}

/* ================================================================== Exports */

TT_EXPORTS("advapi32", advapi32_lsa_efs_safer,
    /* 1. LSA Account / TrustedDomain / DomainPolicy / CAP / Security (27) */
    TT_X(LsaAddPrivilegesToAccount),
    TT_X(LsaCreateAccount),
    TT_X(LsaCreateTrustedDomain),
    TT_X(LsaEnumeratePrivileges),
    TT_X(LsaEnumeratePrivilegesOfAccount),
    TT_X(LsaGetAppliedCAPIDs),
    TT_X(LsaGetQuotasForAccount),
    TT_X(LsaGetRemoteUserName),
    TT_X(LsaGetSystemAccessAccount),
    TT_X(LsaLookupPrivilegeValue),
    TT_X(LsaManageSidNameMapping),
    TT_X(LsaOpenAccount),
    TT_X(LsaOpenPolicySce),
    TT_X(LsaOpenTrustedDomain),
    TT_X(LsaQueryCAPs),
    TT_X(LsaQueryDomainInformationPolicy),
    TT_X(LsaQueryForestTrustInformation),
    TT_X(LsaQueryInfoTrustedDomain),
    TT_X(LsaQuerySecurityObject),
    TT_X(LsaRemovePrivilegesFromAccount),
    TT_X(LsaSetCAPs),
    TT_X(LsaSetDomainInformationPolicy),
    TT_X(LsaSetForestTrustInformation),
    TT_X(LsaSetInformationTrustedDomain),
    TT_X(LsaSetQuotasForAccount),
    TT_X(LsaSetSecurityObject),
    TT_X(LsaSetSystemAccessAccount),
    /* 2. Logon / Cred / MSChap (6) */
    TT_X(LogonUserExA),
    TT_X(LogonUserExW),
    TT_X(CredRenameA),
    TT_X(CredRenameW),
    TT_X(MSChapSrvChangePassword),
    TT_X(MSChapSrvChangePassword2),
    /* 3. Safer / CodeAuthz SRP (18) */
    TT_X(SaferGetLevelInformation),
    TT_X(SaferRecordEventLogEntry),
    TT_X(SaferSetPolicyInformation),
    TT_X(CloseCodeAuthzLevel),
    TT_X(ComputeAccessTokenFromCodeAuthzLevel),
    TT_X(CreateCodeAuthzLevel),
    TT_X(GetInformationCodeAuthzLevelW),
    TT_X(GetInformationCodeAuthzPolicyW),
    TT_X(IdentifyCodeAuthzLevelW),
    TT_X(SaferiChangeRegistryScope),
    TT_X(SaferiCompareTokenLevels),
    TT_X(SaferiIsDllAllowed),
    TT_X(SaferiPopulateDefaultsInRegistry),
    TT_X(SaferiRecordEventLogEntry),
    TT_X(SaferiReplaceProcessThreadTokens),
    TT_X(SaferiSearchMatchingHashRules),
    TT_X(SetInformationCodeAuthzLevelW),
    TT_X(SetInformationCodeAuthzPolicyW),
    /* 4. EFS (18) */
    TT_X(AddUsersToEncryptedFile),
    TT_X(AddUsersToEncryptedFileEx),
    TT_X(DuplicateEncryptionInfoFile),
    TT_X(EncryptedFileKeyInfo),
    TT_X(EncryptionDisable),
    TT_X(FlushEfsCache),
    TT_X(FreeEncryptedFileKeyInfo),
    TT_X(FreeEncryptedFileMetadata),
    TT_X(FreeEncryptionCertificateHashList),
    TT_X(GetEncryptedFileMetadata),
    TT_X(QueryRecoveryAgentsOnEncryptedFile),
    TT_X(QueryUsersOnEncryptedFile),
    TT_X(RemoveUsersFromEncryptedFile),
    TT_X(SetEncryptedFileMetadata),
    TT_X(SetUserFileEncryptionKey),
    TT_X(SetUserFileEncryptionKeyEx),
    TT_X(UsePinForEncryptedFilesA),
    TT_X(UsePinForEncryptedFilesW),
    /* 5. AppMgmt (6) */
    TT_X(GetLocalManagedApplicationData),
    TT_X(GetLocalManagedApplications),
    TT_X(GetManagedApplicationCategories),
    TT_X(GetManagedApplications),
    TT_X(InstallApplication),
    TT_X(UninstallApplication),
    /* 6. Windows 10/11/26100 LSA & RemoteReg completion (17) */
    TT_X(LsaConfigureAutoLogonCredentials),
    TT_X(LsaDisableUserArso),
    TT_X(LsaEnableUserArso),
    TT_X(LsaGetDeviceRegistrationInfo),
    TT_X(LsaInvokeTrustScanner),
    TT_X(LsaIsUserArsoAllowed),
    TT_X(LsaIsUserArsoEnabled),
    TT_X(LsaProfileDeleted),
    TT_X(LsaPurgeLocalSystemAccessTable),
    TT_X(LsaQueryForestTrustInformation2),
    TT_X(LsaQueryLocalSystemAccess),
    TT_X(LsaQueryLocalSystemAccessAll),
    TT_X(LsaSetForestTrustInformation2),
    TT_X(LsaSetLocalSystemAccess),
    TT_X(LsaValidateProcUniqueLuid),
    TT_X(RemoteRegQueryMultipleValuesWrapper),
    TT_X(RemoteRegQueryMultipleValues2Wrapper))
