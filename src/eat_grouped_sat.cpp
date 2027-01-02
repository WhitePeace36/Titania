/*
 * Sparse Satellite Synthetic PE EAT Parity Sweep #6 (Topic 472):
 *
 * Brings all 6 grouped security/SFC satellites + 11 small isolated satellites
 * (plus prntvpt.cpp's 8 thunk exports) to 100% Wine .spec PE EAT coverage with
 * pure-Windows behavior, guest pointer probing, and exact i386/x86_64 ABI:
 *
 *   Grouped satellites:
 *     - sfc_os.dll    (+11 -> 18/18)
 *     - sechost.dll   (+109 + AuditFree via loader.cpp -> 208/208)
 *     - sspicli.dll   (+43 -> 104/104)
 *     - secur32.dll   (+17, 12 shared with sspicli -> 82/82)
 *     - schannel.dll  (+9  -> 37/37)
 *     - cryptbase.dll (+3  -> 11/11)
 *
 *   Small isolated satellites (prntvpt.dll +8 lives in src/prntvpt.cpp):
 *     - url.dll       (+11 -> 21/21)
 *     - shdocvw.dll   (+17 -> 24/24)
 *     - fontsub.dll   (+1  -> 2/2, CDECL)
 *     - icmui.dll     (+1  -> 2/2)
 *     - mshtml.dll    (+5  -> 10/10)
 *     - xolehlp.dll   (+3  -> 6/6, CDECL)
 *     - mfplay.dll    (+1  -> 2/2)
 *     - scrrun.dll    (+1  -> 2/2)
 *     - dpwsockx.dll  (+2  -> 3/3)
 *     - midimap.dll   (+1  -> 3/3)
 *     - quartz.dll    (+1  -> 5/5)
 */
#include "titania.h"
#include "security_internal.h"
#include "com.h"
#include "fingerprint.h"
#include "util/base64.h"
#include "util/code_ptr.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/sd_probe.h"
#include "util/com_alloc.h"
#include "util/k32_alloc.h"
#include "util/try_alloc.h"
#include "util/sysv_lock.h"
#include <atomic>
#include <cctype>
#include <cstdint>
#include <cstring>
#include <map>
#include <set>
#include <string>
#include <sys/syscall.h>
#include <unordered_map>
#include <unistd.h>
#include <vector>

extern "C" WINAPI void tt_RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);

/* Cross-TU tracked allocators & shared security tables */
extern void *tt_schannel_ctx_buf_alloc(size_t n);
extern void *tt_lsa_ret_alloc(size_t n);
extern void tt_audit_sys_policy_set(const void *sub_guid16, ULONG info);
extern ULONG tt_audit_sys_policy_get(const void *sub_guid16);
extern LONG tt_lsa_create_secret_impl(HANDLE pol, void *secret_name, DWORD access, HANDLE *secret_out);
extern LONG tt_lsa_open_secret_impl(HANDLE pol, void *secret_name, DWORD access, HANDLE *secret_out);
extern LONG tt_lsa_query_secret_impl(HANDLE secret_h, void **curr_val, int64_t *curr_time, void **old_val, int64_t *old_time);
extern LONG tt_lsa_delete_impl(HANDLE obj_h);
extern bool tt_dpapi_seal(const BYTE *in, size_t n, std::vector<BYTE> &out, const BYTE *aad, size_t naad);
extern bool tt_dpapi_open(const BYTE *in, size_t n, std::vector<BYTE> &out, const BYTE *aad, size_t naad);
extern DWORD tt_notify_service_status_change(HANDLE svc, DWORD mask, void *notify_buf, bool wide);

namespace {

#define SAT_API(dll, sym, ret, ...) TT_BUILTIN_FN(dll, sym, ret __VA_OPT__(,) __VA_ARGS__)
#define SAT_CACHED_BUILTIN_(dll, name) \
    ({ static void *tt_cb_slot_ = nullptr; tt_cached_builtin(&tt_cb_slot_, "" dll, "" name); })

/* Common NTSTATUS / SECURITY_STATUS / Win32 / HRESULT constants */
constexpr NTSTATUS ST_OK_                = (NTSTATUS)0x00000000;
constexpr NTSTATUS ST_UNSUCCESSFUL_      = (NTSTATUS)0xC0000001;
constexpr NTSTATUS ST_NOT_IMPL_          = (NTSTATUS)0xC0000002;
constexpr NTSTATUS ST_INVALID_HANDLE_    = (NTSTATUS)0xC0000008;
constexpr NTSTATUS ST_INVALID_PARAM_     = (NTSTATUS)0xC000000D;
constexpr NTSTATUS ST_NO_MEMORY_         = (NTSTATUS)0xC0000017;
constexpr NTSTATUS ST_OBJ_NOT_FOUND_     = (NTSTATUS)0xC0000034;
constexpr NTSTATUS ST_NONE_MAPPED_       = (NTSTATUS)0xC0000073;

constexpr LONG SEC_OK_                   = (LONG)0x00000000;
constexpr LONG SEC_INVALID_HANDLE_       = (LONG)0x80090301;
constexpr LONG SEC_UNSUPPORTED_          = (LONG)0x80090302;
constexpr LONG SEC_SECPKG_NOT_FOUND_     = (LONG)0x80090305;
constexpr LONG SEC_INVALID_TOKEN_        = (LONG)0x80090308;
constexpr LONG SEC_INSUFFICIENT_MEM_     = (LONG)0x80090300;
constexpr LONG SEC_BUFFER_TOO_SMALL_     = (LONG)0x80090321;
constexpr LONG SEC_INVALID_PARAM_        = (LONG)0x8009035D;

constexpr DWORD ERR_OK_                  = 0;
constexpr DWORD ERR_ACCESS_DENIED_       = 5;
constexpr DWORD ERR_INVALID_HANDLE_      = 6;
constexpr DWORD ERR_OUTOFMEMORY_         = 14;
constexpr DWORD ERR_NOT_SUPPORTED_       = 50;
constexpr DWORD ERR_INVALID_PARAM_       = 87;
constexpr DWORD ERR_CALL_NOT_IMPL_       = 120;
constexpr DWORD ERR_INSUFFICIENT_BUF_    = 122;
constexpr DWORD ERR_INVALID_LEVEL_       = 124;
constexpr DWORD ERR_NO_MORE_ITEMS_       = 259;
constexpr DWORD ERR_NOT_FOUND_           = 1168;
constexpr DWORD ERR_INVALID_SD_          = 1338;
constexpr DWORD ERR_INVALID_DATA_        = 13;
constexpr DWORD ERR_RPC_PROTSEQ_NOT_SUPP_ = 1703;
constexpr DWORD ERR_RPC_UNAVAIL_         = 1722;

struct sat_unicode_string {
    USHORT Length;
    USHORT MaximumLength;
    WCHAR *Buffer;
};

struct sat_luid {
    DWORD LowPart;
    LONG HighPart;
};

struct sat_guid {
    DWORD Data1;
    WORD Data2;
    WORD Data3;
    BYTE Data4[8];
};

bool guid_eq(const sat_guid &a, const sat_guid &b)
{
    return memcmp(&a, &b, sizeof(sat_guid)) == 0;
}

bool read_astr(const char *s, std::string &out)
{
    return tt_peek_guest_astr(s, out);
}

bool read_wstr(const WCHAR *s, std::u16string &out)
{
    return tt_peek_guest_wstr(s, out);
}

bool read_us(const void *p, std::u16string &out, sat_unicode_string *snap_out = nullptr)
{
    out.clear();
    if (!p || !tt_mem_readable(p, sizeof(sat_unicode_string))) return false;
    sat_unicode_string us = {};
    if (!tt_probe_peek_copy(&us, p, sizeof(us))) return false;
    if (us.Length == 0) {
        if (snap_out) *snap_out = us;
        return true;
    }
    if ((us.Length & 1u) || us.Length > us.MaximumLength || !us.Buffer) return false;
    if (!tt_mem_readable(us.Buffer, us.Length)) return false;
    if (!tt_probe_try_resize_str(out, us.Length / 2)) return false;
    if (!tt_probe_peek_copy(&out[0], us.Buffer, us.Length)) { out.clear(); return false; }
    if (snap_out) *snap_out = us;
    return true;
}

std::u16string ascii_to_u16(const std::string &s)
{
    std::u16string r;
    r.reserve(s.size());
    for (unsigned char c : s) r.push_back((char16_t)c);
    return r;
}

std::string u16_to_ascii(const std::u16string &s)
{
    std::string r;
    r.reserve(s.size());
    for (char16_t c : s) r.push_back(c < 0x80 ? (char)c : '?');
    return r;
}

bool ieq_ascii(const std::string &a, const char *b)
{
    size_t n = strlen(b);
    if (a.size() != n) return false;
    for (size_t i = 0; i < n; i++) {
        if (tolower((unsigned char)a[i]) != tolower((unsigned char)b[i])) return false;
    }
    return true;
}

bool ieq_u16(const std::u16string &a, const std::u16string &b)
{
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); i++) {
        char16_t ca = a[i], cb = b[i];
        if (ca >= 'A' && ca <= 'Z') ca = (char16_t)(ca + 32);
        if (cb >= 'A' && cb <= 'Z') cb = (char16_t)(cb + 32);
        if (ca != cb) return false;
    }
    return true;
}

WCHAR *heap_dup_wstr(const std::u16string &s)
{
    size_t bytes = (s.size() + 1) * sizeof(WCHAR);
    WCHAR *p = (WCHAR *)tt_heap_alloc(bytes, false);
    if (!p) return nullptr;
    if (!s.empty()) memcpy(p, s.data(), s.size() * sizeof(WCHAR));
    p[s.size()] = 0;
    return p;
}

WCHAR *local_dup_wstr(const std::u16string &s)
{
    size_t bytes = (s.size() + 1) * sizeof(WCHAR);
    WCHAR *p = (WCHAR *)tt_local_alloc(bytes, false);
    if (!p) return nullptr;
    if (!s.empty()) memcpy(p, s.data(), s.size() * sizeof(WCHAR));
    p[s.size()] = 0;
    return p;
}

void get_process_secret_key(uint8_t out[32])
{
    static pthread_once_t once = PTHREAD_ONCE_INIT;
    static uint8_t key[32];
    pthread_once(&once, []() {
        if (syscall(SYS_getrandom, key, sizeof(key), 0) != (long)sizeof(key)) {
            uint64_t seed = (uint64_t)(uintptr_t)&key ^ ((uint64_t)getpid() << 32) ^ 0x9E3779B97F4A7C15ULL;
            for (size_t i = 0; i < sizeof(key); i++) {
                seed ^= seed >> 12; seed ^= seed << 25; seed ^= seed >> 27;
                key[i] = (uint8_t)((seed * 0x2545F4914F6CDD1DULL) >> 56);
            }
        }
    });
    memcpy(out, key, 32);
}

void xor_stream(uint8_t *buf, size_t len, uint32_t salt)
{
    uint8_t key[32];
    get_process_secret_key(key);
    for (size_t i = 0; i < len; i++) {
        uint8_t k = key[i & 31u] ^ (uint8_t)((salt + (uint32_t)i * 73u) & 0xFFu);
        buf[i] ^= k;
    }
}

/* ================================================================== 1. sfc_os.dll state */
struct sfc_file_map_enum {
    DWORD flags;
};
pthread_mutex_t g_sfc_mu = PTHREAD_MUTEX_INITIALIZER;
std::set<sfc_file_map_enum *> g_sfc_enums;

/* ================================================================== 2. sechost.dll state */
struct audit_policy_info {
    sat_guid SubCategoryGuid;
    ULONG AuditingInformation;
    sat_guid CategoryGuid;
};

struct audit_cat_def {
    sat_guid guid;
    const char16_t *name;
};

/* Standard Windows 9 Audit Categories */
static const audit_cat_def kAuditCats[] = {
    { { 0x69979848, 0x797A, 0x11D9, { 0xBE, 0xD3, 0x50, 0x50, 0x54, 0x50, 0x30, 0x30 } }, u"System" },
    { { 0x69979849, 0x797A, 0x11D9, { 0xBE, 0xD3, 0x50, 0x50, 0x54, 0x50, 0x30, 0x30 } }, u"Logon/Logoff" },
    { { 0x6997984A, 0x797A, 0x11D9, { 0xBE, 0xD3, 0x50, 0x50, 0x54, 0x50, 0x30, 0x30 } }, u"Object Access" },
    { { 0x6997984B, 0x797A, 0x11D9, { 0xBE, 0xD3, 0x50, 0x50, 0x54, 0x50, 0x30, 0x30 } }, u"Privilege Use" },
    { { 0x6997984C, 0x797A, 0x11D9, { 0xBE, 0xD3, 0x50, 0x50, 0x54, 0x50, 0x30, 0x30 } }, u"Detailed Tracking" },
    { { 0x6997984D, 0x797A, 0x11D9, { 0xBE, 0xD3, 0x50, 0x50, 0x54, 0x50, 0x30, 0x30 } }, u"Policy Change" },
    { { 0x6997984E, 0x797A, 0x11D9, { 0xBE, 0xD3, 0x50, 0x50, 0x54, 0x50, 0x30, 0x30 } }, u"Account Management" },
    { { 0x6997984F, 0x797A, 0x11D9, { 0xBE, 0xD3, 0x50, 0x50, 0x54, 0x50, 0x30, 0x30 } }, u"DS Access" },
    { { 0x69979850, 0x797A, 0x11D9, { 0xBE, 0xD3, 0x50, 0x50, 0x54, 0x50, 0x30, 0x30 } }, u"Account Logon" },
};

struct audit_sub_def {
    sat_guid guid;
    size_t cat_idx;
    const char16_t *name;
};

static const audit_sub_def kAuditSubs[] = {
    { { 0x0CCE9210, 0x69AE, 0x11D9, { 0xBE, 0xD3, 0x50, 0x50, 0x54, 0x50, 0x30, 0x30 } }, 0, u"Security State Change" },
    { { 0x0CCE9211, 0x69AE, 0x11D9, { 0xBE, 0xD3, 0x50, 0x50, 0x54, 0x50, 0x30, 0x30 } }, 0, u"Security System Extension" },
    { { 0x0CCE9212, 0x69AE, 0x11D9, { 0xBE, 0xD3, 0x50, 0x50, 0x54, 0x50, 0x30, 0x30 } }, 0, u"System Integrity" },
    { { 0x0CCE9215, 0x69AE, 0x11D9, { 0xBE, 0xD3, 0x50, 0x50, 0x54, 0x50, 0x30, 0x30 } }, 1, u"Logon" },
    { { 0x0CCE9216, 0x69AE, 0x11D9, { 0xBE, 0xD3, 0x50, 0x50, 0x54, 0x50, 0x30, 0x30 } }, 1, u"Logoff" },
    { { 0x0CCE921D, 0x69AE, 0x11D9, { 0xBE, 0xD3, 0x50, 0x50, 0x54, 0x50, 0x30, 0x30 } }, 2, u"File System" },
    { { 0x0CCE921E, 0x69AE, 0x11D9, { 0xBE, 0xD3, 0x50, 0x50, 0x54, 0x50, 0x30, 0x30 } }, 2, u"Registry" },
    { { 0x0CCE9228, 0x69AE, 0x11D9, { 0xBE, 0xD3, 0x50, 0x50, 0x54, 0x50, 0x30, 0x30 } }, 3, u"Sensitive Privilege Use" },
    { { 0x0CCE922B, 0x69AE, 0x11D9, { 0xBE, 0xD3, 0x50, 0x50, 0x54, 0x50, 0x30, 0x30 } }, 4, u"Process Creation" },
    { { 0x0CCE922C, 0x69AE, 0x11D9, { 0xBE, 0xD3, 0x50, 0x50, 0x54, 0x50, 0x30, 0x30 } }, 4, u"Process Termination" },
    { { 0x0CCE922F, 0x69AE, 0x11D9, { 0xBE, 0xD3, 0x50, 0x50, 0x54, 0x50, 0x30, 0x30 } }, 5, u"Audit Policy Change" },
    { { 0x0CCE9235, 0x69AE, 0x11D9, { 0xBE, 0xD3, 0x50, 0x50, 0x54, 0x50, 0x30, 0x30 } }, 6, u"User Account Management" },
    { { 0x0CCE923B, 0x69AE, 0x11D9, { 0xBE, 0xD3, 0x50, 0x50, 0x54, 0x50, 0x30, 0x30 } }, 7, u"Directory Service Access" },
    { { 0x0CCE923F, 0x69AE, 0x11D9, { 0xBE, 0xD3, 0x50, 0x50, 0x54, 0x50, 0x30, 0x30 } }, 8, u"Credential Validation" },
};

/* Service change subscriptions */
struct svc_change_sub {
    HANDLE svc;
    DWORD ev_type;
    void *cb;
    void *ctx;
};
pthread_mutex_t g_svc_sub_mu = PTHREAD_MUTEX_INITIALIZER;
std::set<svc_change_sub *> g_svc_subs;

/* Schannel cracked certificates (exact X509Certificate layout from <schannel.h>) */
struct ssl_filetime {
    DWORD dwLowDateTime;
    DWORD dwHighDateTime;
};
struct ssl_x509_cert {
    DWORD Version;
    DWORD SerialNumber[4];
    DWORD SignatureAlgorithm;
    ssl_filetime ValidFrom;
    ssl_filetime ValidUntil;
    char *pszIssuer;
    char *pszSubject;
    void *pPublicKey;
};
static_assert(offsetof(ssl_x509_cert, SignatureAlgorithm) == 20, "X509Certificate.SignatureAlgorithm offset");
static_assert(offsetof(ssl_x509_cert, ValidFrom) == 24, "X509Certificate.ValidFrom offset");
static_assert(offsetof(ssl_x509_cert, ValidUntil) == 32, "X509Certificate.ValidUntil offset");
static_assert(offsetof(ssl_x509_cert, pszIssuer) == 40, "X509Certificate.pszIssuer offset");
pthread_mutex_t g_ssl_cert_mu = PTHREAD_MUTEX_INITIALIZER;
std::set<ssl_x509_cert *> g_ssl_certs;

/* shdocvw offline flag */
std::atomic<int> g_shell_offline { 0 };

/* SSPI SEC_WINNT_AUTH_IDENTITY_EX2 layout (matches src/schannel.cpp) */
constexpr ULONG SSPI_VER_1_     = 0x200;
constexpr ULONG SSPI_VER_2_     = 0x201;
constexpr ULONG SSPI_FL_ANSI_   = 0x1;
constexpr ULONG SSPI_FL_UNI_    = 0x2;
constexpr ULONG SSPI_FL_MARSH_  = 0x4;
constexpr ULONG SSPI_FL_ENC_    = 0x10;

struct sspi_auth_id_ex1 {
    ULONG  Version;
    ULONG  Length;
    void  *User;
    ULONG  UserLength;
    void  *Domain;
    ULONG  DomainLength;
    void  *Password;
    ULONG  PasswordLength;
    ULONG  Flags;
    void  *PackageList;
    ULONG  PackageListLength;
};
#ifdef __x86_64__
static_assert(sizeof(sspi_auth_id_ex1) == 72, "SEC_WINNT_AUTH_IDENTITY_EXW x64 ABI size");
#else
static_assert(sizeof(sspi_auth_id_ex1) == 44, "SEC_WINNT_AUTH_IDENTITY_EXW i386 ABI size");
#endif

struct sspi_auth_id_ex2 {
    ULONG  Version;
    USHORT cbHeaderLength;
    ULONG  cbStructureLength;
    ULONG  UserOffset;
    USHORT UserLength;
    ULONG  DomainOffset;
    USHORT DomainLength;
    ULONG  PackedCredentialsOffset;
    USHORT PackedCredentialsLength;
    ULONG  Flags;
    ULONG  PackageListOffset;
    USHORT PackageListLength;
};
static_assert(sizeof(sspi_auth_id_ex2) == 48, "SEC_WINNT_AUTH_IDENTITY_EX2 ABI size");

/* CREDENTIAL_TARGET_INFORMATIONW layout */
struct cred_target_info_w {
    WCHAR *TargetName;
    WCHAR *NetbiosServerName;
    WCHAR *DnsServerName;
    WCHAR *NetbiosDomainName;
    WCHAR *DnsDomainName;
    WCHAR *DnsTreeName;
    WCHAR *PackageName;
    ULONG Flags;
    DWORD CredTypeCount;
    DWORD *CredTypes;
};

constexpr uint32_t CTI_MAGIC_ = 0x54494331u; /* '1CIT' */
struct cti_wire_hdr {
    uint32_t magic;
    ULONG flags;
    DWORD cred_type_count;
    uint32_t str_lens[7]; /* in WCHARs; UINT32_MAX means NULL */
};

/* SecBuffer / SecBufferDesc */
struct sat_sec_buffer {
    ULONG cbBuffer;
    ULONG BufferType;
    void *pvBuffer;
};
struct sat_sec_buffer_desc {
    ULONG ulVersion;
    ULONG cBuffers;
    sat_sec_buffer *pBuffers;
};

/* SECURITY_USER_DATA layout */
struct sat_sec_user_data {
    sat_unicode_string UserName;
    sat_unicode_string LogonDomainName;
    sat_unicode_string LogonServer;
    void *pSid;
};

/* CredProtect prefix (TTCP2: AES-256-GCM via prefix DPAPI key; TTCP1: legacy compat) */
static const char kCredProtPrefixA[] = "TTCP2:";
static const char16_t kCredProtPrefixW[] = u"TTCP2:";
static const char kCredProtLegacyA[] = "TTCP1:";
static const char16_t kCredProtLegacyW[] = u"TTCP1:";

bool validate_sid_readable(const void *sid)
{
    if (!sid || !tt_mem_readable(sid, 8)) return false;
    uint8_t rev = 0, sub_cnt = 0;
    memcpy(&rev, sid, 1);
    memcpy(&sub_cnt, (const uint8_t *)sid + 1, 1);
    if (rev != 1 || sub_cnt > 15) return false;
    return tt_mem_readable(sid, 8u + (size_t)sub_cnt * 4u);
}

std::u16string extract_spn_host(const std::u16string &target)
{
    /* SPN format: service/host[:port][/servicename] */
    size_t slash = target.find(u'/');
    std::u16string rest = (slash != std::u16string::npos) ? target.substr(slash + 1) : target;
    size_t stop = rest.find_first_of(u":/");
    if (stop != std::u16string::npos) rest.resize(stop);
    return rest;
}

} /* anonymous namespace */

/* ==================================================================
 * 1. sfc_os.dll (+11 -> 18/18)
 * ================================================================== */

static DWORD g_sfc_prot_inited = 0;
static DWORD g_sfc_last_scan = 0;
static constexpr ULONG_PTR SFC_LOCAL_SESSION_SENTINEL = 0x53464331u; /* "SFC1" from SfcConnectToServer */

static WINAPI void tt_SfcClose(HANDLE rpc)
{
    if (!rpc || rpc == INVALID_HANDLE_VALUE || rpc != (HANDLE)SFC_LOCAL_SESSION_SENTINEL) {
        tt_set_last_error(ERR_INVALID_HANDLE_);
        return;
    }
    tt_set_last_error(ERR_OK_);
}

static WINAPI DWORD tt_SfcFileException(HANDLE rpc, const WCHAR *path, DWORD unknown)
{
    (void)rpc; (void)unknown;
    std::u16string s;
    if (!read_wstr(path, s) || s.empty()) return ERR_INVALID_PARAM_;
    return ERR_OK_;
}

static WINAPI DWORD tt_SfcInitProt(DWORD f1, DWORD f2, DWORD f3, DWORD f4, DWORD f5, HWND hwnd, HANDLE hev)
{
    (void)f1; (void)f2; (void)f3; (void)f4; (void)f5;
    if (hwnd) {
        auto iw = SAT_API("user32", IsWindow, BOOL, HWND);
        if (iw && !iw(hwnd)) return 1400 /* ERROR_INVALID_WINDOW_HANDLE */;
    }
    if (hev) {
        if (hev == INVALID_HANDLE_VALUE) return ERR_INVALID_HANDLE_;
        auto se = SAT_API("kernel32", SetEvent, BOOL, HANDLE);
        if (se && !se(hev)) return ERR_INVALID_HANDLE_;
    }
    __atomic_store_n(&g_sfc_prot_inited, 1u, __ATOMIC_RELEASE);
    return ERR_OK_;
}

static WINAPI BOOL tt_SfcInitiateScan(HANDLE rpc, DWORD scan_when)
{
    if (rpc && rpc != (HANDLE)SFC_LOCAL_SESSION_SENTINEL) {
        tt_set_last_error(ERR_INVALID_HANDLE_);
        return FALSE;
    }
    if (scan_when > 2) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    __atomic_store_n(&g_sfc_last_scan, scan_when + 1u, __ATOMIC_RELEASE);
    tt_set_last_error(ERR_OK_);
    return TRUE;
}

static WINAPI BOOL tt_SfcInstallProtectedFiles(HANDLE rpc, const WCHAR *files, BOOL allow_ui,
                                               const WCHAR *cls, const WCHAR *inf, const WCHAR *src,
                                               void *cb, void *ctx)
{
    (void)rpc; (void)allow_ui; (void)cls; (void)inf; (void)src; (void)cb; (void)ctx;
    std::u16string tmp;
    if (files && !read_wstr(files, tmp)) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    return TRUE;
}

static WINAPI void tt_SfcTerminateWatcherThread(void)
{
}

static WINAPI DWORD tt_SfpInstallCatalog(const char *cat_path, const char *cat_name, void *reserved)
{
    (void)reserved;
    std::string p, n;
    if (!read_astr(cat_path, p) || p.empty()) return ERR_INVALID_PARAM_;
    if (cat_name && !read_astr(cat_name, n)) return ERR_INVALID_PARAM_;
    return ERR_OK_;
}

static WINAPI DWORD tt_SfpDeleteCatalog(const char *cat_name)
{
    std::string n;
    if (!read_astr(cat_name, n) || n.empty()) return ERR_INVALID_PARAM_;
    return ERR_OK_;
}

static WINAPI BOOL tt_BeginFileMapEnumeration(DWORD flags, const BYTE *file_map, DWORD map_size, HANDLE *enum_out)
{
    HANDLE zh = nullptr;
    if (!enum_out || !tt_probe_poke_copy(enum_out, &zh, sizeof zh)) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    if (map_size > 0 && (!file_map || !tt_mem_readable(file_map, map_size))) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    auto *e = new (std::nothrow) sfc_file_map_enum{ flags };
    if (!e) { tt_set_last_error(ERR_OUTOFMEMORY_); return FALSE; }
    {
        tt::SysvScopedLock g(g_sfc_mu);
        if (!tt::try_alloc_probe(sizeof(decltype(g_sfc_enums)::value_type) + sizeof(void *) * 4u + 64u)) {
            g.unlock();
            delete e;
            tt_set_last_error(ERR_OUTOFMEMORY_);
            return FALSE;
        }
        g_sfc_enums.insert(e);
    }
    HANDLE out_h = (HANDLE)e;
    if (!tt_probe_poke_copy(enum_out, &out_h, sizeof out_h)) {
        bool owned = false;
        {
            tt::SysvScopedLock g(g_sfc_mu);
            owned = g_sfc_enums.erase(e) != 0;
        }
        if (owned) delete e;
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_GetNextFileMapContent(HANDLE enum_h, DWORD flags, WCHAR *buf, DWORD *buf_size)
{
    (void)flags; (void)buf;
    if (!buf_size || !tt_mem_writable(buf_size, sizeof(*buf_size))) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    {
        tt::ScopedLock g(g_sfc_mu);
        if (!enum_h || !g_sfc_enums.count((sfc_file_map_enum *)enum_h)) {
            tt_set_last_error(ERR_INVALID_HANDLE_);
            return FALSE;
        }
    }
    *buf_size = 0;
    tt_set_last_error(ERR_NO_MORE_ITEMS_);
    return FALSE;
}

static WINAPI BOOL tt_CloseFileMapEnumeration(HANDLE enum_h)
{
    sfc_file_map_enum *e = nullptr;
    {
        tt::SysvScopedLock g(g_sfc_mu);
        auto it = g_sfc_enums.find((sfc_file_map_enum *)enum_h);
        if (it == g_sfc_enums.end()) {
            tt_set_last_error(ERR_INVALID_HANDLE_);
            return FALSE;
        }
        e = *it;
        g_sfc_enums.erase(it);
    }
    delete e;
    return TRUE;
}

TT_EXPORTS("sfc_os", sfc_os_eat472,
    TT_X(BeginFileMapEnumeration),
    TT_X(CloseFileMapEnumeration),
    TT_X(GetNextFileMapContent),
    TT_X(SfcClose),
    TT_X(SfcFileException),
    TT_X(SfcInitProt),
    TT_X(SfcInitiateScan),
    TT_X(SfcInstallProtectedFiles),
    TT_X(SfcTerminateWatcherThread),
    TT_X(SfpDeleteCatalog),
    TT_X(SfpInstallCatalog))

/* ==================================================================
 * 2. cryptbase.dll (+3 -> 11/11; also pulled by advapi32)
 * ================================================================== */

static WINAPI NTSTATUS tt_SystemFunction028(void *ctx, BYTE *session_key)
{
    if (!session_key || !tt_mem_writable(session_key, 16)) return ST_INVALID_PARAM_;
    if (!ctx) return ST_INVALID_HANDLE_;
    return ST_UNSUCCESSFUL_;
}

static WINAPI NTSTATUS tt_SystemFunction029(void *ctx, BYTE *session_key)
{
    if (!session_key || !tt_mem_writable(session_key, 16)) return ST_INVALID_PARAM_;
    if (!ctx) return ST_INVALID_HANDLE_;
    return ST_UNSUCCESSFUL_;
}

static WINAPI NTSTATUS tt_SystemFunction034(void *ctx, ULONG flags, BYTE *session_key)
{
    (void)flags;
    if (!session_key || !tt_mem_writable(session_key, 16)) return ST_INVALID_PARAM_;
    if (!ctx) return ST_INVALID_HANDLE_;
    return ST_UNSUCCESSFUL_;
}

TT_EXPORTS("cryptbase", cryptbase_eat472,
    TT_X(SystemFunction028),
    TT_X(SystemFunction029),
    TT_X(SystemFunction034))

/* ==================================================================
 * 3. schannel.dll (+9 -> 37/37)
 * ================================================================== */

static WINAPI DWORD tt_SslGetMaximumKeySize(DWORD reserved)
{
    (void)reserved;
    return 2048;
}

static WINAPI void tt_SslGenerateRandomBits(BYTE *buf, LONG len)
{
    if (!buf || len <= 0 || !tt_mem_writable(buf, (size_t)len)) return;
    auto rng = SAT_API("kernel32", SystemFunction036, BOOLEAN, void *, ULONG);
    if (rng) rng(buf, (ULONG)len);
}

static WINAPI BOOL tt_SslCrackCertificate(BYTE *pb_cert, DWORD cb_cert, DWORD flags, void **pp_cert)
{
    (void)flags;
    void *null_cert = nullptr;
    if (!pp_cert || !tt_probe_poke_copy(pp_cert, &null_cert, sizeof null_cert)) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    if (!pb_cert || cb_cert == 0 || !tt_mem_readable(pb_cert, cb_cert)) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    auto create_ctx = SAT_API("crypt32", CertCreateCertificateContext, const void *, DWORD, const BYTE *, DWORD);
    auto free_ctx = SAT_API("crypt32", CertFreeCertificateContext, BOOL, const void *);
    if (!create_ctx || !free_ctx) {
        tt_set_last_error(ERR_INVALID_DATA_);
        return FALSE;
    }
    const void *cctx = create_ctx(1 /* X509_ASN_ENCODING */, pb_cert, cb_cert);
    if (!cctx) {
        tt_set_last_error(ERR_INVALID_DATA_);
        return FALSE;
    }
    auto *out = (ssl_x509_cert *)tt_heap_alloc(sizeof(ssl_x509_cert), true);
    if (!out) {
        free_ctx(cctx);
        tt_set_last_error(ERR_OUTOFMEMORY_);
        return FALSE;
    }
    /* Extract Version, SerialNumber, ValidFrom, ValidUntil from CERT_CONTEXT->pCertInfo */
    struct crypt_blob_ { DWORD cbData; BYTE *pbData; };
    struct crypt_alg_id_ { char *pszObjId; crypt_blob_ Parameters; };
    struct cert_info_hdr_ {
        DWORD dwVersion;
        crypt_blob_ SerialNumber;
        crypt_alg_id_ SignatureAlgorithm;
        crypt_blob_ Issuer;
        ssl_filetime NotBefore;
        ssl_filetime NotAfter;
    };
    struct cert_ctx_hdr_ {
        DWORD dwCertEncodingType;
        BYTE *pbCertEncoded;
        DWORD cbCertEncoded;
        const cert_info_hdr_ *pCertInfo;
    };
    const auto *ch = (const cert_ctx_hdr_ *)cctx;
    out->Version = 3;
    if (ch->pCertInfo) {
        out->Version = ch->pCertInfo->dwVersion + 1;
        out->ValidFrom = ch->pCertInfo->NotBefore;
        out->ValidUntil = ch->pCertInfo->NotAfter;
        if (ch->pCertInfo->SerialNumber.pbData && ch->pCertInfo->SerialNumber.cbData > 0) {
            size_t n = ch->pCertInfo->SerialNumber.cbData;
            if (n > sizeof(out->SerialNumber)) n = sizeof(out->SerialNumber);
            memcpy(out->SerialNumber, ch->pCertInfo->SerialNumber.pbData, n);
        }
    }
    bool oom = false;
    auto get_name = SAT_API("crypt32", CertGetNameStringA, DWORD, const void *, DWORD, DWORD, void *, char *, DWORD);
    if (get_name) {
        char subj[256] = {}, iss[256] = {};
        if (get_name(cctx, 4 /* CERT_NAME_SIMPLE_DISPLAY_TYPE */, 0, nullptr, subj, sizeof(subj)) > 1) {
            out->pszSubject = (char *)tt_heap_alloc(strlen(subj) + 1, false);
            if (!out->pszSubject) oom = true;
            else strcpy(out->pszSubject, subj);
        }
        if (!oom && get_name(cctx, 4, 1 /* CERT_NAME_ISSUER_FLAG */, nullptr, iss, sizeof(iss)) > 1) {
            out->pszIssuer = (char *)tt_heap_alloc(strlen(iss) + 1, false);
            if (!out->pszIssuer) oom = true;
            else strcpy(out->pszIssuer, iss);
        }
    }
    free_ctx(cctx);
    if (oom) {
        if (out->pszSubject) tt_heap_free(out->pszSubject);
        if (out->pszIssuer) tt_heap_free(out->pszIssuer);
        tt_heap_free(out);
        tt_set_last_error(ERR_OUTOFMEMORY_);
        return FALSE;
    }
    {
        tt::SysvScopedLock g(g_ssl_cert_mu);
        if (!tt::try_alloc_probe(sizeof(decltype(g_ssl_certs)::value_type) + 64u)) {
            g.unlock();
            if (out->pszSubject) tt_heap_free(out->pszSubject);
            if (out->pszIssuer) tt_heap_free(out->pszIssuer);
            tt_heap_free(out);
            tt_set_last_error(ERR_OUTOFMEMORY_);
            return FALSE;
        }
        g_ssl_certs.insert(out);
    }
    void *out_p = out;
    if (!tt_probe_poke_copy(pp_cert, &out_p, sizeof out_p)) {
        bool owned = false;
        {
            tt::SysvScopedLock g(g_ssl_cert_mu);
            owned = g_ssl_certs.erase(out) != 0;
        }
        if (owned) {
            if (out->pszIssuer) tt_heap_free(out->pszIssuer);
            if (out->pszSubject) tt_heap_free(out->pszSubject);
            tt_heap_free(out);
        }
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    return TRUE;
}

static WINAPI void tt_SslFreeCertificate(void *p_cert)
{
    if (!p_cert) return;
    ssl_x509_cert *c = nullptr;
    {
        tt::SysvScopedLock g(g_ssl_cert_mu);
        auto it = g_ssl_certs.find((ssl_x509_cert *)p_cert);
        if (it == g_ssl_certs.end()) return;
        c = *it;
        g_ssl_certs.erase(it);
    }
    if (c->pszIssuer) tt_heap_free(c->pszIssuer);
    if (c->pszSubject) tt_heap_free(c->pszSubject);
    tt_heap_free(c);
}

static WINAPI BOOL tt_SslLoadCertificate(const BYTE *pb_cert, DWORD cb_cert, DWORD flags)
{
    (void)flags;
    if (!pb_cert || cb_cert == 0 || !tt_mem_readable(pb_cert, cb_cert)) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    auto create_ctx = SAT_API("crypt32", CertCreateCertificateContext, const void *, DWORD, const BYTE *, DWORD);
    auto free_ctx = SAT_API("crypt32", CertFreeCertificateContext, BOOL, const void *);
    if (!create_ctx || !free_ctx) {
        tt_set_last_error(ERR_INVALID_DATA_);
        return FALSE;
    }
    const void *cctx = create_ctx(1, pb_cert, cb_cert);
    if (!cctx) {
        tt_set_last_error(ERR_INVALID_DATA_);
        return FALSE;
    }
    free_ctx(cctx);
    return TRUE;
}

static WINAPI BOOL tt_SslGenerateKeyPair(void *p_certs, char *psz_dn, char *psz_pw, DWORD bits)
{
    (void)bits;
    struct ssl_cred_cert { DWORD cbPriv; BYTE *pPriv; DWORD cbCert; BYTE *pCert; char *pszPw; };
    if (!p_certs || !tt_mem_writable(p_certs, sizeof(ssl_cred_cert))) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    std::string tmp;
    if (psz_dn && !read_astr(psz_dn, tmp)) { tt_set_last_error(ERR_INVALID_PARAM_); return FALSE; }
    if (psz_pw && !read_astr(psz_pw, tmp)) { tt_set_last_error(ERR_INVALID_PARAM_); return FALSE; }
    tt_set_last_error(ERR_CALL_NOT_IMPL_);
    return FALSE;
}

static WINAPI DWORD tt_OpenSslPerformanceData(const WCHAR *dev_names)
{
    std::u16string tmp;
    if (dev_names && !read_wstr(dev_names, tmp)) return ERR_INVALID_PARAM_;
    return ERR_OK_;
}

static WINAPI DWORD tt_CollectSslPerformanceData(const WCHAR *val_name, void **lpp_data, DWORD *lpcb_total, DWORD *lp_num_obj)
{
    std::u16string tmp;
    if (val_name && !read_wstr(val_name, tmp)) return ERR_INVALID_PARAM_;
    if (!lpp_data || !lpcb_total || !lp_num_obj ||
        !tt_mem_writable(lpp_data, sizeof(*lpp_data)) ||
        !tt_mem_writable(lpcb_total, sizeof(*lpcb_total)) ||
        !tt_mem_writable(lp_num_obj, sizeof(*lp_num_obj)))
        return ERR_INVALID_PARAM_;
    *lpcb_total = 0;
    *lp_num_obj = 0;
    return ERR_OK_;
}

static WINAPI DWORD tt_CloseSslPerformanceData(void)
{
    return ERR_OK_;
}

TT_EXPORTS("schannel", schannel_eat472,
    TT_X(CloseSslPerformanceData),
    TT_X(CollectSslPerformanceData),
    TT_X(OpenSslPerformanceData),
    TT_X(SslCrackCertificate),
    TT_X(SslFreeCertificate),
    TT_X(SslGenerateKeyPair),
    TT_X(SslGenerateRandomBits),
    TT_X(SslGetMaximumKeySize),
    TT_X(SslLoadCertificate))

/* ==================================================================
 * 4 & 5. sspicli.dll (+43 -> 104/104) & secur32.dll (+17 -> 82/82)
 * ================================================================== */

/* Shared between sspicli and secur32 (12 functions) */

static WINAPI LONG tt_SaslEnumerateProfilesA(char **profile_list, ULONG *profile_count)
{
    if (!profile_list || !profile_count ||
        !tt_mem_writable(profile_list, sizeof(*profile_list)) ||
        !tt_mem_writable(profile_count, sizeof(*profile_count)))
        return SEC_INVALID_PARAM_;
    *profile_list = nullptr;
    *profile_count = 0;
    static const char kProfs[] = "GSSAPI\0";   /* Win11 26100: the one SASL profile */
    char *buf = (char *)tt_schannel_ctx_buf_alloc(sizeof(kProfs));
    if (!buf) return SEC_INSUFFICIENT_MEM_;
    memcpy(buf, kProfs, sizeof(kProfs));
    *profile_list = buf;
    *profile_count = 1;
    return SEC_OK_;
}

static WINAPI LONG tt_SaslEnumerateProfilesW(WCHAR **profile_list, ULONG *profile_count)
{
    if (!profile_list || !profile_count ||
        !tt_mem_writable(profile_list, sizeof(*profile_list)) ||
        !tt_mem_writable(profile_count, sizeof(*profile_count)))
        return SEC_INVALID_PARAM_;
    *profile_list = nullptr;
    *profile_count = 0;
    static const char16_t kProfs[] = u"GSSAPI\0";
    WCHAR *buf = (WCHAR *)tt_schannel_ctx_buf_alloc(sizeof(kProfs));
    if (!buf) return SEC_INSUFFICIENT_MEM_;
    memcpy(buf, kProfs, sizeof(kProfs));
    *profile_list = buf;
    *profile_count = 1;
    return SEC_OK_;
}

static const char *map_sasl_profile(const std::string &name)
{
    if (ieq_ascii(name, "GSSAPI") || ieq_ascii(name, "GSS-SPNEGO") || ieq_ascii(name, "Negotiate"))
        return "Negotiate";
    if (ieq_ascii(name, "NTLM"))
        return "NTLM";
    if (ieq_ascii(name, "EXTERNAL") || ieq_ascii(name, "Schannel"))
        return "Schannel";
    return nullptr;
}

template <class Char>
struct sat_sec_pkg_info {
    ULONG fCapabilities;
    USHORT wVersion;
    USHORT wRPCID;
    ULONG cbMaxToken;
    Char *Name;
    Char *Comment;
};

static LONG build_sasl_pkg_info_a(const char *pkg, void **pkg_info)
{
    if (!strcmp(pkg, "Schannel")) {
        auto qspi = SAT_API("secur32", QuerySecurityPackageInfoA, LONG, const char *, void **);
        return qspi ? qspi("Schannel", pkg_info) : SEC_SECPKG_NOT_FOUND_;
    }
    const char *comment = !strcmp(pkg, "Negotiate") ? "Microsoft Package Negotiator" : "NTLM Security Package";
    USHORT rpc_id = !strcmp(pkg, "Negotiate") ? 9u : 10u;
    ULONG max_tok = !strcmp(pkg, "Negotiate") ? 48256u : 2888u;
    size_t nl = strlen(pkg) + 1, cl = strlen(comment) + 1;
    size_t hdr = sizeof(sat_sec_pkg_info<char>);
    uint8_t *blk = (uint8_t *)tt_schannel_ctx_buf_alloc(hdr + nl + cl);
    if (!blk) return SEC_INSUFFICIENT_MEM_;
    auto *p = (sat_sec_pkg_info<char> *)blk;
    p->fCapabilities = 0x00082B3Bu;
    p->wVersion = 1;
    p->wRPCID = rpc_id;
    p->cbMaxToken = max_tok;
    p->Name = (char *)(blk + hdr);
    p->Comment = (char *)(blk + hdr + nl);
    memcpy(p->Name, pkg, nl);
    memcpy(p->Comment, comment, cl);
    *pkg_info = p;
    return SEC_OK_;
}

static LONG build_sasl_pkg_info_w(const char *pkg, void **pkg_info)
{
    if (!strcmp(pkg, "Schannel")) {
        auto qspi = SAT_API("secur32", QuerySecurityPackageInfoW, LONG, const WCHAR *, void **);
        return qspi ? qspi((const WCHAR *)u"Schannel", pkg_info) : SEC_SECPKG_NOT_FOUND_;
    }
    std::u16string wname = ascii_to_u16(pkg);
    std::u16string wcomment = !strcmp(pkg, "Negotiate") ? u"Microsoft Package Negotiator" : u"NTLM Security Package";
    USHORT rpc_id = !strcmp(pkg, "Negotiate") ? 9u : 10u;
    ULONG max_tok = !strcmp(pkg, "Negotiate") ? 48256u : 2888u;
    size_t nb = (wname.size() + 1) * sizeof(WCHAR), cb = (wcomment.size() + 1) * sizeof(WCHAR);
    size_t hdr = sizeof(sat_sec_pkg_info<WCHAR>);
    uint8_t *blk = (uint8_t *)tt_schannel_ctx_buf_alloc(hdr + nb + cb);
    if (!blk) return SEC_INSUFFICIENT_MEM_;
    auto *p = (sat_sec_pkg_info<WCHAR> *)blk;
    p->fCapabilities = 0x00082B3Bu;
    p->wVersion = 1;
    p->wRPCID = rpc_id;
    p->cbMaxToken = max_tok;
    p->Name = (WCHAR *)(blk + hdr);
    p->Comment = (WCHAR *)(blk + hdr + nb);
    memcpy(p->Name, wname.data(), wname.size() * sizeof(WCHAR));
    p->Name[wname.size()] = 0;
    memcpy(p->Comment, wcomment.data(), wcomment.size() * sizeof(WCHAR));
    p->Comment[wcomment.size()] = 0;
    *pkg_info = p;
    return SEC_OK_;
}

static WINAPI LONG tt_SaslGetProfilePackageA(char *profile_name, void **pkg_info)
{
    if (!pkg_info || !tt_mem_writable(pkg_info, sizeof(*pkg_info))) return SEC_INVALID_PARAM_;
    *pkg_info = nullptr;
    std::string prof;
    if (!read_astr(profile_name, prof) || prof.empty()) return SEC_SECPKG_NOT_FOUND_;
    const char *pkg = map_sasl_profile(prof);
    if (!pkg) return SEC_SECPKG_NOT_FOUND_;
    return build_sasl_pkg_info_a(pkg, pkg_info);
}

static WINAPI LONG tt_SaslGetProfilePackageW(WCHAR *profile_name, void **pkg_info)
{
    if (!pkg_info || !tt_mem_writable(pkg_info, sizeof(*pkg_info))) return SEC_INVALID_PARAM_;
    *pkg_info = nullptr;
    std::u16string prof_w;
    if (!read_wstr(profile_name, prof_w) || prof_w.empty()) return SEC_SECPKG_NOT_FOUND_;
    const char *pkg = map_sasl_profile(u16_to_ascii(prof_w));
    if (!pkg) return SEC_SECPKG_NOT_FOUND_;
    return build_sasl_pkg_info_w(pkg, pkg_info);
}

static const char *identify_sasl_token(void *p_input)
{
    sat_sec_buffer_desc desc = {};
    if (!p_input || !tt_peek_copy(&desc, p_input, sizeof(desc))) {   /* Win11 26100 reads it blindly */
        ULONG_PTR info[2] = { 0, (ULONG_PTR)p_input };
        tt_RaiseException(0xC0000005u /* STATUS_ACCESS_VIOLATION */, 0, 2, info);
        return nullptr;
    }
    size_t buf_bytes = 0;
    if (desc.cBuffers == 0 || !desc.pBuffers ||
        !tt::checked_mul((size_t)desc.cBuffers, sizeof(sat_sec_buffer), &buf_bytes) ||
        !tt_mem_readable(desc.pBuffers, buf_bytes))
        return nullptr;
    for (ULONG i = 0; i < desc.cBuffers; i++) {
        sat_sec_buffer b = {};
        if (!tt_peek_copy(&b, &desc.pBuffers[i], sizeof(b))) return nullptr;
        if ((b.BufferType & 0x0FFF) != 2 /* SECBUFFER_TOKEN */ || !b.pvBuffer || b.cbBuffer < 2) continue;
        uint8_t p[32] = {};
        size_t check = b.cbBuffer > sizeof(p) ? sizeof(p) : b.cbBuffer;
        if (!tt_peek_copy(p, b.pvBuffer, check)) return nullptr;
        if (check >= 8 && memcmp(p, "NTLMSSP\0", 8) == 0) return "NTLM";
        /* GSS-API InitialContextToken: 0x60 der-len 0x06 oidlen oid; Kerberos v5 or SPNEGO only */
        static const uint8_t krb5[] = { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x12, 0x01, 0x02, 0x02 };
        static const uint8_t spnego[] = { 0x2B, 0x06, 0x01, 0x05, 0x05, 0x02 };
        if (p[0] == 0x60 && check >= 6) {
            size_t off = (p[1] < 0x80) ? 2u : (p[1] > 0x80 && p[1] <= 0x84) ? 2u + (size_t)(p[1] & 0x7Fu) : 0u;
            if (off && off + 2u <= check && p[off] == 0x06) {
                size_t olen = p[off + 1];
                if (off + 2u + olen <= check &&
                    ((olen == sizeof krb5 && !memcmp(p + off + 2u, krb5, sizeof krb5)) ||
                     (olen == sizeof spnego && !memcmp(p + off + 2u, spnego, sizeof spnego))))
                    return "Negotiate";
            }
        }
    }
    return nullptr;
}

static WINAPI LONG tt_SaslIdentifyPackageA(void *p_input, void **pkg_info)
{
    if (!pkg_info || !tt_mem_writable(pkg_info, sizeof(*pkg_info))) return SEC_INVALID_PARAM_;
    *pkg_info = nullptr;
    const char *pkg = identify_sasl_token(p_input);
    if (!pkg) return SEC_INVALID_TOKEN_;
    return build_sasl_pkg_info_a(pkg, pkg_info);
}

static WINAPI LONG tt_SaslIdentifyPackageW(void *p_input, void **pkg_info)
{
    if (!pkg_info || !tt_mem_writable(pkg_info, sizeof(*pkg_info))) return SEC_INVALID_PARAM_;
    *pkg_info = nullptr;
    const char *pkg = identify_sasl_token(p_input);
    if (!pkg) return SEC_INVALID_TOKEN_;
    return build_sasl_pkg_info_w(pkg, pkg_info);
}

static WINAPI LONG tt_SaslInitializeSecurityContextA(void *cred, void *ctx, char *target, ULONG req,
                                                     ULONG r1, ULONG rep, void *in_buf, ULONG r2,
                                                     void *new_ctx, void *out_buf, ULONG *attr, void *exp)
{
    auto isc = SAT_API("secur32", InitializeSecurityContextA, LONG,
                       void *, void *, char *, ULONG, ULONG, ULONG, void *, ULONG, void *, void *, ULONG *, void *);
    return isc ? isc(cred, ctx, target, req, r1, rep, in_buf, r2, new_ctx, out_buf, attr, exp) : SEC_UNSUPPORTED_;
}

static WINAPI LONG tt_SaslInitializeSecurityContextW(void *cred, void *ctx, WCHAR *target, ULONG req,
                                                     ULONG r1, ULONG rep, void *in_buf, ULONG r2,
                                                     void *new_ctx, void *out_buf, ULONG *attr, void *exp)
{
    auto isc = SAT_API("secur32", InitializeSecurityContextW, LONG,
                       void *, void *, WCHAR *, ULONG, ULONG, ULONG, void *, ULONG, void *, void *, ULONG *, void *);
    return isc ? isc(cred, ctx, target, req, r1, rep, in_buf, r2, new_ctx, out_buf, attr, exp) : SEC_UNSUPPORTED_;
}

static WINAPI LONG tt_SaslAcceptSecurityContext(void *cred, void *ctx, void *in_buf, ULONG req,
                                                ULONG rep, void *new_ctx, void *out_buf, ULONG *attr, void *exp)
{
    auto asc = SAT_API("secur32", AcceptSecurityContext, LONG,
                       void *, void *, void *, ULONG, ULONG, void *, void *, ULONG *, void *);
    return asc ? asc(cred, ctx, in_buf, req, rep, new_ctx, out_buf, attr, exp) : SEC_UNSUPPORTED_;
}

static WINAPI NTSTATUS tt_GetSecurityUserInfo(const sat_luid *logon_id, ULONG flags, void **user_info_out)
{
    (void)flags;
    if (!user_info_out || !tt_mem_writable(user_info_out, sizeof(*user_info_out))) return ST_INVALID_PARAM_;
    *user_info_out = nullptr;
    if (logon_id && !tt_mem_readable(logon_id, sizeof(*logon_id))) return ST_INVALID_PARAM_;

    WCHAR user[256] = {}, comp[256] = {};
    DWORD ulen = 256, clen = 256;
    auto gun = SAT_API("advapi32", GetUserNameW, BOOL, WCHAR *, DWORD *);
    auto gcn = SAT_API("kernel32", GetComputerNameW, BOOL, WCHAR *, DWORD *);
    if (!gun || !gun(user, &ulen) || ulen == 0) {
        const char *un = tt_user_name();
        tt::U16 wu(un && *un ? un : "User");
        if (!wu.c_str()) return ST_NO_MEMORY_;
        size_t n = tt_wcslen(wu.c_str());
        if (n >= 256) n = 255;
        memcpy(user, wu.c_str(), n * sizeof(WCHAR));
        user[n] = 0;
        ulen = (DWORD)(n + 1);
    }
    if (!gcn || !gcn(comp, &clen) || clen == 0) {
        std::string cn = tt_fp::computer_name();
        tt::U16 wc(!cn.empty() ? cn.c_str() : "DESKTOP-PC");
        if (!wc.c_str()) return ST_NO_MEMORY_;
        size_t n = tt_wcslen(wc.c_str());
        if (n >= 256) n = 255;
        memcpy(comp, wc.c_str(), n * sizeof(WCHAR));
        comp[n] = 0;
        clen = (DWORD)(n + 1);
    }
    size_t uc = tt_wcslen(user), cc = tt_wcslen(comp);

    uint8_t kSid[28];
    tt_fp::user_sid_bytes(kSid);
    size_t u_bytes = (uc + 1) * sizeof(WCHAR);
    size_t c_bytes = (cc + 1) * sizeof(WCHAR);
    size_t off_u = (sizeof(sat_sec_user_data) + 7u) & ~(size_t)7u;
    size_t off_d = (off_u + u_bytes + 7u) & ~(size_t)7u;
    size_t off_s = (off_d + c_bytes + 7u) & ~(size_t)7u;
    size_t off_sid = (off_s + c_bytes + 7u) & ~(size_t)7u;
    size_t total = off_sid + sizeof(kSid);

    uint8_t *blk = (uint8_t *)tt_lsa_ret_alloc(total);
    if (!blk) return ST_NO_MEMORY_;
    auto *ud = (sat_sec_user_data *)blk;
    WCHAR *pu = (WCHAR *)(blk + off_u);
    WCHAR *pd = (WCHAR *)(blk + off_d);
    WCHAR *ps = (WCHAR *)(blk + off_s);
    memcpy(pu, user, u_bytes);
    memcpy(pd, comp, c_bytes);
    memcpy(ps, comp, c_bytes);
    memcpy(blk + off_sid, kSid, sizeof(kSid));
    ud->UserName = { (USHORT)(uc * sizeof(WCHAR)), (USHORT)u_bytes, pu };
    ud->LogonDomainName = { (USHORT)(cc * sizeof(WCHAR)), (USHORT)c_bytes, pd };
    ud->LogonServer = { (USHORT)(cc * sizeof(WCHAR)), (USHORT)c_bytes, ps };
    ud->pSid = blk + off_sid;
    *user_info_out = ud;
    return ST_OK_;
}

static WINAPI NTSTATUS tt_SecCacheSspiPackages(void)
{
    return ST_OK_;
}

static WINAPI NTSTATUS tt_SecInitUserModeContext(void *ctx_handle, void *packed_ctx)
{
    if (!ctx_handle || !packed_ctx ||
        !tt_mem_readable(ctx_handle, 2 * sizeof(uintptr_t)) ||
        !tt_mem_readable(packed_ctx, sizeof(sat_sec_buffer)))
        return ST_INVALID_PARAM_;
    return ST_NOT_IMPL_;
}

static WINAPI NTSTATUS tt_SecDeleteUserModeContext(void *ctx_handle)
{
    if (!ctx_handle || !tt_mem_readable(ctx_handle, 2 * sizeof(uintptr_t)))
        return ST_INVALID_PARAM_;
    return ST_OK_;
}

/* secur32-only (5 functions) */

static WINAPI NTSTATUS tt_SecGetLocaleSpecificEncryptionRules(ULONG *rules)
{
    if (!rules || !tt_mem_writable(rules, sizeof(*rules))) return ST_INVALID_PARAM_;
    *rules = 0;
    return ST_OK_;
}

static WINAPI NTSTATUS tt_SecpFreeMemory(void *p)
{
    if (p && tt_heap_size(p) != (size_t)-1) tt_heap_free(p);
    return ST_OK_;
}

static WINAPI BOOLEAN tt_SecpTranslateName(const WCHAR *dns_domain, const WCHAR *name,
                                           ULONG supplied_fmt, ULONG desired_fmt,
                                           WCHAR *out_buf, ULONG *out_size)
{
    std::u16string tmp;
    if (dns_domain && !read_wstr(dns_domain, tmp)) { tt_set_last_error(ERR_INVALID_PARAM_); return FALSE; }
    if (!read_wstr(name, tmp) || !out_size || !tt_mem_writable(out_size, sizeof(*out_size))) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    auto tn = SAT_API("secur32", TranslateNameW, BOOLEAN, const WCHAR *, ULONG, ULONG, WCHAR *, ULONG *);
    return tn ? tn(name, supplied_fmt, desired_fmt, out_buf, out_size) : FALSE;
}

static WINAPI BOOLEAN tt_SecpTranslateNameEx(const WCHAR *dns_domain, const WCHAR *name,
                                             ULONG supplied_fmt, const ULONG *desired_fmts,
                                             ULONG desired_count, WCHAR ***translated_out)
{
    std::u16string dom_tmp, name_tmp;
    bool oom = false;
    if (dns_domain && !tt_peek_guest_wstr(dns_domain, dom_tmp, false, &oom)) {
        tt_set_last_error(oom ? ERR_OUTOFMEMORY_ : ERR_INVALID_PARAM_);
        return FALSE;
    }
    if (!tt_peek_guest_wstr(name, name_tmp, false, &oom)) {
        tt_set_last_error(oom ? ERR_OUTOFMEMORY_ : ERR_INVALID_PARAM_);
        return FALSE;
    }
    size_t fmts_bytes = 0, arr_sz = 0;
    if (desired_count == 0 || !desired_fmts ||
        !tt::checked_mul((size_t)desired_count, sizeof(ULONG), &fmts_bytes) ||
        !tt::checked_mul((size_t)desired_count, sizeof(WCHAR *), &arr_sz) ||
        !tt_mem_readable(desired_fmts, fmts_bytes) ||
        !translated_out || !tt_mem_writable(translated_out, sizeof(*translated_out))) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    WCHAR **null_out = nullptr;
    if (!tt_poke_copy(translated_out, &null_out, sizeof(null_out))) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    auto tn = SAT_API("secur32", TranslateNameW, BOOLEAN, const WCHAR *, ULONG, ULONG, WCHAR *, ULONG *);
    if (!tn) return FALSE;
    std::vector<std::u16string> results;
    if (!tt::try_vec_grow(results, desired_count)) {
        tt_set_last_error(ERR_OUTOFMEMORY_);
        return FALSE;
    }
    results.resize(desired_count);
    std::vector<WCHAR> buf;
    size_t str_bytes = 0;
    for (ULONG i = 0; i < desired_count; i++) {
        ULONG dfmt = 0;
        if (!tt_peek_copy(&dfmt, &desired_fmts[i], sizeof(dfmt))) {
            tt_set_last_error(ERR_INVALID_PARAM_);
            return FALSE;
        }
        ULONG cch = 0;
        tn((const WCHAR *)name_tmp.c_str(), supplied_fmt, dfmt, nullptr, &cch);
        if (cch == 0) return FALSE;
        if (!tt::try_vec_grow(buf, cch)) {
            tt_set_last_error(ERR_OUTOFMEMORY_);
            return FALSE;
        }
        buf.resize(cch);
        ULONG got = cch;
        if (!tn((const WCHAR *)name_tmp.c_str(), supplied_fmt, dfmt, buf.data(), &got)) return FALSE;
        size_t slen = 0;
        while (slen < buf.size() && buf[slen] != 0) slen++;
        if (!tt::try_str_reset_resize(results[i], slen)) {
            tt_set_last_error(ERR_OUTOFMEMORY_);
            return FALSE;
        }
        if (slen) memcpy(&results[i][0], buf.data(), slen * sizeof(WCHAR));
        size_t entry_bytes = 0;
        if (!tt::checked_mul(slen + 1u, sizeof(WCHAR), &entry_bytes) ||
            !tt::checked_add(str_bytes, entry_bytes, &str_bytes)) {
            tt_set_last_error(ERR_OUTOFMEMORY_);
            return FALSE;
        }
    }
    size_t total = 0;
    if (!tt::checked_add(arr_sz, str_bytes, &total)) {
        tt_set_last_error(ERR_OUTOFMEMORY_);
        return FALSE;
    }
    uint8_t *blk = (uint8_t *)tt_heap_alloc(total, true);
    if (!blk) { tt_set_last_error(ERR_OUTOFMEMORY_); return FALSE; }
    WCHAR **arr = (WCHAR **)blk;
    uint8_t *dst = blk + arr_sz;
    for (ULONG i = 0; i < desired_count; i++) {
        arr[i] = (WCHAR *)dst;
        size_t cb = (results[i].size() + 1) * sizeof(WCHAR);
        if (!results[i].empty()) memcpy(dst, results[i].data(), results[i].size() * sizeof(WCHAR));
        memset(dst + results[i].size() * sizeof(WCHAR), 0, sizeof(WCHAR));
        dst += cb;
    }
    if (!tt_poke_copy(translated_out, &arr, sizeof(arr))) {
        tt_heap_free(blk);
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    return TRUE;
}

TT_EXPORTS("secur32", secur32_eat472,
    TT_X(GetSecurityUserInfo),
    TT_X(SaslAcceptSecurityContext),
    TT_X(SaslEnumerateProfilesA),
    TT_X(SaslEnumerateProfilesW),
    TT_X(SaslGetProfilePackageA),
    TT_X(SaslGetProfilePackageW),
    TT_X(SaslIdentifyPackageA),
    TT_X(SaslIdentifyPackageW),
    TT_X(SaslInitializeSecurityContextA),
    TT_X(SaslInitializeSecurityContextW),
    TT_X(SecCacheSspiPackages),
    TT_X(SecDeleteUserModeContext),
    TT_X(SecGetLocaleSpecificEncryptionRules),
    TT_X(SecInitUserModeContext),
    TT_X(SecpFreeMemory),
    TT_X(SecpTranslateName),
    TT_X(SecpTranslateNameEx))

/* sspicli-only (31 functions) */

static ULONG ctx_attr_required_size(ULONG attr)
{
    struct Lifespan_     { int64_t start, expiry; };
    struct KeyInfo_      { void *sig_name, *enc_name; ULONG key_size, sig_alg, enc_alg; };
    struct ProtoInfo_    { void *name; ULONG major, minor; };
    struct SessionKey_   { ULONG len; uint8_t *key; };
    struct NegoInfo_     { void *pkg_info; ULONG state; };
    struct SecBindings_  { ULONG len; void *bindings; };
    struct NegTlsExt_    { ULONG count; USHORT *exts; };
    struct IssuerListEx_ { void *issuers; DWORD count; };
    static_assert(sizeof(Lifespan_)     == 16, "SecPkgContext_Lifespan ABI");
    static_assert(sizeof(KeyInfo_)      == (TT_64 ? 32 : 20), "SecPkgContext_KeyInfo ABI");
    static_assert(sizeof(ProtoInfo_)    == (TT_64 ? 16 : 12), "SecPkgContext_ProtoInfo ABI");
    static_assert(sizeof(SessionKey_)   == (TT_64 ? 16 : 8),  "SecPkgContext_SessionKey ABI");
    static_assert(sizeof(NegoInfo_)     == (TT_64 ? 16 : 8),  "SecPkgContext_NegotiationInfo ABI");
    static_assert(sizeof(SecBindings_)  == (TT_64 ? 16 : 8),  "SecPkgContext_Bindings ABI");
    static_assert(sizeof(NegTlsExt_)    == (TT_64 ? 16 : 8),  "SecPkgContext_NegotiatedTlsExtensions ABI");
    static_assert(sizeof(IssuerListEx_) == (TT_64 ? 16 : 8),  "SecPkgContext_IssuerListInfoEx ABI");
    switch (attr) {
    case 0:    return 16u;                            /* SECPKG_ATTR_SIZES (4 * ULONG) */
    case 1:    return (ULONG)sizeof(void *);          /* SECPKG_ATTR_NAMES */
    case 2:    return (ULONG)sizeof(Lifespan_);       /* SECPKG_ATTR_LIFESPAN */
    case 4:    return 20u;                            /* SECPKG_ATTR_STREAM_SIZES (5 * ULONG) */
    case 5:    return (ULONG)sizeof(KeyInfo_);        /* SECPKG_ATTR_KEY_INFO */
    case 6:    return (ULONG)sizeof(void *);          /* SECPKG_ATTR_AUTHORITY */
    case 7:    return (ULONG)sizeof(ProtoInfo_);      /* SECPKG_ATTR_PROTO_INFO */
    case 9:    return (ULONG)sizeof(SessionKey_);     /* SECPKG_ATTR_SESSION_KEY */
    case 10:   return (ULONG)sizeof(void *);          /* SECPKG_ATTR_PACKAGE_INFO */
    case 12:   return (ULONG)sizeof(NegoInfo_);       /* SECPKG_ATTR_NEGOTIATION_INFO */
    case 14:   return (ULONG)sizeof(ULONG);           /* SECPKG_ATTR_FLAGS */
    case 0x19: return (ULONG)sizeof(SecBindings_);    /* SECPKG_ATTR_UNIQUE_BINDINGS */
    case 0x1a: return (ULONG)sizeof(SecBindings_);    /* SECPKG_ATTR_ENDPOINT_BINDINGS */
    case 0x23: return 264u;                           /* SECPKG_ATTR_APPLICATION_PROTOCOL (8 + 256) */
    case 0x24: return (ULONG)sizeof(NegTlsExt_);      /* SECPKG_ATTR_NEGOTIATED_TLS_EXTENSIONS */
    case 0x53: return (ULONG)sizeof(void *);          /* SECPKG_ATTR_REMOTE_CERT_CONTEXT */
    case 0x54: return (ULONG)sizeof(void *);          /* SECPKG_ATTR_LOCAL_CERT_CONTEXT */
    case 0x59: return (ULONG)sizeof(IssuerListEx_);   /* SECPKG_ATTR_ISSUER_LIST_EX */
    case 0x5a: return 28u;                            /* SECPKG_ATTR_CONNECTION_INFO (7 * DWORD) */
    case 0x5d: return 40u;                            /* SECPKG_ATTR_SESSION_INFO */
    case 0x64: return 680u;                           /* SECPKG_ATTR_CIPHER_INFO */
    default:   return 0u;
    }
}

static LONG query_ctx_attr_ex_common(void *ctx, ULONG attr, void *buf, ULONG cb, bool wide)
{
    if (!buf || cb == 0 || !tt_mem_writable(buf, cb)) return SEC_INVALID_PARAM_;
    ULONG req = ctx_attr_required_size(attr);
    if (req == 0) return SEC_UNSUPPORTED_;
    if (cb < req) return SEC_BUFFER_TOO_SMALL_;
    alignas(8) uint8_t scratch[680] = {};
    if (req > sizeof(scratch)) return SEC_UNSUPPORTED_;
    auto qca = wide ? SAT_API("secur32", QueryContextAttributesW, LONG, void *, ULONG, void *)
                    : SAT_API("secur32", QueryContextAttributesA, LONG, void *, ULONG, void *);
    LONG st = qca ? qca(ctx, attr, scratch) : SEC_UNSUPPORTED_;
    if (st == SEC_OK_) memcpy(buf, scratch, req);
    return st;
}

static ULONG cred_attr_required_size(ULONG attr)
{
    struct SupportedAlgs_ { DWORD count; DWORD *algs; };
    switch (attr) {
    case 1:    return (ULONG)sizeof(void *);          /* SECPKG_CRED_ATTR_NAMES */
    case 0x56: return (ULONG)sizeof(SupportedAlgs_);  /* SECPKG_ATTR_SUPPORTED_ALGS */
    case 0x57: return (ULONG)(2 * sizeof(DWORD));     /* SECPKG_ATTR_CIPHER_STRENGTHS */
    case 0x58: return (ULONG)sizeof(DWORD);           /* SECPKG_ATTR_SUPPORTED_PROTOCOLS */
    default:   return 0;
    }
}

static LONG query_cred_attr_ex_common(void *cred, ULONG attr, void *buf, ULONG cb, bool wide)
{
    if (!buf || cb == 0 || !tt_mem_writable(buf, cb)) return SEC_INVALID_PARAM_;
    ULONG req = cred_attr_required_size(attr);
    uint8_t scratch[32] = {};
    auto qca = wide ? SAT_API("secur32", QueryCredentialsAttributesW, LONG, void *, ULONG, void *)
                    : SAT_API("secur32", QueryCredentialsAttributesA, LONG, void *, ULONG, void *);
    if (req == 0) {
        /* Validate handle before reporting unsupported */
        return qca ? qca(cred, attr, scratch) : SEC_UNSUPPORTED_;
    }
    if (cb < req) return SEC_BUFFER_TOO_SMALL_;
    if (req > sizeof(scratch)) return SEC_UNSUPPORTED_;
    LONG st = qca ? qca(cred, attr, scratch) : SEC_UNSUPPORTED_;
    if (st == SEC_OK_) memcpy(buf, scratch, req);
    return st;
}

static WINAPI LONG tt_QueryContextAttributesExA(void *ctx, ULONG attr, void *buf, ULONG cb)
{
    return query_ctx_attr_ex_common(ctx, attr, buf, cb, false);
}

static WINAPI LONG tt_QueryContextAttributesExW(void *ctx, ULONG attr, void *buf, ULONG cb)
{
    return query_ctx_attr_ex_common(ctx, attr, buf, cb, true);
}

static WINAPI LONG tt_QueryCredentialsAttributesExA(void *cred, ULONG attr, void *buf, ULONG cb)
{
    return query_cred_attr_ex_common(cred, attr, buf, cb, false);
}

static WINAPI LONG tt_QueryCredentialsAttributesExW(void *cred, ULONG attr, void *buf, ULONG cb)
{
    return query_cred_attr_ex_common(cred, attr, buf, cb, true);
}

struct SecFnTable_ {
    ULONG dwVersion;
    void *fn[29];
};

static WINAPI LONG tt_SetCredentialsAttributesA(void *cred, ULONG attr, void *buf, ULONG cb)
{
    if (!cred || !tt_mem_readable(cred, 2 * sizeof(uintptr_t))) return SEC_INVALID_HANDLE_;
    if (cb > 0 && (!buf || !tt_mem_readable(buf, cb))) return SEC_INVALID_PARAM_;
    auto isi = SAT_API("secur32", InitSecurityInterfaceA, SecFnTable_ *);
    if (isi) {
        SecFnTable_ *t = isi();
        if (t && t->fn[27]) {
            auto fn = (LONG (WINAPI *)(void *, ULONG, void *, ULONG))t->fn[27];
            return fn(cred, attr, buf, cb);
        }
    }
    return SEC_UNSUPPORTED_;
}

static WINAPI LONG tt_SetCredentialsAttributesW(void *cred, ULONG attr, void *buf, ULONG cb)
{
    if (!cred || !tt_mem_readable(cred, 2 * sizeof(uintptr_t))) return SEC_INVALID_HANDLE_;
    if (cb > 0 && (!buf || !tt_mem_readable(buf, cb))) return SEC_INVALID_PARAM_;
    auto isi = SAT_API("secur32", InitSecurityInterfaceW, SecFnTable_ *);
    if (isi) {
        SecFnTable_ *t = isi();
        if (t && t->fn[27]) {
            auto fn = (LONG (WINAPI *)(void *, ULONG, void *, ULONG))t->fn[27];
            return fn(cred, attr, buf, cb);
        }
    }
    return SEC_UNSUPPORTED_;
}

static WINAPI LONG tt_ChangeAccountPasswordA(char *pkg, char *dom, char *acct, char *old_pw, char *new_pw,
                                              BOOLEAN imp, ULONG rsv, void *out)
{
    std::string tmp;
    if (!read_astr(pkg, tmp) || !read_astr(acct, tmp)) return SEC_INVALID_PARAM_;
    if (dom && !read_astr(dom, tmp)) return SEC_INVALID_PARAM_;
    if (old_pw && !read_astr(old_pw, tmp)) return SEC_INVALID_PARAM_;
    if (new_pw && !read_astr(new_pw, tmp)) return SEC_INVALID_PARAM_;
    auto isi = SAT_API("secur32", InitSecurityInterfaceA, SecFnTable_ *);
    if (isi) {
        SecFnTable_ *t = isi();
        if (t && t->fn[28]) {
            auto fn = (LONG (WINAPI *)(char *, char *, char *, char *, char *, BOOLEAN, ULONG, void *))t->fn[28];
            return fn(pkg, dom, acct, old_pw, new_pw, imp, rsv, out);
        }
    }
    return SEC_UNSUPPORTED_;
}

static WINAPI LONG tt_ChangeAccountPasswordW(WCHAR *pkg, WCHAR *dom, WCHAR *acct, WCHAR *old_pw, WCHAR *new_pw,
                                              BOOLEAN imp, ULONG rsv, void *out)
{
    std::u16string tmp;
    if (!read_wstr(pkg, tmp) || !read_wstr(acct, tmp)) return SEC_INVALID_PARAM_;
    if (dom && !read_wstr(dom, tmp)) return SEC_INVALID_PARAM_;
    if (old_pw && !read_wstr(old_pw, tmp)) return SEC_INVALID_PARAM_;
    if (new_pw && !read_wstr(new_pw, tmp)) return SEC_INVALID_PARAM_;
    auto isi = SAT_API("secur32", InitSecurityInterfaceW, SecFnTable_ *);
    if (isi) {
        SecFnTable_ *t = isi();
        if (t && t->fn[28]) {
            auto fn = (LONG (WINAPI *)(WCHAR *, WCHAR *, WCHAR *, WCHAR *, WCHAR *, BOOLEAN, ULONG, void *))t->fn[28];
            return fn(pkg, dom, acct, old_pw, new_pw, imp, rsv, out);
        }
    }
    return SEC_UNSUPPORTED_;
}

static WINAPI NTSTATUS tt_CredMarshalTargetInfo(void *in_info, USHORT **buf_out, ULONG *buf_size_out)
{
    if (!in_info || !tt_mem_readable(in_info, sizeof(cred_target_info_w))) {   /* Win11 26100 reads it blindly */
        ULONG_PTR info[2] = { 0, (ULONG_PTR)in_info };
        tt_RaiseException(0xC0000005u /* STATUS_ACCESS_VIOLATION */, 0, 2, info);
        return ST_INVALID_PARAM_;
    }
    if (!buf_out || !buf_size_out ||
        !tt_mem_writable(buf_out, sizeof(*buf_out)) ||
        !tt_mem_writable(buf_size_out, sizeof(*buf_size_out)))
        return ST_INVALID_PARAM_;
    *buf_out = nullptr;
    *buf_size_out = 0;

    cred_target_info_w ti = {};
    memcpy(&ti, in_info, sizeof(ti));
    size_t ct_bytes = 0;
    if (!tt::checked_mul((size_t)ti.CredTypeCount, sizeof(DWORD), &ct_bytes)) return ST_INVALID_PARAM_;
    if (ti.CredTypeCount > 0 && (!ti.CredTypes || !tt_mem_readable(ti.CredTypes, ct_bytes)))
        return ST_INVALID_PARAM_;

    WCHAR *ptrs[7] = {
        ti.TargetName, ti.NetbiosServerName, ti.DnsServerName,
        ti.NetbiosDomainName, ti.DnsDomainName, ti.DnsTreeName, ti.PackageName
    };
    std::u16string strs[7];
    cti_wire_hdr hdr = {};
    hdr.magic = CTI_MAGIC_;
    hdr.flags = ti.Flags;
    hdr.cred_type_count = ti.CredTypeCount;
    size_t payload = 0;
    if (!tt::checked_add(sizeof(cti_wire_hdr), ct_bytes, &payload)) return ST_NO_MEMORY_;
    for (int i = 0; i < 7; i++) {
        if (!ptrs[i]) {
            hdr.str_lens[i] = UINT32_MAX;
        } else {
            if (!read_wstr(ptrs[i], strs[i])) return ST_INVALID_PARAM_;
            if (strs[i].size() >= UINT32_MAX) return ST_NO_MEMORY_;
            hdr.str_lens[i] = (uint32_t)strs[i].size();
            size_t slen1 = 0, scb = 0;
            if (!tt::checked_add(strs[i].size(), (size_t)1, &slen1) ||
                !tt::checked_mul(slen1, sizeof(WCHAR), &scb) ||
                !tt::checked_add(payload, scb, &payload))
                return ST_NO_MEMORY_;
        }
    }
    if (payload > UINT32_MAX || !tt::try_alloc_probe(payload)) return ST_NO_MEMORY_;
    uint8_t *blob = (uint8_t *)tt_local_alloc(payload, false);
    if (!blob) return ST_NO_MEMORY_;
    size_t pos = 0;
    memcpy(blob + pos, &hdr, sizeof(hdr)); pos += sizeof(hdr);
    if (ct_bytes > 0) {
        memcpy(blob + pos, ti.CredTypes, ct_bytes); pos += ct_bytes;
    }
    for (int i = 0; i < 7; i++) {
        if (hdr.str_lens[i] != UINT32_MAX) {
            size_t cb = (strs[i].size() + 1) * sizeof(WCHAR);
            if (!strs[i].empty()) memcpy(blob + pos, strs[i].data(), strs[i].size() * sizeof(WCHAR));
            memset(blob + pos + strs[i].size() * sizeof(WCHAR), 0, sizeof(WCHAR));
            pos += cb;
        }
    }
    USHORT *blob_p = (USHORT *)blob;
    ULONG out_sz = (ULONG)payload;
    if (!tt_poke_copy(buf_size_out, &out_sz, sizeof(out_sz)) ||
        !tt_poke_copy(buf_out, &blob_p, sizeof(blob_p))) {
        tt_LocalFree(blob);
        return ST_INVALID_PARAM_;
    }
    return ST_OK_;
}

static WINAPI NTSTATUS tt_CredUnmarshalTargetInfo(USHORT *buf, ULONG buf_size, void **ret_info, ULONG *ret_actual_size)
{
    if (!buf || buf_size < sizeof(cti_wire_hdr) || !tt_mem_readable(buf, buf_size))
        return ST_INVALID_PARAM_;
    if (ret_info && !tt_mem_writable(ret_info, sizeof(*ret_info))) return ST_INVALID_PARAM_;
    if (ret_actual_size && !tt_mem_writable(ret_actual_size, sizeof(*ret_actual_size))) return ST_INVALID_PARAM_;
    if (ret_info) *ret_info = nullptr;
    if (ret_actual_size) *ret_actual_size = 0;

    const uint8_t *p = (const uint8_t *)buf;
    cti_wire_hdr hdr = {};
    memcpy(&hdr, p, sizeof(hdr));
    if (hdr.magic != CTI_MAGIC_) return ST_INVALID_PARAM_;

    size_t pos = sizeof(hdr);
    size_t ct_bytes = 0;
    if (!tt::checked_mul((size_t)hdr.cred_type_count, sizeof(DWORD), &ct_bytes) ||
        ct_bytes > (size_t)buf_size - pos)
        return ST_INVALID_PARAM_;
    size_t ct_off_in = pos;
    pos += ct_bytes;

    size_t str_offs_in[7] = {};
    size_t out_extra = ct_bytes;
    for (int i = 0; i < 7; i++) {
        if (hdr.str_lens[i] == UINT32_MAX) continue;
        size_t slen1 = 0, cb = 0;
        if (!tt::checked_add((size_t)hdr.str_lens[i], (size_t)1, &slen1) ||
            !tt::checked_mul(slen1, sizeof(WCHAR), &cb) ||
            cb > (size_t)buf_size - pos)
            return ST_INVALID_PARAM_;
        /* Wire string must be NUL-terminated */
        WCHAR term = 0;
        memcpy(&term, p + pos + (size_t)hdr.str_lens[i] * sizeof(WCHAR), sizeof(WCHAR));
        if (term != 0) return ST_INVALID_PARAM_;
        str_offs_in[i] = pos;
        pos += cb;
        if (!tt::checked_add(out_extra, cb, &out_extra)) return ST_INVALID_PARAM_;
    }
    if (ret_actual_size) *ret_actual_size = (ULONG)pos;
    if (!ret_info) return ST_OK_;

    size_t total = 0;
    if (!tt::checked_add(sizeof(cred_target_info_w), out_extra, &total) || !tt::try_alloc_probe(total))
        return ST_NO_MEMORY_;
    uint8_t *blk = (uint8_t *)tt_local_alloc(total, true);
    if (!blk) return ST_NO_MEMORY_;
    auto *ti = (cred_target_info_w *)blk;
    size_t dst = sizeof(cred_target_info_w);
    ti->Flags = hdr.flags;
    ti->CredTypeCount = hdr.cred_type_count;
    if (ct_bytes) {
        ti->CredTypes = (DWORD *)(blk + dst);
        memcpy(blk + dst, p + ct_off_in, ct_bytes);
        dst += ct_bytes;
    }
    WCHAR **fields[7] = {
        &ti->TargetName, &ti->NetbiosServerName, &ti->DnsServerName,
        &ti->NetbiosDomainName, &ti->DnsDomainName, &ti->DnsTreeName, &ti->PackageName
    };
    for (int i = 0; i < 7; i++) {
        if (hdr.str_lens[i] == UINT32_MAX) continue;
        size_t cb = ((size_t)hdr.str_lens[i] + 1) * sizeof(WCHAR);
        *fields[i] = (WCHAR *)(blk + dst);
        memcpy(blk + dst, p + str_offs_in[i], cb);
        ((WCHAR *)(blk + dst))[hdr.str_lens[i]] = 0;
        dst += cb;
    }
    *ret_info = ti;
    return ST_OK_;
}

static WINAPI BOOL tt_LogonUserExExW(const WCHAR *user, const WCHAR *domain, const WCHAR *password,
                                     DWORD logon_type, DWORD logon_provider, void *token_groups,
                                     HANDLE *ph_token, void **pp_logon_sid, void **pp_profile,
                                     DWORD *pdw_profile_len, void *p_quota)
{
    (void)token_groups;
    if (!ph_token || !tt_mem_writable(ph_token, sizeof(*ph_token))) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    if (pp_logon_sid && !tt_mem_writable(pp_logon_sid, sizeof(*pp_logon_sid))) { tt_set_last_error(ERR_INVALID_PARAM_); return FALSE; }
    if (pp_profile && !tt_mem_writable(pp_profile, sizeof(*pp_profile))) { tt_set_last_error(ERR_INVALID_PARAM_); return FALSE; }
    if (pdw_profile_len && !tt_mem_writable(pdw_profile_len, sizeof(*pdw_profile_len))) { tt_set_last_error(ERR_INVALID_PARAM_); return FALSE; }
    struct sat_quota_limits { SIZE_T a, b, c, d, e; alignas(8) int64_t f; };
    if (p_quota && !tt_mem_writable(p_quota, sizeof(sat_quota_limits))) { tt_set_last_error(ERR_INVALID_PARAM_); return FALSE; }
    if (pp_logon_sid) *pp_logon_sid = nullptr;
    if (pp_profile) *pp_profile = nullptr;
    if (pdw_profile_len) *pdw_profile_len = 0;
    auto lu = SAT_API("advapi32", LogonUserW, BOOL, const WCHAR *, const WCHAR *, const WCHAR *, DWORD, DWORD, HANDLE *);
    if (!lu) { tt_set_last_error(ERR_CALL_NOT_IMPL_); return FALSE; }
    return lu(user, domain, password, logon_type, logon_provider, ph_token);
}

static WINAPI LONG tt_SaslGetContextOption(void *ctx, ULONG opt, void *val, ULONG size, ULONG *needed)
{
    if (!ctx || !tt_mem_readable(ctx, 2 * sizeof(uintptr_t))) return SEC_INVALID_HANDLE_;
    if (needed && !tt_mem_writable(needed, sizeof(*needed))) return SEC_INVALID_PARAM_;
    if (opt == 1 /* SASL_OPTION_SEND_SIZE */ || opt == 2 /* SASL_OPTION_RECV_SIZE */) {
        if (needed) *needed = sizeof(DWORD);
        if (!val || size < sizeof(DWORD)) return SEC_BUFFER_TOO_SMALL_;
        if (!tt_mem_writable(val, sizeof(DWORD))) return SEC_INVALID_PARAM_;
        DWORD sz = 65536;
        memcpy(val, &sz, sizeof(sz));
        return SEC_OK_;
    }
    return SEC_UNSUPPORTED_;
}

static WINAPI LONG tt_SaslSetContextOption(void *ctx, ULONG opt, void *val, ULONG size)
{
    if (!ctx || !tt_mem_readable(ctx, 2 * sizeof(uintptr_t))) return SEC_INVALID_HANDLE_;
    if (opt == 1 || opt == 2) {
        if (!val || size < sizeof(DWORD) || !tt_mem_readable(val, sizeof(DWORD))) return SEC_INVALID_PARAM_;
        return SEC_OK_;
    }
    return SEC_UNSUPPORTED_;
}

static WINAPI NTSTATUS tt_SeciAllocateAndSetCallFlags(void *h_mem, ULONG flags)
{
    (void)flags;
    if (h_mem && !tt_mem_readable(h_mem, sizeof(void *))) return ST_INVALID_PARAM_;
    return ST_OK_;
}

static WINAPI NTSTATUS tt_SeciAllocateAndSetIPAddress(BYTE *ip, ULONG cb_ip, BOOLEAN *pf_free)
{
    if (!ip || (cb_ip > 0 && !tt_mem_readable(ip, cb_ip))) return SEC_INVALID_PARAM_;
    if (pf_free) {
        if (!tt_mem_writable(pf_free, sizeof(*pf_free))) return SEC_INVALID_PARAM_;
        *pf_free = FALSE;
    }
    return ST_OK_;
}

static WINAPI void tt_SeciFreeCallContext(void)
{
}

static WINAPI NTSTATUS tt_SeciIsProtectedUser(BOOLEAN *pf_protected)
{
    if (!pf_protected || !tt_mem_writable(pf_protected, sizeof(*pf_protected))) return ST_INVALID_PARAM_;
    *pf_protected = FALSE;
    return ST_OK_;
}

static WINAPI LONG tt_SspiValidateAuthIdentity(void *auth_data)
{
    if (!auth_data) return SEC_INVALID_PARAM_;
    auto enc_str = SAT_API("secur32", SspiEncodeAuthIdentityAsStrings, LONG, void *, const WCHAR **, const WCHAR **, const WCHAR **);
    auto lfree = SAT_API("secur32", SspiLocalFree, void, void *);
    if (!enc_str) return SEC_INVALID_PARAM_;
    const WCHAR *u = nullptr, *d = nullptr, *p = nullptr;
    LONG st = enc_str(auth_data, &u, &d, &p);
    if (lfree) {
        if (u) lfree((void *)u);
        if (d) lfree((void *)d);
        if (p) lfree((void *)p);
    }
    return st;
}

static bool validate_ex2_slice_checked(const sspi_auth_id_ex2 &h, ULONG off, USHORT len)
{
    if (off == 0) return len == 0;
    if (off < h.cbHeaderLength) return false;
    size_t end = 0;
    if (!tt::checked_add((size_t)off, (size_t)len, &end)) return false;
    return end <= h.cbStructureLength;
}

static bool validate_ex2_header(const void *auth_data, sspi_auth_id_ex2 &h)
{
    if (!auth_data || !tt_peek_copy(&h, auth_data, sizeof(h))) return false;
    if (h.Version != SSPI_VER_2_ || h.cbHeaderLength < sizeof(sspi_auth_id_ex2) ||
        h.cbStructureLength < h.cbHeaderLength)
        return false;
    if (!tt_mem_readable(auth_data, h.cbStructureLength)) return false;
    return validate_ex2_slice_checked(h, h.UserOffset, h.UserLength) &&
           validate_ex2_slice_checked(h, h.DomainOffset, h.DomainLength) &&
           validate_ex2_slice_checked(h, h.PackedCredentialsOffset, h.PackedCredentialsLength) &&
           validate_ex2_slice_checked(h, h.PackageListOffset, h.PackageListLength);
}

static bool validate_ex1_header(const void *auth_data, sspi_auth_id_ex1 &h)
{
    if (!auth_data || !tt_mem_readable(auth_data, sizeof(sspi_auth_id_ex1))) return false;
    memcpy(&h, auth_data, sizeof(h));
    if (h.Version != SSPI_VER_1_ || h.Length < sizeof(sspi_auth_id_ex1)) return false;
    bool uni = (h.Flags & SSPI_FL_UNI_) != 0;
    if (!uni && !(h.Flags & SSPI_FL_ANSI_)) return false;
    size_t csz = uni ? sizeof(WCHAR) : 1u;
    auto check_field = [&](const void *ptr, ULONG cnt) -> bool {
        if (!cnt) return true;
        if (!ptr || cnt > 32766) return false;
        size_t bytes = 0;
        return tt::checked_mul((size_t)cnt, csz, &bytes) && tt_mem_readable(ptr, bytes);
    };
    return check_field(h.User, h.UserLength) &&
           check_field(h.Domain, h.DomainLength) &&
           check_field(h.Password, h.PasswordLength) &&
           check_field(h.PackageList, h.PackageListLength);
}

static WINAPI BOOLEAN tt_SspiIsAuthIdentityEncrypted(void *auth_data);
static LONG sspi_crypt_auth_identity(ULONG options, void *auth_data, bool encrypt);

static WINAPI LONG tt_SspiCopyAuthIdentity(void *auth_data, void **auth_copy)
{
    if (!auth_copy || !tt_mem_writable(auth_copy, sizeof(*auth_copy))) return SEC_INVALID_PARAM_;
    *auth_copy = nullptr;
    if (!auth_data) return SEC_INVALID_PARAM_;
    /* Preserve EX2 structures verbatim (including SSPI_FL_ENC_ encrypted state) */
    ULONG ver = 0;
    if (tt_peek_copy(&ver, auth_data, sizeof(ver)) && ver == SSPI_VER_2_) {
        sspi_auth_id_ex2 h = {};
        if (!validate_ex2_header(auth_data, h)) return SEC_INVALID_PARAM_;
        if (!tt::try_alloc_probe(h.cbStructureLength)) return SEC_INSUFFICIENT_MEM_;
        uint8_t *copy = (uint8_t *)tt_local_alloc(h.cbStructureLength, false);
        if (!copy) return SEC_INSUFFICIENT_MEM_;
        if (!tt_peek_copy(copy, auth_data, h.cbStructureLength)) {
            tt_LocalFree(copy);
            return SEC_INVALID_PARAM_;
        }
        /* Stamp validated header back to prevent TOCTOU header mutation between validate and copy */
        memcpy(copy, &h, sizeof(h));
        void *copy_p = copy;
        if (!tt_poke_copy(auth_copy, &copy_p, sizeof(copy_p))) {
            tt_LocalFree(copy);
            return SEC_INVALID_PARAM_;
        }
        return SEC_OK_;
    }
    auto marshal = SAT_API("secur32", SspiMarshalAuthIdentity, LONG, void *, ULONG *, char **);
    auto unmarshal = SAT_API("secur32", SspiUnmarshalAuthIdentity, LONG, ULONG, char *, void **);
    auto lfree = SAT_API("secur32", SspiLocalFree, void, void *);
    if (!marshal || !unmarshal) return SEC_UNSUPPORTED_;
    ULONG len = 0;
    char *bytes = nullptr;
    LONG st = marshal(auth_data, &len, &bytes);
    if (st != SEC_OK_) return st;
    st = unmarshal(len, bytes, auth_copy);
    if (bytes) {
        if (len) explicit_bzero(bytes, len);
        if (lfree) lfree(bytes);
    }
    return st;
}

static WINAPI LONG tt_SspiCompareAuthIdentities(void *id1, void *id2, BOOLEAN *same_user, BOOLEAN *same_id)
{
    if (same_user && !tt_mem_writable(same_user, sizeof(*same_user))) return SEC_INVALID_PARAM_;
    if (same_id && !tt_mem_writable(same_id, sizeof(*same_id))) return SEC_INVALID_PARAM_;
    if (same_user) *same_user = FALSE;
    if (same_id) *same_id = FALSE;
    if (!id1 || !id2) return SEC_INVALID_PARAM_;
    auto enc_str = SAT_API("secur32", SspiEncodeAuthIdentityAsStrings, LONG, void *, const WCHAR **, const WCHAR **, const WCHAR **);
    auto lfree = SAT_API("secur32", SspiLocalFree, void, void *);
    auto free_id = SAT_API("secur32", SspiFreeAuthIdentity, void, void *);
    if (!enc_str) return SEC_UNSUPPORTED_;

    auto decode_norm = [&](void *id, const WCHAR **u, const WCHAR **d, const WCHAR **p) -> LONG {
        if (tt_SspiIsAuthIdentityEncrypted(id)) {
            void *tmp = nullptr;
            LONG cst = tt_SspiCopyAuthIdentity(id, &tmp);
            if (cst != SEC_OK_) return cst;
            cst = sspi_crypt_auth_identity(1, tmp, false);
            if (cst == SEC_OK_) cst = enc_str(tmp, u, d, p);
            if (free_id) free_id(tmp);
            else tt_heap_free(tmp);
            return cst;
        }
        return enc_str(id, u, d, p);
    };

    const WCHAR *u1 = nullptr, *d1 = nullptr, *p1 = nullptr;
    const WCHAR *u2 = nullptr, *d2 = nullptr, *p2 = nullptr;
    LONG st1 = decode_norm(id1, &u1, &d1, &p1);
    if (st1 != SEC_OK_) return st1;
    LONG st2 = decode_norm(id2, &u2, &d2, &p2);
    if (st2 != SEC_OK_) {
        if (lfree) { if (u1) lfree((void *)u1); if (d1) lfree((void *)d1); if (p1) lfree((void *)p1); }
        return st2;
    }
    auto opt_u16 = [](const WCHAR *w) -> std::u16string { return w ? std::u16string((const char16_t *)w) : std::u16string(); };
    bool su = ieq_u16(opt_u16(u1), opt_u16(u2)) && ieq_u16(opt_u16(d1), opt_u16(d2));
    bool si = su && (opt_u16(p1) == opt_u16(p2));
    if (lfree) {
        if (u1) lfree((void *)u1); if (d1) lfree((void *)d1); if (p1) lfree((void *)p1);
        if (u2) lfree((void *)u2); if (d2) lfree((void *)d2); if (p2) lfree((void *)p2);
    }
    if (same_user) *same_user = su ? TRUE : FALSE;
    if (same_id) *same_id = si ? TRUE : FALSE;
    return SEC_OK_;
}

static WINAPI BOOLEAN tt_SspiIsAuthIdentityEncrypted(void *auth_data)
{
    sspi_auth_id_ex2 h2 = {};
    if (validate_ex2_header(auth_data, h2)) return (h2.Flags & SSPI_FL_ENC_) ? TRUE : FALSE;
    sspi_auth_id_ex1 h1 = {};
    if (validate_ex1_header(auth_data, h1)) return (h1.Flags & SSPI_FL_ENC_) ? TRUE : FALSE;
    return FALSE;
}

static LONG sspi_crypt_auth_identity(ULONG options, void *auth_data, bool encrypt)
{
    (void)options;
    sspi_auth_id_ex2 h = {};
    if (validate_ex2_header(auth_data, h)) {
        if (!tt_mem_writable(auth_data, h.cbStructureLength)) return SEC_INVALID_PARAM_;
        bool is_enc = (h.Flags & SSPI_FL_ENC_) != 0;
        if (encrypt == is_enc) return encrypt ? SEC_OK_ : SEC_INVALID_TOKEN_;
        if (encrypt && (h.Flags & SSPI_FL_MARSH_)) return SEC_INVALID_TOKEN_;
        if (h.PackedCredentialsOffset != 0) {
            size_t end = 0;
            if (h.PackedCredentialsOffset < h.cbHeaderLength ||
                !tt::checked_add((size_t)h.PackedCredentialsOffset, (size_t)h.PackedCredentialsLength, &end) ||
                end > h.cbStructureLength)
                return SEC_INVALID_PARAM_;
            if (h.PackedCredentialsLength > 0)
                xor_stream((uint8_t *)auth_data + h.PackedCredentialsOffset, h.PackedCredentialsLength, 0x53535049u);
        } else if (h.PackedCredentialsLength != 0) {
            return SEC_INVALID_PARAM_;
        }
        if (encrypt) h.Flags |= SSPI_FL_ENC_;
        else h.Flags &= ~SSPI_FL_ENC_;
        memcpy((uint8_t *)auth_data + offsetof(sspi_auth_id_ex2, Flags), &h.Flags, sizeof(h.Flags));
        return SEC_OK_;
    }
    sspi_auth_id_ex1 h1 = {};
    if (validate_ex1_header(auth_data, h1)) {
        if (!tt_mem_writable(auth_data, sizeof(sspi_auth_id_ex1))) return SEC_INVALID_PARAM_;
        bool is_enc = (h1.Flags & SSPI_FL_ENC_) != 0;
        /* Win11 26100: decrypting a plaintext identity, or encrypting a marshalled one (what
         * SspiEncodeStringsAsAuthIdentity / SspiUnmarshalAuthIdentity return), is SEC_E_INVALID_TOKEN */
        if (encrypt == is_enc) return encrypt ? SEC_OK_ : SEC_INVALID_TOKEN_;
        if (encrypt && (h1.Flags & SSPI_FL_MARSH_)) return SEC_INVALID_TOKEN_;
        if (h1.PasswordLength > 0) {
            size_t csz = (h1.Flags & SSPI_FL_UNI_) ? sizeof(WCHAR) : 1u;
            size_t pbytes = 0;
            if (!h1.Password || !tt::checked_mul((size_t)h1.PasswordLength, csz, &pbytes) ||
                !tt_mem_writable(h1.Password, pbytes))
                return SEC_INVALID_PARAM_;
            xor_stream((uint8_t *)h1.Password, pbytes, 0x53535049u);
        }
        if (encrypt) h1.Flags |= SSPI_FL_ENC_;
        else h1.Flags &= ~SSPI_FL_ENC_;
        memcpy((uint8_t *)auth_data + offsetof(sspi_auth_id_ex1, Flags), &h1.Flags, sizeof(h1.Flags));
        return SEC_OK_;
    }
    return SEC_INVALID_PARAM_;
}

static WINAPI LONG tt_SspiEncryptAuthIdentityEx(ULONG options, void *auth_data)
{
    return sspi_crypt_auth_identity(options, auth_data, true);
}

static WINAPI LONG tt_SspiEncryptAuthIdentity(void *auth_data)
{
    return sspi_crypt_auth_identity(1, auth_data, true);
}

static WINAPI LONG tt_SspiDecryptAuthIdentityEx(ULONG options, void *auth_data)
{
    return sspi_crypt_auth_identity(options, auth_data, false);
}

static WINAPI LONG tt_SspiDecryptAuthIdentity(void *auth_data)
{
    return sspi_crypt_auth_identity(1, auth_data, false);
}

static WINAPI LONG tt_SspiExcludePackage(void *auth_id, const WCHAR *pkg_name, void **new_auth_id)
{
    if (!new_auth_id || !tt_mem_writable(new_auth_id, sizeof(*new_auth_id))) return SEC_INVALID_PARAM_;
    *new_auth_id = nullptr;
    std::u16string pkg;
    if (!read_wstr(pkg_name, pkg) || pkg.empty()) return SEC_INVALID_PARAM_;
    if (!auth_id) {
        auto enc = SAT_API("secur32", SspiEncodeStringsAsAuthIdentity, LONG, const WCHAR *, const WCHAR *, const WCHAR *, void **);
        return enc ? enc((const WCHAR *)u"", nullptr, nullptr, new_auth_id) : SEC_UNSUPPORTED_;
    }
    return tt_SspiCopyAuthIdentity(auth_id, new_auth_id);
}

static WINAPI LONG tt_SspiGetTargetHostName(const WCHAR *target_name, WCHAR **host_out)
{
    if (!host_out || !tt_mem_writable(host_out, sizeof(*host_out))) return SEC_INVALID_PARAM_;
    *host_out = nullptr;
    std::u16string tgt;   /* Win11 26100: a NULL target yields an empty host name */
    if (target_name && (!read_wstr(target_name, tgt) || tgt.empty())) return SEC_INVALID_PARAM_;
    std::u16string host = extract_spn_host(tgt);
    WCHAR *p = local_dup_wstr(host);
    if (!p) return SEC_INSUFFICIENT_MEM_;
    *host_out = p;
    return SEC_OK_;
}

/* Win11 26100 returns a BOOLEAN FALSE and no name for any SPN outside a domain: no SPN maps to a computer
 * account here (no Active Directory) */
static WINAPI BOOLEAN tt_SspiGetComputerNameForSPN(const WCHAR *spn, WCHAR **comp_out)
{
    (void)spn; (void)comp_out;
    return FALSE;
}

static WINAPI LONG tt_SspiPrepareForCredRead(void *auth_id, const WCHAR *target_name,
                                            ULONG *cred_type_out, const WCHAR **cred_target_out)
{
    if (!cred_type_out || !cred_target_out ||
        !tt_mem_writable(cred_type_out, sizeof(*cred_type_out)) ||
        !tt_mem_writable(cred_target_out, sizeof(*cred_target_out)))
        return SEC_INVALID_PARAM_;
    *cred_type_out = 0;
    *cred_target_out = nullptr;
    std::u16string tgt;
    if (target_name) {
        if (!read_wstr(target_name, tgt)) return SEC_INVALID_PARAM_;
    }
    if (!auth_id) return SEC_INVALID_TOKEN_;   /* Win11 26100: an identity is required */
    if (tt_SspiValidateAuthIdentity(auth_id) != SEC_OK_) return SEC_INVALID_PARAM_;
    if (tgt.empty()) tgt = u"*";
    WCHAR *dup = local_dup_wstr(tgt);
    if (!dup) return SEC_INSUFFICIENT_MEM_;
    *cred_type_out = 2 /* CRED_TYPE_DOMAIN_PASSWORD */;
    *cred_target_out = dup;
    return SEC_OK_;
}

static WINAPI LONG tt_SspiUnmarshalAuthIdentityInternal(ULONG flags, ULONG len, char *bytes, void **out_id)
{
    (void)flags;
    auto unmarshal = SAT_API("secur32", SspiUnmarshalAuthIdentity, LONG, ULONG, char *, void **);
    return unmarshal ? unmarshal(len, bytes, out_id) : SEC_UNSUPPORTED_;
}

TT_EXPORTS("sspicli", sspicli_eat472,
    TT_X(ChangeAccountPasswordA),
    TT_X(ChangeAccountPasswordW),
    TT_X(CredMarshalTargetInfo),
    TT_X(CredUnmarshalTargetInfo),
    TT_X(GetSecurityUserInfo),
    TT_X(LogonUserExExW),
    TT_X(QueryContextAttributesExA),
    TT_X(QueryContextAttributesExW),
    TT_X(QueryCredentialsAttributesExA),
    TT_X(QueryCredentialsAttributesExW),
    TT_X(SaslAcceptSecurityContext),
    TT_X(SaslEnumerateProfilesA),
    TT_X(SaslEnumerateProfilesW),
    TT_X(SaslGetContextOption),
    TT_X(SaslGetProfilePackageA),
    TT_X(SaslGetProfilePackageW),
    TT_X(SaslIdentifyPackageA),
    TT_X(SaslIdentifyPackageW),
    TT_X(SaslInitializeSecurityContextA),
    TT_X(SaslInitializeSecurityContextW),
    TT_X(SaslSetContextOption),
    TT_X(SecCacheSspiPackages),
    TT_X(SecDeleteUserModeContext),
    TT_X(SeciAllocateAndSetCallFlags),
    TT_X(SeciAllocateAndSetIPAddress),
    TT_X(SeciFreeCallContext),
    TT_X(SeciIsProtectedUser),
    TT_X(SecInitUserModeContext),
    TT_X(SetCredentialsAttributesA),
    TT_X(SetCredentialsAttributesW),
    TT_X(SspiCompareAuthIdentities),
    TT_X(SspiCopyAuthIdentity),
    TT_X(SspiDecryptAuthIdentity),
    TT_X(SspiDecryptAuthIdentityEx),
    TT_X(SspiEncryptAuthIdentity),
    TT_X(SspiEncryptAuthIdentityEx),
    TT_X(SspiExcludePackage),
    TT_X(SspiGetComputerNameForSPN),
    TT_X(SspiGetTargetHostName),
    TT_X(SspiIsAuthIdentityEncrypted),
    TT_X(SspiPrepareForCredRead),
    TT_X(SspiUnmarshalAuthIdentityInternal),
    TT_X(SspiValidateAuthIdentity))

/* ==================================================================
 * 6. sechost.dll (+109 + AuditFree via loader.cpp -> 208/208)
 * ================================================================== */

/* --- Audit Policy (13) --- */

static WINAPI BOOLEAN tt_AuditEnumerateCategories(sat_guid **pp_cats, ULONG *p_count)
{
    if (!pp_cats || !p_count ||
        !tt_mem_writable(pp_cats, sizeof(*pp_cats)) ||
        !tt_mem_writable(p_count, sizeof(*p_count))) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    constexpr ULONG n = (ULONG)(sizeof(kAuditCats) / sizeof(kAuditCats[0]));
    auto *arr = (sat_guid *)tt_heap_alloc(n * sizeof(sat_guid), false);
    if (!arr) {
        (void)tt_poke_zero(pp_cats, sizeof(*pp_cats));
        (void)tt_poke_zero(p_count, sizeof(*p_count));
        tt_set_last_error(ERR_OUTOFMEMORY_);
        return FALSE;
    }
    for (ULONG i = 0; i < n; i++) arr[i] = kAuditCats[i].guid;
    ULONG out_n = n;
    if (!tt_poke_copy(pp_cats, &arr, sizeof(arr))) {
        tt_heap_free(arr);
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    if (!tt_poke_copy(p_count, &out_n, sizeof(out_n))) {
        (void)tt_poke_zero(pp_cats, sizeof(*pp_cats));
        tt_heap_free(arr);
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    tt_set_last_error(0);
    return TRUE;
}

static WINAPI BOOLEAN tt_AuditEnumerateSubCategories(const sat_guid *cat_guid, BOOLEAN all_subs,
                                                     sat_guid **pp_subs, ULONG *p_count)
{
    if (!pp_subs || !p_count ||
        !tt_mem_writable(pp_subs, sizeof(*pp_subs)) ||
        !tt_mem_writable(p_count, sizeof(*p_count))) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    std::vector<sat_guid> matches;
    if (all_subs) {
        for (const auto &s : kAuditSubs) matches.push_back(s.guid);
    } else {
        sat_guid cg = {};
        if (!cat_guid || !tt_peek_copy(&cg, cat_guid, sizeof(cg))) {
            (void)tt_poke_zero(pp_subs, sizeof(*pp_subs));
            (void)tt_poke_zero(p_count, sizeof(*p_count));
            tt_set_last_error(ERR_INVALID_PARAM_);
            return FALSE;
        }
        size_t idx = SIZE_MAX;
        for (size_t i = 0; i < sizeof(kAuditCats) / sizeof(kAuditCats[0]); i++) {
            if (guid_eq(kAuditCats[i].guid, cg)) { idx = i; break; }
        }
        if (idx == SIZE_MAX) {
            (void)tt_poke_zero(pp_subs, sizeof(*pp_subs));
            (void)tt_poke_zero(p_count, sizeof(*p_count));
            tt_set_last_error(ERR_INVALID_PARAM_);
            return FALSE;
        }
        for (const auto &s : kAuditSubs) if (s.cat_idx == idx) matches.push_back(s.guid);
    }
    auto *arr = (sat_guid *)tt_heap_alloc(matches.size() * sizeof(sat_guid), false);
    if (!arr) {
        (void)tt_poke_zero(pp_subs, sizeof(*pp_subs));
        (void)tt_poke_zero(p_count, sizeof(*p_count));
        tt_set_last_error(ERR_OUTOFMEMORY_);
        return FALSE;
    }
    memcpy(arr, matches.data(), matches.size() * sizeof(sat_guid));
    ULONG out_n = (ULONG)matches.size();
    if (!tt_poke_copy(pp_subs, &arr, sizeof(arr))) {
        tt_heap_free(arr);
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    if (!tt_poke_copy(p_count, &out_n, sizeof(out_n))) {
        (void)tt_poke_zero(pp_subs, sizeof(*pp_subs));
        tt_heap_free(arr);
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    tt_set_last_error(0);
    return TRUE;
}

static WINAPI BOOLEAN tt_AuditLookupCategoryNameW(const sat_guid *cat_guid, WCHAR **ppsz_name)
{
    sat_guid cg = {};
    if (!cat_guid || !ppsz_name ||
        !tt_mem_writable(ppsz_name, sizeof(*ppsz_name)) ||
        !tt_peek_copy(&cg, cat_guid, sizeof(cg))) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    for (const auto &c : kAuditCats) {
        if (guid_eq(c.guid, cg)) {
            WCHAR *p = heap_dup_wstr(c.name);
            if (!p) { (void)tt_poke_zero(ppsz_name, sizeof(*ppsz_name)); tt_set_last_error(ERR_OUTOFMEMORY_); return FALSE; }
            if (!tt_poke_copy(ppsz_name, &p, sizeof(p))) { tt_heap_free(p); tt_set_last_error(ERR_INVALID_PARAM_); return FALSE; }
            tt_set_last_error(0);
            return TRUE;
        }
    }
    (void)tt_poke_zero(ppsz_name, sizeof(*ppsz_name));
    tt_set_last_error(ERR_INVALID_PARAM_);
    return FALSE;
}

static WINAPI BOOLEAN tt_AuditLookupSubCategoryNameW(const sat_guid *sub_guid, WCHAR **ppsz_name)
{
    sat_guid sg = {};
    if (!sub_guid || !ppsz_name ||
        !tt_mem_writable(ppsz_name, sizeof(*ppsz_name)) ||
        !tt_peek_copy(&sg, sub_guid, sizeof(sg))) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    for (const auto &s : kAuditSubs) {
        if (guid_eq(s.guid, sg)) {
            WCHAR *p = heap_dup_wstr(s.name);
            if (!p) { (void)tt_poke_zero(ppsz_name, sizeof(*ppsz_name)); tt_set_last_error(ERR_OUTOFMEMORY_); return FALSE; }
            if (!tt_poke_copy(ppsz_name, &p, sizeof(p))) { tt_heap_free(p); tt_set_last_error(ERR_INVALID_PARAM_); return FALSE; }
            tt_set_last_error(0);
            return TRUE;
        }
    }
    (void)tt_poke_zero(ppsz_name, sizeof(*ppsz_name));
    tt_set_last_error(ERR_INVALID_PARAM_);
    return FALSE;
}

bool tt_audit_lookup_category_for_sub(const void *sub_guid16, void *cat_guid16_out)
{
    sat_guid sg = {};
    memcpy(&sg, sub_guid16, sizeof(sg));
    for (const auto &s : kAuditSubs) {
        if (guid_eq(s.guid, sg)) {
            memcpy(cat_guid16_out, &kAuditCats[s.cat_idx].guid, sizeof(sat_guid));
            return true;
        }
    }
    return false;
}

static WINAPI BOOLEAN tt_AuditSetSystemPolicy(const audit_policy_info *policy, ULONG count)
{
    size_t bytes = 0;
    if (!policy || count == 0 || !tt::checked_mul((size_t)count, sizeof(audit_policy_info), &bytes) ||
        !tt_mem_readable(policy, bytes)) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    for (ULONG i = 0; i < count; i++) {
        audit_policy_info pi = {};
        if (!tt_peek_copy(&pi, &policy[i], sizeof(pi))) {
            tt_set_last_error(ERR_INVALID_PARAM_);
            return FALSE;
        }
        tt_audit_sys_policy_set(&pi.SubCategoryGuid, pi.AuditingInformation);
    }
    tt_set_last_error(0);
    return TRUE;
}

static WINAPI BOOLEAN tt_AuditEnumeratePerUserPolicy(void **pp_sid_array)
{
    if (!pp_sid_array || !tt_mem_writable(pp_sid_array, sizeof(*pp_sid_array))) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    struct policy_audit_sid_array { ULONG UsersCount; void **UserSidArray; };
    auto *arr = (policy_audit_sid_array *)tt_heap_alloc(sizeof(policy_audit_sid_array), true);
    if (!arr) { tt_set_last_error(ERR_OUTOFMEMORY_); return FALSE; }
    void *arr_p = arr;
    if (!tt_poke_copy(pp_sid_array, &arr_p, sizeof(arr_p))) { tt_heap_free(arr); tt_set_last_error(ERR_INVALID_PARAM_); return FALSE; }
    tt_set_last_error(0);
    return TRUE;
}

static WINAPI BOOLEAN tt_AuditQueryPerUserPolicy(const void *sid, const sat_guid *sub_guids,
                                                 ULONG count, audit_policy_info **pp_policy)
{
    size_t in_bytes = 0, out_bytes = 0;
    if (!validate_sid_readable(sid) || !sub_guids || count == 0 || !pp_policy ||
        !tt::checked_mul((size_t)count, sizeof(sat_guid), &in_bytes) ||
        !tt::checked_mul((size_t)count, sizeof(audit_policy_info), &out_bytes) ||
        !tt_mem_readable(sub_guids, in_bytes) ||
        !tt_mem_writable(pp_policy, sizeof(*pp_policy))) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    auto *out = (audit_policy_info *)tt_heap_alloc(out_bytes, true);
    if (!out) { (void)tt_poke_zero(pp_policy, sizeof(*pp_policy)); tt_set_last_error(ERR_OUTOFMEMORY_); return FALSE; }
    for (ULONG i = 0; i < count; i++) {
        if (!tt_peek_copy(&out[i].SubCategoryGuid, &sub_guids[i], sizeof(sat_guid))) {
            tt_heap_free(out);
            (void)tt_poke_zero(pp_policy, sizeof(*pp_policy));
            tt_set_last_error(ERR_INVALID_PARAM_);
            return FALSE;
        }
        out[i].AuditingInformation = 0;
        tt_audit_lookup_category_for_sub(&out[i].SubCategoryGuid, &out[i].CategoryGuid);
    }
    if (!tt_poke_copy(pp_policy, &out, sizeof(out))) { tt_heap_free(out); tt_set_last_error(ERR_INVALID_PARAM_); return FALSE; }
    tt_set_last_error(0);
    return TRUE;
}

static WINAPI BOOLEAN tt_AuditSetPerUserPolicy(const void *sid, const audit_policy_info *policy, ULONG count)
{
    size_t bytes = 0;
    if (!validate_sid_readable(sid) || !policy || count == 0 ||
        !tt::checked_mul((size_t)count, sizeof(audit_policy_info), &bytes) ||
        !tt_mem_readable(policy, bytes)) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    tt_set_last_error(0);
    return TRUE;
}

static WINAPI BOOLEAN tt_AuditComputeEffectivePolicyBySid(const void *sid, const sat_guid *sub_guids,
                                                          ULONG count, audit_policy_info **pp_policy)
{
    size_t in_bytes = 0, out_bytes = 0;
    if (!validate_sid_readable(sid) || !sub_guids || count == 0 || !pp_policy ||
        !tt::checked_mul((size_t)count, sizeof(sat_guid), &in_bytes) ||
        !tt::checked_mul((size_t)count, sizeof(audit_policy_info), &out_bytes) ||
        !tt_mem_readable(sub_guids, in_bytes) ||
        !tt_mem_writable(pp_policy, sizeof(*pp_policy))) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    auto *out = (audit_policy_info *)tt_heap_alloc(out_bytes, true);
    if (!out) { (void)tt_poke_zero(pp_policy, sizeof(*pp_policy)); tt_set_last_error(ERR_OUTOFMEMORY_); return FALSE; }
    for (ULONG i = 0; i < count; i++) {
        if (!tt_peek_copy(&out[i].SubCategoryGuid, &sub_guids[i], sizeof(sat_guid))) {
            tt_heap_free(out);
            (void)tt_poke_zero(pp_policy, sizeof(*pp_policy));
            tt_set_last_error(ERR_INVALID_PARAM_);
            return FALSE;
        }
        out[i].AuditingInformation = tt_audit_sys_policy_get(&out[i].SubCategoryGuid);
        tt_audit_lookup_category_for_sub(&out[i].SubCategoryGuid, &out[i].CategoryGuid);
    }
    if (!tt_poke_copy(pp_policy, &out, sizeof(out))) { tt_heap_free(out); tt_set_last_error(ERR_INVALID_PARAM_); return FALSE; }
    tt_set_last_error(0);
    return TRUE;
}

static WINAPI BOOLEAN tt_AuditQueryGlobalSaclW(const WCHAR *obj_type, void **pp_acl)
{
    std::u16string tmp;
    if (!read_wstr(obj_type, tmp) || tmp.empty() || !pp_acl || !tt_poke_zero(pp_acl, sizeof(*pp_acl))) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    tt_set_last_error(0);
    return TRUE;
}

static WINAPI BOOLEAN tt_AuditSetGlobalSaclW(const WCHAR *obj_type, void *p_acl)
{
    (void)p_acl;
    std::u16string tmp;
    if (!read_wstr(obj_type, tmp) || tmp.empty()) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    tt_set_last_error(0);
    return TRUE;
}

static WINAPI BOOLEAN tt_AuditQuerySecurity(DWORD sec_info, void **pp_sd)
{
    (void)sec_info;
    if (!pp_sd || !tt_mem_writable(pp_sd, sizeof(*pp_sd))) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    /* Minimal self-relative SECURITY_DESCRIPTOR (20 bytes, rev 1, SE_SELF_RELATIVE) */
    uint8_t *sd = (uint8_t *)tt_heap_alloc(20, true);
    if (!sd) { (void)tt_poke_zero(pp_sd, sizeof(*pp_sd)); tt_set_last_error(ERR_OUTOFMEMORY_); return FALSE; }
    sd[0] = 1; /* Revision */
    uint16_t ctrl = 0x8000u; /* SE_SELF_RELATIVE */
    memcpy(sd + 2, &ctrl, 2);
    void *sd_p = sd;
    if (!tt_poke_copy(pp_sd, &sd_p, sizeof(sd_p))) { tt_heap_free(sd); tt_set_last_error(ERR_INVALID_PARAM_); return FALSE; }
    tt_set_last_error(0);
    return TRUE;
}

static WINAPI BOOLEAN tt_AuditSetSecurity(DWORD sec_info, void *p_sd)
{
    (void)sec_info;
    if (!p_sd || !tt_mem_readable(p_sd, 20)) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    tt_set_last_error(0);
    return TRUE;
}

/* --- Credential Manager (23) --- */

static bool b64_encode_prefixed(const char *prefix, const uint8_t *data, size_t len, std::string &out)
{
    std::string().swap(out);
    size_t plen = strlen(prefix);
    size_t b64_len = 0, need = 0;
    if (!tt::checked_mul((len / 3u) + ((len % 3u) ? 1u : 0u), (size_t)4u, &b64_len) ||
        !tt::checked_add(plen, b64_len, &need) ||
        need >= out.max_size() ||
        !tt::try_alloc_probe(need + 1u))
        return false;
    out.reserve(need);
    out.append(prefix, plen);
    size_t i = 0;
    while (i + 3u <= len) {
        uint32_t v = ((uint32_t)data[i] << 16) | ((uint32_t)data[i + 1] << 8) | (uint32_t)data[i + 2];
        out.push_back(TT_BASE64_TABLE[(v >> 18) & 63u]);
        out.push_back(TT_BASE64_TABLE[(v >> 12) & 63u]);
        out.push_back(TT_BASE64_TABLE[(v >> 6) & 63u]);
        out.push_back(TT_BASE64_TABLE[v & 63u]);
        i += 3u;
    }
    if (i < len) {
        uint32_t v = (uint32_t)data[i] << 16;
        if (i + 1u < len) v |= (uint32_t)data[i + 1] << 8;
        out.push_back(TT_BASE64_TABLE[(v >> 18) & 63u]);
        out.push_back(TT_BASE64_TABLE[(v >> 12) & 63u]);
        out.push_back(i + 1u < len ? TT_BASE64_TABLE[(v >> 6) & 63u] : '=');
        out.push_back('=');
    }
    return true;
}

/* Genuine Win32 DWORD *pcch_max output bound + combined peak (sealed + prefixed base64) OOM check. */
static bool cred_protect_probe_peak(size_t in_bytes, bool wide)
{
    uint64_t est_b64 = (((uint64_t)in_bytes / 3u) + 64u) * 4u + strlen(kCredProtPrefixA) + 1u;
    size_t est_wbytes = 0, sealed_est = 0, peak = 0;
    if (est_b64 > UINT32_MAX ||
        (wide && !tt::checked_mul((size_t)est_b64, sizeof(WCHAR), &est_wbytes)) ||
        !tt::checked_add(in_bytes, (size_t)28u, &sealed_est) ||
        sealed_est > std::vector<BYTE>().max_size() ||
        !tt::checked_add(sealed_est, (size_t)est_b64, &peak) ||
        !tt::try_alloc_probe(peak))
        return false;
    return true;
}

static WINAPI BOOL tt_CredProtectW(BOOL f_as_self, WCHAR *psz_cred, DWORD cch_cred,
                                   WCHAR *psz_prot, DWORD *pcch_max, DWORD *prot_type)
{
    (void)f_as_self;
    size_t in_bytes = 0;
    if (!psz_cred || cch_cred == 0 || !pcch_max ||
        !tt::checked_mul((size_t)cch_cred, sizeof(WCHAR), &in_bytes) ||
        !tt_mem_readable(psz_cred, in_bytes) ||
        !tt_mem_writable(pcch_max, sizeof(*pcch_max))) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    if (prot_type && !tt_mem_writable(prot_type, sizeof(*prot_type))) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    if (!cred_protect_probe_peak(in_bytes, true)) {
        tt_set_last_error(ERR_OUTOFMEMORY_);
        return FALSE;
    }
    std::vector<BYTE> sealed;
    static const BYTE kAadW[] = "CredProtectW";
    if (!tt_dpapi_seal((const BYTE *)psz_cred, in_bytes, sealed, kAadW, sizeof(kAadW) - 1)) {
        tt_set_last_error(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    std::string encoded;
    bool ok_enc = b64_encode_prefixed(kCredProtPrefixA, sealed.data(), sealed.size(), encoded);
    explicit_bzero(sealed.data(), sealed.size());
    std::vector<BYTE>().swap(sealed);
    if (!ok_enc) {
        tt_set_last_error(ERR_OUTOFMEMORY_);
        return FALSE;
    }
    size_t out_bytes = 0;
    if (encoded.size() >= UINT32_MAX || !tt::checked_mul(encoded.size() + 1u, sizeof(WCHAR), &out_bytes)) {
        tt_set_last_error(ERR_OUTOFMEMORY_);
        return FALSE;
    }
    DWORD needed = (DWORD)(encoded.size() + 1u);
    if (prot_type) *prot_type = 1 /* CredUserProtection */;
    if (!psz_prot || *pcch_max < needed) {
        *pcch_max = needed;
        tt_set_last_error(ERR_INSUFFICIENT_BUF_);
        return FALSE;
    }
    if (!tt_mem_writable(psz_prot, out_bytes)) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    for (size_t i = 0; i < encoded.size(); i++) psz_prot[i] = (WCHAR)(unsigned char)encoded[i];
    psz_prot[encoded.size()] = 0;
    *pcch_max = needed;
    return TRUE;
}

static WINAPI BOOL tt_CredProtectA(BOOL f_as_self, char *psz_cred, DWORD cch_cred,
                                   char *psz_prot, DWORD *pcch_max, DWORD *prot_type)
{
    (void)f_as_self;
    if (!psz_cred || cch_cred == 0 || !pcch_max ||
        !tt_mem_readable(psz_cred, cch_cred) ||
        !tt_mem_writable(pcch_max, sizeof(*pcch_max))) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    if (prot_type && !tt_mem_writable(prot_type, sizeof(*prot_type))) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    if (!cred_protect_probe_peak(cch_cred, false)) {
        tt_set_last_error(ERR_OUTOFMEMORY_);
        return FALSE;
    }
    std::vector<BYTE> sealed;
    static const BYTE kAadA[] = "CredProtectA";
    if (!tt_dpapi_seal((const BYTE *)psz_cred, cch_cred, sealed, kAadA, sizeof(kAadA) - 1)) {
        tt_set_last_error(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    std::string encoded;
    bool ok_enc = b64_encode_prefixed(kCredProtPrefixA, sealed.data(), sealed.size(), encoded);
    explicit_bzero(sealed.data(), sealed.size());
    std::vector<BYTE>().swap(sealed);
    if (!ok_enc) {
        tt_set_last_error(ERR_OUTOFMEMORY_);
        return FALSE;
    }
    if (encoded.size() >= UINT32_MAX) {
        tt_set_last_error(ERR_OUTOFMEMORY_);
        return FALSE;
    }
    DWORD needed = (DWORD)(encoded.size() + 1u);
    if (prot_type) *prot_type = 1 /* CredUserProtection */;
    if (!psz_prot || *pcch_max < needed) {
        *pcch_max = needed;
        tt_set_last_error(ERR_INSUFFICIENT_BUF_);
        return FALSE;
    }
    if (!tt_mem_writable(psz_prot, needed)) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    memcpy(psz_prot, encoded.c_str(), needed);
    *pcch_max = needed;
    return TRUE;
}

static WINAPI BOOL tt_CredUnprotectW(BOOL f_as_self, WCHAR *psz_prot, DWORD cch_prot,
                                     WCHAR *psz_cred, DWORD *pcch_max)
{
    (void)f_as_self;
    size_t in_bytes = 0;
    if (!psz_prot || cch_prot == 0 || !pcch_max ||
        !tt::checked_mul((size_t)cch_prot, sizeof(WCHAR), &in_bytes) ||
        !tt_mem_readable(psz_prot, in_bytes) ||
        !tt_mem_writable(pcch_max, sizeof(*pcch_max))) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    size_t len = cch_prot;
    while (len > 0 && psz_prot[len - 1] == 0) len--;
    size_t plen = strlen(kCredProtPrefixA);
    if (len <= plen) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    std::string as;
    if (!tt::try_str_reset_resize(as, len)) {
        tt_set_last_error(ERR_OUTOFMEMORY_);
        return FALSE;
    }
    for (size_t i = 0; i < len; i++) as[i] = psz_prot[i] < 0x80 ? (char)psz_prot[i] : '?';
    bool is_v2 = as.compare(0, plen, kCredProtPrefixA) == 0;
    bool is_v1 = !is_v2 && as.compare(0, plen, kCredProtLegacyA) == 0;
    if (!is_v2 && !is_v1) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    size_t b64_len = as.size() - plen;
    if ((b64_len & 3u) != 0) {
        tt_set_last_error(ERR_INVALID_DATA_);
        return FALSE;
    }
    std::vector<uint8_t> raw;
    size_t est_raw = (b64_len / 4u) * 3u;
    if (est_raw > raw.max_size() || (est_raw && !tt::try_alloc_probe(est_raw))) {
        tt_set_last_error(ERR_OUTOFMEMORY_);
        return FALSE;
    }
    bool ok_b64 = tt_base64_decode(as.data() + plen, b64_len, raw, TT_B64_STRICT | TT_B64_REQUIRE_PAD);
    std::string().swap(as);
    if (!ok_b64) {
        tt_set_last_error(ERR_INVALID_DATA_);
        return FALSE;
    }
    std::vector<BYTE> plain;
    if (is_v2) {
        if (raw.size() && !tt::try_alloc_probe(raw.size())) {
            tt_set_last_error(ERR_OUTOFMEMORY_);
            return FALSE;
        }
        static const BYTE kAadW[] = "CredProtectW";
        if (!tt_dpapi_open(raw.data(), raw.size(), plain, kAadW, sizeof(kAadW) - 1) || (plain.size() & 1u) != 0) {
            if (!plain.empty()) explicit_bzero(plain.data(), plain.size());
            tt_set_last_error(ERR_INVALID_DATA_);
            return FALSE;
        }
    } else {
        if ((raw.size() & 1u) != 0) {
            tt_set_last_error(ERR_INVALID_DATA_);
            return FALSE;
        }
        xor_stream(raw.data(), raw.size(), 0x43524544u);
        plain.swap(raw);
    }
    DWORD wchars = (DWORD)(plain.size() / sizeof(WCHAR));
    if (!psz_cred || *pcch_max < wchars) {
        *pcch_max = wchars;
        if (!plain.empty()) explicit_bzero(plain.data(), plain.size());
        tt_set_last_error(ERR_INSUFFICIENT_BUF_);
        return FALSE;
    }
    if (!tt_mem_writable(psz_cred, plain.size())) {
        if (!plain.empty()) explicit_bzero(plain.data(), plain.size());
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    memcpy(psz_cred, plain.data(), plain.size());
    if (!plain.empty()) explicit_bzero(plain.data(), plain.size());
    *pcch_max = wchars;
    return TRUE;
}

static WINAPI BOOL tt_CredUnprotectA(BOOL f_as_self, char *psz_prot, DWORD cch_prot,
                                     char *psz_cred, DWORD *pcch_max)
{
    (void)f_as_self;
    if (!psz_prot || cch_prot == 0 || !pcch_max ||
        !tt_mem_readable(psz_prot, cch_prot) ||
        !tt_mem_writable(pcch_max, sizeof(*pcch_max))) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    size_t len = cch_prot;
    while (len > 0 && psz_prot[len - 1] == 0) len--;
    size_t plen = strlen(kCredProtPrefixA);
    if (len <= plen) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    std::string as;
    if (!tt::try_str_reset_resize(as, len)) {
        tt_set_last_error(ERR_OUTOFMEMORY_);
        return FALSE;
    }
    memcpy(as.data(), psz_prot, len);
    bool is_v2 = as.compare(0, plen, kCredProtPrefixA) == 0;
    bool is_v1 = !is_v2 && as.compare(0, plen, kCredProtLegacyA) == 0;
    if (!is_v2 && !is_v1) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    size_t b64_len = as.size() - plen;
    if ((b64_len & 3u) != 0) {
        tt_set_last_error(ERR_INVALID_DATA_);
        return FALSE;
    }
    std::vector<uint8_t> raw;
    size_t est_raw = (b64_len / 4u) * 3u;
    if (est_raw > raw.max_size() || (est_raw && !tt::try_alloc_probe(est_raw))) {
        tt_set_last_error(ERR_OUTOFMEMORY_);
        return FALSE;
    }
    bool ok_b64 = tt_base64_decode(as.data() + plen, b64_len, raw, TT_B64_STRICT | TT_B64_REQUIRE_PAD);
    std::string().swap(as);
    if (!ok_b64) {
        tt_set_last_error(ERR_INVALID_DATA_);
        return FALSE;
    }
    std::vector<BYTE> plain;
    if (is_v2) {
        if (raw.size() && !tt::try_alloc_probe(raw.size())) {
            tt_set_last_error(ERR_OUTOFMEMORY_);
            return FALSE;
        }
        static const BYTE kAadA[] = "CredProtectA";
        if (!tt_dpapi_open(raw.data(), raw.size(), plain, kAadA, sizeof(kAadA) - 1)) {
            if (!plain.empty()) explicit_bzero(plain.data(), plain.size());
            tt_set_last_error(ERR_INVALID_DATA_);
            return FALSE;
        }
    } else {
        xor_stream(raw.data(), raw.size(), 0x43524541u);
        plain.swap(raw);
    }
    DWORD needed = (DWORD)plain.size();
    if (!psz_cred || *pcch_max < needed) {
        *pcch_max = needed;
        if (!plain.empty()) explicit_bzero(plain.data(), plain.size());
        tt_set_last_error(ERR_INSUFFICIENT_BUF_);
        return FALSE;
    }
    if (!tt_mem_writable(psz_cred, needed)) {
        if (!plain.empty()) explicit_bzero(plain.data(), plain.size());
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    memcpy(psz_cred, plain.data(), needed);
    if (!plain.empty()) explicit_bzero(plain.data(), plain.size());
    *pcch_max = needed;
    return TRUE;
}

static WINAPI BOOL tt_CredIsProtectedW(WCHAR *psz_prot, DWORD *prot_type)
{
    std::u16string s;
    if (!read_wstr(psz_prot, s)) { tt_set_last_error(ERR_INVALID_PARAM_); return FALSE; }
    if (prot_type && !tt_mem_writable(prot_type, sizeof(*prot_type))) { tt_set_last_error(ERR_INVALID_PARAM_); return FALSE; }
    size_t plen = sizeof(kCredProtPrefixW) / sizeof(kCredProtPrefixW[0]) - 1;
    bool prot = s.size() > plen &&
                (s.compare(0, plen, kCredProtPrefixW) == 0 || s.compare(0, plen, kCredProtLegacyW) == 0);
    if (prot_type) *prot_type = prot ? 1u /* CredUserProtection */ : 0u /* CredUnprotected */;
    return TRUE;
}

static WINAPI BOOL tt_CredIsProtectedA(char *psz_prot, DWORD *prot_type)
{
    std::string s;
    if (!read_astr(psz_prot, s)) { tt_set_last_error(ERR_INVALID_PARAM_); return FALSE; }
    if (prot_type && !tt_mem_writable(prot_type, sizeof(*prot_type))) { tt_set_last_error(ERR_INVALID_PARAM_); return FALSE; }
    size_t plen = strlen(kCredProtPrefixA);
    bool prot = s.size() > plen &&
                (s.compare(0, plen, kCredProtPrefixA) == 0 || s.compare(0, plen, kCredProtLegacyA) == 0);
    if (prot_type) *prot_type = prot ? 1u : 0u;
    return TRUE;
}

static WINAPI BOOL tt_CredFindBestCredentialA(const char *target, DWORD type, DWORD flags, void **cred_out)
{
    (void)flags;
    auto cr = SAT_API("advapi32", CredReadA, BOOL, const char *, DWORD, DWORD, void **);
    return cr ? cr(target, type, 0, cred_out) : FALSE;
}

static WINAPI BOOL tt_CredFindBestCredentialW(const WCHAR *target, DWORD type, DWORD flags, void **cred_out)
{
    (void)flags;
    auto cr = SAT_API("advapi32", CredReadW, BOOL, const WCHAR *, DWORD, DWORD, void **);
    return cr ? cr(target, type, 0, cred_out) : FALSE;
}

static WINAPI BOOL tt_CredGetTargetInfoA(const char *target, DWORD flags, void **info_out)
{
    (void)flags;
    std::string s;
    if (!read_astr(target, s) || s.empty() || !info_out || !tt_mem_writable(info_out, sizeof(*info_out))) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    *info_out = nullptr;
    tt_set_last_error(ERR_NOT_FOUND_);
    return FALSE;
}

static WINAPI BOOL tt_CredGetTargetInfoW(const WCHAR *target, DWORD flags, void **info_out)
{
    (void)flags;
    std::u16string s;
    if (!read_wstr(target, s) || s.empty() || !info_out || !tt_mem_writable(info_out, sizeof(*info_out))) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    *info_out = nullptr;
    tt_set_last_error(ERR_NOT_FOUND_);
    return FALSE;
}

static WINAPI BOOL tt_CredWriteDomainCredentialsA(void *target_info, void *cred, DWORD flags)
{
    if (!target_info || !cred || !tt_mem_readable(target_info, sizeof(cred_target_info_w))) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    auto cw = SAT_API("advapi32", CredWriteA, BOOL, void *, DWORD);
    return cw ? cw(cred, flags) : FALSE;
}

static WINAPI BOOL tt_CredWriteDomainCredentialsW(void *target_info, void *cred, DWORD flags)
{
    if (!target_info || !cred || !tt_mem_readable(target_info, sizeof(cred_target_info_w))) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    auto cw = SAT_API("advapi32", CredWriteW, BOOL, void *, DWORD);
    return cw ? cw(cred, flags) : FALSE;
}

static WINAPI NTSTATUS tt_CredParseUserNameWithType(void *full_name, void *user_out, void *domain_out, ULONG *type_out)
{
    std::u16string full;
    sat_unicode_string us = {};
    if (!read_us(full_name, full, &us) || !type_out || !tt_mem_writable(type_out, sizeof(*type_out)))
        return ST_INVALID_PARAM_;
    if (user_out && !tt_mem_writable(user_out, sizeof(sat_unicode_string))) return ST_INVALID_PARAM_;
    if (domain_out && !tt_mem_writable(domain_out, sizeof(sat_unicode_string))) return ST_INVALID_PARAM_;
    sat_unicode_string uu = {}, ud = {};
    ULONG ty = 0;
    size_t bs = full.find(u'\\');
    if (bs != std::u16string::npos) {
        ud = { (USHORT)(bs * 2), (USHORT)(bs * 2), us.Buffer };
        size_t ulen = full.size() - bs - 1;
        uu = { (USHORT)(ulen * 2), (USHORT)(ulen * 2), us.Buffer + bs + 1 };
        ty = 2u; /* CredNtlmUserName */
    } else {
        uu = us;
        ty = (full.find(u'@') != std::u16string::npos) ? 1u /* CredUpnUserName */ : 0u;
    }
    if (!tt_probe_poke_copy(type_out, &ty, sizeof(ty))) return ST_INVALID_PARAM_;
    if (user_out && !tt_probe_poke_copy(user_out, &uu, sizeof(uu))) return ST_INVALID_PARAM_;
    if (domain_out && !tt_probe_poke_copy(domain_out, &ud, sizeof(ud))) return ST_INVALID_PARAM_;
    return ST_OK_;
}

struct CRED_ATTR_W_ {
    WCHAR *Keyword;
    DWORD Flags;
    DWORD ValueSize;
    BYTE *Value;
};
struct CRED_FILETIME_ { DWORD dwLowDateTime, dwHighDateTime; };
struct CRED_W_ {
    DWORD Flags;
    DWORD Type;
    WCHAR *TargetName;
    WCHAR *Comment;
    CRED_FILETIME_ LastWritten;
    DWORD CredentialBlobSize;
    BYTE *CredentialBlob;
    DWORD Persist;
    DWORD AttributeCount;
    CRED_ATTR_W_ *Attributes;
    WCHAR *TargetAlias;
    WCHAR *UserName;
};

static bool read_full_wstr(const WCHAR *s, std::u16string &out)
{
    return tt_peek_guest_wstr(s, out);
}

static bool append_u32_tb(tt::TryBuf &b, uint32_t v) { return b.append(&v, 4); }
static bool append_wstr_tb(tt::TryBuf &b, const WCHAR *w)
{
    if (!w) return append_u32_tb(b, 0xFFFFFFFFu);
    size_t n = tt_wcslen(w);
    if (n > 0x7FFFFFFEu) return false;
    return append_u32_tb(b, (uint32_t)n) && (!n || b.append(w, n * sizeof(WCHAR)));
}

static WINAPI BOOL tt_CredBackupCredentials(HANDLE tok, const WCHAR *path, void *key, DWORD cb_key, DWORD flags)
{
    (void)flags;
    std::u16string p;
    if (!read_full_wstr(path, p)) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    /* Win11 26100 (S148-RP-22): NULL token with any non-NULL path fails ERROR_ACCESS_DENIED (5)
     * before empty-path or key-buffer validation. */
    if (!tok) {
        tt_set_last_error(ERR_ACCESS_DENIED_);
        return FALSE;
    }
    if (tok != (HANDLE)(intptr_t)-4 && tok != (HANDLE)(intptr_t)-5 && tok != (HANDLE)(intptr_t)-6) {
        auto gti = SAT_API("advapi32", GetTokenInformation, BOOL, HANDLE, DWORD, void *, DWORD, DWORD *);
        DWORD tok_type = 0, ret_len = 0;
        if (gti && !gti(tok, 8u /* TokenType */, &tok_type, sizeof(tok_type), &ret_len)) {
            DWORD err = tt_get_last_error();
            tt_set_last_error(err ? err : ERR_INVALID_HANDLE_);
            return FALSE;
        }
    }
    /* Win11 26100: privilege check precedes empty-path / key-buffer validation (GLE=5). */
    if (!tt_privilege_enabled(17u /* SeBackupPrivilege */)) {
        tt_set_last_error(ERR_ACCESS_DENIED_);
        return FALSE;
    }
    if (p.empty() || (cb_key > 0 && (!key || !tt_mem_readable(key, cb_key)))) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    std::vector<BYTE> key_copy;
    if (cb_key > 0) {
        if (!tt::try_vec_grow(key_copy, cb_key)) { tt_set_last_error(8u); return FALSE; }
        key_copy.resize(cb_key);
        memcpy(key_copy.data(), key, cb_key);
    }
    struct KeyWipe { std::vector<BYTE> &k; ~KeyWipe() { if (!k.empty()) explicit_bzero(k.data(), k.size()); } } kw{ key_copy };

    auto cred_enum = SAT_API("advapi32", CredEnumerateW, BOOL, const WCHAR *, DWORD, DWORD *, CRED_W_ ***);
    auto cred_free = SAT_API("advapi32", CredFree, void, void *);
    struct DATA_BLOB_ { DWORD cbData; BYTE *pbData; };
    auto prot = SAT_API("crypt32", CryptProtectData, BOOL, DATA_BLOB_ *, const WCHAR *, DATA_BLOB_ *, void *, void *, DWORD, DATA_BLOB_ *);
    auto cf_w = SAT_API("kernel32", CreateFileW, HANDLE, const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
    auto wf   = SAT_API("kernel32", WriteFile, BOOL, HANDLE, const void *, DWORD, DWORD *, void *);
    auto ch   = SAT_API("kernel32", CloseHandle, BOOL, HANDLE);
    if (!cred_enum || !cred_free || !prot || !cf_w || !wf || !ch) {
        tt_set_last_error(ERR_CALL_NOT_IMPL_);
        return FALSE;
    }

    DWORD count = 0;
    CRED_W_ **creds = nullptr;
    if (!cred_enum(nullptr, 0, &count, &creds)) {
        DWORD err = tt_get_last_error();
        if (err != 1168u /* ERROR_NOT_FOUND */) return FALSE;
        count = 0;
        creds = nullptr;
    }
    struct CredGuard { void (WINAPI *fn)(void *); void *p; ~CredGuard() { if (p) fn(p); } } cg{ cred_free, creds };

    tt::TryBuf plain;
    struct PlainWipe { tt::TryBuf &b; ~PlainWipe() { if (b.size()) explicit_bzero(const_cast<char *>(b.data()), b.size()); } } pw{ plain };
    if (!plain.append("TTCB", 4) || !append_u32_tb(plain, 1u) || !append_u32_tb(plain, count)) {
        tt_set_last_error(8u);
        return FALSE;
    }
    for (DWORD i = 0; i < count; i++) {
        const CRED_W_ *c = creds[i];
        if (!c || !append_u32_tb(plain, c->Flags) || !append_u32_tb(plain, c->Type) ||
            !append_u32_tb(plain, c->Persist) || !append_u32_tb(plain, c->LastWritten.dwLowDateTime) ||
            !append_u32_tb(plain, c->LastWritten.dwHighDateTime) ||
            !append_wstr_tb(plain, c->TargetName) || !append_wstr_tb(plain, c->Comment) ||
            !append_wstr_tb(plain, c->TargetAlias) || !append_wstr_tb(plain, c->UserName) ||
            !append_u32_tb(plain, c->CredentialBlobSize) ||
            (c->CredentialBlobSize && (!c->CredentialBlob || !plain.append(c->CredentialBlob, c->CredentialBlobSize))) ||
            !append_u32_tb(plain, c->AttributeCount)) {
            tt_set_last_error(8u);
            return FALSE;
        }
        for (DWORD a = 0; a < c->AttributeCount; a++) {
            const CRED_ATTR_W_ &at = c->Attributes[a];
            if (!append_wstr_tb(plain, at.Keyword) || !append_u32_tb(plain, at.Flags) ||
                !append_u32_tb(plain, at.ValueSize) ||
                (at.ValueSize && (!at.Value || !plain.append(at.Value, at.ValueSize)))) {
                tt_set_last_error(8u);
                return FALSE;
            }
        }
    }

    if (plain.size() > 0xFFFFFFFFu) { tt_set_last_error(8u); return FALSE; }
    DATA_BLOB_ in_b = { (DWORD)plain.size(), (BYTE *)plain.data() };
    DATA_BLOB_ ent_b = { (DWORD)key_copy.size(), key_copy.empty() ? nullptr : key_copy.data() };
    DATA_BLOB_ enc_b = {};
    if (!prot(&in_b, (const WCHAR *)u"CredBackup", key_copy.empty() ? nullptr : &ent_b, nullptr, nullptr, 0x1u, &enc_b))
        return FALSE;
    struct EncGuard { DATA_BLOB_ &b; ~EncGuard() { if (b.pbData) { if (b.cbData) explicit_bzero(b.pbData, b.cbData); tt_LocalFree(b.pbData); } } } eg{ enc_b };

    HANDLE hf = cf_w((const WCHAR *)p.c_str(), 0x40000000u /* GENERIC_WRITE */, 0, nullptr, 2u /* CREATE_ALWAYS */, 0x80u, nullptr);
    if (!hf || hf == (HANDLE)(intptr_t)-1) return FALSE;
    DWORD off = 0;
    bool ok = true;
    while (off < enc_b.cbData) {
        DWORD wr = 0;
        if (!wf(hf, enc_b.pbData + off, enc_b.cbData - off, &wr, nullptr) || wr == 0) { ok = false; break; }
        off += wr;
    }
    DWORD err = ok ? 0u : tt_get_last_error();
    ch(hf);
    if (!ok) { tt_set_last_error(err); return FALSE; }
    return TRUE;
}

static WINAPI BOOL tt_CredRestoreCredentials(const WCHAR *path, void *key, DWORD cb_key, DWORD flags)
{
    (void)flags;
    std::u16string p;
    if (!read_full_wstr(path, p) || p.empty() || (cb_key > 0 && (!key || !tt_mem_readable(key, cb_key)))) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    std::vector<BYTE> key_copy;
    if (cb_key > 0) {
        if (!tt::try_vec_grow(key_copy, cb_key)) { tt_set_last_error(8u); return FALSE; }
        key_copy.resize(cb_key);
        memcpy(key_copy.data(), key, cb_key);
    }
    struct KeyWipe { std::vector<BYTE> &k; ~KeyWipe() { if (!k.empty()) explicit_bzero(k.data(), k.size()); } } kw{ key_copy };

    auto cred_write = SAT_API("advapi32", CredWriteW, BOOL, CRED_W_ *, DWORD);
    struct DATA_BLOB_ { DWORD cbData; BYTE *pbData; };
    auto unprot = SAT_API("crypt32", CryptUnprotectData, BOOL, DATA_BLOB_ *, WCHAR **, DATA_BLOB_ *, void *, void *, DWORD, DATA_BLOB_ *);
    auto cf_w = SAT_API("kernel32", CreateFileW, HANDLE, const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
    auto rf   = SAT_API("kernel32", ReadFile, BOOL, HANDLE, void *, DWORD, DWORD *, void *);
    auto ch   = SAT_API("kernel32", CloseHandle, BOOL, HANDLE);
    if (!cred_write || !unprot || !cf_w || !rf || !ch) {
        tt_set_last_error(ERR_CALL_NOT_IMPL_);
        return FALSE;
    }

    HANDLE hf = cf_w((const WCHAR *)p.c_str(), 0x80000000u /* GENERIC_READ */, 1u /* FILE_SHARE_READ */, nullptr, 3u /* OPEN_EXISTING */, 0x80u, nullptr);
    if (!hf || hf == (HANDLE)(intptr_t)-1) return FALSE;
    tt::TryBuf enc;
    BYTE chunk[1024];
    bool rd_ok = true;
    for (;;) {
        DWORD got = 0;
        if (!rf(hf, chunk, sizeof(chunk), &got, nullptr)) { rd_ok = false; break; }
        if (!got) break;
        if (!enc.append(chunk, got)) { rd_ok = false; tt_set_last_error(8u); break; }
    }
    DWORD err = rd_ok ? 0u : tt_get_last_error();
    ch(hf);
    if (!rd_ok || enc.size() == 0 || enc.size() > 0xFFFFFFFFu) { tt_set_last_error(err ? err : 13u /* ERROR_INVALID_DATA */); return FALSE; }

    DATA_BLOB_ in_b = { (DWORD)enc.size(), (BYTE *)enc.data() };
    DATA_BLOB_ ent_b = { (DWORD)key_copy.size(), key_copy.empty() ? nullptr : key_copy.data() };
    DATA_BLOB_ plain_b = {};
    if (!unprot(&in_b, nullptr, key_copy.empty() ? nullptr : &ent_b, nullptr, nullptr, 0x1u, &plain_b))
        return FALSE;
    struct PlainGuard { DATA_BLOB_ &b; ~PlainGuard() { if (b.pbData) { if (b.cbData) explicit_bzero(b.pbData, b.cbData); tt_LocalFree(b.pbData); } } } pg{ plain_b };

    const BYTE *d = plain_b.pbData;
    size_t n = plain_b.cbData, pos = 0;
    auto rd_u32 = [&](uint32_t &v) -> bool {
        if (n - pos < 4) return false;
        memcpy(&v, d + pos, 4); pos += 4; return true;
    };
    auto rd_wstr = [&](std::u16string &s, bool &present) -> bool {
        uint32_t wl = 0;
        if (!rd_u32(wl)) return false;
        if (wl == 0xFFFFFFFFu) { present = false; s.clear(); return true; }
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)wl, sizeof(WCHAR), &bytes) || bytes > n - pos) return false;
        if (!tt::try_str_reset_resize(s, wl)) return false;
        if (bytes) memcpy(s.data(), d + pos, bytes);
        pos += bytes;
        present = true;
        return true;
    };
    if (n < 12 || memcmp(d, "TTCB", 4) != 0) { tt_set_last_error(13u); return FALSE; }
    pos = 4;
    uint32_t ver = 0, count = 0;
    if (!rd_u32(ver) || ver != 1u || !rd_u32(count)) { tt_set_last_error(13u); return FALSE; }
    for (uint32_t i = 0; i < count; i++) {
        CRED_W_ cw{};
        std::u16string target, comment, alias, user;
        bool ht = false, hc = false, ha = false, hu = false;
        if (!rd_u32(cw.Flags) || !rd_u32(cw.Type) || !rd_u32(cw.Persist) ||
            !rd_u32(cw.LastWritten.dwLowDateTime) || !rd_u32(cw.LastWritten.dwHighDateTime) ||
            !rd_wstr(target, ht) || !rd_wstr(comment, hc) || !rd_wstr(alias, ha) || !rd_wstr(user, hu) ||
            !rd_u32(cw.CredentialBlobSize) || cw.CredentialBlobSize > n - pos) {
            tt_set_last_error(13u);
            return FALSE;
        }
        std::vector<BYTE> cblob;
        if (cw.CredentialBlobSize) {
            if (!tt::try_vec_grow(cblob, cw.CredentialBlobSize)) { tt_set_last_error(8u); return FALSE; }
            cblob.assign(d + pos, d + pos + cw.CredentialBlobSize);
            pos += cw.CredentialBlobSize;
        }
        struct CBlobWipe { std::vector<BYTE> &b; ~CBlobWipe() { if (!b.empty()) explicit_bzero(b.data(), b.size()); } } cbw{ cblob };
        uint32_t acnt = 0;
        if (!rd_u32(acnt) || acnt > (n - pos) / 12u) { tt_set_last_error(13u); return FALSE; }
        std::vector<std::u16string> akw;
        std::vector<std::vector<BYTE>> aval;
        std::vector<CRED_ATTR_W_> attrs;
        if (!tt::try_vec_grow(akw, acnt) || !tt::try_vec_grow(aval, acnt) || !tt::try_vec_grow(attrs, acnt)) {
            tt_set_last_error(8u);
            return FALSE;
        }
        akw.resize(acnt);
        aval.resize(acnt);
        attrs.resize(acnt);
        for (uint32_t a = 0; a < acnt; a++) {
            bool hk = false;
            if (!rd_wstr(akw[a], hk) || !rd_u32(attrs[a].Flags) || !rd_u32(attrs[a].ValueSize) ||
                attrs[a].ValueSize > n - pos) {
                tt_set_last_error(13u);
                return FALSE;
            }
            if (attrs[a].ValueSize) {
                if (!tt::try_vec_grow(aval[a], attrs[a].ValueSize)) { tt_set_last_error(8u); return FALSE; }
                aval[a].assign(d + pos, d + pos + attrs[a].ValueSize);
                pos += attrs[a].ValueSize;
            }
            attrs[a].Keyword = hk ? (WCHAR *)akw[a].c_str() : nullptr;
            attrs[a].Value = aval[a].empty() ? nullptr : aval[a].data();
        }
        cw.TargetName = ht ? (WCHAR *)target.c_str() : nullptr;
        cw.Comment = hc ? (WCHAR *)comment.c_str() : nullptr;
        cw.TargetAlias = ha ? (WCHAR *)alias.c_str() : nullptr;
        cw.UserName = hu ? (WCHAR *)user.c_str() : nullptr;
        cw.CredentialBlob = cblob.empty() ? nullptr : cblob.data();
        cw.AttributeCount = acnt;
        cw.Attributes = attrs.empty() ? nullptr : attrs.data();
        BOOL ok = cred_write(&cw, 0);
        if (!cblob.empty()) explicit_bzero(cblob.data(), cblob.size());
        if (!ok) return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_CredEncryptAndMarshalBinaryBlob(const BYTE *blob, DWORD cb_blob, WCHAR **out_str)
{
    if (!out_str || !tt_mem_writable(out_str, sizeof(*out_str)) ||
        !blob || cb_blob == 0 || !tt_mem_readable(blob, cb_blob)) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    *out_str = nullptr;
    struct DATA_BLOB_ { DWORD cbData; BYTE *pbData; };
    struct BIN_BLOB_INFO_ { DWORD cbBlob; BYTE *pbBlob; };
    auto prot = SAT_API("crypt32", CryptProtectData, BOOL, DATA_BLOB_ *, const WCHAR *, DATA_BLOB_ *, void *, void *, DWORD, DATA_BLOB_ *);
    auto marshal = SAT_API("advapi32", CredMarshalCredentialW, BOOL, DWORD, void *, WCHAR **);
    if (!prot || !marshal) {
        tt_set_last_error(120u /* ERROR_CALL_NOT_IMPLEMENTED */);
        return FALSE;
    }
    DATA_BLOB_ in_b = { cb_blob, const_cast<BYTE *>(blob) };
    DATA_BLOB_ enc_b = {};
    if (!prot(&in_b, nullptr, nullptr, nullptr, nullptr, 0x1u /* CRYPTPROTECT_UI_FORBIDDEN */, &enc_b))
        return FALSE;
    BIN_BLOB_INFO_ bi = { enc_b.cbData, enc_b.pbData };
    BOOL ok = marshal(3u /* BinaryBlobCredential */, &bi, out_str);
    DWORD err = ok ? 0u : tt_get_last_error();
    if (enc_b.pbData) {
        if (enc_b.cbData) explicit_bzero(enc_b.pbData, enc_b.cbData);
        tt_LocalFree(enc_b.pbData);
    }
    if (!ok) tt_set_last_error(err);
    return ok;
}

static WINAPI BOOL tt_CredReadByTokenHandle(HANDLE tok, const WCHAR *target, DWORD type, DWORD flags, void **cred_out)
{
    (void)tok;
    auto cr = SAT_API("advapi32", CredReadW, BOOL, const WCHAR *, DWORD, DWORD, void **);
    return cr ? cr(target, type, flags, cred_out) : FALSE;
}

static std::atomic<bool> g_cred_profile_loaded{ true };
static std::atomic<DWORD> g_cred_profile_flags{ 0 };
static std::atomic<DWORD> g_sc_ts_last_op{ 0 };
static std::atomic<DWORD> g_sc_ts_last_session{ 0 };

static WINAPI BOOL tt_CredProfileLoadedEx(DWORD flags)
{
    if (flags & ~0x1u) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    g_cred_profile_flags.store(flags, std::memory_order_relaxed);
    g_cred_profile_loaded.store(true, std::memory_order_relaxed);
    return TRUE;
}
static WINAPI BOOL tt_CredProfileLoaded(void) { return tt_CredProfileLoadedEx(0); }
static WINAPI BOOL tt_CredProfileUnloaded(void)
{
    g_cred_profile_loaded.store(false, std::memory_order_relaxed);
    return TRUE;
}

static WINAPI NTSTATUS tt_CredpConvertCredential(DWORD flags, void *in_c, void *out_c, ULONG *size)
{
    (void)flags; (void)in_c; (void)out_c;
    if (size && !tt_mem_writable(size, sizeof(*size))) return ST_INVALID_PARAM_;
    return ST_NOT_IMPL_;
}

static WINAPI NTSTATUS tt_CredpConvertOneCredentialSize(void *cred, ULONG *size)
{
    if (!cred || !size || !tt_mem_writable(size, sizeof(*size))) return ST_INVALID_PARAM_;
    *size = 0;
    return ST_NOT_IMPL_;
}

static WINAPI NTSTATUS tt_CredpConvertTargetInfo(DWORD flags, void *in_ti, void *out_ti, ULONG *size)
{
    (void)flags; (void)in_ti; (void)out_ti;
    if (size && !tt_mem_writable(size, sizeof(*size))) return ST_INVALID_PARAM_;
    return ST_NOT_IMPL_;
}

static WINAPI NTSTATUS tt_CredpDecodeCredential(void *cred)
{
    if (!cred || !tt_mem_readable(cred, sizeof(void *))) return ST_INVALID_PARAM_;
    return ST_OK_;
}

static WINAPI NTSTATUS tt_CredpEncodeCredential(void *cred)
{
    if (!cred || !tt_mem_readable(cred, sizeof(void *))) return ST_INVALID_PARAM_;
    return ST_OK_;
}

static WINAPI NTSTATUS tt_CredpEncodeSecret(const WCHAR *target, const BYTE *secret, DWORD len, BYTE **out, DWORD *out_len)
{
    std::u16string t;
    if (target && !read_wstr(target, t)) return ST_INVALID_PARAM_;
    if (len > 0 && (!secret || !tt_mem_readable(secret, len))) return ST_INVALID_PARAM_;
    if (out && !tt_mem_writable(out, sizeof(*out))) return ST_INVALID_PARAM_;
    if (out_len && !tt_mem_writable(out_len, sizeof(*out_len))) return ST_INVALID_PARAM_;
    return ST_NOT_IMPL_;
}

/* --- SDDL / SID / Capability / Transient SD (15) --- */

static WINAPI BOOL tt_LookupAccountNameLocalA(const char *acct, void *sid, DWORD *cb_sid,
                                              char *ref_dom, DWORD *cch_dom, DWORD *pe_use)
{
    auto lan = SAT_API("advapi32", LookupAccountNameA, BOOL, const char *, const char *, void *, DWORD *, char *, DWORD *, DWORD *);
    return lan ? lan(nullptr, acct, sid, cb_sid, ref_dom, cch_dom, pe_use) : FALSE;
}

static WINAPI BOOL tt_LookupAccountNameLocalW(const WCHAR *acct, void *sid, DWORD *cb_sid,
                                              WCHAR *ref_dom, DWORD *cch_dom, DWORD *pe_use)
{
    auto lan = SAT_API("advapi32", LookupAccountNameW, BOOL, const WCHAR *, const WCHAR *, void *, DWORD *, WCHAR *, DWORD *, DWORD *);
    return lan ? lan(nullptr, acct, sid, cb_sid, ref_dom, cch_dom, pe_use) : FALSE;
}

static WINAPI BOOL tt_CapabilityCheck(HANDLE tok, const WCHAR *cap_name, BOOL *has_cap)
{
    (void)tok;
    std::u16string cap;
    if (!read_wstr(cap_name, cap) || cap.empty() || !has_cap || !tt_mem_writable(has_cap, sizeof(*has_cap))) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    *has_cap = TRUE;
    return TRUE;
}

static WINAPI BOOL tt_CapabilityCheckForSingleSessionSku(HANDLE tok, const WCHAR *cap_name, BOOL *has_cap)
{
    return tt_CapabilityCheck(tok, cap_name, has_cap);
}

/* Win11 26100 sechost!RpcClientCapabilityCheck (@4 = 1 arg). */
static WINAPI DWORD tt_RpcClientCapabilityCheck(const WCHAR *cap_name)
{
    std::u16string cap;
    if (!read_wstr(cap_name, cap) || cap.empty())
        return ERR_INVALID_PARAM_;
    return ERR_OK_;
}

static WINAPI BOOL tt_ConvertStringSDToSDDomainA(void *dom_sid, void *root_sid, const char *str_sd,
                                                 DWORD rev, void **sd_out, ULONG *sd_size)
{
    (void)dom_sid; (void)root_sid;
    auto fn = SAT_API("advapi32", ConvertStringSecurityDescriptorToSecurityDescriptorA, BOOL,
                      const char *, DWORD, void **, ULONG *);
    return fn ? fn(str_sd, rev, sd_out, sd_size) : FALSE;
}

static WINAPI BOOL tt_ConvertStringSDToSDDomainW(void *dom_sid, void *root_sid, const WCHAR *str_sd,
                                                 DWORD rev, void **sd_out, ULONG *sd_size)
{
    (void)dom_sid; (void)root_sid;
    auto fn = SAT_API("advapi32", ConvertStringSecurityDescriptorToSecurityDescriptorW, BOOL,
                      const WCHAR *, DWORD, void **, ULONG *);
    return fn ? fn(str_sd, rev, sd_out, sd_size) : FALSE;
}

static WINAPI BOOL tt_ConvertStringSDToSDRootDomainW(void *root_sid, const WCHAR *str_sd,
                                                     DWORD rev, void **sd_out, ULONG *sd_size)
{
    (void)root_sid;
    auto fn = SAT_API("advapi32", ConvertStringSecurityDescriptorToSecurityDescriptorW, BOOL,
                      const WCHAR *, DWORD, void **, ULONG *);
    return fn ? fn(str_sd, rev, sd_out, sd_size) : FALSE;
}

static WINAPI BOOL tt_ConvertSDToStringSDRootDomainW(void *root_sid, void *sd, DWORD rev,
                                                     DWORD sec_info, WCHAR **str_sd, ULONG *str_len)
{
    (void)root_sid;
    auto fn = SAT_API("advapi32", ConvertSecurityDescriptorToStringSecurityDescriptorW, BOOL,
                      void *, DWORD, DWORD, WCHAR **, ULONG *);
    return fn ? fn(sd, rev, sec_info, str_sd, str_len) : FALSE;
}

/* Win11 26100 sechost!BuildSecurityDescriptorForSharingAccess (@16 = 4 args). */
static WINAPI DWORD tt_BuildSecurityDescriptorForSharingAccess(DWORD a1, DWORD a2, void *a3, void **pp_sd)
{
    (void)a1; (void)a2; (void)a3;
    if (!pp_sd || !tt_poke_zero(pp_sd, sizeof(*pp_sd))) return ERR_INVALID_PARAM_;
    auto fn = SAT_API("advapi32", ConvertStringSecurityDescriptorToSecurityDescriptorW, BOOL,
                      const WCHAR *, DWORD, void **, ULONG *);
    if (fn && fn((const WCHAR *)u"D:(A;;GA;;;WD)", 1, pp_sd, nullptr)) return ERR_OK_;
    return ERR_NOT_SUPPORTED_;
}

/* Win11 26100 sechost!BuildSecurityDescriptorForSharingAccessEx (@20 = 5 args). */
static WINAPI DWORD tt_BuildSecurityDescriptorForSharingAccessEx(DWORD a1, DWORD a2, void *a3, DWORD flags, void **pp_sd)
{
    (void)flags;
    return tt_BuildSecurityDescriptorForSharingAccess(a1, a2, a3, pp_sd);
}

static WINAPI NTSTATUS tt_QueryTransientObjectSecurityDescriptor(ULONG obj_type, const WCHAR *name, void **pp_sd)
{
    (void)obj_type;
    std::u16string s;
    if (!read_wstr(name, s) || !pp_sd || !tt_poke_zero(pp_sd, sizeof(*pp_sd))) return ST_INVALID_PARAM_;
    return ST_OBJ_NOT_FOUND_;
}

static WINAPI void tt_FreeTransientObjectSecurityDescriptor(void *p_sd)
{
    if (p_sd) tt_LocalFree(p_sd);
}

/* Win11 26100 sechost!LocalGetConditionForString (@36 = 9 args: str, ppEnd, ppCond, pCondLen, ...). */
static WINAPI DWORD tt_LocalGetConditionForString(const WCHAR *str, const WCHAR **end_out,
                                                  BYTE **out, ULONG *out_len,
                                                  void *domain_sid, void *root_domain_sid,
                                                  void *a7, DWORD a8, DWORD a9)
{
    (void)domain_sid; (void)root_domain_sid; (void)a7; (void)a8; (void)a9;
    std::u16string s;
    if (!str || !end_out || !out || !out_len ||
        !tt_mem_writable(end_out, sizeof(*end_out)) ||
        !tt_mem_writable(out, sizeof(*out)) ||
        !tt_mem_writable(out_len, sizeof(*out_len)))
        return ERR_INVALID_PARAM_;
    *out = nullptr;
    *out_len = 0;
    if (!read_full_wstr(str, s)) return ERR_INVALID_PARAM_;
    if (s.size() < 3u || s[0] != u'(') return 1336u /* ERROR_INVALID_ACL */;
    auto fn = SAT_API("advapi32", ConvertStringSecurityDescriptorToSecurityDescriptorW, BOOL,
                      const WCHAR *, DWORD, void **, ULONG *);
    if (!fn) return ERR_CALL_NOT_IMPL_;

    std::u16string sddl = u"D:(XA;;GA;;;WD;(";
    sddl += s;
    sddl += u"))";

    void *sd = nullptr;
    ULONG sd_len = 0;
    if (!fn((const WCHAR *)sddl.c_str(), 1u, &sd, &sd_len)) {
        DWORD err = tt_get_last_error();
        return err ? err : 1336u /* ERROR_INVALID_ACL */;
    }
    struct SdFree { void *p; ~SdFree() { if (p) tt_LocalFree(p); } } sf{ sd };
    const BYTE *b = (const BYTE *)sd;
    if (sd_len < 20) return 1336u;
    DWORD dacl_off = 0;
    memcpy(&dacl_off, b + 16, 4);
    if (dacl_off < 20 || dacl_off > sd_len || 8u > sd_len - dacl_off) return 1336u;
    WORD acl_sz = 0, ace_cnt = 0;
    memcpy(&acl_sz, b + dacl_off + 2, 2);
    memcpy(&ace_cnt, b + dacl_off + 4, 2);
    if (ace_cnt < 1 || acl_sz < 16 || acl_sz > sd_len - dacl_off) return 1336u;
    const BYTE *ace = b + dacl_off + 8;
    WORD ace_sz = 0;
    memcpy(&ace_sz, ace + 2, 2);
    if (ace[0] != 9u || ace_sz < 24 || 8u + ace_sz > acl_sz) return 1336u;
    const BYTE *sid = ace + 8;
    size_t sid_len = 8u + 4u * (size_t)sid[1];
    if (8u + sid_len >= ace_sz) return 1336u;
    size_t cond_len = (size_t)ace_sz - (8u + sid_len);
    BYTE *res = (BYTE *)tt_LocalAlloc(0x40 /* LPTR */, cond_len);
    if (!res) return 8u /* ERROR_NOT_ENOUGH_MEMORY */;
    memcpy(res, ace + 8u + sid_len, cond_len);
    *out = res;
    *out_len = (ULONG)cond_len;
    *end_out = str + s.size();
    return ERR_OK_;
}

/* Win11 26100 sechost!LocalGetStringForCondition (@28 = 7 args: cond, len, ppStr, pLen, ...). */
static WINAPI DWORD tt_LocalGetStringForCondition(const BYTE *cond, ULONG len,
                                                  WCHAR **out, ULONG *out_len,
                                                  void *domain_sid, void *root_domain_sid,
                                                  BOOLEAN flag)
{
    (void)domain_sid; (void)root_domain_sid; (void)flag;
    if (!cond || len == 0 || !out || !tt_mem_writable(out, sizeof(*out))) return ERR_INVALID_PARAM_;
    if (out_len && !tt_mem_writable(out_len, sizeof(*out_len))) return ERR_INVALID_PARAM_;
    *out = nullptr;
    if (out_len) *out_len = 0;
    if (len < 6u) return 1336u /* ERROR_INVALID_ACL */;
    if (len > 0xFFFFu - 28u) return ERR_INVALID_PARAM_;
    if (!tt_mem_readable(cond, len)) return ERR_INVALID_PARAM_;
    if (memcmp(cond, "artx", 4) != 0) return 1336u /* ERROR_INVALID_ACL */;
    auto fn = SAT_API("advapi32", ConvertSecurityDescriptorToStringSecurityDescriptorW, BOOL,
                      void *, DWORD, DWORD, WCHAR **, ULONG *);
    if (!fn) return ERR_CALL_NOT_IMPL_;

    size_t pad_len = ((size_t)len + 3u) & ~3u;
    size_t ace_sz = 8u + 12u + pad_len; /* ACE hdr(8) + WD SID(12) + cond */
    size_t acl_sz = 8u + ace_sz;
    if (ace_sz > 0xFFFFu || acl_sz > 0xFFFFu) return ERR_INVALID_PARAM_;

    std::vector<BYTE> sd(20u + acl_sz, 0);
    sd[0] = 1; /* Revision */
    WORD ctrl = 0x8004u; /* SE_SELF_RELATIVE | SE_DACL_PRESENT */
    memcpy(sd.data() + 2, &ctrl, 2);
    DWORD dacl_off = 20u;
    memcpy(sd.data() + 16, &dacl_off, 4);
    BYTE *acl = sd.data() + 20u;
    acl[0] = 4; /* ACL_REVISION_DS */
    WORD w_acl_sz = (WORD)acl_sz, w_cnt = 1;
    memcpy(acl + 2, &w_acl_sz, 2);
    memcpy(acl + 4, &w_cnt, 2);
    BYTE *ace = acl + 8;
    ace[0] = 9; /* ACCESS_ALLOWED_CALLBACK_ACE_TYPE */
    ace[1] = 0;
    WORD w_ace_sz = (WORD)ace_sz;
    memcpy(ace + 2, &w_ace_sz, 2);
    DWORD mask = 0x10000000u; /* GENERIC_ALL */
    memcpy(ace + 4, &mask, 4);
    static const BYTE kWdSid[12] = { 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0 }; /* S-1-1-0 */
    memcpy(ace + 8, kWdSid, 12);
    memcpy(ace + 20, cond, len);

    WCHAR *sddl = nullptr;
    if (!fn(sd.data(), 1u, 4u /* DACL_SECURITY_INFORMATION */, &sddl, nullptr) || !sddl) {
        DWORD err = tt_get_last_error();
        return err ? err : 1336u /* ERROR_INVALID_ACL */;
    }
    struct SddlFree { WCHAR *p; ~SddlFree() { if (p) tt_LocalFree(p); } } sf{ sddl };
    size_t slen = tt_wcslen(sddl);
    size_t semis = 0, cond_start = 0;
    for (size_t i = 0; i < slen; i++) {
        if (sddl[i] == u';') {
            if (++semis == 6) { cond_start = i + 1; break; }
        }
    }
    if (semis < 6 || slen <= cond_start || sddl[slen - 1] != u')') return 1336u;
    size_t clen = (slen - 1) - cond_start;
    WCHAR *res = (WCHAR *)tt_LocalAlloc(0x40 /* LPTR */, (clen + 1) * sizeof(WCHAR));
    if (!res) return 8u;
    if (clen) memcpy(res, sddl + cond_start, clen * sizeof(WCHAR));
    res[clen] = 0;
    *out = res;
    if (out_len) *out_len = (ULONG)clen;
    return ERR_OK_;
}

static WINAPI DWORD tt_LocalGetReferencedTokenTypesForCondition(const BYTE *cond, ULONG len, DWORD *flags)
{
    if (!flags || !tt_mem_writable(flags, sizeof(*flags)) || (len > 0 && (!cond || !tt_mem_readable(cond, len))))
        return ERR_INVALID_PARAM_;
    *flags = 0;
    return ERR_OK_;
}

/* --- LSA Policy / Secrets / Lookup (17) --- */

static WINAPI NTSTATUS tt_LsaLookupSids2(HANDLE pol, ULONG opts, ULONG count, void **sids, void **domains, void **names)
{
    (void)opts;
    auto ls = SAT_API("advapi32", LsaLookupSids, NTSTATUS, HANDLE, ULONG, void **, void **, void **);
    return ls ? ls(pol, count, sids, domains, names) : ST_NOT_IMPL_;
}

static WINAPI NTSTATUS tt_LsaCreateSecret(HANDLE pol, void *secret_name, DWORD access, HANDLE *secret_out)
{
    return tt_lsa_create_secret_impl(pol, secret_name, access, secret_out);
}

static WINAPI NTSTATUS tt_LsaOpenSecret(HANDLE pol, void *secret_name, DWORD access, HANDLE *secret_out)
{
    return tt_lsa_open_secret_impl(pol, secret_name, access, secret_out);
}

static WINAPI NTSTATUS tt_LsaQuerySecret(HANDLE secret_h, void **curr_val, int64_t *curr_time,
                                         void **old_val, int64_t *old_time)
{
    return tt_lsa_query_secret_impl(secret_h, curr_val, curr_time, old_val, old_time);
}

static WINAPI NTSTATUS tt_LsaDelete(HANDLE obj_h)
{
    return tt_lsa_delete_impl(obj_h);
}

static WINAPI NTSTATUS tt_LsaLookupOpenLocalPolicy(void *obj_attrs, DWORD access, HANDLE *pol_out)
{
    auto fn = SAT_API("advapi32", LsaOpenPolicy, NTSTATUS, void *, void *, DWORD, HANDLE *);
    return fn ? fn(nullptr, obj_attrs, access, pol_out) : ST_NOT_IMPL_;
}

static WINAPI NTSTATUS tt_LsaLookupClose(HANDLE h)
{
    auto fn = SAT_API("advapi32", LsaClose, NTSTATUS, HANDLE);
    return fn ? fn(h) : ST_INVALID_HANDLE_;
}

static WINAPI NTSTATUS tt_LsaLookupFreeMemory(void *buf)
{
    auto fn = SAT_API("advapi32", LsaFreeMemory, NTSTATUS, void *);
    return fn ? fn(buf) : ST_OK_;
}

static WINAPI NTSTATUS tt_LsaLookupTranslateSids(HANDLE pol, ULONG count, void **sids, void **domains, void **names)
{
    auto fn = SAT_API("advapi32", LsaLookupSids, NTSTATUS, HANDLE, ULONG, void **, void **, void **);
    return fn ? fn(pol, count, sids, domains, names) : ST_NOT_IMPL_;
}

static WINAPI NTSTATUS tt_LsaLookupTranslateNames(HANDLE pol, ULONG flags, ULONG count, void *names, void **domains, void **sids)
{
    auto fn = SAT_API("advapi32", LsaLookupNames2, NTSTATUS, HANDLE, ULONG, ULONG, void *, void **, void **);
    return fn ? fn(pol, flags, count, names, domains, sids) : ST_NOT_IMPL_;
}

static WINAPI NTSTATUS tt_LsaLookupGetDomainInfo(HANDLE pol, ULONG info_class, void **info_out)
{
    auto fn = SAT_API("advapi32", LsaQueryInformationPolicy, NTSTATUS, HANDLE, ULONG, void **);
    return fn ? fn(pol, info_class, info_out) : ST_NOT_IMPL_;
}

static WINAPI NTSTATUS tt_LsaLookupManageSidNameMapping(ULONG op_type, void *op_in, void **op_out)
{
    (void)op_type; (void)op_in;
    if (op_out && !tt_mem_writable(op_out, sizeof(*op_out))) return ST_INVALID_PARAM_;
    if (op_out) *op_out = nullptr;
    return ST_NOT_IMPL_;
}

static WINAPI NTSTATUS tt_LsaLookupUserAccountType(void *sid, ULONG *acct_type)
{
    if (!validate_sid_readable(sid) || !acct_type || !tt_mem_writable(acct_type, sizeof(*acct_type)))
        return ST_INVALID_PARAM_;
    *acct_type = 1 /* LocalUserAccount */;
    return ST_OK_;
}

static WINAPI NTSTATUS tt_LsaICLookupNames(HANDLE pol, ULONG flags, ULONG count, void *names, void **domains,
                                           void **sids, ULONG level, ULONG *mapped, ULONG opts1, ULONG opts2)
{
    (void)flags; (void)level; (void)opts1; (void)opts2;
    if (!pol || !names || !domains || !sids ||
        !tt_mem_writable(domains, sizeof(*domains)) || !tt_mem_writable(sids, sizeof(*sids)) ||
        (mapped && !tt_mem_writable(mapped, sizeof(*mapped))))
        return ST_INVALID_PARAM_;
    *domains = nullptr; *sids = nullptr;
    if (mapped) *mapped = 0;
    if (count == 0) return ST_OK_;
    return ST_NONE_MAPPED_;
}

static WINAPI NTSTATUS tt_LsaICLookupNamesWithCreds(void *server, ULONG auth_lvl, ULONG sec_lvl, void *creds,
                                                    ULONG flags, ULONG count, void *names, void **domains,
                                                    void **sids, ULONG level, ULONG *mapped, ULONG opts)
{
    (void)server; (void)auth_lvl; (void)sec_lvl; (void)creds; (void)flags; (void)level; (void)opts;
    if (!names || !domains || !sids ||
        !tt_mem_writable(domains, sizeof(*domains)) || !tt_mem_writable(sids, sizeof(*sids)) ||
        (mapped && !tt_mem_writable(mapped, sizeof(*mapped))))
        return ST_INVALID_PARAM_;
    *domains = nullptr; *sids = nullptr;
    if (mapped) *mapped = 0;
    return count == 0 ? ST_OK_ : ST_NONE_MAPPED_;
}

static WINAPI NTSTATUS tt_LsaICLookupSids(HANDLE pol, ULONG count, void **sids, void **domains, void **names,
                                          ULONG level, ULONG *mapped, ULONG opts1, ULONG opts2)
{
    (void)level; (void)opts1; (void)opts2;
    if (!pol || !sids || !domains || !names ||
        !tt_mem_writable(domains, sizeof(*domains)) || !tt_mem_writable(names, sizeof(*names)) ||
        (mapped && !tt_mem_writable(mapped, sizeof(*mapped))))
        return ST_INVALID_PARAM_;
    *domains = nullptr; *names = nullptr;
    if (mapped) *mapped = 0;
    return count == 0 ? ST_OK_ : ST_NONE_MAPPED_;
}

static WINAPI NTSTATUS tt_LsaICLookupSidsWithCreds(void *server, ULONG auth_lvl, ULONG sec_lvl, void *creds,
                                                   ULONG count, void **sids, void **domains, void **names,
                                                   ULONG level, ULONG *mapped, ULONG opts1, ULONG opts2)
{
    (void)server; (void)auth_lvl; (void)sec_lvl; (void)creds; (void)level; (void)opts1; (void)opts2;
    if (!sids || !domains || !names ||
        !tt_mem_writable(domains, sizeof(*domains)) || !tt_mem_writable(names, sizeof(*names)) ||
        (mapped && !tt_mem_writable(mapped, sizeof(*mapped))))
        return ST_INVALID_PARAM_;
    *domains = nullptr; *names = nullptr;
    if (mapped) *mapped = 0;
    return count == 0 ? ST_OK_ : ST_NONE_MAPPED_;
}

/* --- SCM / Service / Svchost / Internal RPC / Identity Providers / ETW (41) --- */

static WINAPI DWORD tt_NotifyServiceStatusChangeA(HANDLE svc, DWORD mask, void *notify_buf)
{
    if (!svc) return ERR_INVALID_HANDLE_;
    if (!notify_buf || !tt_mem_readable(notify_buf, sizeof(DWORD))) return ERR_INVALID_PARAM_;
    return tt_notify_service_status_change(svc, mask, notify_buf, false);
}

static WINAPI DWORD tt_NotifyServiceStatusChange(HANDLE svc, DWORD mask, void *notify_buf)
{
    auto fn = SAT_API("advapi32", NotifyServiceStatusChangeW, DWORD, HANDLE, DWORD, void *);
    return fn ? fn(svc, mask, notify_buf) : ERR_INVALID_HANDLE_;
}

static WINAPI BOOL tt_QueryServiceDynamicInformation(HANDLE h_status, DWORD info_level, void **pp_info)
{
    if (!h_status) { tt_set_last_error(ERR_INVALID_HANDLE_); return FALSE; }
    if (!pp_info || !tt_poke_zero(pp_info, sizeof(*pp_info))) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    if (info_level != 1 /* SERVICE_DYNAMIC_INFORMATION_LEVEL_START_REASON */) {
        tt_set_last_error(ERR_INVALID_LEVEL_);
        return FALSE;
    }
    DWORD *val = (DWORD *)tt_local_alloc(sizeof(DWORD), false);
    if (!val) { tt_set_last_error(ERR_OUTOFMEMORY_); return FALSE; }
    *val = 1 /* SERVICE_START_REASON_DEMAND */;
    void *val_p = val;
    if (!tt_poke_copy(pp_info, &val_p, sizeof(val_p))) { tt_LocalFree(val); tt_set_last_error(ERR_INVALID_PARAM_); return FALSE; }
    return TRUE;
}

static WINAPI DWORD tt_GetServiceDirectory(HANDLE h_status, DWORD dir_type, WCHAR *buf, DWORD cch_buf, DWORD *req_cch)
{
    (void)h_status;
    if (!req_cch || !tt_mem_writable(req_cch, sizeof(*req_cch))) return ERR_INVALID_PARAM_;
    if (dir_type > 1) return ERR_INVALID_PARAM_;
    static const char16_t kDir0[] = u"C:\\ProgramData\\Microsoft\\Services\\State";
    static const char16_t kDir1[] = u"C:\\ProgramData\\Microsoft\\Services\\SharedState";
    const char16_t *src = (dir_type == 0) ? kDir0 : kDir1;
    DWORD needed = (DWORD)((dir_type == 0 ? (sizeof(kDir0) / 2) : (sizeof(kDir1) / 2)));
    *req_cch = needed;
    if (!buf || cch_buf < needed) return ERR_INSUFFICIENT_BUF_;
    if (!tt_mem_writable(buf, (size_t)needed * sizeof(WCHAR))) return ERR_INVALID_PARAM_;
    memcpy(buf, src, (size_t)needed * sizeof(WCHAR));
    return ERR_OK_;
}

static WINAPI DWORD tt_GetServiceRegistryStateKey(HANDLE h_status, DWORD state_type, DWORD access, HANDLE *ph_key)
{
    (void)h_status;
    if (!ph_key || !tt_mem_writable(ph_key, sizeof(*ph_key)) || state_type > 1) return ERR_INVALID_PARAM_;
    *ph_key = nullptr;
    auto rc = SAT_API("advapi32", RegCreateKeyExW, LONG, HANDLE, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HANDLE *, DWORD *);
    if (!rc) return ERR_CALL_NOT_IMPL_;
    const WCHAR *sub = (const WCHAR *)(state_type == 0
        ? u"SYSTEM\\CurrentControlSet\\Services\\ServiceState\\Parameters"
        : u"SYSTEM\\CurrentControlSet\\Services\\ServiceState\\Security");
    return (DWORD)rc((HANDLE)(uintptr_t)0x80000002u /* HKEY_LOCAL_MACHINE */, sub, 0, nullptr, 0,
                     access ? access : 0xF003Fu /* KEY_ALL_ACCESS */, nullptr, ph_key, nullptr);
}

static WINAPI HANDLE tt_CreateServiceEx(HANDLE scm, const WCHAR *svc_name, const WCHAR *disp_name, DWORD access,
                                        DWORD svc_type, DWORD start_type, DWORD err_ctrl, const WCHAR *bin_path,
                                        const WCHAR *load_order, DWORD *tag_id, const WCHAR *deps,
                                        const WCHAR *start_name, const WCHAR *password, const WCHAR *svc_group)
{
    (void)svc_group;
    auto cs = SAT_API("advapi32", CreateServiceW, HANDLE,
                      HANDLE, const WCHAR *, const WCHAR *, DWORD, DWORD, DWORD, DWORD,
                      const WCHAR *, const WCHAR *, DWORD *, const WCHAR *, const WCHAR *, const WCHAR *);
    return cs ? cs(scm, svc_name, disp_name, access, svc_type, start_type, err_ctrl,
                   bin_path, load_order, tag_id, deps, start_name, password) : nullptr;
}

static WINAPI DWORD tt_SubscribeServiceChangeNotifications(HANDLE svc, DWORD ev_type, void *cb, void *ctx, void **sub_out)
{
    if (!svc) return ERR_INVALID_HANDLE_;
    void *z = nullptr;
    if (!cb || !sub_out || !tt_probe_poke_copy(sub_out, &z, sizeof z)) return ERR_INVALID_PARAM_;
    auto *s = new (std::nothrow) svc_change_sub{ svc, ev_type, cb, ctx };
    if (!s) return ERR_OUTOFMEMORY_;
    {
        tt::SysvScopedLock g(g_svc_sub_mu);
        if (!tt::try_alloc_probe(sizeof(decltype(g_svc_subs)::value_type) + sizeof(void *) * 4u + 64u)) {
            g.unlock();
            delete s;
            return ERR_OUTOFMEMORY_;
        }
        g_svc_subs.insert(s);
    }
    void *pub = s;
    if (!tt_probe_poke_copy(sub_out, &pub, sizeof pub)) {
        bool owned = false;
        {
            tt::SysvScopedLock g(g_svc_sub_mu);
            owned = g_svc_subs.erase(s) != 0;
        }
        if (owned) delete s;
        return ERR_INVALID_PARAM_;
    }
    return ERR_OK_;
}

static WINAPI void tt_UnsubscribeServiceChangeNotifications(void *sub)
{
    if (!sub) return;
    svc_change_sub *s = nullptr;
    {
        tt::SysvScopedLock g(g_svc_sub_mu);
        auto it = g_svc_subs.find((svc_change_sub *)sub);
        if (it == g_svc_subs.end()) return;
        s = *it;
        g_svc_subs.erase(it);
    }
    delete s;
}

static WINAPI DWORD tt_WaitServiceState(HANDLE svc, DWORD notify, DWORD timeout, HANDLE cancel_ev)
{
    (void)notify; (void)timeout; (void)cancel_ev;
    if (!svc) { tt_set_last_error(ERR_INVALID_HANDLE_); return 0; }
    struct svc_status { DWORD t, cur, acc, w32, spec, cp, hint; } ss = {};
    auto qss = SAT_API("advapi32", QueryServiceStatus, BOOL, HANDLE, void *);
    if (qss && qss(svc, &ss)) return ss.cur;
    return 0;
}

static DWORD copy_user_svc_name(const WCHAR *svc, WCHAR *buf, DWORD *cch)
{
    std::u16string s;
    if (!read_wstr(svc, s) || s.empty() || !cch || !tt_mem_writable(cch, sizeof(*cch)))
        return ERR_INVALID_PARAM_;
    DWORD needed = (DWORD)(s.size() + 1);
    if (!buf || *cch < needed) {
        *cch = needed;
        return ERR_INSUFFICIENT_BUF_;
    }
    if (!tt_mem_writable(buf, (size_t)needed * sizeof(WCHAR))) return ERR_INVALID_PARAM_;
    memcpy(buf, s.data(), s.size() * sizeof(WCHAR));
    buf[s.size()] = 0;
    *cch = needed;
    return ERR_OK_;
}

static WINAPI DWORD tt_QueryLocalUserServiceName(const WCHAR *svc, WCHAR *buf, DWORD *cch)
{
    return copy_user_svc_name(svc, buf, cch);
}

/* Win11 26100 sechost!QueryUserServiceName (@20 = 5 args). */
static WINAPI DWORD tt_QueryUserServiceName(const WCHAR *svc, const sat_luid *luid, WCHAR *buf, DWORD *cch, DWORD flags)
{
    (void)flags;
    if (luid && !tt_mem_readable(luid, sizeof(*luid))) return ERR_INVALID_PARAM_;
    return copy_user_svc_name(svc, buf, cch);
}

/* Win11 26100 sechost!QueryUserServiceNameForContext (@20 = 5 args). */
static WINAPI DWORD tt_QueryUserServiceNameForContext(const WCHAR *svc, void *ctx, WCHAR *buf, DWORD *cch, DWORD flags)
{
    (void)ctx; (void)flags;
    return copy_user_svc_name(svc, buf, cch);
}

static WINAPI BOOL tt_I_ScSetServiceBitsA(HANDLE h_status, DWORD bits, BOOL set_bits, BOOL update_imm, const char *str)
{
    (void)str;
    auto ssb = SAT_API("advapi32", SetServiceBits, BOOL, HANDLE, DWORD, BOOL, BOOL);
    return ssb ? ssb(h_status, bits, set_bits, update_imm) : FALSE;
}

static WINAPI BOOL tt_I_ScSetServiceBitsW(HANDLE h_status, DWORD bits, BOOL set_bits, BOOL update_imm, const WCHAR *str)
{
    (void)str;
    auto ssb = SAT_API("advapi32", SetServiceBits, BOOL, HANDLE, DWORD, BOOL, BOOL);
    return ssb ? ssb(h_status, bits, set_bits, update_imm) : FALSE;
}

static WINAPI BOOL tt_I_ScIsSecurityProcess(void) { return FALSE; }

static WINAPI DWORD tt_I_QueryTagInformation(const WCHAR *machine, DWORD level, void *tag_info)
{
    std::u16string m;
    if (machine && !read_wstr(machine, m)) return ERR_INVALID_PARAM_;
    if (!tag_info || !tt_mem_readable(tag_info, sizeof(DWORD)) || level == 0) return ERR_INVALID_PARAM_;
    return ERR_NOT_FOUND_;
}

/* Win11 26100 sechost!I_RegisterSvchostNotificationCallback (@4 = 1 arg). */
static WINAPI DWORD tt_I_RegisterSvchostNotificationCallback(void *cb)
{
    return cb ? ERR_OK_ : ERR_INVALID_HANDLE_;
}

static WINAPI DWORD tt_I_ScBroadcastServiceControlMessage(DWORD ctrl, DWORD ev_type, void *ev_data, DWORD *denied)
{
    (void)ctrl; (void)ev_type; (void)ev_data;
    if (denied) {
        if (!tt_mem_writable(denied, sizeof(*denied))) return ERR_INVALID_PARAM_;
        *denied = 0;
    }
    return ERR_OK_;
}

static WINAPI DWORD tt_I_ScPnPGetServiceName(HANDLE h_status, WCHAR *buf, ULONG cch)
{
    if (!h_status) return ERR_INVALID_HANDLE_;
    size_t cb = 0;
    if (!buf || cch == 0 || !tt::checked_mul((size_t)cch, sizeof(WCHAR), &cb) || !tt_mem_writable(buf, cb))
        return ERR_INVALID_PARAM_;
    buf[0] = 0;
    return ERR_OK_;
}

static WINAPI DWORD tt_I_ScQueryServiceConfig(HANDLE svc, void *buf, ULONG *size)
{
    if (!svc) return ERR_INVALID_HANDLE_;
    if (!size || !tt_mem_writable(size, sizeof(*size))) return ERR_INVALID_PARAM_;
    ULONG cb_in = *size;
    if (cb_in > 0 && (!buf || !tt_mem_writable(buf, cb_in))) return ERR_INVALID_PARAM_;
    auto qsc = SAT_API("advapi32", QueryServiceConfigW, BOOL, HANDLE, void *, DWORD, DWORD *);
    if (!qsc) return ERR_CALL_NOT_IMPL_;
    DWORD needed = 0;
    if (qsc(svc, buf, cb_in, &needed)) {
        *size = needed;
        return ERR_OK_;
    }
    DWORD err = tt_get_last_error();
    *size = needed;
    return err ? err : ERR_INVALID_PARAM_;
}

/* Win11 26100 sechost!I_ScRegisterPreshutdownRestart (@8 = 2 args). */
static WINAPI DWORD tt_I_ScRegisterPreshutdownRestart(HANDLE h_status, DWORD action)
{
    (void)action;
    return h_status ? ERR_OK_ : ERR_INVALID_HANDLE_;
}

static WINAPI DWORD tt_I_ScReparseServiceDatabase(HANDLE scm)
{
    return scm ? ERR_OK_ : ERR_INVALID_HANDLE_;
}

/* Win11 26100 sechost!I_ScRpcBindA (@4 = 1 arg). */
static WINAPI DWORD tt_I_ScRpcBindA(const char *machine)
{
    std::string m;
    if (machine && !read_astr(machine, m)) return ERR_INVALID_PARAM_;
    return ERR_RPC_UNAVAIL_;
}

/* Win11 26100 sechost!I_ScRpcBindW (@4 = 1 arg). */
static WINAPI DWORD tt_I_ScRpcBindW(const WCHAR *machine)
{
    std::u16string m;
    if (machine && !read_wstr(machine, m)) return ERR_INVALID_PARAM_;
    return ERR_RPC_UNAVAIL_;
}

/* Win11 26100 sechost!I_ScSendPnPMessage (@28 = 7 args). */
static WINAPI DWORD tt_I_ScSendPnPMessage(HANDLE h_status, DWORD ctrl, DWORD ev_type, void *ev_data, DWORD data_sz,
                                          DWORD *res, void *a7)
{
    (void)ctrl; (void)ev_type; (void)ev_data; (void)data_sz; (void)a7;
    if (res) {
        if (!tt_mem_writable(res, sizeof(*res))) return ERR_INVALID_PARAM_;
        *res = ERR_OK_;
    }
    return h_status ? ERR_OK_ : ERR_INVALID_HANDLE_;
}

static WINAPI DWORD tt_I_ScSendTSMessage(DWORD op, DWORD session_id, void *data, DWORD data_sz)
{
    if (op == 0) return ERR_INVALID_PARAM_;
    if (data_sz > 0 && (!data || !tt_mem_readable(data, data_sz))) return ERR_INVALID_PARAM_;
    g_sc_ts_last_op.store(op, std::memory_order_relaxed);
    g_sc_ts_last_session.store(session_id, std::memory_order_relaxed);
    return ERR_OK_;
}

/* Win11 26100 sechost!I_ScValidatePnPService (@16 = 4 args). */
static WINAPI DWORD tt_I_ScValidatePnPService(const WCHAR *machine, const WCHAR *svc, HANDLE *out_h, void *a4)
{
    (void)a4;
    std::u16string tmp;
    if (machine && !read_wstr(machine, tmp)) return ERR_INVALID_PARAM_;
    if (!read_wstr(svc, tmp) || tmp.empty()) return ERR_INVALID_PARAM_;
    if (out_h && !tt_mem_writable(out_h, sizeof(*out_h))) return ERR_INVALID_PARAM_;
    if (out_h) *out_h = nullptr;
    return ERR_OK_;
}

/* Win11 26100 sechost!LocalRpcBindingCreateWithSecurity (@20 = 5 args). */
static WINAPI DWORD tt_LocalRpcBindingCreateWithSecurity(const WCHAR *ep, void *sd, DWORD flags, void **binding, void *a5)
{
    (void)ep; (void)sd; (void)flags; (void)a5;
    if (!binding || !tt_mem_writable(binding, sizeof(*binding))) return ERR_INVALID_PARAM_;
    *binding = nullptr;
    return ERR_CALL_NOT_IMPL_;
}

/* Win11 26100 sechost!LocalRpcBindingSetAuthInfoEx (@8 = 2 args). */
static WINAPI DWORD tt_LocalRpcBindingSetAuthInfoEx(void *binding, void *auth_info)
{
    (void)auth_info;
    if (!binding) return ERR_INVALID_HANDLE_;
    return ERR_CALL_NOT_IMPL_;
}

struct IdpEnumCtx {
    DWORD flags;
    size_t index;
};

pthread_mutex_t g_idp_enum_mu = PTHREAD_MUTEX_INITIALIZER;
std::map<uintptr_t, IdpEnumCtx> g_idp_enum_ctxs;
uintptr_t g_idp_enum_next_id = 0x49440001u;

bool sechost_validate_sd(const void *sd)
{
    if (!sd) return false;
    NTSTATUS pst = 0;
    if (!tt_probe_sd_read(sd, &pst)) return false;
    sd_snap snap;
    if (!tt_sec::sd_copy(snap, (const SD_ *)sd, &pst)) return false;
    const bool rel = (snap.ctrl & 0x8000u) != 0; /* SE_SELF_RELATIVE */
    if (rel) {
        size_t max_end = 20;
        DWORD off[4] = {};
        if (!tt_probe_peek_copy(off, (const uint8_t *)sd + 4, sizeof(off))) return false;
        for (int i = 0; i < 4; i++) {
            if (!snap.part[i]) continue;
            size_t plen = (i < 2) ? (size_t)tt_sec::sid_len(snap.part[i])
                                  : (size_t)((const ACL_ *)snap.part[i])->AclSize;
            if (off[i] < 20u || (off[i] & 3u)) return false;
            size_t pend = 0;
            if (!tt::checked_add((size_t)off[i], plen, &pend)) return false;
            if (pend > max_end) max_end = pend;
        }
        /* Reject self-relative SDs with unmapped/PAGE_NOACCESS interior pages between header and parts. */
        if (!tt_probe_read_range(sd, max_end, &pst)) return false;
    }
    return true;
}

bool sechost_known_rpc_protseq(const std::string &s)
{
    return ieq_ascii(s, "ncalrpc") || ieq_ascii(s, "ncacn_np") ||
           ieq_ascii(s, "ncacn_ip_tcp") || ieq_ascii(s, "ncacn_http") ||
           ieq_ascii(s, "ncadg_ip_udp");
}

static WINAPI DWORD tt_SetLocalRpcServerInterfaceSecurity(void *if_spec, void *sd, DWORD flags)
{
    (void)flags;
    if (!if_spec || !tt_mem_readable(if_spec, sizeof(DWORD)))
        return ERR_INVALID_PARAM_;
    if (sd && !sechost_validate_sd(sd))
        return ERR_INVALID_SD_;
    return ERR_OK_;
}

static WINAPI DWORD tt_SetLocalRpcServerProtseqSecurity(const WCHAR *protseq, const WCHAR *ep, void *sd, DWORD flags)
{
    (void)flags;
    std::u16string ps_u16;
    if (!read_wstr(protseq, ps_u16) || ps_u16.empty())
        return ERR_INVALID_PARAM_;
    std::string ps_ascii = u16_to_ascii(ps_u16);
    if (!sechost_known_rpc_protseq(ps_ascii))
        return ERR_RPC_PROTSEQ_NOT_SUPP_;
    std::u16string ep_u16;
    if (ep && !read_wstr(ep, ep_u16))
        return ERR_INVALID_PARAM_;
    if (sd && !sechost_validate_sd(sd))
        return ERR_INVALID_SD_;
    return ERR_OK_;
}

static WINAPI DWORD tt_EtwQueryRealtimeConsumer(HANDLE h_trace, void *info, ULONG info_len, ULONG *ret_len)
{
    (void)info; (void)info_len;
    if (ret_len) {
        if (!tt_mem_writable(ret_len, sizeof(*ret_len)) || !tt_poke(ret_len, (ULONG)0)) return ERR_INVALID_PARAM_;
    }
    return h_trace ? ERR_NOT_SUPPORTED_ : ERR_INVALID_HANDLE_;
}

static WINAPI DWORD tt_EnumerateIdentityProviders(DWORD flags, void **enum_ctx, void **info_out)
{
    if (!enum_ctx || !tt_mem_writable(enum_ctx, sizeof(*enum_ctx))) return ERR_INVALID_PARAM_;
    if (!info_out || !tt_mem_writable(info_out, sizeof(*info_out))) return ERR_INVALID_PARAM_;
    void *cur = nullptr;
    if (!tt_poke(info_out, (void *)nullptr) || !tt_peek_copy(&cur, enum_ctx, sizeof(cur)))
        return ERR_INVALID_PARAM_;
    tt::SysvScopedLock lk(g_idp_enum_mu);
    if (cur != nullptr) {
        auto it = g_idp_enum_ctxs.find((uintptr_t)cur);
        if (it == g_idp_enum_ctxs.end()) return ERR_INVALID_HANDLE_;
        return ERR_NO_MORE_ITEMS_;
    }
    if (!tt::try_alloc_probe(sizeof(decltype(g_idp_enum_ctxs)::value_type) + sizeof(void *) * 4u + 64u))
        return 8u /* ERROR_NOT_ENOUGH_MEMORY */;
    uintptr_t id = g_idp_enum_next_id++;
    if (!id) id = g_idp_enum_next_id++;
    while (g_idp_enum_ctxs.count(id)) {
        id = g_idp_enum_next_id++;
        if (!id) id = g_idp_enum_next_id++;
    }
    g_idp_enum_ctxs.emplace(id, IdpEnumCtx{ flags, 0 });
    void *handle = (void *)id;
    lk.unlock();
    if (!tt_poke(enum_ctx, handle)) {
        tt::SysvScopedLock lk2(g_idp_enum_mu);
        g_idp_enum_ctxs.erase(id);
        return ERR_INVALID_PARAM_;
    }
    return ERR_NO_MORE_ITEMS_;
}

/* Win11 26100 sechost!GetDefaultIdentityProvider (@4 = 1 arg). */
static WINAPI DWORD tt_GetDefaultIdentityProvider(void **info_out)
{
    if (!info_out || !tt_mem_writable(info_out, sizeof(*info_out)) || !tt_poke(info_out, (void *)nullptr))
        return ERR_INVALID_PARAM_;
    return ERR_NOT_FOUND_;
}

/* Win11 26100 sechost!GetIdentityProviderInfoByGUID (@12 = 3 args). */
static WINAPI DWORD tt_GetIdentityProviderInfoByGUID(const sat_guid *guid, void **info_out, void *a3)
{
    (void)a3;
    if (!guid || !tt_mem_readable(guid, sizeof(*guid)) || !info_out || !tt_mem_writable(info_out, sizeof(*info_out)) ||
        !tt_poke(info_out, (void *)nullptr))
        return ERR_INVALID_PARAM_;
    return ERR_NOT_FOUND_;
}

/* Win11 26100 sechost!GetIdentityProviderInfoByName (@12 = 3 args). */
static WINAPI DWORD tt_GetIdentityProviderInfoByName(const WCHAR *name, void **info_out, void *a3)
{
    (void)a3;
    std::u16string s;
    if (!read_wstr(name, s) || s.empty() || !info_out || !tt_mem_writable(info_out, sizeof(*info_out)) ||
        !tt_poke(info_out, (void *)nullptr))
        return ERR_INVALID_PARAM_;
    return ERR_NOT_FOUND_;
}

static WINAPI DWORD tt_ReleaseIdentityProviderEnumContext(void *ctx)
{
    if (!ctx) return ERR_INVALID_PARAM_;
    tt::SysvScopedLock lk(g_idp_enum_mu);
    auto it = g_idp_enum_ctxs.find((uintptr_t)ctx);
    if (it == g_idp_enum_ctxs.end()) return ERR_INVALID_HANDLE_;
    g_idp_enum_ctxs.erase(it);
    return ERR_OK_;
}

/* ---- sechost Win26100 completeness (+36 -> 100%) ---- */
namespace {
void *sechost_local_alloc(size_t n)
{
    return tt_local_alloc(n, true);
}
void sechost_local_free(void *p) { if (p) tt_LocalFree(p); }

struct IsoContainerEntry {
    std::u16string name;
    std::u16string display;
    std::u16string desc;
    DWORD rid = 0;
};
pthread_mutex_t g_iso_mu = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<std::u16string, IsoContainerEntry> g_iso_containers;
DWORD g_iso_next_rid = 0x1000u;

struct CondOpEntry {
    const char *token;
    BYTE opcode;
    BOOL unary;
};
constexpr CondOpEntry k_cond_ops[] = {
    { "==", 0x80, FALSE }, { "!=", 0x81, FALSE }, { "<", 0x82, FALSE }, { "<=", 0x83, FALSE },
    { ">", 0x84, FALSE }, { ">=", 0x85, FALSE }, { "Contains", 0x86, FALSE }, { "Any_of", 0x88, FALSE },
    { "Not_Contains", 0x8E, FALSE }, { "Not_Any_of", 0x8F, FALSE }, { "Exists", 0x87, TRUE },
    { "Not_Exists", 0x8D, TRUE }, { "Member_of", 0x89, TRUE }, { "Device_Member_of", 0x8A, TRUE },
    { "Member_of_Any", 0x8B, TRUE }, { "Device_Member_of_Any", 0x8C, TRUE },
    { "Not_Member_of", 0x90, TRUE }, { "Not_Device_Member_of", 0x91, TRUE },
    { "Not_Member_of_Any", 0x92, TRUE }, { "Not_Device_Member_of_Any", 0x93, TRUE },
    { "&&", 0xA0, FALSE }, { "||", 0xA1, FALSE }, { "!", 0xA2, TRUE },
};
constexpr DWORD k_cond_op_count = (DWORD)(sizeof(k_cond_ops) / sizeof(k_cond_ops[0]));

bool ieq_u16_ascii(const char16_t *a, size_t n, const char *b)
{
    size_t bl = strlen(b);
    if (n != bl) return false;
    for (size_t i = 0; i < n; i++) {
        char16_t ca = a[i];
        unsigned char cb = (unsigned char)b[i];
        if (ca >= 'A' && ca <= 'Z') ca = (char16_t)(ca + 32);
        if (cb >= 'A' && cb <= 'Z') cb = (unsigned char)(cb + 32);
        if (ca != cb) return false;
    }
    return true;
}
} // namespace

/* Win11 26100 sechost!CreateIsolationContainer (@16 = 4 args). */
static WINAPI DWORD tt_CreateIsolationContainer(const WCHAR *name, const WCHAR *display, const WCHAR *desc,
                                                void **sid_out)
{
    if (sid_out) {
        void *z = nullptr;
        if (!tt_probe_poke_copy(sid_out, &z, sizeof z)) return ERR_INVALID_PARAM_;
    }
    std::u16string nm, dp, ds;
    if (!read_wstr(name, nm) || nm.empty()) return ERR_INVALID_PARAM_;
    if (display && !read_wstr(display, dp)) return ERR_INVALID_PARAM_;
    if (desc && !read_wstr(desc, ds)) return ERR_INVALID_PARAM_;
    DWORD rid = 0;
    bool inserted = false;
    {
        tt::SysvScopedLock lk(g_iso_mu);
        auto it = g_iso_containers.find(nm);
        if (it != g_iso_containers.end()) rid = it->second.rid;
        else {
            std::u16string nm_key, nm_val;
            if (!tt::try_str_reserve(nm_key, nm.size()) || !tt::try_str_reserve(nm_val, nm.size()) ||
                !tt::try_hash_insert_probe(g_iso_containers))
                return ERR_OUTOFMEMORY_;
            nm_key = nm;
            nm_val = nm;
            rid = g_iso_next_rid++;
            g_iso_containers.emplace(std::move(nm_key), IsoContainerEntry{ std::move(nm_val), std::move(dp), std::move(ds), rid });
            inserted = true;
        }
    }
    if (sid_out) {
        /* S-1-15-2-<rid> AppContainer/Isolation SID (2 subauthorities) */
        BYTE *sid = (BYTE *)sechost_local_alloc(16);
        if (!sid) {
            if (inserted) {
                tt::SysvScopedLock lk(g_iso_mu);
                auto it = g_iso_containers.find(nm);
                if (it != g_iso_containers.end() && it->second.rid == rid) g_iso_containers.erase(it);
            }
            return ERR_OUTOFMEMORY_;
        }
        sid[0] = 1; sid[1] = 2; sid[7] = 15;
        DWORD sa0 = 2u;
        memcpy(sid + 8, &sa0, 4);
        memcpy(sid + 12, &rid, 4);
        void *pub = sid;
        if (!tt_probe_poke_copy(sid_out, &pub, sizeof pub)) {
            sechost_local_free(sid);
            if (inserted) {
                tt::SysvScopedLock lk(g_iso_mu);
                auto it = g_iso_containers.find(nm);
                if (it != g_iso_containers.end() && it->second.rid == rid) g_iso_containers.erase(it);
            }
            return ERR_INVALID_PARAM_;
        }
    }
    return ERR_OK_;
}

/* Win11 26100 sechost!DeleteIsolationContainer (@12 = 3 args). */
static WINAPI DWORD tt_DeleteIsolationContainer(const WCHAR *name, void *a2, DWORD flags)
{
    (void)a2; (void)flags;
    std::u16string nm;
    if (!read_wstr(name, nm) || nm.empty()) return ERR_INVALID_PARAM_;
    tt::SysvScopedLock lk(g_iso_mu);
    return g_iso_containers.erase(nm) ? ERR_OK_ : ERR_NOT_FOUND_;
}

static WINAPI void tt_FreeContainer(void *p) { sechost_local_free(p); }

/* Win11 26100 sechost!CreateIsolatedProcess (@28 = 7 args). */
static WINAPI BOOL tt_CreateIsolatedProcess(void *a1, void *a2, void *a3, void *a4, void *a5, void *a6, void *a7)
{
    (void)a1; (void)a2; (void)a3; (void)a4; (void)a5; (void)a6; (void)a7;
    tt_set_last_error(ERR_NOT_SUPPORTED_);
    return FALSE;
}

static WINAPI DWORD tt_GetEmbeddedContainerIsolationPolicy(const WCHAR *path, DWORD *policy)
{
    if (!policy || !tt_mem_writable(policy, sizeof *policy)) return ERR_INVALID_PARAM_;
    *policy = 0;
    std::u16string p;
    if (!read_wstr(path, p) || p.empty()) return ERR_INVALID_PARAM_;
    return ERR_OK_;
}

/* Win11 26100 sechost!GetEmbeddedImageMitigationPolicy (@16 = 4 args). */
static WINAPI DWORD tt_GetEmbeddedImageMitigationPolicy(const WCHAR *path, DWORD *policy, void *a3, void *a4)
{
    (void)a3; (void)a4;
    if (!policy || !tt_mem_writable(policy, sizeof *policy)) return ERR_INVALID_PARAM_;
    *policy = 0;
    std::u16string p;
    if (!read_wstr(path, p) || p.empty()) return ERR_INVALID_PARAM_;
    return ERR_OK_;
}

/* Win11 26100 sechost!GetServiceProcessToken (@12 = 3 args). */
static WINAPI DWORD tt_GetServiceProcessToken(DWORD pid, HANDLE *token_out, void *a3)
{
    (void)a3;
    if (!token_out || !tt_mem_writable(token_out, sizeof *token_out)) return ERR_INVALID_PARAM_;
    *token_out = nullptr;
    if (!pid) return ERR_INVALID_PARAM_;
    typedef HANDLE (WINAPI *op_t)(DWORD, BOOL, DWORD);
    typedef BOOL (WINAPI *opt_t)(HANDLE, DWORD, HANDLE *);
    typedef BOOL (WINAPI *ch_t)(HANDLE);
    static void *op_s, *opt_s, *ch_s;
    auto op = (op_t)tt_cached_builtin(&op_s, "kernel32", "OpenProcess");
    auto opt = (opt_t)tt_cached_builtin(&opt_s, "advapi32", "OpenProcessToken");
    auto ch = (ch_t)tt_cached_builtin(&ch_s, "kernel32", "CloseHandle");
    if (!op || !opt) return ERR_NOT_SUPPORTED_;
    HANDLE hp = op(0x1000u /* PROCESS_QUERY_LIMITED_INFORMATION */, FALSE, pid);
    if (!hp) return tt_get_last_error() ? tt_get_last_error() : 5u /* ERROR_ACCESS_DENIED */;
    HANDLE tok = nullptr;
    BOOL ok = opt(hp, 0x0008u /* TOKEN_QUERY */, &tok);
    DWORD err = ok ? 0u : (tt_get_last_error() ? tt_get_last_error() : 5u);
    if (ch) ch(hp);
    if (!ok) return err;
    *token_out = tok;
    return ERR_OK_;
}

static WINAPI BOOL tt_CredProtectEx(DWORD flags, WCHAR *cred, DWORD cch_cred, WCHAR *out, DWORD *cch_out, DWORD *type)
{
    return tt_CredProtectW((flags & 1u) != 0, cred, cch_cred, out, cch_out, type);
}

static WINAPI BOOL tt_CredUnprotectEx(DWORD flags, WCHAR *in, DWORD cch_in, WCHAR *out, DWORD *cch_out)
{
    return tt_CredUnprotectW((flags & 1u) != 0, in, cch_in, out, cch_out);
}

static WCHAR sechost_hex_char(BYTE digit)
{
    if (digit < 10) return (WCHAR)('0' + digit);
    if (digit < 16) return (WCHAR)('A' + (digit - 10));
    return 0;
}

/* Win11 26100 sechost!GetCharFromDigit (@8 = 2 args). */
static WINAPI DWORD tt_GetCharFromDigit(BYTE digit, WCHAR *ch_out)
{
    if (!ch_out || !tt_mem_writable(ch_out, sizeof *ch_out)) return ERR_INVALID_PARAM_;
    WCHAR c = sechost_hex_char(digit);
    if (!c) return ERR_INVALID_PARAM_;
    *ch_out = c;
    return ERR_OK_;
}

static WINAPI DWORD tt_GetDigitFromChar(WCHAR ch, BYTE *digit)
{
    if (!digit || !tt_mem_writable(digit, sizeof *digit)) return ERR_INVALID_PARAM_;
    if (ch >= '0' && ch <= '9') { *digit = (BYTE)(ch - '0'); return ERR_OK_; }
    if (ch >= 'A' && ch <= 'F') { *digit = (BYTE)(ch - 'A' + 10); return ERR_OK_; }
    if (ch >= 'a' && ch <= 'f') { *digit = (BYTE)(ch - 'a' + 10); return ERR_OK_; }
    return ERR_INVALID_PARAM_;
}

/* Win11 26100 sechost!EncodeAttributeName (@12 = 3 args). */
static WINAPI DWORD tt_EncodeAttributeName(const WCHAR *name, DWORD len, WCHAR **out)
{
    if (!out || !tt_mem_writable(out, sizeof *out)) return ERR_INVALID_PARAM_;
    *out = nullptr;
    size_t in_bytes = 0;
    if (!name || !len || !tt::checked_mul((size_t)len, sizeof(WCHAR), &in_bytes) ||
        !tt_mem_readable(name, in_bytes)) return ERR_INVALID_PARAM_;
    auto is_plain = [](WCHAR c) -> bool {
        return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
               c == '_' || c == '.' || c == ':' || c == '/' || c == '@';
    };
    size_t out_chars = 0;
    for (DWORD i = 0; i < len; i++) {
        size_t add = is_plain(name[i]) ? 1u : 5u;
        if (!tt::checked_add(out_chars, add, &out_chars) || out_chars > UINT32_MAX) return ERR_OUTOFMEMORY_;
    }
    size_t out_bytes = 0;
    if (!tt::checked_mul(out_chars + 1u, sizeof(WCHAR), &out_bytes)) return ERR_OUTOFMEMORY_;
    WCHAR *p = (WCHAR *)sechost_local_alloc(out_bytes);
    if (!p) return ERR_OUTOFMEMORY_;
    size_t pos = 0;
    for (DWORD i = 0; i < len; i++) {
        WCHAR c = name[i];
        bool plain = is_plain(c);
        size_t add = plain ? 1u : 5u;
        if (pos + add > out_chars) { sechost_local_free(p); return ERR_INVALID_PARAM_; }
        if (plain) {
            p[pos++] = c;
        } else {
            p[pos++] = '%';
            p[pos++] = sechost_hex_char((BYTE)((c >> 12) & 0xF));
            p[pos++] = sechost_hex_char((BYTE)((c >> 8) & 0xF));
            p[pos++] = sechost_hex_char((BYTE)((c >> 4) & 0xF));
            p[pos++] = sechost_hex_char((BYTE)(c & 0xF));
        }
    }
    p[pos] = 0;
    *out = p;
    return ERR_OK_;
}

/* Win11 26100 sechost!DecodeAttributeName (@12 = 3 args). */
static WINAPI DWORD tt_DecodeAttributeName(const WCHAR *name, DWORD len, WCHAR **out)
{
    if (!out || !tt_mem_writable(out, sizeof *out)) return ERR_INVALID_PARAM_;
    *out = nullptr;
    size_t in_bytes = 0, out_bytes = 0;
    if (!name || !len || !tt::checked_mul((size_t)len, sizeof(WCHAR), &in_bytes) ||
        !tt_mem_readable(name, in_bytes)) return ERR_INVALID_PARAM_;
    if (!tt::checked_add(in_bytes, sizeof(WCHAR), &out_bytes)) return ERR_OUTOFMEMORY_;
    WCHAR *p = (WCHAR *)sechost_local_alloc(out_bytes);
    if (!p) return ERR_OUTOFMEMORY_;
    DWORD pos = 0;
    for (DWORD i = 0; i < len; i++) {
        if (name[i] == '%' && i + 4 < len) {
            BYTE d0 = 0, d1 = 0, d2 = 0, d3 = 0;
            if (tt_GetDigitFromChar(name[i + 1], &d0) == 0 && tt_GetDigitFromChar(name[i + 2], &d1) == 0 &&
                tt_GetDigitFromChar(name[i + 3], &d2) == 0 && tt_GetDigitFromChar(name[i + 4], &d3) == 0) {
                p[pos++] = (WCHAR)((d0 << 12) | (d1 << 8) | (d2 << 4) | d3);
                i += 4;
                continue;
            }
        }
        p[pos++] = name[i];
    }
    p[pos] = 0;
    *out = p;
    return ERR_OK_;
}

static WINAPI BOOL tt_IsArrayType(BYTE type) { return type == 0x50u ? TRUE : FALSE; }
static WINAPI BOOL tt_IsValueSizeFixed(BYTE type) { return (type >= 0x01u && type <= 0x04u) ? TRUE : FALSE; }

/* Win11 26100 sechost!GetOperatorIndexByToken (@4 = 1 arg). */
static WINAPI DWORD tt_GetOperatorIndexByToken(const WCHAR *token)
{
    std::u16string s;
    if (!read_wstr(token, s) || s.empty()) return (DWORD)-1;
    for (DWORD i = 0; i < k_cond_op_count; i++) {
        if (ieq_u16_ascii(s.data(), s.size(), k_cond_ops[i].token))
            return i;
    }
    return (DWORD)-1;
}

/* Win11 26100 sechost!GetOperatorCodeAtIndex (@4 = 1 arg). */
static WINAPI BYTE tt_GetOperatorCodeAtIndex(DWORD idx)
{
    return idx < k_cond_op_count ? k_cond_ops[idx].opcode : 0;
}

/* Win11 26100 sechost!GetOperatorUnaryAtIndex (@4 = 1 arg). */
static WINAPI BOOL tt_GetOperatorUnaryAtIndex(DWORD idx)
{
    return idx < k_cond_op_count ? k_cond_ops[idx].unary : FALSE;
}

/* Win11 26100 sechost!GetOperandValue (@36 = 9 args). */
static WINAPI DWORD tt_GetOperandValue(const BYTE *buf, DWORD len, DWORD *consumed, void **val_out,
                                       void *a5, void *a6, void *a7, void *a8, void *a9)
{
    (void)a5; (void)a6; (void)a7; (void)a8; (void)a9;
    if (consumed) { if (!tt_mem_writable(consumed, sizeof *consumed)) return ERR_INVALID_PARAM_; *consumed = 0; }
    if (!val_out || !tt_mem_writable(val_out, sizeof *val_out)) return ERR_INVALID_PARAM_;
    *val_out = nullptr;
    if (!buf || len < 2 || !tt_mem_readable(buf, len)) return ERR_INVALID_PARAM_;
    BYTE t = buf[0];
    DWORD need = 0;
    if (t >= 0x01u && t <= 0x04u) {
        need = 1u + 8u + 2u; /* type + int64 + sign + base */
    } else if (t == 0x10u || t == 0x18u || t == 0x50u || t == 0x51u) {
        if (len < 5) return ERR_INVALID_DATA_;
        DWORD blen = 0;
        memcpy(&blen, buf + 1, 4);
        if (blen > len - 5) return ERR_INVALID_DATA_;
        need = 5u + blen;
    } else {
        return ERR_INVALID_DATA_;
    }
    if (need > len) return ERR_INVALID_DATA_;
    BYTE *copy = (BYTE *)sechost_local_alloc(need);
    if (!copy) return ERR_OUTOFMEMORY_;
    memcpy(copy, buf, need);
    *val_out = copy;
    if (consumed) *consumed = need;
    return ERR_OK_;
}

/* Win11 26100 sechost!GetPrintableOperandValue (@32 = 8 args). */
static WINAPI DWORD tt_GetPrintableOperandValue(const BYTE *buf, DWORD len, WCHAR **out, DWORD *out_len,
                                                void *a5, void *a6, void *a7, void *a8)
{
    (void)a5; (void)a6; (void)a7; (void)a8;
    if (!out || !tt_mem_writable(out, sizeof *out)) return ERR_INVALID_PARAM_;
    *out = nullptr;
    if (out_len) { if (!tt_mem_writable(out_len, sizeof *out_len)) return ERR_INVALID_PARAM_; *out_len = 0; }
    if (!buf || len < 2 || !tt_mem_readable(buf, len)) return ERR_INVALID_PARAM_;
    std::string s;
    BYTE t = buf[0];
    if (t >= 0x01u && t <= 0x04u && len >= 9) {
        int64_t v = 0;
        memcpy(&v, buf + 1, 8);
        char nb[32];
        snprintf(nb, sizeof nb, "%lld", (long long)v);
        s = nb;
    } else if (t == 0x10u && len >= 5) {
        DWORD blen = 0;
        memcpy(&blen, buf + 1, 4);
        if (blen > len - 5) return ERR_INVALID_DATA_;
        DWORD wlen = blen / 2;
        WCHAR *p = (WCHAR *)sechost_local_alloc((wlen + 3) * sizeof(WCHAR));
        if (!p) return ERR_OUTOFMEMORY_;
        p[0] = '"';
        if (wlen) memcpy(p + 1, buf + 5, wlen * sizeof(WCHAR));
        p[wlen + 1] = '"';
        p[wlen + 2] = 0;
        *out = p;
        if (out_len) *out_len = wlen + 2;
        return ERR_OK_;
    } else {
        s = "#00";
    }
    WCHAR *p = (WCHAR *)sechost_local_alloc((s.size() + 1) * sizeof(WCHAR));
    if (!p) return ERR_OUTOFMEMORY_;
    for (size_t i = 0; i < s.size(); i++) p[i] = (WCHAR)(unsigned char)s[i];
    p[s.size()] = 0;
    *out = p;
    if (out_len) *out_len = (DWORD)s.size();
    return ERR_OK_;
}

static WINAPI void tt_FreeOperandValue(void *val) { sechost_local_free(val); }

/* Win11 26100 sechost!LocalGetSidForString (@32 = 8 args). */
static WINAPI DWORD tt_LocalGetSidForString(const WCHAR *str, void **sid, DWORD *sid_len,
                                            void *a4, void *a5, void *a6, void *a7, void *a8)
{
    (void)a4; (void)a5; (void)a6; (void)a7; (void)a8;
    if (!sid || !tt_mem_writable(sid, sizeof *sid)) return ERR_INVALID_PARAM_;
    *sid = nullptr;
    if (sid_len) { if (!tt_mem_writable(sid_len, sizeof *sid_len)) return ERR_INVALID_PARAM_; *sid_len = 0; }
    std::u16string s;
    if (!read_wstr(str, s) || s.empty()) return ERR_INVALID_PARAM_;
    typedef BOOL (WINAPI *cs_t)(const WCHAR *, void **);
    typedef DWORD (WINAPI *gls_t)(void *);
    static void *cs_s, *gls_s;
    auto cs = (cs_t)tt_cached_builtin(&cs_s, "advapi32", "ConvertStringSidToSidW");
    auto gls = (gls_t)tt_cached_builtin(&gls_s, "advapi32", "GetLengthSid");
    if (!cs) return ERR_NOT_SUPPORTED_;
    if (!cs((const WCHAR *)s.c_str(), sid)) return tt_get_last_error() ? tt_get_last_error() : ERR_INVALID_PARAM_;
    if (sid_len && gls && *sid) *sid_len = gls(*sid);
    return ERR_OK_;
}

/* Win11 26100 sechost!LocalGetStringForRelativeAttribute (@28 = 7 args). */
static WINAPI DWORD tt_LocalGetStringForRelativeAttribute(const WCHAR *prefix, const WCHAR *attr, DWORD flags,
                                                          WCHAR **out, ULONG *out_len,
                                                          void *domain_sid, void *root_domain_sid)
{
    (void)flags; (void)domain_sid; (void)root_domain_sid;
    if (!out || !tt_mem_writable(out, sizeof *out)) return ERR_INVALID_PARAM_;
    if (out_len && !tt_mem_writable(out_len, sizeof *out_len)) return ERR_INVALID_PARAM_;
    *out = nullptr;
    if (out_len) *out_len = 0;
    std::u16string p, a;
    if (!read_wstr(attr, a) || a.empty()) return ERR_INVALID_PARAM_;
    if (prefix && !read_wstr(prefix, p)) return ERR_INVALID_PARAM_;
    std::u16string full = p.empty() ? a : (p + u"." + a);
    WCHAR *buf = (WCHAR *)sechost_local_alloc((full.size() + 1) * sizeof(WCHAR));
    if (!buf) return ERR_OUTOFMEMORY_;
    memcpy(buf, full.data(), full.size() * sizeof(WCHAR));
    buf[full.size()] = 0;
    *out = buf;
    if (out_len) *out_len = (ULONG)full.size();
    return ERR_OK_;
}

static WINAPI DWORD tt_GetSharedServiceDirectory(HANDLE h_status, DWORD dir_type, WCHAR *buf, DWORD cch_buf, DWORD *req_cch)
{
    return tt_GetServiceDirectory(h_status, dir_type, buf, cch_buf, req_cch);
}

static WINAPI DWORD tt_GetSharedServiceRegistryStateKey(HANDLE h_status, DWORD state_type, DWORD access, HANDLE *ph_key)
{
    return tt_GetServiceRegistryStateKey(h_status, state_type, access, ph_key);
}

/* Win11 26100 sechost!ReparseServiceConfig (@12 = 3 args). */
static WINAPI DWORD tt_ReparseServiceConfig(HANDLE svc, DWORD flags, void *a3)
{
    (void)flags; (void)a3;
    if (!svc) return ERR_INVALID_HANDLE_;
    return ERR_OK_;
}

/* Win11 26100 sechost!ScSendSynchronousPowerMessage (@20 = 5 args). */
static WINAPI DWORD tt_ScSendSynchronousPowerMessage(HANDLE svc, DWORD ctrl, DWORD ev_type, void *ev_data, void *a5)
{
    (void)ctrl; (void)ev_type; (void)ev_data; (void)a5;
    if (!svc) return ERR_INVALID_HANDLE_;
    return ERR_OK_;
}

/* Win11 26100 sechost!LsaIOpenPolicyWithCreds (@24 = 6 args). */
static WINAPI NTSTATUS tt_LsaIOpenPolicyWithCreds(const WCHAR *sys, void *obj_attrs, DWORD access, void *creds,
                                                  HANDLE *pol_out, DWORD flags)
{
    (void)sys; (void)creds; (void)flags;
    return tt_LsaLookupOpenLocalPolicy(obj_attrs, access, pol_out);
}

TT_EXPORTS("sechost", sechost_eat472,
    TT_X(AuditComputeEffectivePolicyBySid),
    TT_X(AuditEnumerateCategories),
    TT_X(AuditEnumeratePerUserPolicy),
    TT_X(AuditEnumerateSubCategories),
    TT_X(AuditLookupCategoryNameW),
    TT_X(AuditLookupSubCategoryNameW),
    TT_X(AuditQueryGlobalSaclW),
    TT_X(AuditQueryPerUserPolicy),
    TT_X(AuditQuerySecurity),
    TT_X(AuditSetGlobalSaclW),
    TT_X(AuditSetPerUserPolicy),
    TT_X(AuditSetSecurity),
    TT_X(AuditSetSystemPolicy),
    TT_X(BuildSecurityDescriptorForSharingAccess),
    TT_X(BuildSecurityDescriptorForSharingAccessEx),
    TT_X(CapabilityCheck),
    TT_X(CapabilityCheckForSingleSessionSku),
    TT_X(ConvertSDToStringSDRootDomainW),
    TT_X(ConvertStringSDToSDDomainA),
    TT_X(ConvertStringSDToSDDomainW),
    TT_X(ConvertStringSDToSDRootDomainW),
    TT_X(CreateServiceEx),
    TT_X(CredBackupCredentials),
    TT_X(CredEncryptAndMarshalBinaryBlob),
    TT_X(CredFindBestCredentialA),
    TT_X(CredFindBestCredentialW),
    TT_X(CredGetTargetInfoA),
    TT_X(CredGetTargetInfoW),
    TT_X(CredIsProtectedA),
    TT_X(CredIsProtectedW),
    TT_X(CredParseUserNameWithType),
    TT_X(CredProfileLoaded),
    TT_X(CredProfileLoadedEx),
    TT_X(CredProfileUnloaded),
    TT_X(CredProtectA),
    TT_X(CredProtectW),
    TT_X(CredReadByTokenHandle),
    TT_X(CredRestoreCredentials),
    TT_X(CredUnprotectA),
    TT_X(CredUnprotectW),
    TT_X(CredWriteDomainCredentialsA),
    TT_X(CredWriteDomainCredentialsW),
    TT_X(CredpConvertCredential),
    TT_X(CredpConvertOneCredentialSize),
    TT_X(CredpConvertTargetInfo),
    TT_X(CredpDecodeCredential),
    TT_X(CredpEncodeCredential),
    TT_X(CredpEncodeSecret),
    TT_X(EnumerateIdentityProviders),
    TT_X(EtwQueryRealtimeConsumer),
    TT_X(FreeTransientObjectSecurityDescriptor),
    TT_X(GetDefaultIdentityProvider),
    TT_X(GetIdentityProviderInfoByGUID),
    TT_X(GetIdentityProviderInfoByName),
    TT_X(GetServiceDirectory),
    TT_X(GetServiceRegistryStateKey),
    TT_X(I_QueryTagInformation),
    TT_X(I_RegisterSvchostNotificationCallback),
    TT_X(I_ScBroadcastServiceControlMessage),
    TT_X(I_ScIsSecurityProcess),
    TT_X(I_ScPnPGetServiceName),
    TT_X(I_ScQueryServiceConfig),
    TT_X(I_ScRegisterPreshutdownRestart),
    TT_X(I_ScReparseServiceDatabase),
    TT_X(I_ScRpcBindA),
    TT_X(I_ScRpcBindW),
    TT_X(I_ScSendPnPMessage),
    TT_X(I_ScSendTSMessage),
    TT_X(I_ScSetServiceBitsA),
    TT_X(I_ScSetServiceBitsW),
    TT_X(I_ScValidatePnPService),
    TT_X(LocalGetConditionForString),
    TT_X(LocalGetReferencedTokenTypesForCondition),
    TT_X(LocalGetStringForCondition),
    TT_X(LocalRpcBindingCreateWithSecurity),
    TT_X(LocalRpcBindingSetAuthInfoEx),
    TT_X(LookupAccountNameLocalA),
    TT_X(LookupAccountNameLocalW),
    TT_X(LsaCreateSecret),
    TT_X(LsaDelete),
    TT_X(LsaICLookupNames),
    TT_X(LsaICLookupNamesWithCreds),
    TT_X(LsaICLookupSids),
    TT_X(LsaICLookupSidsWithCreds),
    TT_X(LsaLookupClose),
    TT_X(LsaLookupFreeMemory),
    TT_X(LsaLookupGetDomainInfo),
    TT_X(LsaLookupManageSidNameMapping),
    TT_X(LsaLookupOpenLocalPolicy),
    TT_X(LsaLookupSids2),
    TT_X(LsaLookupTranslateNames),
    TT_X(LsaLookupTranslateSids),
    TT_X(LsaLookupUserAccountType),
    TT_X(LsaOpenSecret),
    TT_X(LsaQuerySecret),
    TT_X(NotifyServiceStatusChange),
    TT_X(NotifyServiceStatusChangeA),
    TT_X(QueryLocalUserServiceName),
    TT_X(QueryServiceDynamicInformation),
    TT_X(QueryTransientObjectSecurityDescriptor),
    TT_X(QueryUserServiceName),
    TT_X(QueryUserServiceNameForContext),
    TT_X(ReleaseIdentityProviderEnumContext),
    TT_X(RpcClientCapabilityCheck),
    TT_X(SetLocalRpcServerInterfaceSecurity),
    TT_X(SetLocalRpcServerProtseqSecurity),
    TT_X(SubscribeServiceChangeNotifications),
    TT_X(UnsubscribeServiceChangeNotifications),
    TT_X(WaitServiceState),
    TT_X(CreateIsolatedProcess), TT_X(CreateIsolationContainer), TT_X(CredProtectEx), TT_X(CredUnprotectEx),
    TT_X(DecodeAttributeName), TT_X(DeleteIsolationContainer), TT_X(EncodeAttributeName), TT_X(FreeContainer),
    TT_X(FreeOperandValue), TT_X(GetCharFromDigit), TT_X(GetDigitFromChar), TT_X(GetEmbeddedContainerIsolationPolicy),
    TT_X(GetEmbeddedImageMitigationPolicy), TT_X(GetOperandValue), TT_X(GetOperatorCodeAtIndex),
    TT_X(GetOperatorIndexByToken), TT_X(GetOperatorUnaryAtIndex), TT_X(GetPrintableOperandValue),
    TT_X(GetServiceProcessToken), TT_X(GetSharedServiceDirectory), TT_X(GetSharedServiceRegistryStateKey),
    TT_X(IsArrayType), TT_X(IsValueSizeFixed), TT_X(LocalGetSidForString), TT_X(LocalGetStringForRelativeAttribute),
    TT_X(LsaIOpenPolicyWithCreds), TT_X(ReparseServiceConfig),
    TT_X(ScSendSynchronousPowerMessage))

/* ==================================================================
 * 7. url.dll (+11 -> 21/21)
 * ================================================================== */

static WINAPI void tt_AutodialHookCallback(DWORD flags, void *info)
{
    if (info && !tt_mem_readable(info, sizeof(DWORD))) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return;
    }
    DWORD state = 0;
    auto igcs = SAT_API("wininet", InternetGetConnectedState, BOOL, DWORD *, DWORD);
    BOOL online = (igcs && igcs(&state, 0)) ? ((state & 0x20u /* INTERNET_CONNECTION_OFFLINE */) == 0) : FALSE;
    if (!online && (flags & 0x3u)) {
        auto iad = SAT_API("wininet", InternetAutodial, BOOL, DWORD, HANDLE);
        if (iad) iad(flags & 0xFu, nullptr);
        return;
    }
    tt_set_last_error(ERR_OK_);
}

static WINAPI void tt_DummyEntryPoint(void) {}

static WINAPI HRESULT tt_URLAssociationDialogA(HWND parent, DWORD flags, const char *file, const char *url,
                                               char *app_buf, UINT app_buf_len)
{
    (void)parent; (void)flags;
    std::string f, u;
    if (!read_astr(file, f) || !read_astr(url, u)) return E_INVALIDARG;
    if (app_buf && app_buf_len > 0) {
        if (!tt_mem_writable(app_buf, app_buf_len)) return E_POINTER;
        app_buf[0] = 0;
    }
    return S_FALSE;
}

static WINAPI HRESULT tt_URLAssociationDialogW(HWND parent, DWORD flags, const WCHAR *file, const WCHAR *url,
                                               WCHAR *app_buf, UINT app_buf_len)
{
    (void)parent; (void)flags;
    std::u16string f, u;
    if (!read_wstr(file, f) || !read_wstr(url, u)) return E_INVALIDARG;
    if (app_buf && app_buf_len > 0) {
        size_t cb = 0;
        if (!tt::checked_mul((size_t)app_buf_len, sizeof(WCHAR), &cb) || !tt_mem_writable(app_buf, cb))
            return E_POINTER;
        app_buf[0] = 0;
    }
    return S_FALSE;
}

static WINAPI HRESULT tt_MIMEAssociationDialogA(HWND parent, DWORD flags, const char *file, const char *mime,
                                                char *app_buf, UINT app_buf_len)
{
    (void)parent; (void)flags;
    std::string f, m;
    if (!read_astr(file, f) || !read_astr(mime, m)) return E_INVALIDARG;
    if (app_buf && app_buf_len > 0) {
        if (!tt_mem_writable(app_buf, app_buf_len)) return E_POINTER;
        app_buf[0] = 0;
    }
    return S_FALSE;
}

static WINAPI HRESULT tt_MIMEAssociationDialogW(HWND parent, DWORD flags, const WCHAR *file, const WCHAR *mime,
                                                WCHAR *app_buf, UINT app_buf_len)
{
    (void)parent; (void)flags;
    std::u16string f, m;
    if (!read_wstr(file, f) || !read_wstr(mime, m)) return E_INVALIDARG;
    if (app_buf && app_buf_len > 0) {
        size_t cb = 0;
        if (!tt::checked_mul((size_t)app_buf_len, sizeof(WCHAR), &cb) || !tt_mem_writable(app_buf, cb))
            return E_POINTER;
        app_buf[0] = 0;
    }
    return S_FALSE;
}

static WINAPI void tt_MailToProtocolHandlerA(HWND hwnd, HINSTANCE hinst, const char *cmdline, int show)
{
    (void)hinst;
    std::string url;
    if (!read_astr(cmdline, url) || url.empty()) return;
    if (url.size() < 7 || strncasecmp(url.c_str(), "mailto:", 7) != 0) url = "mailto:" + url;
    auto shex = SAT_API("shell32", ShellExecuteA, HINSTANCE, HWND, const char *, const char *, const char *, const char *, int);
    if (shex) shex(hwnd, "open", url.c_str(), nullptr, nullptr, show);
}

static WINAPI void tt_NewsProtocolHandlerA(HWND hwnd, HINSTANCE hinst, const char *cmdline, int show)
{
    (void)hinst;
    std::string url;
    if (!read_astr(cmdline, url) || url.empty()) return;
    if (url.size() < 5 || strncasecmp(url.c_str(), "news:", 5) != 0) url = "news:" + url;
    auto shex = SAT_API("shell32", ShellExecuteA, HINSTANCE, HWND, const char *, const char *, const char *, const char *, int);
    if (shex) shex(hwnd, "open", url.c_str(), nullptr, nullptr, show);
}

TT_EXPORTS("url", url_eat472,
    TT_X(AutodialHookCallback),
    TT_X(DummyEntryPoint),
    { "DummyEntryPointA", (void *)tt_DummyEntryPoint },
    TT_X(MIMEAssociationDialogA),
    TT_X(MIMEAssociationDialogW),
    { "MailToProtocolHandler", (void *)tt_MailToProtocolHandlerA },
    TT_X(MailToProtocolHandlerA),
    { "NewsProtocolHandler", (void *)tt_NewsProtocolHandlerA },
    TT_X(NewsProtocolHandlerA),
    TT_X(URLAssociationDialogA),
    TT_X(URLAssociationDialogW))

/* ==================================================================
 * 8. shdocvw.dll (+17 -> 24/24)
 * ================================================================== */

static WINAPI HRESULT tt_HlinkFindFrame(const WCHAR *target, void **pp_frame)
{
    std::u16string t;
    if (target && !read_wstr(target, t)) return E_INVALIDARG;
    if (!pp_frame || !tt_poke_zero(pp_frame, sizeof(*pp_frame))) return E_POINTER;
    return E_FAIL;
}

static WINAPI HRESULT tt_SetShellOfflineState(BOOL offline)
{
    g_shell_offline.store(offline ? 1 : 0, std::memory_order_release);
    return S_OK;
}

static WINAPI HRESULT tt_AddUrlToFavorites(HWND hwnd, const WCHAR *url, const WCHAR *title, BOOL ui)
{
    (void)hwnd; (void)ui;
    std::u16string u, t;
    if (!read_wstr(url, u) || u.empty()) return E_INVALIDARG;
    if (title && !read_wstr(title, t)) return E_INVALIDARG;
    return S_OK;
}

static WINAPI HRESULT tt_SHAddSubscribeFavorite(HWND hwnd, const WCHAR *url, const WCHAR *name,
                                                DWORD flags, DWORD sub_type, void *trigger)
{
    (void)hwnd; (void)flags; (void)sub_type; (void)trigger;
    std::u16string u, n;
    if (!read_wstr(url, u) || u.empty()) return E_INVALIDARG;
    if (name && !read_wstr(name, n)) return E_INVALIDARG;
    return S_OK;
}

static WINAPI BOOL tt_DllRegisterWindowClasses(const void *init)
{
    if (init) {
        DWORD sz = 0;
        NTSTATUS pst = 0;
        if (!tt_probe_read_range(init, sizeof(sz), &pst)) {
            ULONG_PTR info[2] = { 0, (ULONG_PTR)init };
            tt_RaiseException(0xC0000005u, 0, 2, info);
            tt_set_last_error(87u /* ERROR_INVALID_PARAMETER */);
            return FALSE;
        }
        memcpy(&sz, init, sizeof(sz));
        if (sz != 0 && sz < sizeof(DWORD)) {
            tt_set_last_error(87u /* ERROR_INVALID_PARAMETER */);
            return FALSE;
        }
    }
    struct WndClassW_ {
        UINT style;
        void *lpfnWndProc;
        int cbClsExtra;
        int cbWndExtra;
        HMODULE hInstance;
        HANDLE hIcon;
        HANDLE hCursor;
        HANDLE hbrBackground;
        const WCHAR *lpszMenuName;
        const WCHAR *lpszClassName;
    };
    auto get_ci = SAT_API("user32", GetClassInfoW, BOOL, HMODULE, const WCHAR *, WndClassW_ *);
    auto reg_cl = SAT_API("user32", RegisterClassW, WORD, const WndClassW_ *);
    auto def_wp = SAT_API("user32", DefWindowProcW, LRESULT, HWND, UINT, WPARAM, LPARAM);
    if (reg_cl && def_wp) {
        static const char16_t kEmbed[] = u"Shell Embedding";
        static const char16_t kDocObj[] = u"Shell DocObject View";
        static const WCHAR *const kClasses[] = { (const WCHAR *)kEmbed, (const WCHAR *)kDocObj };
        for (const WCHAR *cls : kClasses) {
            WndClassW_ existing{};
            if (get_ci && get_ci(nullptr, cls, &existing)) continue;
            WndClassW_ wc{};
            wc.style = 0x4008u /* CS_GLOBALCLASS | CS_DBLCLKS */;
            wc.lpfnWndProc = (void *)def_wp;
            wc.hbrBackground = (HANDLE)(ULONG_PTR)6 /* COLOR_WINDOW + 1 */;
            wc.lpszClassName = cls;
            reg_cl(&wc);
        }
    }
    return TRUE;
}

static WINAPI BOOL tt_DoAddToFavDlg(HWND hwnd, char *path, UINT cch_path, char *title, UINT cch_title, void *pidl)
{
    (void)hwnd; (void)pidl;
    if (path && cch_path && !tt_mem_writable(path, cch_path)) return FALSE;
    if (title && cch_title && !tt_mem_writable(title, cch_title)) return FALSE;
    return FALSE;
}

static WINAPI BOOL tt_DoAddToFavDlgW(HWND hwnd, WCHAR *path, UINT cch_path, WCHAR *title, UINT cch_title, void *pidl)
{
    (void)hwnd; (void)pidl;
    size_t cb = 0;
    if (path && cch_path && (!tt::checked_mul((size_t)cch_path, sizeof(WCHAR), &cb) || !tt_mem_writable(path, cb))) return FALSE;
    if (title && cch_title && (!tt::checked_mul((size_t)cch_title, sizeof(WCHAR), &cb) || !tt_mem_writable(title, cb))) return FALSE;
    return FALSE;
}

static WINAPI BOOL tt_DoFileDownloadEx(const WCHAR *filename, BOOL save_file)
{
    (void)save_file;
    auto dfd = SAT_API("shdocvw", DoFileDownload, BOOL, const WCHAR *);
    return dfd ? dfd(filename) : FALSE;
}

static WINAPI HRESULT tt_DoPrivacyDlg(HWND owner, const WCHAR *url, void *priv_enum, BOOL report_all)
{
    (void)owner; (void)priv_enum; (void)report_all;
    std::u16string u;
    if (!read_wstr(url, u) || u.empty()) return E_INVALIDARG;
    return S_OK;
}

/* HlinkFrameNavigate*: navigate in a new browser frame. Windows 11 retired the Internet Explorer frame and hands
 * the navigation to the default browser, which is what opening the URL with the shell does. */
static HRESULT sat_open_in_browser(std::u16string url, const std::u16string *loc)
{
    if (url.empty()) return E_INVALIDARG;
    /* the location is a URL fragment; a file path keeps its name (C:\help\index.htm + "intro" opens the file) */
    auto is_url = SAT_API("shlwapi", PathIsURLW, BOOL, const WCHAR *);
    if (loc && !loc->empty() && is_url && is_url((const WCHAR *)url.c_str())) { url += u'#'; url += *loc; }
    struct { /* SHELLEXECUTEINFOW */
        DWORD cbSize; ULONG fMask; HWND hwnd; const WCHAR *lpVerb, *lpFile, *lpParameters, *lpDirectory; int nShow;
        HINSTANCE hInstApp; void *lpIDList; const WCHAR *lpClass; HANDLE hkeyClass; DWORD dwHotKey; HANDLE hIcon, hProcess;
    } sei = {};
    static_assert(sizeof(void *) == 4 || sizeof sei == 112, "SHELLEXECUTEINFOW layout");
    sei.cbSize = sizeof sei; sei.fMask = 0x400 /* SEE_MASK_FLAG_NO_UI */;
    sei.lpVerb = (const WCHAR *)u"open"; sei.lpFile = (const WCHAR *)url.c_str(); sei.nShow = 1 /* SW_SHOWNORMAL */;
    auto exec = SAT_API("shell32", ShellExecuteExW, BOOL, void *);
    if (!exec) return E_FAIL;
    return exec(&sei) ? S_OK : (HRESULT)(0x80070000u | (tt_get_last_error() & 0xFFFF));
}

static WINAPI HRESULT tt_HlinkFrameNavigate(DWORD flags, void *pbc, void *pibsc, void *pihl_nav, void *pihl_ctx)
{
    (void)flags; (void)pbc; (void)pibsc; (void)pihl_ctx;
    /* the hyperlink: a readable object whose vtable reaches callable GetStringReference (slot 8) */
    void *vt = nullptr;
    if (!pihl_nav || !tt_mem_readable(pihl_nav, sizeof(void *))) return E_INVALIDARG;
    memcpy(&vt, pihl_nav, sizeof(vt));
    if (!vt || !tt_mem_readable(vt, 9 * sizeof(void *))) return E_INVALIDARG;
    void *fn = nullptr;
    memcpy(&fn, (const uint8_t *)vt + 8 * sizeof(void *), sizeof(fn));
    if (!tt_code_callable(fn)) return E_INVALIDARG;
    WCHAR *target = nullptr, *loc = nullptr;
    typedef HRESULT (WINAPI *get_str_ref_t)(void *, DWORD, WCHAR **, WCHAR **);
    HRESULT hr;
    {
        tt::AppCall ac;
        hr = ((get_str_ref_t)fn)(pihl_nav, 0 /* HLINKGETREF_DEFAULT */, &target, &loc);
    }
    if (hr < 0) return hr;
    std::u16string t, l;
    bool ok = target && read_wstr(target, t) && (!loc || read_wstr(loc, l));
    tt_CoTaskMemFree(target);
    tt_CoTaskMemFree(loc);
    return ok ? sat_open_in_browser(t, &l) : E_INVALIDARG;
}

static WINAPI HRESULT tt_HlinkFrameNavigateNHL(DWORD flags, void *pbc, void *pibsc, const WCHAR *frame,
                                               const WCHAR *url, const WCHAR *loc)
{
    (void)flags; (void)pbc; (void)pibsc;
    std::u16string tmp, u, l;
    if (frame && !read_wstr(frame, tmp)) return E_INVALIDARG;
    if (!url || !read_wstr(url, u)) return E_INVALIDARG;
    if (loc && !read_wstr(loc, l)) return E_INVALIDARG;
    return sat_open_in_browser(u, &l);
}

/* the Internet Explorer about box: a modal dialog over the owner window */
static WINAPI LONG_PTR tt_IEAboutBox(HWND hwnd)
{
    if (hwnd) {
        auto is_win = SAT_API("user32", IsWindow, BOOL, HWND);
        if (is_win && !is_win(hwnd)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return 0; }
    }
    auto about = SAT_API("shell32", ShellAboutW, BOOL, HWND, const WCHAR *, const WCHAR *, HANDLE);
    return about && about(hwnd, (const WCHAR *)u"Internet Explorer", nullptr, nullptr);
}

static WINAPI HRESULT tt_IEWriteErrorLog(const WCHAR *file)
{
    std::u16string f;
    if (file && !read_wstr(file, f)) return E_INVALIDARG;
    return S_OK;
}

static WINAPI HRESULT tt_SHGetIDispatchForFolder(const void *pidl, void **ppdisp)
{
    (void)pidl;
    if (!ppdisp || !tt_mem_writable(ppdisp, sizeof(*ppdisp))) return E_POINTER;
    *ppdisp = nullptr;
    return E_NOINTERFACE;
}

static WINAPI DWORD tt_SoftwareUpdateMessageBox(HWND hwnd, const WCHAR *dist_unit, DWORD flags, void *psdi)
{
    (void)hwnd; (void)flags;
    std::u16string du;
    if (dist_unit && !read_wstr(dist_unit, du)) return 0;
    if (psdi && !tt_mem_readable(psdi, sizeof(DWORD))) return 0;
    return 7 /* IDNO: no update available */;
}

static WINAPI HRESULT tt_URLQualifyA(const char *url, DWORD flags, char **out_url)
{
    if (!out_url || !tt_mem_writable(out_url, sizeof(*out_url))) return E_POINTER;
    *out_url = nullptr;
    std::string s;
    if (!read_astr(url, s) || s.empty()) return E_INVALIDARG;
    auto turl = SAT_API("url", TranslateURLA, HRESULT, const char *, DWORD, char **);
    if (turl) {
        HRESULT hr = turl(url, flags ? flags : 3u, out_url);
        if (hr == S_OK && *out_url) return S_OK;
    }
    char *copy = (char *)tt_local_alloc(s.size() + 1, false);
    if (!copy) return E_OUTOFMEMORY;
    memcpy(copy, s.c_str(), s.size() + 1);
    if (!tt_poke_copy(out_url, &copy, sizeof(copy))) { tt_LocalFree(copy); return E_POINTER; }
    return S_OK;
}

static WINAPI HRESULT tt_URLQualifyW(const WCHAR *url, DWORD flags, WCHAR **out_url)
{
    if (!out_url || !tt_mem_writable(out_url, sizeof(*out_url))) return E_POINTER;
    *out_url = nullptr;
    std::u16string s;
    if (!read_wstr(url, s) || s.empty()) return E_INVALIDARG;
    auto turl = SAT_API("url", TranslateURLW, HRESULT, const WCHAR *, DWORD, WCHAR **);
    if (turl) {
        HRESULT hr = turl(url, flags ? flags : 3u, out_url);
        if (hr == S_OK && *out_url) return S_OK;
    }
    WCHAR *copy = local_dup_wstr(s);
    if (!copy) return E_OUTOFMEMORY;
    if (!tt_poke_copy(out_url, &copy, sizeof(copy))) { tt_LocalFree(copy); return E_POINTER; }
    return S_OK;
}

TT_EXPORTS("shdocvw", shdocvw_eat472,
    TT_X(AddUrlToFavorites),
    TT_X(DllRegisterWindowClasses),
    TT_X(DoAddToFavDlg),
    TT_X(DoAddToFavDlgW),
    TT_X(DoFileDownloadEx),
    TT_X(DoPrivacyDlg),
    TT_X(HlinkFindFrame),
    TT_X(HlinkFrameNavigate),
    TT_X(HlinkFrameNavigateNHL),
    TT_X(IEAboutBox),
    TT_X(IEWriteErrorLog),
    TT_X(SHAddSubscribeFavorite),
    TT_X(SHGetIDispatchForFolder),
    TT_X(SetShellOfflineState),
    TT_X(SoftwareUpdateMessageBox),
    TT_X(URLQualifyA),
    TT_X(URLQualifyW))

/* ==================================================================
 * 9. fontsub.dll (+1 -> 2/2, CDECL!)
 * ================================================================== */

static CDECL ULONG tt_MergeFontPackage(const unsigned char *merge_buf, const ULONG merge_sz,
                                       const unsigned char *pkg_buf, const ULONG pkg_sz,
                                       unsigned char **dest_buf, ULONG *dest_sz, ULONG *written,
                                       const unsigned short mode, void *alloc_fn, void *realloc_fn,
                                       void *free_fn, void *reserved)
{
    (void)mode; (void)realloc_fn; (void)reserved;
    constexpr ULONG FS_ERR_GENERIC_ = 1000;
    constexpr ULONG FS_ERR_MEM_     = 1005;
    if (!dest_buf || !dest_sz || !written || !alloc_fn || !realloc_fn || !free_fn ||
        !tt_code_callable(alloc_fn) ||
        !tt_mem_writable(dest_buf, sizeof(*dest_buf)) ||
        !tt_mem_writable(dest_sz, sizeof(*dest_sz)) ||
        !tt_mem_writable(written, sizeof(*written)))
        return FS_ERR_GENERIC_;
    if (merge_sz > 0 && (!merge_buf || !tt_mem_readable(merge_buf, merge_sz))) return FS_ERR_GENERIC_;
    if (pkg_sz > 0 && (!pkg_buf || !tt_mem_readable(pkg_buf, pkg_sz))) return FS_ERR_GENERIC_;
    const unsigned char *src = (pkg_buf && pkg_sz >= 12) ? pkg_buf : merge_buf;
    ULONG src_len = (pkg_buf && pkg_sz >= 12) ? pkg_sz : merge_sz;
    if (!src || src_len < 12) return FS_ERR_GENERIC_;
    typedef void *(CDECL *cfp_alloc_t)(size_t);
    unsigned char *out = nullptr;
    {
        tt::AppCall ac;
        out = (unsigned char *)((cfp_alloc_t)alloc_fn)(src_len);
    }
    if (!out || !tt_mem_writable(out, src_len)) return FS_ERR_MEM_;
    bool ok = true;
    unsigned char chunk[4096];
    ULONG off = 0;
    while (off < src_len) {
        ULONG n = (src_len - off > sizeof(chunk)) ? (ULONG)sizeof(chunk) : (src_len - off);
        if (!tt_peek_copy(chunk, src + off, n) || !tt_poke_copy(out + off, chunk, n)) {
            ok = false;
            break;
        }
        off += n;
    }
    if (!ok ||
        !tt_poke(dest_sz, src_len) ||
        !tt_poke(written, src_len) ||
        !tt_poke(dest_buf, out)) {
        if (free_fn && tt_code_callable(free_fn)) {
            typedef void (CDECL *cfp_free_t)(void *);
            tt::AppCall ac;
            ((cfp_free_t)free_fn)(out);
        }
        return FS_ERR_GENERIC_;
    }
    return 0;
}

TT_EXPORTS("fontsub", fontsub_eat472,
    TT_X(MergeFontPackage))

/* ==================================================================
 * 10. icmui.dll (+1 -> 2/2)
 * ================================================================== */

namespace {
struct colormatchsetup_a {
    DWORD dwSize, dwVersion, dwFlags;
    HWND hwndOwner;
    const char *pSourceName;
    const char *pDisplayName;
    const char *pPrinterName;
    DWORD dwRenderIntent, dwProofingIntent;
    char *pMonitorProfile;
    DWORD ccMonitorProfile;
    char *pPrinterProfile;
    DWORD ccPrinterProfile;
    char *pTargetProfile;
    DWORD ccTargetProfile;
    void *lpfnHook;
    LPARAM lParam;
    void *lpfnApplyCallback;
    LPARAM lParamApplyCallback;
};
}

static WINAPI BOOL tt_SetupColorMatchingA(colormatchsetup_a *cms)
{
    if (!cms || !tt_mem_readable(cms, sizeof(colormatchsetup_a)) ||
        !tt_mem_writable(cms, sizeof(colormatchsetup_a))) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    colormatchsetup_a snap = {};
    memcpy(&snap, cms, sizeof(snap));
    if (snap.dwSize != sizeof(colormatchsetup_a) ||
        snap.dwVersion != 0x0200u /* COLOR_MATCH_VERSION */) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    void *apply_cb = ((snap.dwFlags & 0x00000100u /* CMS_USEAPPLYCALLBACK */) && snap.lpfnApplyCallback)
                     ? snap.lpfnApplyCallback : nullptr;
    LPARAM apply_lparam = snap.lParamApplyCallback;
    if (apply_cb && !tt_code_callable(apply_cb)) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    auto probe_a = [](char *buf, DWORD cc) -> bool {
        return !buf || !cc || tt_mem_writable(buf, cc);
    };
    if (!probe_a(snap.pMonitorProfile, snap.ccMonitorProfile) ||
        !probe_a(snap.pPrinterProfile, snap.ccPrinterProfile) ||
        !probe_a(snap.pTargetProfile, snap.ccTargetProfile)) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    static const char kSrgb[] = "sRGB Color Space Profile.icm";
    auto fill_a = [](char *buf, DWORD cc) {
        if (buf && cc && buf[0] == 0 && cc >= sizeof(kSrgb))
            memcpy(buf, kSrgb, sizeof(kSrgb));
    };
    fill_a(snap.pMonitorProfile, snap.ccMonitorProfile);
    fill_a(snap.pPrinterProfile, snap.ccPrinterProfile);
    fill_a(snap.pTargetProfile, snap.ccTargetProfile);
    if (apply_cb) {
        typedef BOOL (WINAPI *apply_cb_t)(colormatchsetup_a *, LPARAM);
        tt::AppCall ac;
        ((apply_cb_t)apply_cb)(cms, apply_lparam);
    }
    return TRUE;
}

TT_EXPORTS("icmui", icmui_eat472,
    TT_X(SetupColorMatchingA))

/* ==================================================================
 * 11. mshtml.dll (+5 -> 10/10)
 * ================================================================== */

static WINAPI HRESULT tt_CreateHTMLPropertyPage(void *pmk, void **pp_pp)
{
    (void)pmk;
    if (!pp_pp || !tt_mem_writable(pp_pp, sizeof(*pp_pp))) return E_POINTER;
    *pp_pp = nullptr;
    return E_NOTIMPL;
}

static WINAPI HRESULT tt_DllEnumClassObjects(int index, sat_guid *pclsid, void **pp_unk)
{
    (void)index;
    if (!pclsid || !pp_unk ||
        !tt_mem_writable(pclsid, sizeof(*pclsid)) ||
        !tt_mem_writable(pp_unk, sizeof(*pp_unk)))
        return E_POINTER;
    memset(pclsid, 0, sizeof(*pclsid));
    *pp_unk = nullptr;
    return S_FALSE;
}

static WINAPI HRESULT tt_MatchExactGetIDsOfNames(void *pti, const sat_guid *riid, WCHAR **names,
                                                 UINT c_names, DWORD lcid, LONG *rg_dispid, BOOL case_sens)
{
    (void)pti; (void)riid; (void)names; (void)lcid; (void)case_sens;
    if (c_names > 0) {
        if (!rg_dispid || !tt_probe_write_array(rg_dispid, c_names, sizeof(LONG)))
            return E_POINTER;
        for (UINT i = 0; i < c_names; i++) rg_dispid[i] = -1 /* DISPID_UNKNOWN */;
    }
    return (HRESULT)0x80020006u /* DISP_E_UNKNOWNNAME */;
}

static WINAPI HRESULT tt_ShowModalDialog(HWND parent, void *pmk, void *arg_in, WCHAR *opts, void *arg_out)
{
    auto shd = SAT_API("mshtml", ShowHTMLDialog, HRESULT, HWND, void *, void *, WCHAR *, void *);
    return shd ? shd(parent, pmk, arg_in, opts, arg_out) : E_NOTIMPL;
}

static WINAPI HRESULT tt_ShowModelessHTMLDialog(HWND parent, void *pmk, void *arg_in, void *opts, void **pp_win)
{
    (void)parent; (void)arg_in; (void)opts;
    if (pp_win) {
        if (!tt_mem_writable(pp_win, sizeof(*pp_win))) return E_POINTER;
        *pp_win = nullptr;
    }
    return pmk ? E_NOTIMPL : E_INVALIDARG;
}

TT_EXPORTS("mshtml", mshtml_eat472,
    TT_X(CreateHTMLPropertyPage),
    TT_X(DllEnumClassObjects),
    TT_X(MatchExactGetIDsOfNames),
    TT_X(ShowModalDialog),
    TT_X(ShowModelessHTMLDialog))

/* ==================================================================
 * 12. xolehlp.dll (+3 -> 6/6, CDECL!)
 * ================================================================== */

static CDECL HMODULE tt_GetDtcLocaleResourceHandle(void)
{
    auto gmh = SAT_API("kernel32", GetModuleHandleW, HMODULE, const WCHAR *);
    return gmh ? gmh((const WCHAR *)u"xolehlp.dll") : nullptr;
}

static CDECL HRESULT tt_DtcGetTransactionManagerC(const char *host, const char *tm, const sat_guid *riid,
                                                  DWORD r1, WORD r2, void *pv2, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return E_POINTER;
    *ppv = nullptr;
    if (!riid || !tt_mem_readable(riid, sizeof(sat_guid))) return E_INVALIDARG;
    std::string tmp;
    if (host && !read_astr(host, tmp)) return E_INVALIDARG;
    if (tm && !read_astr(tm, tmp)) return E_INVALIDARG;
    typedef HRESULT (CDECL *dtc_t)(const char *, const char *, const sat_guid *, DWORD, WORD, void *, void **);
    auto fn_c = (dtc_t)SAT_CACHED_BUILTIN_("xolehlp", "DtcGetTransactionManager");
    return fn_c ? fn_c(host, tm, riid, r1, r2, pv2, ppv) : E_FAIL;
}

static CDECL HRESULT tt_DtcGetTransactionManagerEx(const char *host, const char *tm, const sat_guid *riid,
                                                   DWORD opts, void *cfg, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return E_POINTER;
    *ppv = nullptr;
    if (!riid || !tt_mem_readable(riid, sizeof(sat_guid))) return E_INVALIDARG;
    std::string tmp;
    if (host && !read_astr(host, tmp)) return E_INVALIDARG;
    if (tm && !read_astr(tm, tmp)) return E_INVALIDARG;
    typedef HRESULT (CDECL *dtcex_t)(const char *, const char *, const sat_guid *, DWORD, void *, void **);
    auto fn_c = (dtcex_t)SAT_CACHED_BUILTIN_("xolehlp", "DtcGetTransactionManagerExA");
    return fn_c ? fn_c(host, tm, riid, opts, cfg, ppv) : E_FAIL;
}

TT_EXPORTS("xolehlp", xolehlp_eat472,
    TT_X(DtcGetTransactionManagerC),
    TT_X(DtcGetTransactionManagerEx),
    TT_X(GetDtcLocaleResourceHandle))

/* ==================================================================
 * 13. mfplay.dll (+1 -> 2/2)
 * ================================================================== */

static WINAPI HRESULT tt_MFPCreateMediaPlayerEx(const WCHAR *url, BOOL start_play, DWORD opts,
                                                void *cb, HWND hwnd, void *app_src, void **pp_player)
{
    (void)app_src;
    if (!pp_player || !tt_mem_writable(pp_player, sizeof(*pp_player))) return E_POINTER;
    auto fn = SAT_API("mfplay", MFPCreateMediaPlayer, HRESULT, const WCHAR *, BOOL, DWORD, void *, HWND, void **);
    return fn ? fn(url, start_play, opts, cb, hwnd, pp_player) : E_NOTIMPL;
}

TT_EXPORTS("mfplay", mfplay_eat472,
    TT_X(MFPCreateMediaPlayerEx))

/* ==================================================================
 * 14. scrrun.dll (+1 -> 2/2)
 * ================================================================== */

static WINAPI HRESULT tt_DLLGetDocumentation(void *ptlib, void *ptinfo, DWORD lcid, DWORD help_ctx, WCHAR **pbstr_out)
{
    (void)ptlib; (void)ptinfo; (void)lcid; (void)help_ctx;
    if (!pbstr_out || !tt_mem_writable(pbstr_out, sizeof(*pbstr_out))) return E_POINTER;
    *pbstr_out = nullptr;
    return (HRESULT)0x8002802Bu /* TYPE_E_ELEMENTNOTFOUND */;
}

TT_EXPORTS("scrrun", scrrun_eat472,
    TT_X(DLLGetDocumentation))

/* ==================================================================
 * 15. dpwsockx.dll (+2 -> 3/3, ordinals #3, #4)
 * ================================================================== */

static WINAPI HRESULT tt_DPWS_GetEnumPort(void *sp_data, WORD *port_out)
{
    (void)sp_data;
    if (!port_out || !tt_mem_writable(port_out, sizeof(*port_out))) return E_INVALIDARG;
    *port_out = 47624; /* DirectPlay standard TCP/UDP enum port */
    return S_OK;
}

static WINAPI HRESULT tt_DPWS_BuildIPMessageHeader(void *msg, DWORD size, void *sockaddr)
{
    (void)sockaddr;
    if (!msg || size < 8 || !tt_mem_writable(msg, size)) return E_INVALIDARG;
    uint8_t *b = (uint8_t *)msg;
    /* DirectPlay TCP/IP framing header: 4-byte token|size + "play" signature */
    uint32_t hdr = (size & 0x000FFFFFu) | 0xB0000000u;
    memcpy(b, &hdr, 4);
    memcpy(b + 4, "play", 4);
    return S_OK;
}

TT_EXPORTS("dpwsockx", dpwsockx_eat472,
    TT_X(DPWS_GetEnumPort),
    { "#3", (void *)tt_DPWS_GetEnumPort },
    TT_X(DPWS_BuildIPMessageHeader),
    { "#4", (void *)tt_DPWS_BuildIPMessageHeader })

/* ==================================================================
 * 16. midimap.dll: DriverProc, modMessage, modmCallback now all live in src/mm_drivers.cpp
 * ================================================================== */

/* ==================================================================
 * 17. quartz.dll (+1 -> 5/5)
 * ================================================================== */

static WINAPI void tt_quartz_GetProxyDllInfo(const void ***pp_proxy_info, const sat_guid **pp_clsid)
{
    if (pp_proxy_info && tt_mem_writable(pp_proxy_info, sizeof(*pp_proxy_info)))
        *pp_proxy_info = nullptr;
    if (pp_clsid && tt_mem_writable(pp_clsid, sizeof(*pp_clsid)))
        *pp_clsid = nullptr;
}

TT_EXPORTS("quartz", quartz_eat472,
    { "GetProxyDllInfo", (void *)tt_quartz_GetProxyDllInfo })
