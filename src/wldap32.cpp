/*
 * wldap32.dll: Windows Lightweight Directory Access Protocol (WinLDAP + WinBER).
 *
 * Implements:
 *  - RFC 4511 / X.690 ASN.1 BER encoder & decoder (ber_alloc_t, ber_init, ber_free,
 *    ber_bvfree, ber_bvecfree, ber_bvdup, ber_flatten, ber_peek_tag, ber_skip_tag,
 *    ber_first_element, ber_next_element, ber_printf, ber_scanf).
 *  - LDAPv3 client session management (refcounted handles), options (incl.
 *    LDAP_OPT_SSL_INFO), RFC 4514 DN/UFN parsing, RFC 4515 search filter validation/
 *    escaping/BER encoding, RFC 2696 paged results, RFC 2891 server-side sort, VLV
 *    controls, ownership-tracked free routines, and UTF-8/UTF-16 helpers.
 *  - Real TCP / UDP (CLDAP) / TLS (OpenSSL) LDAPv3 wire protocol (bind, SASL bind,
 *    unbind, search, add, modify, delete, modifyDN/rename, compare, abandon,
 *    extended ops, StartTLS/StopTLS) over POSIX sockets with monotonic deadlines
 *    and socket timeouts.
 *  - All 245 WinLDAP/WinBER exports mapped to their exact Windows ordinals in
 *    src/ordinals.inc (all using CDECL calling convention, matching Windows LDAPAPI).
 */
#include "titania.h"
#define TT_CACHED_FN(dll, name) ({ \
    static void *slot_ = nullptr; \
    tt_cached_builtin(&slot_, "" dll, "" name); \
})
#include "util/guest_copy.h"
#include "util/try_alloc.h"
#include "util/nosuspend.h"
#include "util/unwind_undo.h"
#include "util/fiber_tls.h"
#include "util/retire_drain.h"
#include "util/unwind_lock.h"
#include "util/guest_probe.h"
#include "util/guid.h"
#include "util/io_threads.h"
#include "util/poll_eintr.h"
#include "util/str_conv.h"
#include "util/tls_certs.h"
#include "util/tls_out.h"
#include "util/wipe.h"
#include "util/sysv_lock.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

bool tt_tls_has_disallowed(void);                                    /* src/crypt32.cpp */
bool tt_tls_is_disallowed_der(const unsigned char *der, size_t len); /* src/crypt32.cpp */
void *tt_tls_get_x509_store(unsigned *out_gen);                      /* src/crypt32.cpp */

namespace cr {
EVP_PKEY *capi_prov_key(ULONG_PTR hprov, DWORD keyspec, bool *exportable = nullptr);
EVP_PKEY *ncrypt_key_pkey(ULONG_PTR h);
}

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstring>
#include <deque>
#include <new>
#include <string>
#include <map>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace {

/* ---- WinLDAP / WinBER constants ---- */

enum : ULONG {
    LDAP_SUCCESS                    = 0x00,
    LDAP_OPERATIONS_ERROR           = 0x01,
    LDAP_PROTOCOL_ERROR             = 0x02,
    LDAP_TIMELIMIT_EXCEEDED         = 0x03,
    LDAP_SIZELIMIT_EXCEEDED         = 0x04,
    LDAP_COMPARE_FALSE              = 0x05,
    LDAP_COMPARE_TRUE               = 0x06,
    LDAP_AUTH_METHOD_NOT_SUPPORTED  = 0x07,
    LDAP_STRONG_AUTH_REQUIRED       = 0x08,
    LDAP_PARTIAL_RESULTS            = 0x09,
    LDAP_REFERRAL                   = 0x0a,
    LDAP_ADMIN_LIMIT_EXCEEDED       = 0x0b,
    LDAP_UNAVAILABLE_CRIT_EXTENSION = 0x0c,
    LDAP_CONFIDENTIALITY_REQUIRED   = 0x0d,
    LDAP_SASL_BIND_IN_PROGRESS      = 0x0e,
    LDAP_NO_SUCH_ATTRIBUTE          = 0x10,
    LDAP_UNDEFINED_TYPE             = 0x11,
    LDAP_INAPPROPRIATE_MATCHING     = 0x12,
    LDAP_CONSTRAINT_VIOLATION       = 0x13,
    LDAP_ATTRIBUTE_OR_VALUE_EXISTS  = 0x14,
    LDAP_INVALID_SYNTAX             = 0x15,
    LDAP_NO_SUCH_OBJECT             = 0x20,
    LDAP_ALIAS_PROBLEM              = 0x21,
    LDAP_INVALID_DN_SYNTAX          = 0x22,
    LDAP_IS_LEAF                    = 0x23,
    LDAP_ALIAS_DEREF_PROBLEM        = 0x24,
    LDAP_INAPPROPRIATE_AUTH         = 0x30,
    LDAP_INVALID_CREDENTIALS        = 0x31,
    LDAP_INSUFFICIENT_RIGHTS        = 0x32,
    LDAP_BUSY                       = 0x33,
    LDAP_UNAVAILABLE                = 0x34,
    LDAP_UNWILLING_TO_PERFORM       = 0x35,
    LDAP_LOOP_DETECT                = 0x36,
    LDAP_SORT_CONTROL_MISSING       = 0x3c,
    LDAP_OFFSET_RANGE_ERROR         = 0x3d,
    LDAP_NAMING_VIOLATION           = 0x40,
    LDAP_OBJECT_CLASS_VIOLATION     = 0x41,
    LDAP_NOT_ALLOWED_ON_NONLEAF     = 0x42,
    LDAP_NOT_ALLOWED_ON_RDN         = 0x43,
    LDAP_ALREADY_EXISTS             = 0x44,
    LDAP_NO_OBJECT_CLASS_MODS       = 0x45,
    LDAP_RESULTS_TOO_LARGE          = 0x46,
    LDAP_AFFECTS_MULTIPLE_DSAS      = 0x47,
    LDAP_VIRTUAL_LIST_VIEW_ERROR    = 0x4c,
    LDAP_OTHER                      = 0x50,
    LDAP_SERVER_DOWN                = 0x51,
    LDAP_LOCAL_ERROR                = 0x52,
    LDAP_ENCODING_ERROR             = 0x53,
    LDAP_DECODING_ERROR             = 0x54,
    LDAP_TIMEOUT                    = 0x55,
    LDAP_AUTH_UNKNOWN               = 0x56,
    LDAP_FILTER_ERROR               = 0x57,
    LDAP_USER_CANCELLED             = 0x58,
    LDAP_PARAM_ERROR                = 0x59,
    LDAP_NO_MEMORY                  = 0x5a,
    LDAP_CONNECT_ERROR              = 0x5b,
    LDAP_NOT_SUPPORTED              = 0x5c,
    LDAP_CONTROL_NOT_FOUND          = 0x5d,
    LDAP_NO_RESULTS_RETURNED        = 0x5e,
    LDAP_MORE_RESULTS_TO_RETURN     = 0x5f,
    LDAP_CLIENT_LOOP                = 0x60,
    LDAP_REFERRAL_LIMIT_EXCEEDED    = 0x61,
};

constexpr ULONG LBER_ERROR_VAL   = ~0u;
constexpr ULONG LBER_DEFAULT_VAL = ~0u;

constexpr ULONG LDAP_PORT_DEFAULT     = 389;
constexpr ULONG LDAP_SSL_PORT_DEFAULT = 636;

constexpr ULONG LDAP_SCOPE_BASE_     = 0x00;
constexpr ULONG LDAP_SCOPE_ONELEVEL_ = 0x01;
constexpr ULONG LDAP_SCOPE_SUBTREE_  = 0x02;

constexpr ULONG LDAP_VERSION2_ = 2;
constexpr ULONG LDAP_VERSION3_ = 3;

constexpr ULONG LDAP_RES_ANY_           = ~0u;
constexpr ULONG LDAP_MSG_ONE_           = 0;
constexpr ULONG LDAP_MSG_RECEIVED_      = 2;
constexpr ULONG LDAP_RES_BIND_          = 0x61;
constexpr ULONG LDAP_RES_SEARCH_ENTRY_  = 0x64;
constexpr ULONG LDAP_RES_SEARCH_RESULT_ = 0x65;
constexpr ULONG LDAP_RES_MODIFY_        = 0x67;
constexpr ULONG LDAP_RES_ADD_           = 0x69;
constexpr ULONG LDAP_RES_DELETE_        = 0x6b;
constexpr ULONG LDAP_RES_MODRDN_        = 0x6d;
constexpr ULONG LDAP_RES_COMPARE_       = 0x6f;
constexpr ULONG LDAP_RES_REFERRAL_      = 0x73;
constexpr ULONG LDAP_RES_EXTENDED_      = 0x78;

constexpr ULONG LDAP_AUTH_SIMPLE_    = 0x80;
constexpr ULONG LDAP_AUTH_SASL_      = 0x83;
constexpr ULONG LDAP_AUTH_OTHERKIND_ = 0x86;
constexpr ULONG LDAP_AUTH_NEGOTIATE_ = (LDAP_AUTH_OTHERKIND_ | 0x0400);
constexpr ULONG LDAP_AUTH_SSPI_      = LDAP_AUTH_NEGOTIATE_;
constexpr ULONG LDAP_AUTH_NTLM_      = (LDAP_AUTH_OTHERKIND_ | 0x1000);
constexpr ULONG LDAP_AUTH_DIGEST_    = (LDAP_AUTH_OTHERKIND_ | 0x4000);

static bool is_sspi_auth_method(ULONG method)
{
    return method == LDAP_AUTH_NEGOTIATE_ || method == LDAP_AUTH_NTLM_ || method == LDAP_AUTH_DIGEST_;
}

constexpr ULONG LDAP_MOD_OP_MASK_ = 0x07;
constexpr ULONG LDAP_MOD_BVALUES_ = 0x80;

constexpr int LDAP_OPT_API_INFO_               = 0x00;
constexpr int LDAP_OPT_DESC_                   = 0x01;
constexpr int LDAP_OPT_DEREF_                  = 0x02;
constexpr int LDAP_OPT_SIZELIMIT_              = 0x03;
constexpr int LDAP_OPT_TIMELIMIT_              = 0x04;
constexpr int LDAP_OPT_REFERRALS_              = 0x08;
constexpr int LDAP_OPT_RESTART_                = 0x09;
constexpr int LDAP_OPT_SSL_                    = 0x0a;
constexpr int LDAP_OPT_REFERRAL_HOP_LIMIT_     = 0x10;
constexpr int LDAP_OPT_PROTOCOL_VERSION_       = 0x11;
constexpr int LDAP_OPT_API_FEATURE_INFO_       = 0x15;
constexpr int LDAP_OPT_HOST_NAME_              = 0x30;
constexpr int LDAP_OPT_ERROR_NUMBER_           = 0x31;
constexpr int LDAP_OPT_ERROR_STRING_           = 0x32;
constexpr int LDAP_OPT_SERVER_ERROR_           = 0x33;
constexpr int LDAP_OPT_SERVER_EXT_ERROR_       = 0x34;
constexpr int LDAP_OPT_PING_KEEP_ALIVE_        = 0x36;
constexpr int LDAP_OPT_PING_WAIT_TIME_         = 0x37;
constexpr int LDAP_OPT_PING_LIMIT_             = 0x38;
constexpr int LDAP_OPT_DNSDOMAIN_NAME_         = 0x3b;
constexpr int LDAP_OPT_GETDSNAME_FLAGS_        = 0x3d;
constexpr int LDAP_OPT_HOST_REACHABLE_         = 0x3e;
constexpr int LDAP_OPT_PROMPT_CREDENTIALS_     = 0x3f;
constexpr int LDAP_OPT_TCP_KEEPALIVE_          = 0x40;
constexpr int LDAP_OPT_FAST_CONCURRENT_BIND_   = 0x41;
constexpr int LDAP_OPT_SEND_TIMEOUT_           = 0x42;
constexpr int LDAP_OPT_CLIENT_CERTIFICATE_     = 0x80;
constexpr int LDAP_OPT_SERVER_CERTIFICATE_     = 0x81;
constexpr int LDAP_OPT_AUTO_RECONNECT_         = 0x91;
constexpr int LDAP_OPT_SSPI_FLAGS_             = 0x92;
constexpr int LDAP_OPT_SSL_INFO_               = 0x93;
constexpr int LDAP_OPT_SIGN_                   = 0x95;
constexpr int LDAP_OPT_ENCRYPT_                = 0x96;
constexpr int LDAP_OPT_SASL_METHOD_            = 0x97;
constexpr int LDAP_OPT_AREC_EXCLUSIVE_         = 0x98;
constexpr int LDAP_OPT_ROOTDSE_CACHE_          = 0x9a;

constexpr const char *OID_PAGED_RESULT = "1.2.840.113556.1.4.319";
constexpr const char *OID_SORT_REQ     = "1.2.840.113556.1.4.473";
constexpr const char *OID_SORT_RESP    = "1.2.840.113556.1.4.474";
constexpr const char *OID_VLV_REQ      = "2.16.840.1.113730.3.4.9";
constexpr const char *OID_VLV_RESP     = "2.16.840.1.113730.3.4.10";
constexpr const char *OID_START_TLS    = "1.3.6.1.4.1.1466.20037";

constexpr size_t BER_MAX_DEPTH     = 64u;

/* ---- Windows ABI structs (winldap.h / winber.h / schannel.h) ---- */

struct BerElement_ {
    char *opaque;
};

struct BERVAL_ {
    ULONG bv_len;
    char *bv_val;
};

struct LDAP_TIMEVAL_ {
    LONG tv_sec;
    LONG tv_usec;
};

struct LDAP_ {
    struct {
        UINT_PTR sb_sd;
        UCHAR Reserved1[41];
        ULONG_PTR sb_naddr;
        UCHAR Reserved2[24];
    } ld_sb;
    char *ld_host;
    ULONG ld_version;
    UCHAR ld_lberoptions;
    ULONG ld_deref;
    ULONG ld_timelimit;
    ULONG ld_sizelimit;
    ULONG ld_errno;
    char *ld_matched;
    char *ld_error;
    ULONG ld_msgid;
    UCHAR Reserved3[25];
    ULONG ld_cldaptries;
    ULONG ld_cldaptimeout;
    ULONG ld_refhoplimit;
    ULONG ld_options;
};

struct LDAPModA_ {
    ULONG mod_op;
    char *mod_type;
    union {
        char **modv_strvals;
        BERVAL_ **modv_bvals;
    } mod_vals;
};

struct LDAPModW_ {
    ULONG mod_op;
    WCHAR *mod_type;
    union {
        WCHAR **modv_strvals;
        BERVAL_ **modv_bvals;
    } mod_vals;
};

struct LDAPControlA_ {
    char *ldctl_oid;
    BERVAL_ ldctl_value;
    BOOLEAN ldctl_iscritical;
};

struct LDAPControlW_ {
    WCHAR *ldctl_oid;
    BERVAL_ ldctl_value;
    BOOLEAN ldctl_iscritical;
};

struct LDAPSortKeyA_ {
    char *sk_attrtype;
    char *sk_matchruleoid;
    BOOLEAN sk_reverseorder;
};

struct LDAPSortKeyW_ {
    WCHAR *sk_attrtype;
    WCHAR *sk_matchruleoid;
    BOOLEAN sk_reverseorder;
};

struct LDAPVLVInfo_ {
    INT ldvlv_version;
    ULONG ldvlv_before_count;
    ULONG ldvlv_after_count;
    ULONG ldvlv_offset;
    ULONG ldvlv_count;
    BERVAL_ *ldvlv_attrvalue;
    BERVAL_ *ldvlv_context;
    void *ldvlv_extradata;
};

struct LDAP_VERSION_INFO_ {
    ULONG lv_size;
    ULONG lv_major;
    ULONG lv_minor;
};

struct LDAPAPIInfoA_ {
    INT ldapai_info_version;
    INT ldapai_api_version;
    INT ldapai_protocol_version;
    char **ldapai_extensions;
    char *ldapai_vendor_name;
    INT ldapai_vendor_version;
};

struct LDAPAPIInfoW_ {
    INT ldapai_info_version;
    INT ldapai_api_version;
    INT ldapai_protocol_version;
    WCHAR **ldapai_extensions;
    WCHAR *ldapai_vendor_name;
    INT ldapai_vendor_version;
};

struct LDAPAPIFeatureInfoA_ {
    INT ldapaif_info_version;
    char *ldapaif_name;
    INT ldapaif_version;
};

struct LDAPAPIFeatureInfoW_ {
    INT ldapaif_info_version;
    WCHAR *ldapaif_name;
    INT ldapaif_version;
};

struct SecPkgContext_ConnectionInfo_ {
    DWORD dwProtocol;
    DWORD aiCipher;
    DWORD dwCipherStrength;
    DWORD aiHash;
    DWORD dwHashStrength;
    DWORD aiExch;
    DWORD dwExchStrength;
};
static_assert(sizeof(SecPkgContext_ConnectionInfo_) == 28, "SecPkgContext_ConnectionInfo");

struct LDAPMessage_ {
    ULONG lm_msgid;
    ULONG lm_msgtype;
    void *lm_ber;
    LDAPMessage_ *lm_chain;
    LDAPMessage_ *lm_next;
    ULONG lm_time;
    LDAP_ *Connection;
    void *Request;
    ULONG lm_returncode;
    USHORT lm_referral;
    BOOLEAN lm_chased;
    BOOLEAN lm_eom;
    BOOLEAN ConnectionReferenced;
};

/* ---- Guest memory probing helpers ---- */

static inline bool probe_read(const void *p, size_t n)
{
    return p && (n == 0 || tt_mem_readable(p, n));
}

static inline bool probe_write(void *p, size_t n)
{
    return p && (n == 0 || tt_mem_writable(p, n));
}

static inline bool safe_read_cstr(const char *s, std::string &out, size_t max_len = SIZE_MAX)
{
    return tt_read_guest_astr(s, out, max_len, /*allow_null=*/true);
}
static inline bool safe_read_wstr(const WCHAR *w, std::u16string &out, size_t max_len = SIZE_MAX)
{
    return tt_read_guest_wstr(w, out, max_len, /*allow_null=*/true);
}

template <typename T>
static inline bool ptr_arr_slot(T *const *arr, size_t i, T **out)
{
    if (!arr || i > (UINTPTR_MAX - (uintptr_t)arr) / sizeof(T *)) return false;
    return tt_peek_copy(out, arr + i, sizeof(*out));
}

/* a counted value of the program: our copy of it (the length is read once), its bytes readable.
 * Uses non-clamped tt_peek_copy/probe_read so internal host-stack callers work on non-LAA i386 (H14L-2). */
static bool berval_read(const BERVAL_ *p, BERVAL_ &v) { return p && tt_peek_copy(&v, p, sizeof(v)) && (!v.bv_len || probe_read(v.bv_val, v.bv_len)); }

/* ---- Ownership tracker (prevents double-free / foreign-pointer free / guest child-pointer tampering) ---- */

struct MsgData;
struct BerImpl;
struct OwnedCtrl {
    void *oid;
    char *val;
};

struct AllocTracker {
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    std::unordered_map<BerElement_ *, BerImpl *> bers;
    std::unordered_map<BERVAL_ *, char *> bervals;
    std::unordered_map<BERVAL_ **, std::vector<BERVAL_ *>> bvecs;
    std::unordered_set<LDAPMessage_ *> msgs;
    std::unordered_map<LDAPMessage_ *, MsgData *> msg_nodes;
    std::unordered_map<LDAPControlA_ *, OwnedCtrl> ctrl_a;
    std::unordered_map<LDAPControlW_ *, OwnedCtrl> ctrl_w;
    std::unordered_map<LDAPControlA_ **, std::vector<LDAPControlA_ *>> ctrls_a;
    std::unordered_map<LDAPControlW_ **, std::vector<LDAPControlW_ *>> ctrls_w;
    std::unordered_set<char *> str_a;
    std::unordered_set<WCHAR *> str_w;
    std::unordered_map<char **, std::vector<char *>> strvec_a;
    std::unordered_map<WCHAR **, std::vector<WCHAR *>> strvec_w;
};

static AllocTracker g_allocs;

template <typename T>
static bool track_add(std::unordered_set<T> &set, T p)
{
    if (!p) return false;
    tt::SysvScopedLock l(g_allocs.lock);
    if (!tt::try_hash_insert_probe(set)) return false;
    set.insert(p);
    return true;
}

template <typename T>
static bool track_take(std::unordered_set<T> &set, T p)
{
    if (!p) return false;
    tt::ScopedLock l(g_allocs.lock);
    return set.erase(p) > 0;
}

template <typename T>
static bool track_has(std::unordered_set<T> &set, T p)
{
    if (!p) return false;
    tt::SysvScopedLock l(g_allocs.lock);
    return set.count(p) > 0;
}

template <typename K, typename E>
static bool track_vec_put(std::unordered_map<K, std::vector<E>> &map, K key, std::vector<E> &children)
{
    if (!key) return false;
    tt::SysvScopedLock l(g_allocs.lock);
    if (!tt::try_hash_insert_probe(map)) return false;
    map.emplace(key, std::move(children));
    return true;
}

template <typename K, typename E>
static bool track_vec_take(std::unordered_map<K, std::vector<E>> &map, K key, std::vector<E> &out)
{
    if (!key) return false;
    tt::SysvScopedLock l(g_allocs.lock);
    auto it = map.find(key);
    if (it == map.end()) return false;
    out = std::move(it->second);
    map.erase(it);
    return true;
}

template <typename T>
static T **finish_strvec(std::unordered_map<T **, std::vector<T *>> &map, std::vector<T *> &items)
{
    size_t n = 0, bytes = 0;
    if (!tt::checked_add(items.size(), (size_t)1, &n) ||
        !tt::checked_mul(n, sizeof(T *), &bytes)) {
        for (T *p : items) tt_heap_free(p);
        return nullptr;
    }
    T **arr = (T **)tt_heap_alloc(bytes, true);
    if (!arr) {
        for (T *p : items) tt_heap_free(p);
        return nullptr;
    }
    for (size_t i = 0; i < items.size(); i++) arr[i] = items[i];
    if (!track_vec_put(map, arr, items)) {
        for (T *p : items) tt_heap_free(p);
        tt_heap_free(arr);
        return nullptr;
    }
    return arr;
}

/* ---- Thread-local error state & debug flags ---- */

static __thread ULONG tls_last_error = LDAP_SUCCESS;
static std::atomic<ULONG> g_dbg_flags{0};
static std::atomic<void *> g_dbg_routine{nullptr};

static void set_ldap_err(LDAP_ *ld, ULONG err)
{
    tls_last_error = err;
    if (ld) ld->ld_errno = err;
}

/* ---- String conversion helpers ---- */

static std::string acp_to_utf8_safe(const char *s, bool *ok = nullptr)
{
    if (ok) *ok = true;
    if (!s) return {};
    std::string raw;
    std::u16string w;
    tt_wipe_on_exit wipe_raw{raw};   /* (it may be a password) */
    tt_wipe_on_exit wipe_w{w};
    if (!safe_read_cstr(s, raw)) { if (ok) *ok = false; return {}; }
    return tt_acp_to_u16(raw, w) ? tt_u16_to_utf8(w) : std::string(raw);
}

static std::string wide_to_utf8_safe(const WCHAR *w, bool *ok = nullptr)
{
    if (ok) *ok = true;
    if (!w) return {};
    std::u16string raw;
    tt_wipe_on_exit wipe_raw{raw};
    if (!safe_read_wstr(w, raw)) { if (ok) *ok = false; return {}; }
    return tt_u16_to_utf8(raw);
}

static char *utf8_to_acp_raw(const std::string &u)
{
    WCHAR *w = tt_a2w(u.c_str(), -1, 65001);
    char *a = w ? tt_w2acp(w, -1) : nullptr;
    free(w);
    const char *src = a ? a : u.c_str();
    size_t n = strlen(src) + 1;
    char *p = (char *)tt_heap_alloc(n, false);
    if (p) memcpy(p, src, n);
    free(a);
    return p;
}

static WCHAR *utf8_to_wide_raw(const std::string &u)
{
    WCHAR *w = tt_a2w(u.c_str(), -1, 65001);
    if (!w) return nullptr;
    size_t len = 0;
    while (w[len]) len++;
    size_t bytes = (len + 1) * sizeof(WCHAR);
    WCHAR *p = (WCHAR *)tt_heap_alloc(bytes, false);
    if (p) memcpy(p, w, bytes);
    free(w);
    return p;
}

static char *utf8_to_acp_tracked(const std::string &u)
{
    char *p = utf8_to_acp_raw(u);
    if (p && !track_add(g_allocs.str_a, p)) { tt_heap_free(p); return nullptr; }
    return p;
}

static WCHAR *utf8_to_wide_tracked(const std::string &u)
{
    WCHAR *p = utf8_to_wide_raw(u);
    if (p && !track_add(g_allocs.str_w, p)) { tt_heap_free(p); return nullptr; }
    return p;
}

static char *dup_cstr_raw(const std::string &s)
{
    char *p = (char *)tt_heap_alloc(s.size() + 1, false);
    if (!p) return nullptr;
    if (!s.empty()) memcpy(p, s.data(), s.size());
    p[s.size()] = '\0';
    return p;
}

static char *alloc_str_tracked(const void *data, size_t len)
{
    size_t alloc_sz = 0;
    if (!tt::checked_add(len, (size_t)1, &alloc_sz)) return nullptr;
    char *p = (char *)tt_heap_alloc(alloc_sz, false);
    if (!p) return nullptr;
    if (len && data) memcpy(p, data, len);
    p[len] = '\0';
    if (!track_add(g_allocs.str_a, p)) { tt_heap_free(p); return nullptr; }
    return p;
}

static BERVAL_ *alloc_berval(const void *data, size_t len)
{
    size_t alloc_sz = 0;
    if (len > UINT32_MAX || (len && !data) || !tt::checked_add(len, (size_t)1, &alloc_sz)) return nullptr;
    BERVAL_ *bv = (BERVAL_ *)tt_heap_alloc(sizeof(BERVAL_), true);
    if (!bv) return nullptr;
    char *val = (char *)tt_heap_alloc(alloc_sz, false);
    if (!val) { tt_heap_free(bv); return nullptr; }
    if (len) memcpy(val, data, len);
    val[len] = '\0';
    bv->bv_len = (ULONG)len;
    bv->bv_val = val;
    bool ok = false;
    {
        tt::SysvScopedLock l(g_allocs.lock);
        if (tt::try_hash_insert_probe(g_allocs.bervals)) {
            g_allocs.bervals.emplace(bv, val);
            ok = true;
        }
    }
    if (!ok) {
        tt_heap_free(val);
        tt_heap_free(bv);
        return nullptr;
    }
    return bv;
}

static void free_berval_owned(BERVAL_ *bv)
{
    if (!bv) return;
    char *val = nullptr;
    {
        tt::SysvScopedLock l(g_allocs.lock);
        auto it = g_allocs.bervals.find(bv);
        if (it == g_allocs.bervals.end()) return;
        val = it->second;
        g_allocs.bervals.erase(it);
    }
    tt_heap_free(val);
    tt_heap_free(bv);
}

static BERVAL_ **finish_bvec(std::vector<BERVAL_ *> &items)
{
    size_t n = 0, bytes = 0;
    if (!tt::checked_add(items.size(), (size_t)1, &n) ||
        !tt::checked_mul(n, sizeof(BERVAL_ *), &bytes)) {
        for (BERVAL_ *q : items) free_berval_owned(q);
        return nullptr;
    }
    BERVAL_ **arr = (BERVAL_ **)tt_heap_alloc(bytes, true);
    if (!arr) {
        for (BERVAL_ *q : items) free_berval_owned(q);
        return nullptr;
    }
    for (size_t i = 0; i < items.size(); i++) arr[i] = items[i];
    if (!track_vec_put(g_allocs.bvecs, arr, items)) {
        for (BERVAL_ *q : items) free_berval_owned(q);
        tt_heap_free(arr);
        return nullptr;
    }
    return arr;
}

/* ---- ASN.1 BER engine (RFC 4511 / X.690) ---- */

struct BerFrame {
    size_t start_off;
    ULONG tag;
};

struct BerImpl {
    std::vector<uint8_t> buf;
    size_t pos = 0;
    ULONG options = 0;
    std::vector<BerFrame> enc_stack;
    std::vector<size_t> dec_end_stack;
    bool has_tag = false;
    ULONG next_tag = 0;
    bool is_attr_iter = false;
    size_t attr_idx = 0;
};

static BerImpl *ber_impl(BerElement_ *ber)
{
    if (!ber) return nullptr;
    tt::SysvScopedLock l(g_allocs.lock);
    auto it = g_allocs.bers.find(ber);
    return it != g_allocs.bers.end() ? it->second : nullptr;
}

static BerElement_ *ber_wrap(BerImpl *impl)
{
    if (!impl) return nullptr;
    BerElement_ *b = (BerElement_ *)tt_heap_alloc(sizeof(BerElement_), true);
    if (!b) { delete impl; return nullptr; }
    b->opaque = nullptr;
    bool ok = false;
    {
        tt::SysvScopedLock l(g_allocs.lock);
        if (tt::try_hash_insert_probe(g_allocs.bers)) {
            g_allocs.bers.emplace(b, impl);
            ok = true;
        }
    }
    if (!ok) {
        delete impl;
        tt_heap_free(b);
        return nullptr;
    }
    return b;
}

/* Set bit 5 (constructed) on the leading (most significant non-zero) tag octet */
static ULONG ber_set_constructed_bit(ULONG tag)
{
    if (tag <= 0xFFu) return tag | 0x20u;
    if (tag <= 0xFFFFu) return tag | 0x2000u;
    if (tag <= 0xFFFFFFu) return tag | 0x200000u;
    return tag | 0x20000000u;
}

static void ber_append_tag(std::vector<uint8_t> &out, ULONG tag)
{
    if (tag <= 0xFF) {
        out.push_back((uint8_t)tag);
    } else {
        uint8_t tmp[5];
        int n = 0;
        ULONG t = tag;
        while (t > 0 && n < 5) { tmp[n++] = (uint8_t)(t & 0xFF); t >>= 8; }
        for (int i = n - 1; i >= 0; i--) out.push_back(tmp[i]);
    }
}

static void ber_append_len(std::vector<uint8_t> &out, size_t len)
{
    if (len < 0x80u) {
        out.push_back((uint8_t)len);
        return;
    }
    uint8_t tmp[8];
    int n = 0;
    uint64_t v = (uint64_t)len;
    while (v > 0) {
        tmp[n++] = (uint8_t)(v & 0xFFu);
        v >>= 8;
    }
    out.push_back((uint8_t)(0x80u | (unsigned)n));
    for (int i = n - 1; i >= 0; i--) out.push_back(tmp[i]);
}

static bool ber_check_capacity(std::vector<uint8_t> &out, size_t add_len)
{
    size_t total = 0;
    return tt::checked_add(out.size(), add_len, &total) && tt::try_vec_grow(out, total);
}

static void ber_encode_int_bytes(std::vector<uint8_t> &out, int64_t v)
{
    uint8_t tmp[8];
    uint64_t uv = (uint64_t)v;
    for (int i = 7; i >= 0; i--) {
        tmp[i] = (uint8_t)(uv & 0xFFu);
        uv >>= 8;
    }
    int start = 0;
    while (start < 7) {
        if (tmp[start] == 0x00 && !(tmp[start + 1] & 0x80)) start++;
        else if (tmp[start] == 0xFF && (tmp[start + 1] & 0x80)) start++;
        else break;
    }
    int n = 8 - start;
    ber_append_len(out, (size_t)n);
    out.insert(out.end(), tmp + start, tmp + 8);
}

static bool ber_write_tlv(std::vector<uint8_t> &out, ULONG tag, const void *data, size_t len)
{
    size_t need = 0;
    if (len > UINT32_MAX || (len && !data) || !tt::checked_add(len, (size_t)10, &need)) return false;
    if (!ber_check_capacity(out, need)) return false;
    ber_append_tag(out, tag);
    ber_append_len(out, len);
    if (len) {
        const uint8_t *p = (const uint8_t *)data;
        out.insert(out.end(), p, p + len);
    }
    return true;
}

static bool ber_write_int(std::vector<uint8_t> &out, ULONG tag, int64_t v)
{
    if (!ber_check_capacity(out, 16)) return false;
    ber_append_tag(out, tag);
    ber_encode_int_bytes(out, v);
    return true;
}

static bool ber_write_bool(std::vector<uint8_t> &out, ULONG tag, bool v)
{
    uint8_t b = v ? 0xFF : 0x00;
    return ber_write_tlv(out, tag, &b, 1);
}

static bool ber_write_octets(std::vector<uint8_t> &out, ULONG tag, const std::string &s)
{
    return ber_write_tlv(out, tag, s.data(), s.size());
}

static bool ber_wrap_constructed(std::vector<uint8_t> &out, ULONG tag, const std::vector<uint8_t> &inner)
{
    size_t need = 0;
    if (inner.size() > UINT32_MAX || !tt::checked_add(inner.size(), (size_t)10, &need) || !ber_check_capacity(out, need)) return false;
    ber_append_tag(out, tag);
    ber_append_len(out, inner.size());
    out.insert(out.end(), inner.begin(), inner.end());
    return true;
}

static bool ber_read_tag_len(const uint8_t *data, size_t limit, size_t pos, ULONG *tag_out, size_t *len_out, size_t *val_pos_out)
{
    if (!data || pos >= limit) return false;
    uint8_t b0 = data[pos++];
    ULONG tag = b0;
    if ((b0 & 0x1Fu) == 0x1Fu) {
        int count = 0;
        for (;;) {
            if (pos >= limit || count >= 3) return false;
            uint8_t nb = data[pos++];
            tag = (tag << 8) | nb;
            count++;
            if (!(nb & 0x80u)) break;
        }
    }
    if (pos >= limit) return false;
    uint8_t lb = data[pos++];
    size_t len = 0;
    if (!(lb & 0x80u)) {
        len = lb;
    } else {
        unsigned nbytes = lb & 0x7Fu;
        if (nbytes == 0 || nbytes > 4 || nbytes > limit - pos) return false;
        for (unsigned i = 0; i < nbytes; i++) len = (len << 8) | data[pos++];
    }
    if (len > limit - pos) return false;
    if (tag_out) *tag_out = tag;
    if (len_out) *len_out = len;
    if (val_pos_out) *val_pos_out = pos;
    return true;
}

static bool ber_decode_int(const uint8_t *data, size_t len, int64_t *out)
{
    if (!data || !out || len == 0 || len > 8) return false;
    uint64_t uv = (data[0] & 0x80u) ? ~0ull : 0ull;
    for (size_t i = 0; i < len; i++) uv = (uv << 8) | (uint64_t)data[i];
    *out = (int64_t)uv;
    return true;
}

static ULONG ber_take_tag(BerImpl *b, ULONG def_tag)
{
    if (b->has_tag) {
        b->has_tag = false;
        return b->next_tag;
    }
    return def_tag;
}

static size_t ber_cur_limit(const BerImpl *b)
{
    if (!b->dec_end_stack.empty()) return std::min(b->dec_end_stack.back(), b->buf.size());
    return b->buf.size();
}

/* ---- Internal parsed LDAP message representation ---- */

struct ParsedAttr {
    std::string name;
    std::vector<std::vector<uint8_t>> vals;
};

struct ParsedControl {
    std::string oid;
    bool critical = false;
    std::vector<uint8_t> value;
};

struct MsgData {
    LONG refs = 1;
    ULONG msgid = 0;
    ULONG msgtype = 0;
    ULONG result_code = LDAP_SUCCESS;
    std::string dn;
    std::string matched_dn;
    std::string error_msg;
    std::vector<ParsedAttr> attrs;
    std::vector<std::string> referrals;
    std::vector<ParsedControl> controls;
    std::string ext_oid;
    std::vector<uint8_t> ext_val;
    bool has_ext_val = false;
};

static inline void msg_data_release(MsgData *md)
{
    if (md && __atomic_sub_fetch(&md->refs, 1, __ATOMIC_ACQ_REL) == 0) delete md;
}

struct MsgDataRef {
    MsgData *p = nullptr;
    MsgDataRef() = default;
    explicit MsgDataRef(MsgData *m) : p(m) {}
    ~MsgDataRef() { msg_data_release(p); }
    MsgDataRef(const MsgDataRef &) = delete;
    MsgDataRef &operator=(const MsgDataRef &) = delete;
    MsgDataRef(MsgDataRef &&o) noexcept : p(o.p) { o.p = nullptr; }
    MsgDataRef &operator=(MsgDataRef &&o) noexcept {
        if (this != &o) { msg_data_release(p); p = o.p; o.p = nullptr; }
        return *this;
    }
    explicit operator bool() const { return p != nullptr; }
    MsgData *operator->() const { return p; }
    MsgData *get() const { return p; }
};

static MsgDataRef msg_data_acquire(LDAPMessage_ *entry)
{
    if (!entry) return {};
    tt::SysvScopedLock l(g_allocs.lock);
    auto it = g_allocs.msg_nodes.find(entry);
    if (it == g_allocs.msg_nodes.end() || !it->second) return {};
    __atomic_add_fetch(&it->second->refs, 1, __ATOMIC_ACQ_REL);
    return MsgDataRef(it->second);
}

static LDAPMessage_ *alloc_ldap_msg(LDAP_ *ld, MsgData *data)
{
    LDAPMessage_ *m = (LDAPMessage_ *)tt_heap_alloc(sizeof(LDAPMessage_), true);
    if (!m) { msg_data_release(data); return nullptr; }
    m->lm_msgid = data->msgid;
    m->lm_msgtype = data->msgtype;
    m->lm_ber = data;
    m->Connection = ld;
    m->lm_returncode = data->result_code;
    {
        tt::SysvScopedLock l(g_allocs.lock);
        if (!tt::try_hash_insert_probe(g_allocs.msg_nodes)) {
            l.unlock();
            msg_data_release(data);
            tt_heap_free(m);
            return nullptr;
        }
        g_allocs.msg_nodes.emplace(m, data);
    }
    return m;
}

static void free_ldap_msg_chain_untracked(LDAPMessage_ *m)
{
    while (m) {
        LDAPMessage_ *next = m->lm_chain ? m->lm_chain : m->lm_next;
        MsgData *md = nullptr;
        {
            tt::SysvScopedLock l(g_allocs.lock);
            auto it = g_allocs.msg_nodes.find(m);
            if (it != g_allocs.msg_nodes.end()) {
                md = it->second;
                g_allocs.msg_nodes.erase(it);
            }
        }
        msg_data_release(md);
        tt_heap_free(m);
        m = next;
    }
}

static bool free_ldap_msg_chain_tracked(LDAPMessage_ *m)
{
    if (!track_take(g_allocs.msgs, m)) return false;
    free_ldap_msg_chain_untracked(m);
    return true;
}

/* ---- Refcounted Session handle table (C2) ---- */

/* the message that ends a search (everything else is a single message) */
static bool is_search_result(const MsgData *md) { return md->msgtype != LDAP_RES_SEARCH_ENTRY_ && md->msgtype != LDAP_RES_REFERRAL_; }

struct LdapSession;
/* A simple bind that can be repeated, so a name and a password, with the connection it is for. No other place keeps these bytes,
 * bytes_for is the only way to them, and every copy is wiped at its end. (Bug: each place that used them had to look by itself
 * whether the server was still the same, and one or another did not.) */
class StoredBind {
    std::vector<uint8_t> wire;
    std::string hosts;         /* conn_hosts of that connection */
    std::string tls_server;    /* its conn_server, if the bind was made inside TLS */
public:
    StoredBind() = default;
    StoredBind(const std::vector<uint8_t> &message, const LdapSession *s);
    StoredBind(const StoredBind &) = default;
    StoredBind &operator=(StoredBind o) { wire.swap(o.wire); hosts.swap(o.hosts); tls_server.swap(o.tls_server); return *this; }
    ~StoredBind() { tt_wipe(wire); }
    void forget() { *this = StoredBind(); }
    bool is_for(const std::string &host_list) const { return !wire.empty() && hosts == host_list; }
    const std::vector<uint8_t> *bytes_for(const LdapSession *s) const;  /* null: the connection of s is not the one it is for */
    /* INFERRED (question 304; recorded while the others do not listen: q1440.ldap_d.list.*.StartTLS_bind_stop): what was sent inside TLS
     * goes in clear text to that server, not to another one of a list. Empty: to any of them */
    const std::string &clear_only_at() const { return tls_server; }
};

/* a request on its way: the replies that arrived for it */
struct LdapWaiter {
    pid_t tid = 0;             /* who waits; 0: an asynchronous request, its replies are for ldap_result */
    bool search = false;       /* entries and references come before the result */
    bool done = false;         /* the result is in got */
    uint64_t gen = 0;          /* the connection it went out on */
    bool named = false;        /* a bind that is not anonymous */
    StoredBind bind;           /* a simple bind, to be kept once the server has accepted it */
    std::vector<uint8_t> wire; /* CLDAP: sent again (tries times) when resend_at has come */
    ULONG tries = 0;
    int resend_ms = 0;
    int64_t resend_at = 0;
    std::deque<MsgData *> got;
    LdapWaiter() = default;
    LdapWaiter(const LdapWaiter &) = delete;
    LdapWaiter &operator=(const LdapWaiter &) = delete;
    ~LdapWaiter() { for (MsgData *md : got) delete md; }
};

struct LdapSecHandle { ULONG_PTR dwLower, dwUpper; };
struct LdapSecBuffer { ULONG cbBuffer; ULONG BufferType; void *pvBuffer; };
struct LdapSecBufferDesc { ULONG ulVersion; ULONG cBuffers; LdapSecBuffer *pBuffers; };

struct LdapSession {
    LDAP_ pub;
    std::atomic<int> refs{1};
    LdapSession *next_retired = nullptr;
    pthread_mutex_t lock;
    /* Requests share the connection, whose socket never blocks: one of the waiting threads reads and hands the others their
     * replies, one at a time sends, and nobody holds the lock while it waits for the server. (Bug: the lock was held while
     * waiting, so every call on the session waited for the slowest.) Not recursive, so that no thread can be ended while it
     * holds it (a region, titania.h); the program's memory is only touched with util/guest_copy.h then. */
    pthread_cond_t cond = PTHREAD_COND_INITIALIZER;
    std::map<ULONG, LdapWaiter> waiting;   /* (ldap_result for any request takes the oldest) */
    pid_t reader = 0;
    pid_t writer = 0;
    pid_t connecting = 0;
    std::vector<uint8_t> in;   /* received, from in_pos on not handed out yet: whoever reads next goes on from here */
    size_t in_pos = 0;
    std::vector<uint8_t> out;  /* what ldap_abandon left for the next writer: it goes out before the next request */
    size_t out_inflight = 0;   /* in-flight SSL_write chunk size for s->out retry stability */
    int64_t lock_since = 0;    /* ms: when the reader or the writer last gave the lock to others (session_share_lock) */
    uint64_t exclusive_fid = 0; /* StartTLS and the like: owning fiber id; no other fiber may use the connection (session_release_locked) */
    pid_t exclusive_tid = 0;    /* OS thread tid of exclusive owner (crash-recovery tt_thread_tid_stopped only) */
    bool handshake = false;    /* and while its handshake runs, none of that thread either (from the certificate callback) */
    std::string host;
    std::string connected_host;
    std::string conn_hosts;    /* host as it was when the last connection was made */
    std::string conn_server;   /* which one of them it was made to: host:port */
    char *cached_host_a = nullptr;
    WCHAR *cached_host_w = nullptr;
    ULONG port = LDAP_PORT_DEFAULT;
    bool use_ssl = false;
    bool use_udp = false;
    bool connected = false;
    bool unbound = false;
    bool needs_transport_cleanup = false;
    /* A new connection never has less protection or another identity than the one before it. (Bug: after a failed StartTLS the
     * next request went out in clear text on a new connection, and after a lost one without the bind.) */
    bool need_tls = false;     /* the last connection was encrypted from its start */
    /* Asked: from the first byte of the request until the server refuses it or its TLS is there. In that time, and for good if it
     * ends in any other way, nothing goes out in clear text: this one state decides it, not the ways a StartTLS can fail.
     * A StartTLS that found no server changes nothing: the next bind goes out in clear text, as on Windows 11 (RECORDED:
     * q1440.ldap_b.nobody_listens.*; decision of the project owner, 2026-12-23). */
    enum class StartTls : uint8_t { None, Asked, On } start_tls = StartTls::None;
    bool dead = false;         /* lost while start_tls was Asked or On, or repaired: there is no new connection, LDAP_SERVER_DOWN */
    bool tls_ended = false;    /* ldap_stop_tls_s has ended the TLS of the last connection */
    bool lost = false;         /* a connection has ended since the last call, which did not hear of it */
    bool bound = false;        /* a bind with a name succeeded */
    bool lost_bind = false;    /* a bound connection was lost: the next one begins with the same bind */
    StoredBind stored_bind;    /* that bind, a simple one; none for this host: every request is refused until the program binds */
    bool had_connection = false;
    bool repaired = false;     /* this connection has replaced a lost one that was bound, for a call that is no bind: its loss ends the
                                * session (without a bind that is not recorded: question 327) */
    int sock = -1;
    uint64_t sock_gen = 0;
    SSL_CTX *ssl_ctx = nullptr;
    SSL *ssl = nullptr;
    ULONG next_msgid = 1;
    ULONG referrals = 1;
    ULONG restart = 0;
    ULONG auto_reconnect = 1;
    ULONG send_timeout = 30;
    ULONG ping_keep_alive = 120;
    ULONG ping_wait_time = 2000;
    ULONG ping_limit = 4;
    ULONG tcp_keepalive = 0;
    ULONG sspi_flags = 0;
    ULONG sign = 0;
    ULONG encrypt = 0;
    ULONG arec_exclusive = 0;
    ULONG rootdse_cache = 1;
    ULONG getdsname_flags = 0;
    ULONG prompt_credentials = 0;
    ULONG fast_concurrent_bind = 0;
    void *client_cert_cb = nullptr;
    void *server_cert_cb = nullptr;
    std::string server_error;
    std::string sasl_method;
    std::string dns_domain;
    /* Negotiated SSPI security context retained after SASL bind for RFC 4422 sign/seal framing */
    LdapSecHandle sspi_cred = { (ULONG_PTR)-1, (ULONG_PTR)-1 };
    LdapSecHandle sspi_ctx  = { (ULONG_PTR)-1, (ULONG_PTR)-1 };
    bool has_sspi_cred = false;
    bool has_sspi_ctx  = false;
    bool sasl_wrap_sign = false;
    bool sasl_wrap_encrypt = false;
    ULONG sasl_max_sig = 16;
    ULONG sasl_sec_trailer = 16;
    std::vector<uint8_t> sasl_raw_in;
    struct SaslCloseBag *sasl_bag = nullptr;
};

struct SaslCloseBag {
    bool has_ctx = false;
    bool has_cred = false;
    LdapSecHandle ctx = { (ULONG_PTR)-1, (ULONG_PTR)-1 };
    LdapSecHandle cred = { (ULONG_PTR)-1, (ULONG_PTR)-1 };
    SaslCloseBag *next_retired = nullptr;
};

struct StartTlsPending {
    int fd = -1;
    SSL_CTX *ctx = nullptr;
    SSL *ssl = nullptr;
    StartTlsPending *next_retired = nullptr;
};
static LdapSession *g_retired_sessions = nullptr;
static StartTlsPending *g_retired_tls_pending = nullptr;
static SaslCloseBag *g_retired_sasl_bags = nullptr;
static inline void ldap_drain_retired_sessions();

static void ldap_push_retired_sasl_bag(SaslCloseBag *bag)
{
    if (!bag) return;
    SaslCloseBag *h = __atomic_load_n(&g_retired_sasl_bags, __ATOMIC_RELAXED);
    do { bag->next_retired = h; }
    while (!__atomic_compare_exchange_n(&g_retired_sasl_bags, &h, bag, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
}

StoredBind::StoredBind(const std::vector<uint8_t> &message, const LdapSession *s) : wire(message), hosts(s->conn_hosts), tls_server(s->ssl ? s->conn_server : std::string()) {}
const std::vector<uint8_t> *StoredBind::bytes_for(const LdapSession *s) const
{
    return is_for(s->conn_hosts) && (s->ssl || tls_server.empty() || tls_server == s->conn_server) ? &wire : nullptr;
}

static pthread_mutex_t g_sessions_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_set<LdapSession *> g_sessions;

static void session_free_tls_locked(LdapSession *s)
{
    SSL_free(s->ssl);
    SSL_CTX_free(s->ssl_ctx);
    s->ssl = nullptr;
    s->ssl_ctx = nullptr;
    s->out_inflight = 0;
}

static void session_free_sasl_locked(LdapSession *s)
{
    if (s->has_sspi_ctx || s->has_sspi_cred) {
        SaslCloseBag *bag = s->sasl_bag;
        s->sasl_bag = nullptr;
        if (!bag) bag = new (std::nothrow) SaslCloseBag();
        if (bag) {
            bag->has_ctx = s->has_sspi_ctx;
            bag->ctx = s->sspi_ctx;
            bag->has_cred = s->has_sspi_cred;
            bag->cred = s->sspi_cred;
            bag->next_retired = nullptr;
            ldap_push_retired_sasl_bag(bag);
        }
        s->sspi_ctx = { (ULONG_PTR)-1, (ULONG_PTR)-1 };
        s->has_sspi_ctx = false;
        s->sspi_cred = { (ULONG_PTR)-1, (ULONG_PTR)-1 };
        s->has_sspi_cred = false;
    }
    s->sasl_wrap_sign = false;
    s->sasl_wrap_encrypt = false;
    s->sasl_raw_in.clear();
}

static bool sasl_wrap_pdu_locked(LdapSession *s, const uint8_t *buf, size_t len, std::vector<uint8_t> &out)
{
    out.clear();
    if (!s->has_sspi_ctx || (!s->sasl_wrap_sign && !s->sasl_wrap_encrypt)) return false;
    ULONG tok_cap = s->sasl_wrap_encrypt ? (s->sasl_sec_trailer ? s->sasl_sec_trailer : 16u)
                                         : (s->sasl_max_sig ? s->sasl_max_sig : 16u);
    if (len > UINT32_MAX - tok_cap) return false;
    std::vector<uint8_t> tok, payload;
    tt_wipe_on_exit wipe_payload{payload};
    if (!tt::try_vec_grow(tok, tok_cap) || !tt::try_vec_grow(payload, len)) return false;
    tok.resize(tok_cap);
    payload.assign(buf, buf + len);
    LdapSecBuffer bufs[2] = {
        { tok_cap, 2u /* SECBUFFER_TOKEN */, tok.data() },
        { (ULONG)payload.size(), 1u /* SECBUFFER_DATA */, payload.empty() ? nullptr : payload.data() },
    };
    LdapSecBufferDesc desc = { 0u /* SECBUFFER_VERSION */, 2u, bufs };
    LONG st = -1;
    if (s->sasl_wrap_encrypt) {
        typedef LONG (WINAPI *enc_t)(LdapSecHandle *, ULONG, LdapSecBufferDesc *, ULONG);
        auto pEnc = (enc_t)TT_CACHED_FN("secur32", "EncryptMessage");
        if (!pEnc) return false;
        st = pEnc(&s->sspi_ctx, 0u, &desc, 0u);
    } else {
        typedef LONG (WINAPI *sig_t)(LdapSecHandle *, ULONG, LdapSecBufferDesc *, ULONG);
        auto pSig = (sig_t)TT_CACHED_FN("secur32", "MakeSignature");
        if (!pSig) return false;
        st = pSig(&s->sspi_ctx, 0u, &desc, 0u);
    }
    if (st != 0) return false;
    size_t body_len = (size_t)bufs[0].cbBuffer + (size_t)bufs[1].cbBuffer;
    if (body_len > UINT32_MAX || !tt::try_vec_grow(out, 4u + body_len)) return false;
    out.resize(4u + body_len);
    uint32_t be_len = htonl((uint32_t)body_len);
    memcpy(out.data(), &be_len, 4);
    if (bufs[0].cbBuffer) memcpy(out.data() + 4u, tok.data(), bufs[0].cbBuffer);
    if (bufs[1].cbBuffer) memcpy(out.data() + 4u + bufs[0].cbBuffer, payload.data(), bufs[1].cbBuffer);
    return true;
}

static bool sasl_unwrap_in_locked(LdapSession *s)
{
    ULONG tok_len = s->sasl_wrap_encrypt ? (s->sasl_sec_trailer ? s->sasl_sec_trailer : 16u)
                                         : (s->sasl_max_sig ? s->sasl_max_sig : 16u);
    while (s->sasl_raw_in.size() >= 4u) {
        uint32_t be_len = 0;
        memcpy(&be_len, s->sasl_raw_in.data(), 4);
        uint32_t frame_len = ntohl(be_len);
        if (frame_len < tok_len || !tt::can_alloc_hw((size_t)frame_len)) return false;
        if (s->sasl_raw_in.size() < 4u + (size_t)frame_len) break;
        size_t pay_len = (size_t)frame_len - (size_t)tok_len;
        std::vector<uint8_t> tok, payload;
        tt_wipe_on_exit wipe_payload{payload};
        if (!tt::try_vec_grow(tok, tok_len) || !tt::try_vec_grow(payload, pay_len)) return false;
        tok.assign(s->sasl_raw_in.begin() + 4, s->sasl_raw_in.begin() + 4 + (ptrdiff_t)tok_len);
        payload.assign(s->sasl_raw_in.begin() + 4 + (ptrdiff_t)tok_len,
                       s->sasl_raw_in.begin() + 4 + (ptrdiff_t)frame_len);
        LdapSecBuffer bufs[2] = {
            { tok_len, 2u /* SECBUFFER_TOKEN */, tok.data() },
            { (ULONG)payload.size(), 1u /* SECBUFFER_DATA */, payload.empty() ? nullptr : payload.data() },
        };
        LdapSecBufferDesc desc = { 0u, 2u, bufs };
        ULONG qop = 0;
        LONG st = -1;
        if (s->sasl_wrap_encrypt) {
            typedef LONG (WINAPI *dec_t)(LdapSecHandle *, LdapSecBufferDesc *, ULONG, ULONG *);
            auto pDec = (dec_t)TT_CACHED_FN("secur32", "DecryptMessage");
            if (!pDec) return false;
            st = pDec(&s->sspi_ctx, &desc, 0u, &qop);
        } else {
            typedef LONG (WINAPI *vsig_t)(LdapSecHandle *, LdapSecBufferDesc *, ULONG, ULONG *);
            auto pVSig = (vsig_t)TT_CACHED_FN("secur32", "VerifySignature");
            if (!pVSig) return false;
            st = pVSig(&s->sspi_ctx, &desc, 0u, &qop);
        }
        if (st != 0) return false;
        if (!ber_check_capacity(s->in, payload.size())) return false;
        s->in.insert(s->in.end(), payload.begin(), payload.end());
        s->sasl_raw_in.erase(s->sasl_raw_in.begin(), s->sasl_raw_in.begin() + 4 + (ptrdiff_t)frame_len);
    }
    return true;
}

static void session_close_transport_locked(LdapSession *s, bool flush_tls = true)
{
    if (s->ssl) {
        if (flush_tls) {
            SSL_shutdown(s->ssl);
            tt_tls_flush(s->ssl);
        }
    }
    session_free_tls_locked(s);
    session_free_sasl_locked(s);
    if (s->sock >= 0 || s->needs_transport_cleanup) {
        s->needs_transport_cleanup = false;
        if (s->sock >= 0) {
            shutdown(s->sock, SHUT_RDWR);   /* wakes the reader and the writer, which poll duplicates */
            close(s->sock);
            s->sock = -1;
            s->sock_gen++;
        }
        for (auto &[id, w] : s->waiting) w.bind.forget();   /* (no answer to them counts any more) */
        s->in.clear();
        s->in_pos = 0;
        s->out.clear();
        if (s->start_tls >= LdapSession::StartTls::Asked || s->repaired) { s->dead = true; s->stored_bind.forget(); }
        if (s->bound) s->lost_bind = true;
        s->bound = false;
        pthread_cond_broadcast(&s->cond);
    }
    s->pub.ld_sb.sb_sd = (UINT_PTR)-1;
    s->connected = false;
}

/* The end of a thread's time alone with the connection, its own or by TerminateThread. A StartTLS that was sent, not refused and
 * did not lead to TLS (no answer, half of one, a yes nobody waited for, a broken handshake) ends the session here: RFC 4511 4.14.1,
 * and the server may speak TLS already. (Windows answers 81 from then on as well, RECORDED: q1440.ldap.StartTLS_then_bind.*, but
 * leaves the socket open after a failed handshake, q1440.tls.ldap_start_tls_sW.garbage_for_the_hello; here the server sees the end.) */
static void session_release_locked(LdapSession *s)
{
    s->exclusive_fid = 0;
    s->exclusive_tid = 0;
    s->handshake = false;
    if (s->start_tls == LdapSession::StartTls::Asked) session_close_transport_locked(s);
    pthread_cond_broadcast(&s->cond);
}

static void session_destroy_final(LdapSession *s, bool flush_tls = true, bool drain_after = true)
{
    session_close_transport_locked(s, flush_tls);
    delete s->sasl_bag;
    s->sasl_bag = nullptr;
    tt_heap_free(s->pub.ld_host);
    tt_heap_free(s->pub.ld_matched);
    tt_heap_free(s->pub.ld_error);
    tt_heap_free(s->cached_host_a);
    tt_heap_free(s->cached_host_w);
    pthread_cond_destroy(&s->cond);
    pthread_mutex_destroy(&s->lock);
    s->~LdapSession();
    tt_heap_free(s);
    if (drain_after) ldap_drain_retired_sessions();
}

struct SessionRef {
    LdapSession *s = nullptr;
    SessionRef() = default;
    explicit SessionRef(LdapSession *p) : s(p) {}
    SessionRef(const SessionRef &) = delete;
    SessionRef &operator=(const SessionRef &) = delete;
    SessionRef(SessionRef &&o) noexcept : s(o.s) { o.s = nullptr; }
    SessionRef &operator=(SessionRef &&o) noexcept { if (this != &o) { reset(); s = o.s; o.s = nullptr; } return *this; }
    ~SessionRef() { reset(); }
    void reset()
    {
        if (s) {
            LdapSession *p = s;
            s = nullptr;
            if (p->refs.fetch_sub(1, std::memory_order_acq_rel) == 1)
                session_destroy_final(p);
            else
                ldap_drain_retired_sessions();
        }
    }
    explicit operator bool() const { return s != nullptr; }
    LdapSession *operator->() const { return s; }
    LdapSession *get() const { return s; }
};

static void ldap_repush_tls_pending(void *p)
{
    auto *rem = static_cast<StartTlsPending *>(p);
    if (!rem) return;
    StartTlsPending *tail = rem;
    while (tail->next_retired) tail = tail->next_retired;
    StartTlsPending *h = __atomic_load_n(&g_retired_tls_pending, __ATOMIC_RELAXED);
    do { tail->next_retired = h; }
    while (!__atomic_compare_exchange_n(&g_retired_tls_pending, &h, rem, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
}
static void ldap_repush_sessions(void *p)
{
    auto *rem = static_cast<LdapSession *>(p);
    if (!rem) return;
    LdapSession *tail = rem;
    while (tail->next_retired) tail = tail->next_retired;
    LdapSession *h = __atomic_load_n(&g_retired_sessions, __ATOMIC_RELAXED);
    do { tail->next_retired = h; }
    while (!__atomic_compare_exchange_n(&g_retired_sessions, &h, rem, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
}
static void ldap_repush_sasl_bags(void *p)
{
    auto *rem = static_cast<SaslCloseBag *>(p);
    if (!rem) return;
    SaslCloseBag *tail = rem;
    while (tail->next_retired) tail = tail->next_retired;
    SaslCloseBag *h = __atomic_load_n(&g_retired_sasl_bags, __ATOMIC_RELAXED);
    do { tail->next_retired = h; }
    while (!__atomic_compare_exchange_n(&g_retired_sasl_bags, &h, rem, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
}

static WINAPI __attribute__((noinline, cold)) void ldap_drain_retired_sessions_slow()
{
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0))
        return;
    tt::UnwindUndo repush_tp(nullptr, ldap_repush_tls_pending, /*at_end=*/true);
    tt::UnwindUndo repush_ls(nullptr, ldap_repush_sessions, /*at_end=*/true);
    StartTlsPending *tp = nullptr;
    LdapSession *ls = nullptr;
    {
        tt::NoStop ns;
        tp = __atomic_exchange_n(&g_retired_tls_pending, (StartTlsPending *)nullptr, __ATOMIC_ACQ_REL);
        repush_tp.held(tp);
        ls = __atomic_exchange_n(&g_retired_sessions, (LdapSession *)nullptr, __ATOMIC_ACQ_REL);
        repush_ls.held(ls);
    }
    while (tp) {
        StartTlsPending *cur = tp;
        {
            tt::NoStop ns;
            tp = cur->next_retired;
            repush_tp.held(tp);
            cur->next_retired = nullptr;
        }
        if (cur->fd >= 0) close(cur->fd);
        if (cur->ssl) SSL_free(cur->ssl);
        if (cur->ctx) SSL_CTX_free(cur->ctx);
        delete cur;
    }
    repush_tp.end();
    while (ls) {
        LdapSession *cur = ls;
        {
            tt::NoStop ns;
            ls = cur->next_retired;
            repush_ls.held(ls);
            cur->next_retired = nullptr;
        }
        session_destroy_final(cur, /*flush_tls=*/false, /*drain_after=*/false);
    }
    repush_ls.end();
    if (__atomic_load_n(&g_retired_sasl_bags, __ATOMIC_ACQUIRE) != nullptr) {
        typedef LONG (WINAPI *del_ctx_t)(LdapSecHandle *);
        typedef LONG (WINAPI *free_cred_t)(LdapSecHandle *);
        tt::UnwindUndo repush_sb(nullptr, ldap_repush_sasl_bags, /*at_end=*/true);
        tt::UnwindUndo cur_sb(nullptr, ldap_repush_sasl_bags, /*at_end=*/true);
        SaslCloseBag *sb = nullptr;
        {
            tt::NoStop ns;
            sb = __atomic_exchange_n(&g_retired_sasl_bags, (SaslCloseBag *)nullptr, __ATOMIC_ACQ_REL);
            repush_sb.held(sb);
        }
        while (sb) {
            SaslCloseBag *cur = sb;
            {
                tt::NoStop ns;
                sb = cur->next_retired;
                repush_sb.held(sb);
                cur->next_retired = nullptr;
                cur_sb.held(cur);
            }
            if (cur->has_ctx) {
                LdapSecHandle ctx = cur->ctx;
                bool hc = false;
                {
                    tt::NoStop ns;
                    cur->has_ctx = false;
                    hc = cur->has_cred;
                    if (!hc) {
                        cur_sb.held(nullptr);
                        delete cur;
                        cur = nullptr;
                    }
                }
                if (auto pDC = (del_ctx_t)TT_CACHED_FN("secur32", "DeleteSecurityContext"))
                    pDC(&ctx);
            }
            if (cur) {
                bool hc = false;
                LdapSecHandle cred = { (ULONG_PTR)-1, (ULONG_PTR)-1 };
                {
                    tt::NoStop ns;
                    hc = cur->has_cred;
                    cred = cur->cred;
                    cur->has_cred = false;
                    cur_sb.held(nullptr);
                    delete cur;
                    cur = nullptr;
                }
                if (hc) {
                    if (auto pFC = (free_cred_t)TT_CACHED_FN("secur32", "FreeCredentialsHandle"))
                        pFC(&cred);
                }
            }
        }
        cur_sb.end();
        repush_sb.end();
    }
}

static inline void ldap_drain_retired_sessions()
{
    if (__builtin_expect(
            __atomic_load_n(&g_retired_sessions, __ATOMIC_ACQUIRE) != nullptr ||
            __atomic_load_n(&g_retired_tls_pending, __ATOMIC_ACQUIRE) != nullptr ||
            __atomic_load_n(&g_retired_sasl_bags, __ATOMIC_ACQUIRE) != nullptr, 0))
        ldap_drain_retired_sessions_slow();
}

static void session_unref_at_end(void *p)
{
    if (!p) return;
    auto *ls = (LdapSession *)p;
    if (ls->refs.fetch_sub(1, std::memory_order_acq_rel) == 1) {
        if (tt_unwind_ending || tt_nosuspend) {
            LdapSession *h = __atomic_load_n(&g_retired_sessions, __ATOMIC_RELAXED);
            do { ls->next_retired = h; }
            while (!__atomic_compare_exchange_n(&g_retired_sessions, &h, ls, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
        } else {
            session_destroy_final(ls, /*flush_tls=*/false);
        }
    }
}

static void start_tls_pending_unwind(void *p)
{
    auto *tp = (StartTlsPending *)p;
    if (!tp) return;
    if (tp->fd >= 0) {
        close(tp->fd);
        tp->fd = -1;
    }
    StartTlsPending *h = __atomic_load_n(&g_retired_tls_pending, __ATOMIC_RELAXED);
    do { tp->next_retired = h; }
    while (!__atomic_compare_exchange_n(&g_retired_tls_pending, &h, tp, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
}

static SessionRef session_acquire_nodrain(LDAP_ *ld);
[[gnu::noinline]] static SessionRef session_acquire(LDAP_ *ld);

struct UnwindSessionRef {
    struct Drain { [[gnu::always_inline]] Drain() { tt_undo_left(); ldap_drain_retired_sessions(); } } drain_;
    SessionRef s;
    tt::UnwindUndo undo;
    __attribute__((always_inline)) explicit UnwindSessionRef(LDAP_ *ld)
        : s(), undo(nullptr, session_unref_at_end, true)
    {
        tt::NoStop ns;
        s = session_acquire_nodrain(ld);
        if (s) undo.held(s.get());
    }
    __attribute__((always_inline)) ~UnwindSessionRef()
    {
        if (!s) return;
        {
            tt::NoStop ns;
            undo.end();
            LdapSession *p = s.s;
            s.s = nullptr;
            int r = p->refs.load(std::memory_order_relaxed);
            while (r > 1 && !p->refs.compare_exchange_weak(r, r - 1, std::memory_order_acq_rel, std::memory_order_relaxed)) {}
            if (r == 1) {
                if (p->refs.fetch_sub(1, std::memory_order_acq_rel) == 1) {
                    LdapSession *h = __atomic_load_n(&g_retired_sessions, __ATOMIC_RELAXED);
                    do { p->next_retired = h; }
                    while (!__atomic_compare_exchange_n(&g_retired_sessions, &h, p, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
                }
            }
        }
        ldap_drain_retired_sessions();
    }
    UnwindSessionRef(const UnwindSessionRef &) = delete;
    UnwindSessionRef &operator=(const UnwindSessionRef &) = delete;
    explicit operator bool() const { return (bool)s; }
    LdapSession *operator->() const { return s.get(); }
    LdapSession *get() const { return s.get(); }
};

static SessionRef session_acquire_nodrain(LDAP_ *ld)
{
    if (!ld) return {};
    tt::SysvScopedLock l(g_sessions_lock);
    auto *s = (LdapSession *)ld;
    if (!g_sessions.count(s)) return {};
    s->refs.fetch_add(1, std::memory_order_acq_rel);
    return SessionRef(s);
}

[[gnu::noinline]] static SessionRef session_acquire(LDAP_ *ld)
{
    ldap_drain_retired_sessions();
    if (!ld) return {};
    tt_undo_left();
    return session_acquire_nodrain(ld);
}

static void session_update_host_pub_locked(LdapSession *s)
{
    tt_heap_free(s->pub.ld_host);
    s->pub.ld_host = s->host.empty() ? nullptr : dup_cstr_raw(s->host);
    tt_heap_free(s->cached_host_a);
    s->cached_host_a = s->host.empty() ? nullptr : utf8_to_acp_raw(s->host);
    tt_heap_free(s->cached_host_w);
    s->cached_host_w = s->host.empty() ? nullptr : utf8_to_wide_raw(s->host);
}

static LdapSession *session_create(const std::string &host, ULONG port, bool ssl, bool udp)
{
    ldap_drain_retired_sessions();
    static_assert(alignof(LdapSession) <= 16, "LdapSession must fit tt_heap_alloc 16B alignment");
    /* Allocate in < 2 GiB guest heap so &s->pub (LDAP*) is a valid non-LAA i386 guest pointer. */
    void *mem = tt_heap_alloc(sizeof(LdapSession), false);
    if (!mem) { set_ldap_err(nullptr, LDAP_NO_MEMORY); return nullptr; }
    LdapSession *s = new (mem) LdapSession();
    memset(&s->pub, 0, sizeof(s->pub));
    pthread_mutex_init(&s->lock, nullptr);
    s->host = host;
    s->port = port ? port : (ssl ? LDAP_SSL_PORT_DEFAULT : LDAP_PORT_DEFAULT);
    s->use_ssl = ssl;
    s->use_udp = udp;
    s->pub.ld_sb.sb_sd = (UINT_PTR)-1;
    s->pub.ld_version = LDAP_VERSION2_;
    s->pub.ld_deref = 0;
    s->pub.ld_timelimit = 0;
    s->pub.ld_sizelimit = 0;
    s->pub.ld_errno = LDAP_SUCCESS;
    s->pub.ld_refhoplimit = 32;
    s->pub.ld_cldaptries = 4;
    s->pub.ld_cldaptimeout = 3;
    session_update_host_pub_locked(s);
    {
        tt::SysvScopedLock l(g_sessions_lock);
        if (!tt::try_hash_insert_probe(g_sessions)) {
            l.unlock();
            session_destroy_final(s);
            set_ldap_err(nullptr, LDAP_NO_MEMORY);
            return nullptr;
        }
        g_sessions.insert(s);
    }
    set_ldap_err(&s->pub, LDAP_SUCCESS);
    return s;
}

/* ---- Refcounted Paged Search state (C2) ---- */

struct LdapSearchState {
    std::atomic<int> refs{1};
    pthread_mutex_t lock;
    LDAP_ *ld = nullptr;
    std::string base;
    ULONG scope = LDAP_SCOPE_SUBTREE_;
    std::string filter;
    std::vector<std::string> attrs;
    ULONG attrs_only = 0;
    std::vector<ParsedControl> server_ctrls;
    ULONG time_limit = 0;
    ULONG size_limit = 0;
    std::vector<uint8_t> cookie;
    ULONG total_count = 0;
    bool done = false;

    LdapSearchState() { pthread_mutex_init(&lock, nullptr); }
    ~LdapSearchState() { pthread_mutex_destroy(&lock); }
};

static pthread_mutex_t g_searches_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_set<LdapSearchState *> g_searches;

struct SearchRef {
    LdapSearchState *st = nullptr;
    SearchRef() = default;
    explicit SearchRef(LdapSearchState *p) : st(p) {}
    SearchRef(const SearchRef &) = delete;
    SearchRef &operator=(const SearchRef &) = delete;
    SearchRef(SearchRef &&o) noexcept : st(o.st) { o.st = nullptr; }
    SearchRef &operator=(SearchRef &&o) noexcept { if (this != &o) { reset(); st = o.st; o.st = nullptr; } return *this; }
    ~SearchRef() { reset(); }
    void reset()
    {
        if (st) {
            LdapSearchState *p = st;
            st = nullptr;
            if (p->refs.fetch_sub(1, std::memory_order_acq_rel) == 1) delete p;
        }
    }
    explicit operator bool() const { return st != nullptr; }
    LdapSearchState *operator->() const { return st; }
};

static SearchRef search_acquire(void *p)
{
    if (!p) return {};
    tt::SysvScopedLock l(g_searches_lock);
    auto *st = (LdapSearchState *)p;
    if (!g_searches.count(st)) return {};
    st->refs.fetch_add(1, std::memory_order_acq_rel);
    return SearchRef(st);
}

/* ---- Monotonic clock & POSIX/OpenSSL transport (H3, L3) ---- */

static int64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* shortcut: a call without a time limit of its own gives up after a while (REPLY_WAIT_MS, a search after 10 s, ldap_result after
 * 300 s). Windows seems to wait for ever; change it when a program needs a longer answer. */
constexpr int REPLY_WAIT_MS = 5000;
/* RECORDED: StartTLS takes a yes after 7 s, and without one has not come back after 20 s, whatever LDAP_OPT_TIMELIMIT says
 * (q1440.ldap.StartTLS_then_bind.yes_after_7_s, .no_answer, .TIMELIMIT_2). shortcut: 300 s, like ldap_result */
static int g_start_tls_wait_ms = -1;
static WINAPI __attribute__((noinline, cold)) int start_tls_wait_ms_init_slow(void)
{
    const char *h = getenv("TITANIA_TEST_HOOKS"), *v = getenv("TITANIA_TEST_LDAP_STARTTLS_MS");
    int ms = h && !strcmp(h, "1") && v && atoi(v) > 0 ? atoi(v) : 300000;
    __atomic_store_n(&g_start_tls_wait_ms, ms, __ATOMIC_RELAXED);
    return ms;
}
static int start_tls_wait_ms(void)
{
    int ms = __atomic_load_n(&g_start_tls_wait_ms, __ATOMIC_RELAXED);
    return __builtin_expect(ms >= 0, 1) ? ms : start_tls_wait_ms_init_slow();
}
/* tv: our copy */
static int timeout_to_ms(const LDAP_TIMEVAL_ *tv, int def_ms)
{
    if (!tv) return def_ms;
    if (tv->tv_sec < 0 || tv->tv_usec < 0) return def_ms;
    int64_t ms = (int64_t)tv->tv_sec * 1000 + (int64_t)tv->tv_usec / 1000;
    if (ms > 300000) ms = 300000;
    return (int)ms;
}

static bool parse_host_port(const std::string &token, ULONG default_port, std::string &host_out, ULONG &port_out)
{
    std::string s = token;
    if (s.rfind("ldaps://", 0) == 0) s = s.substr(8);
    else if (s.rfind("ldap://", 0) == 0) s = s.substr(7);
    size_t slash = s.find('/');
    if (slash != std::string::npos) s = s.substr(0, slash);
    if (s.empty()) return false;
    port_out = default_port;
    if (s[0] == '[') {
        size_t rb = s.find(']');
        if (rb == std::string::npos) return false;
        host_out = s.substr(1, rb - 1);
        if (rb + 1 < s.size() && s[rb + 1] == ':') {
            unsigned long p = strtoul(s.c_str() + rb + 2, nullptr, 10);
            if (p > 0 && p <= 65535) port_out = (ULONG)p;
        }
    } else {
        size_t colon = s.rfind(':');
        if (colon != std::string::npos && s.find(':') == colon) {
            host_out = s.substr(0, colon);
            unsigned long p = strtoul(s.c_str() + colon + 1, nullptr, 10);
            if (p > 0 && p <= 65535) port_out = (ULONG)p;
        } else {
            host_out = s;
        }
    }
    return !host_out.empty();
}

static int poll_deadline(int fd, short events, int64_t deadline)
{
    int64_t rem = deadline - now_ms();
    if (rem <= 0) return 0;
    if (rem > 300000) rem = 300000;
    return tt_poll_fd_eintr(fd, events, (int)rem);
}

struct LdapTlsVerifyCtx {
    LdapSession *s;
    void *server_cert_cb;
    void *client_cert_cb;
    int cb_result; /* -1 = not called, 0 = rejected, 1 = accepted */
};

static pthread_once_t g_ldap_ssl_ex_once = PTHREAD_ONCE_INIT;
static int g_ldap_ssl_ex_idx = -1;
static void init_ldap_ssl_ex() { g_ldap_ssl_ex_idx = SSL_get_ex_new_index(0, nullptr, nullptr, nullptr, nullptr); }

static int ldap_tls_client_cert_cb(SSL *ssl, X509 **x509, EVP_PKEY **pkey)
{
    auto *vctx = (ssl && g_ldap_ssl_ex_idx >= 0)
        ? (LdapTlsVerifyCtx *)SSL_get_ex_data(ssl, g_ldap_ssl_ex_idx)
        : nullptr;
    if (!vctx || !vctx->s || !vctx->client_cert_cb || !tt_code_callable(vctx->client_cert_cb))
        return 0;

    struct LdapCertBlob { DWORD cbData; BYTE *pbData; };
    struct LdapIssuerListInfoEx { LdapCertBlob *aIssuers; DWORD cIssuers; };
    STACK_OF(X509_NAME) *ca_list = SSL_get_client_CA_list(ssl);
    int nca = ca_list ? sk_X509_NAME_num(ca_list) : 0;
    struct IssuerListBox {
        std::vector<std::vector<BYTE>> ders;
        std::vector<LdapCertBlob> blobs;
    };
    auto *ibox = new (std::nothrow) IssuerListBox();
    if (!ibox) return 0;
    tt::UnwindUndo ibox_undo(ibox, [](void *p) { delete (IssuerListBox *)p; });
    if (nca > 0) {
        if (tt::try_vec_grow(ibox->ders, (size_t)nca) &&
            tt::try_vec_grow(ibox->blobs, (size_t)nca)) {
            for (int i = 0; i < nca; i++) {
                X509_NAME *nm = sk_X509_NAME_value(ca_list, i);
                int dlen = nm ? i2d_X509_NAME(nm, nullptr) : 0;
                if (dlen > 0) {
                    std::vector<BYTE> d;
                    if (!tt::try_vec_grow(d, (size_t)dlen)) break;
                    d.resize((size_t)dlen);
                    unsigned char *p = d.data();
                    if (i2d_X509_NAME(nm, &p) == dlen) {
                        ibox->ders.push_back(std::move(d));
                        ibox->blobs.push_back({ (DWORD)ibox->ders.back().size(), ibox->ders.back().data() });
                    }
                }
            }
        }
    }
    LdapIssuerListInfoEx issuers = { ibox->blobs.empty() ? nullptr : ibox->blobs.data(), (DWORD)ibox->blobs.size() };
    void *cert_ctx = nullptr;
    /* WinLDAP QUERYCLIENTCERT: BOOLEAN CDECL(PLDAP, PSecPkgContext_IssuerListInfoEx, PCCERT_CONTEXT *)
     * Invoked WITHOUT LdapSession::lock held; ownership of *ppCertificate transfers to WinLDAP. */
    typedef BOOLEAN (CDECL *query_client_cert_fn)(LDAP_ *, LdapIssuerListInfoEx *, void **);
    BOOLEAN got;
    {
        tt::AppCall ac;
        got = ((query_client_cert_fn)vctx->client_cert_cb)(&vctx->s->pub, &issuers, &cert_ctx);
    }
    ibox_undo.end();
    delete ibox;
    if (!got || !cert_ctx) return 0;

    typedef BOOL (WINAPI *free_cert_t)(const void *);
    typedef BOOL (WINAPI *acpk_t)(const void *, DWORD, void *, ULONG_PTR *, DWORD *, BOOL *);
    typedef BOOL (WINAPI *crc_t)(ULONG_PTR, DWORD);
    typedef LONG (WINAPI *nfo_t)(ULONG_PTR);
    auto pFreeCert = (free_cert_t)TT_CACHED_FN("crypt32", "CertFreeCertificateContext");
    auto pAcpk = (acpk_t)TT_CACHED_FN("crypt32", "CryptAcquireCertificatePrivateKey");
    auto pCrc = (crc_t)TT_CACHED_FN("advapi32", "CryptReleaseContext");
    auto pNfo = (nfo_t)TT_CACHED_FN("ncrypt", "NCryptFreeObject");

    struct CertCtxPrefix { DWORD enc; const BYTE *der; DWORD der_len; };
    CertCtxPrefix cp{};
    if (!tt_peek_copy(&cp, cert_ctx, sizeof cp) || !cp.der || !cp.der_len ||
        (sizeof(long) < 8 && cp.der_len > (DWORD)LONG_MAX) ||
        !tt_mem_readable(cp.der, cp.der_len) || !pAcpk) {
        if (pFreeCert) pFreeCert(cert_ctx);
        return 0;
    }
    const unsigned char *p = cp.der;
    X509 *x = d2i_X509(nullptr, &p, (long)cp.der_len);
    if (!x) {
        if (pFreeCert) pFreeCert(cert_ctx);
        return 0;
    }
    ULONG_PTR hkey = 0;
    DWORD key_spec = 0;
    BOOL free_key = FALSE;
    DWORD saved_err = tt_get_last_error();
    EVP_PKEY *pk = nullptr;
    if (pAcpk(cert_ctx, 0x00010000u /* CRYPT_ACQUIRE_ALLOW_NCRYPT_KEY_FLAG */, nullptr, &hkey, &key_spec, &free_key)) {
        pk = (key_spec == 0xFFFFFFFFu /* CERT_NCRYPT_KEY_SPEC */)
            ? cr::ncrypt_key_pkey(hkey)
            : cr::capi_prov_key(hkey, key_spec ? key_spec : 1u);
        if (!pk && key_spec != 0xFFFFFFFFu && key_spec != 2u)
            pk = cr::capi_prov_key(hkey, 2u);
        if (free_key && hkey) {
            if (key_spec == 0xFFFFFFFFu) { if (pNfo) pNfo(hkey); }
            else { if (pCrc) pCrc(hkey, 0); }
        }
    }
    std::vector<X509 *> chain = pk ? tt_cert_store_intermediates_x509(cert_ctx, x) : std::vector<X509 *>{};
    if (pFreeCert) pFreeCert(cert_ctx);
    tt_set_last_error(saved_err);
    if (!pk) {
        X509_free(x);
        for (X509 *ix : chain) X509_free(ix);
        return 0;
    }
    SSL_CTX *sctx = SSL_get_SSL_CTX(ssl);
    for (X509 *ix : chain) {
        /* OpenSSL calls SSL_use_certificate after client_cert_cb returns, clearing per-cert chain;
         * SSL_CTX_add_extra_chain_cert on this per-handshake SSL_CTX survives and takes ownership on 1. */
        if (!sctx || SSL_CTX_add_extra_chain_cert(sctx, ix) != 1) X509_free(ix);
    }
    *x509 = x;
    *pkey = pk;
    return 1;
}

static int ldap_tls_verify_cb(int ok, X509_STORE_CTX *xctx)
{
    X509 *cert = X509_STORE_CTX_get_current_cert(xctx);
    if (cert && tt_tls_has_disallowed()) {
        unsigned char *der = nullptr;
        int n = i2d_X509(cert, &der);
        bool bad = n > 0 && tt_tls_is_disallowed_der(der, (size_t)n);
        OPENSSL_free(der);
        if (bad) {
            X509_STORE_CTX_set_error(xctx, X509_V_ERR_CERT_REJECTED);
            return 0;
        }
    }
    SSL *ssl = (SSL *)X509_STORE_CTX_get_ex_data(xctx, SSL_get_ex_data_X509_STORE_CTX_idx());
    auto *vctx = (ssl && g_ldap_ssl_ex_idx >= 0)
        ? (LdapTlsVerifyCtx *)SSL_get_ex_data(ssl, g_ldap_ssl_ex_idx)
        : nullptr;
    if (vctx && vctx->s && vctx->server_cert_cb) {
        if (X509_STORE_CTX_get_error_depth(xctx) > 0) return 1;
        if (vctx->cb_result < 0) {
            if (!tt_code_callable(vctx->server_cert_cb)) {
                vctx->cb_result = 0;
            } else {
                STACK_OF(X509) *chain = X509_STORE_CTX_get0_untrusted(xctx);
                if (!chain && ssl) chain = SSL_get_peer_cert_chain(ssl);
                void *cert_ctx = cert ? (void *)tt_tls_cert_context_with_chain(cert, chain) : nullptr;
                /* Per WinLDAP VERIFYSERVERCERT contract, ownership of *ppServerCert transfers to the callback.
                 * Invoked WITHOUT LdapSession::lock held so guest callbacks cannot deadlock or fault under lock. */
                typedef BOOLEAN (CDECL *verify_server_cert_fn)(LDAP_ *, void **);
                BOOLEAN accepted;
                {
                    tt::AppCall ac;
                    accepted = ((verify_server_cert_fn)vctx->server_cert_cb)(&vctx->s->pub, &cert_ctx);
                }
                vctx->cb_result = accepted ? 1 : 0;
            }
        }
        if (!vctx->cb_result) {
            X509_STORE_CTX_set_error(xctx, X509_V_ERR_CERT_REJECTED);
            return 0;
        }
        X509_STORE_CTX_set_error(xctx, X509_V_OK);
        return 1;
    }
    return ok;
}

/* Perform TLS handshake on fd completely WITHOUT LdapSession::lock held. */
static ULONG session_tls_handshake_fd(int fd, LdapSession *s, void *server_cert_cb, void *client_cert_cb,
                                      const std::string &sni_host, int timeout_ms,
                                      SSL_CTX **out_ctx, SSL **out_ssl)
{
    *out_ctx = nullptr;
    *out_ssl = nullptr;
    pthread_once(&g_ldap_ssl_ex_once, init_ldap_ssl_ex);
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) return LDAP_LOCAL_ERROR;
    if (X509_STORE *store = (X509_STORE *)tt_tls_get_x509_store(nullptr))
        SSL_CTX_set_cert_store(ctx, store);
    else
        SSL_CTX_set_default_verify_paths(ctx);
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, ldap_tls_verify_cb);
    if (client_cert_cb)
        SSL_CTX_set_client_cert_cb(ctx, ldap_tls_client_cert_cb);
    SSL_CTX_set_mode(ctx, SSL_MODE_AUTO_RETRY | SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
    SSL *ssl = SSL_new(ctx);
    if (!ssl) { SSL_CTX_free(ctx); return LDAP_LOCAL_ERROR; }
    SSL_set_fd(ssl, fd);
    {
        std::string host = sni_host;
        if (host.size() > 2 && host.front() == '[' && host.back() == ']')
            host = host.substr(1, host.size() - 2);
        if (!host.empty()) {
            unsigned char ip_buf[16];
            bool is_ip = (inet_pton(AF_INET, host.c_str(), ip_buf) == 1 ||
                          inet_pton(AF_INET6, host.c_str(), ip_buf) == 1);
            int ok;
            if (is_ip) {
                ok = X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl), host.c_str());
            } else {
                SSL_set_tlsext_host_name(ssl, host.c_str());
                ok = X509_VERIFY_PARAM_set1_host(SSL_get0_param(ssl), host.c_str(), host.size());
            }
            if (ok != 1) {
                SSL_free(ssl);
                SSL_CTX_free(ctx);
                return LDAP_LOCAL_ERROR;
            }
        }
    }
    LdapTlsVerifyCtx vctx{ s, server_cert_cb, client_cert_cb, -1 };
    if (g_ldap_ssl_ex_idx >= 0) SSL_set_ex_data(ssl, g_ldap_ssl_ex_idx, &vctx);
    int64_t deadline = now_ms() + std::max(timeout_ms, 1000);
    int rc = 0;
    {
        tt::UnwindUndo ctx_undo(ctx, [](void *p) { SSL_CTX_free((SSL_CTX *)p); });
        tt::UnwindUndo ssl_undo(ssl, [](void *p) { SSL_free((SSL *)p); });
        for (;;) {
            ERR_clear_error();
            errno = 0;
            rc = SSL_connect(ssl);
            if (rc == 1) break;
            int saved = errno;
            int se = SSL_get_error(ssl, rc);
            if (se == SSL_ERROR_SYSCALL && rc < 0 && saved == EINTR) {
                if (now_ms() < deadline) continue;
                break;
            }
            if (se == SSL_ERROR_WANT_READ || se == SSL_ERROR_WANT_WRITE) {
                int pr = poll_deadline(fd, se == SSL_ERROR_WANT_READ ? POLLIN : POLLOUT, deadline);
                if (pr > 0) continue;
            }
            break;
        }
    }
    if (g_ldap_ssl_ex_idx >= 0) SSL_set_ex_data(ssl, g_ldap_ssl_ex_idx, nullptr);
    if (rc != 1 || !tt_tls_out_init(ssl)) {
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        /* Win11: LDAPS connect/verify failure returns LDAP_SERVER_DOWN (do_start_tls maps to LDAP_LOCAL_ERROR) */
        return LDAP_SERVER_DOWN;
    }
    *out_ctx = ctx;
    *out_ssl = ssl;
    return LDAP_SUCCESS;
}

enum class Op { Connect, Bind /* anonymous */, BindSimple, BindSasl, StartTls, Search, Other };

/* what a call gets whose connection is gone */
static ULONG session_down(const LdapSession *s) { return s->unbound ? LDAP_USER_CANCELLED : LDAP_SERVER_DOWN; }

static bool session_wait_others_locked(LdapSession *s, int64_t deadline);

struct ConnectUnwind {
    LdapSession *s;
    pid_t self;
    pid_t outer;
    int fd;
    ConnectUnwind *next_retired = nullptr;
};
static ConnectUnwind *retired_conn_unwinds = nullptr;
static void drain_retired_conn_unwinds(void);
TT_RETIRE_DRAIN_HOOK(g_ldap_conn_drain_hook, drain_retired_conn_unwinds)
static void repush_retired_conn_unwinds(void *p)
{
    auto *rem = static_cast<ConnectUnwind *>(p);
    if (!rem) return;
    ConnectUnwind *tail = rem;
    while (tail->next_retired) tail = tail->next_retired;
    ConnectUnwind *h = __atomic_load_n(&retired_conn_unwinds, __ATOMIC_RELAXED);
    do { tail->next_retired = h; }
    while (!__atomic_compare_exchange_n(&retired_conn_unwinds, &h, rem, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_ldap_conn_drain_hook);
}
static void drain_retired_conn_unwinds(void)
{
    if (__builtin_expect(!__atomic_load_n(&retired_conn_unwinds, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_ldap_conn_drain_hook);
        return;
    }
    tt::UnwindUndo repush(nullptr, repush_retired_conn_unwinds, /*at_end=*/true);
    ConnectUnwind *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&retired_conn_unwinds, (ConnectUnwind *)nullptr, __ATOMIC_ACQ_REL);
        repush.held(list);
    }
    while (list) {
        ConnectUnwind *n = nullptr;
        {
            tt::NoStop ns;
            n = list->next_retired;
            repush.held(n);
            list->next_retired = nullptr;
        }
        delete list;
        list = n;
    }
    repush.end();
}

static ULONG session_connect_locked(LdapSession *s, const LDAP_TIMEVAL_ *timeout, Op op)
{
    const pid_t self = tt_current()->tid;
    int ms = timeout_to_ms(timeout, 5000);
    if (ms <= 0) ms = 5000;
    int64_t overall_deadline = now_ms() + ms;
    /* Another thread connects already: its result is for both. (Bug: each made a connection, and all but one were closed again.) */
    bool waited = false;
    while (s->connecting && s->connecting != self && !s->unbound && session_wait_others_locked(s, overall_deadline)) waited = true;
    /* (RECORDED: without LDAP_OPT_AUTO_RECONNECT every call gets 81, a bind too, q1440.ldap.lost.bound.*.AUTO_RECONNECT_off.
     * Inferred: ldap_connect still connects, and a SASL bind, which cannot be repeated, has to come from the program) */
    if (s->unbound || s->dead || (s->lost_bind && !s->stored_bind.is_for(s->host) && (op == Op::Search || op == Op::Other)) ||
        (!s->connected && s->had_connection && !s->auto_reconnect && op != Op::Connect)) {
        ULONG rc = session_down(s);
        set_ldap_err(&s->pub, rc);
        return rc;
    }
    if (s->connected && s->sock >= 0) return LDAP_SUCCESS;
    if (s->tls_ended && s->need_tls) {   /* RECORDED: LDAPS has no new connection behind ldap_stop_tls_s (q1440.ldap_a.stop.LDAPS.*) */
        ULONG rc = s->lost_bind ? LDAP_SERVER_DOWN : LDAP_UNAVAILABLE;
        set_ldap_err(&s->pub, rc);
        return rc;
    }
    if (waited || (s->connecting && s->connecting != self)) { set_ldap_err(&s->pub, LDAP_SERVER_DOWN); return LDAP_SERVER_DOWN; }
    struct Connecting {   /* (the certificate callback may use the session: then the outer one goes on afterwards) */
        LdapSession *s;
        pid_t self, outer = s->connecting;
        Connecting(LdapSession *session, pid_t tid) : s(session), self(tid) { s->connecting = self; }
        ~Connecting() { if (s->connecting == self) s->connecting = outer; pthread_cond_broadcast(&s->cond); }
    } connecting(s, self);

    /* Snapshot connection parameters under s->lock, then release s->lock across blocking DNS/TCP/TLS I/O
     * and any guest VERIFYSERVERCERT / QUERYCLIENTCERT callbacks. Heap-box C++ containers so SEH unwind
     * inside a TLS callback frees them without leaking. */
    struct ConnectState {
        std::string host_str;
        std::string only_server;
        std::vector<std::string> tokens;
        std::string h;
        std::string server;
        std::string conn_host;
        std::string conn_server;
    };
    auto *cst = new (std::nothrow) ConnectState();
    if (!cst) { set_ldap_err(&s->pub, LDAP_NO_MEMORY); return LDAP_NO_MEMORY; }
    struct CstOwner { ConnectState *p; ~CstOwner() { delete p; } } cst_owner{ cst };

    if (!tt::try_str_reserve(cst->host_str, s->host.size())) {
        set_ldap_err(&s->pub, LDAP_NO_MEMORY);
        return LDAP_NO_MEMORY;
    }
    cst->host_str.assign(s->host);
    ULONG port = s->port;
    ULONG version = s->pub.ld_version;
    bool use_ssl = s->use_ssl || s->need_tls;
    bool use_udp = s->use_udp;
    void *server_cert_cb = s->server_cert_cb;
    void *client_cert_cb = s->client_cert_cb;
    /* (a bind of the program itself is for all of the list) */
    const bool is_bind = op == Op::Bind || op == Op::BindSimple || op == Op::BindSasl;
    if (!use_ssl && s->lost_bind && !is_bind) {
        const std::string &os = s->stored_bind.clear_only_at();
        if (!tt::try_str_reserve(cst->only_server, os.size())) {
            set_ldap_err(&s->pub, LDAP_NO_MEMORY);
            return LDAP_NO_MEMORY;
        }
        cst->only_server.assign(os);
    }

    pthread_mutex_unlock(&s->lock);

    size_t i = 0;
    while (i < cst->host_str.size()) {
        while (i < cst->host_str.size() && isspace((unsigned char)cst->host_str[i])) i++;
        size_t j = i;
        while (j < cst->host_str.size() && !isspace((unsigned char)cst->host_str[j])) j++;
        if (j > i) {
            std::string tok;
            if (!tt::try_str_reserve(tok, j - i) || !tt::try_vec_grow(cst->tokens, cst->tokens.size() + 1u)) {
                pthread_mutex_lock(&s->lock);
                set_ldap_err(&s->pub, LDAP_NO_MEMORY);
                return LDAP_NO_MEMORY;
            }
            tok.assign(cst->host_str, i, j - i);
            cst->tokens.push_back(std::move(tok));
        }
        i = j;
    }
    if (cst->tokens.empty()) {
        std::string lh;
        if (!tt::try_str_reserve(lh, 9u) || !tt::try_vec_grow(cst->tokens, 1u)) {
            pthread_mutex_lock(&s->lock);
            set_ldap_err(&s->pub, LDAP_NO_MEMORY);
            return LDAP_NO_MEMORY;
        }
        lh.assign("localhost", 9u);
        cst->tokens.push_back(std::move(lh));
    }

    int conn_fd = -1;
    SSL_CTX *conn_ctx = nullptr;
    SSL *conn_ssl = nullptr;

    {
        tt::UnwindUndo cst_undo(cst, [](void *p) { delete (ConnectState *)p; });
        for (const std::string &tok : cst->tokens) {
            if (now_ms() >= overall_deadline) break;
            cst->h.clear();
            ULONG p = port;
            if (!parse_host_port(tok, port, cst->h, p)) continue;
            cst->server = cst->h + ':' + std::to_string(p);
            if (!cst->only_server.empty() && cst->server != cst->only_server) continue;
            char port_str[16];
            snprintf(port_str, sizeof(port_str), "%u", (unsigned)p);
            struct addrinfo hints = {}, *res = nullptr;
            hints.ai_family = AF_UNSPEC;
            hints.ai_socktype = use_udp ? SOCK_DGRAM : SOCK_STREAM;
            if (getaddrinfo(cst->h.c_str(), port_str, &hints, &res) != 0 || !res) continue;

            int fd = -1;
            for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
                if (now_ms() >= overall_deadline) break;
                fd = socket(ai->ai_family, ai->ai_socktype | SOCK_CLOEXEC | SOCK_NONBLOCK, ai->ai_protocol);
                if (fd < 0) continue;
                int one = 1;
                if (!use_udp) setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
                int rc = connect(fd, ai->ai_addr, ai->ai_addrlen);
                if (rc < 0 && (errno == EINPROGRESS || errno == EINTR)) {
                    int pr = poll_deadline(fd, POLLOUT, overall_deadline);
                    int soerr = 0;
                    socklen_t slen = sizeof(soerr);
                    if (pr > 0 && getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &slen) == 0 && soerr == 0)
                        rc = 0;
                }
                if (rc == 0) break;
                close(fd);
                fd = -1;
            }
            freeaddrinfo(res);

            if (fd >= 0) {
                /* Windows automatically uses TLS on LDAPS ports (636/3269) with LDAPv3 even if LDAP_OPT_SSL is off. */
                bool want_ssl = use_ssl || ((p == LDAP_SSL_PORT_DEFAULT || p == 3269) && version >= LDAP_VERSION3_);
                if (want_ssl && !use_udp) {
                    drain_retired_conn_unwinds();
                    int64_t rem = overall_deadline - now_ms();
                    tt::UnwindUndo conn_undo(nullptr, [](void *p) {
                        auto *u = (ConnectUnwind *)p;
                        if (!u) return;
                        close(u->fd);
                        tt_mutex_lock_plain(&u->s->lock);
                        if (u->s->connecting == u->self) u->s->connecting = u->outer;
                        pthread_cond_broadcast(&u->s->cond);
                        tt_mutex_unlock_plain(&u->s->lock);
                        ConnectUnwind *h = __atomic_load_n(&retired_conn_unwinds, __ATOMIC_RELAXED);
                        do { u->next_retired = h; }
                        while (!__atomic_compare_exchange_n(&retired_conn_unwinds, &h, u, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
                        tt_retire_drain_mark(&g_ldap_conn_drain_hook);
                    }, true);
                    ConnectUnwind *cu = new (std::nothrow) ConnectUnwind{ s, self, connecting.outer, fd };
                    if (!cu) {
                        close(fd);
                        continue;
                    }
                    {
                        tt::NoSuspend ns;
                        conn_undo.held(cu);
                    }
                    ULONG tls_rc = session_tls_handshake_fd(fd, s, server_cert_cb, client_cert_cb, cst->h,
                                                            (int)std::max<int64_t>(rem, 1000),
                                                            &conn_ctx, &conn_ssl);
                    {
                        tt::NoSuspend ns;
                        conn_undo.end();
                    }
                    delete cu;
                    if (tls_rc != LDAP_SUCCESS) {
                        close(fd);
                        continue;
                    }
                }
                conn_fd = fd;
                cst->conn_host = cst->h;
                cst->conn_server = cst->server;
                break;
            }
        }
    }

    pthread_mutex_lock(&s->lock);
    if (s->unbound) {
        if (conn_ssl) SSL_free(conn_ssl);
        if (conn_ctx) SSL_CTX_free(conn_ctx);
        if (conn_fd >= 0) close(conn_fd);
        set_ldap_err(&s->pub, LDAP_USER_CANCELLED);
        return LDAP_USER_CANCELLED;
    }
    if (conn_fd >= 0 && !conn_ssl && !use_udp && (s->use_ssl || s->need_tls)) {   /* LDAP_OPT_SSL was set meanwhile */
        close(conn_fd);
        conn_fd = -1;
    }
    if (conn_fd >= 0) {
        if (s->connected && s->sock >= 0) {
            /* Another one connected first while the lock was dropped (from the callback, or while this thread was suspended). */
            if (conn_ssl) SSL_free(conn_ssl);
            if (conn_ctx) SSL_CTX_free(conn_ctx);
            close(conn_fd);
            set_ldap_err(&s->pub, LDAP_SUCCESS);
            return LDAP_SUCCESS;
        }
        s->sock = conn_fd;
        s->sock_gen++;
        s->pub.ld_sb.sb_sd = (UINT_PTR)conn_fd;
        s->connected_host = std::move(cst->conn_host);
        s->conn_hosts = std::move(cst->host_str);
        s->conn_server = std::move(cst->conn_server);
        s->ssl_ctx = conn_ctx;
        s->ssl = conn_ssl;
        if (conn_ssl) s->use_ssl = s->need_tls = true;
        s->connected = true;
        s->repaired = std::exchange(s->had_connection, true) && s->lost_bind && !is_bind && !use_udp;
        s->tls_ended = s->lost = false;
        set_ldap_err(&s->pub, LDAP_SUCCESS);
        return LDAP_SUCCESS;
    }
    set_ldap_err(&s->pub, LDAP_SERVER_DOWN);
    return LDAP_SERVER_DOWN;
}

/* what TerminateThread ended gives nothing back (a suspended reader only stands in for the others: the next one takes over) */
static bool session_drop_ended_locked(LdapSession *s)
{
    bool dropped = false;
    if (s->needs_transport_cleanup) { session_close_transport_locked(s, false); dropped = true; }
    if (s->reader && tt_thread_tid_stopped(s->reader, true)) { s->reader = 0; dropped = true; }
    if (s->connecting && tt_thread_tid_stopped(s->connecting, true)) { s->connecting = 0; dropped = true; }
    if (s->writer && tt_thread_tid_stopped(s->writer, false)) {   /* perhaps half a request went out */
        s->writer = 0;
        session_close_transport_locked(s);
        dropped = true;
    }
    if (s->exclusive_fid && !s->handshake && s->exclusive_tid && tt_thread_tid_stopped(s->exclusive_tid, false)) { session_release_locked(s); dropped = true; }
    for (auto it = s->waiting.begin(); it != s->waiting.end();) {
        if (it->second.tid && tt_thread_tid_stopped(it->second.tid, false)) { it = s->waiting.erase(it); dropped = true; }
        else ++it;
    }
    return dropped;
}

/* Waits for the other threads of the session (s->lock held). false: the deadline has passed (negative: none) */
static bool session_wait_others_locked(LdapSession *s, int64_t deadline)
{
    if (session_drop_ended_locked(s)) return true;
    if (!tt_cond_wait_look(&s->cond, &s->lock, deadline < 0 ? -1 : deadline * 1000000)) return false;
    session_drop_ended_locked(s);
    return true;
}

static bool session_gone_locked(const LdapSession *s, uint64_t gen) { return s->sock < 0 || s->sock_gen != gen; }

/* waits without s->lock until the socket is ready or the deadline has passed; the caller looks at session_gone_locked */
static void session_poll_unlocked(LdapSession *s, short events, int64_t deadline)
{
    int fd = fcntl(s->sock, F_DUPFD_CLOEXEC, 0);   /* the session's own may be closed and its number reused */
    int64_t from = now_ms();
    pthread_mutex_unlock(&s->lock);
    if (fd >= 0) {
        poll_deadline(fd, events, deadline);
        close(fd);
    } else {
        struct timespec nap = { 0, 10000000 };   /* no descriptor left: look again */
        nanosleep(&nap, nullptr);
    }
    pthread_mutex_lock(&s->lock);
    int64_t now = now_ms();
    if (now - from >= 2) s->lock_since = now;   /* (when it was ready at once nobody else got the lock) */
}

/* While data goes in or out without a pause: lets the others have s->lock now and then (an unlock alone does not, the waiting
 * thread wakes up too late). The caller looks at session_gone_locked. */
static void session_share_lock(LdapSession *s)
{
    if (now_ms() - s->lock_since < 5) return;
    pthread_mutex_unlock(&s->lock);
    struct timespec nap = { 0, 100000 };
    nanosleep(&nap, nullptr);
    pthread_mutex_lock(&s->lock);
    s->lock_since = now_ms();
}

/* the length of the message at p as far as the bytes there tell it */
static ULONG ldap_message_need(const uint8_t *p, size_t have, size_t *need)
{
    *need = 2;
    if (have && p[0] != 0x30) return LDAP_DECODING_ERROR;
    if (have < 2) return LDAP_SUCCESS;
    size_t body = p[1];
    if (body & 0x80u) {
        unsigned nbytes = p[1] & 0x7Fu;
        if (nbytes == 0 || nbytes > 4) return LDAP_DECODING_ERROR;
        *need = 2 + nbytes;
        if (have < *need) return LDAP_SUCCESS;
        body = 0;
        for (unsigned i = 0; i < nbytes; i++) body = (body << 8) | p[2 + i];
    }
    if (!tt::checked_add(*need, body, need)) return LDAP_RESULTS_TOO_LARGE;
    return LDAP_SUCCESS;
}

/* Reads once into s->in (unwrapping RFC 4422 SASL frames when active). LDAP_TIMEOUT: nothing there now */
static ULONG session_fill_locked(LdapSession *s, short *events)
{
    if (s->in_pos) { s->in.erase(s->in.begin(), s->in.begin() + (ptrdiff_t)s->in_pos); s->in_pos = 0; }
    const bool sasl_sec = !s->use_udp && s->has_sspi_ctx && (s->sasl_wrap_sign || s->sasl_wrap_encrypt);
    std::vector<uint8_t> &dst = sasl_sec ? s->sasl_raw_in : s->in;
    size_t old = dst.size(), need = 0, want = s->use_udp ? 65535 : 16384;
    if (!sasl_sec && !s->use_udp && !s->ssl && ldap_message_need(dst.data(), old, &need) == LDAP_SUCCESS && need > old + want)
        want = std::min<size_t>(need - old, 262144);
    if (!ber_check_capacity(dst, want)) return LDAP_NO_MEMORY;
    dst.resize(old + want);
    ssize_t n;
    for (;;) {
        *events = POLLIN;
        bool again, tls_over = false;
        if (s->ssl) {
            ERR_clear_error();
            errno = 0;
            n = SSL_read(s->ssl, dst.data() + old, (int)want);
            int saved = errno, se = n > 0 ? SSL_ERROR_NONE : SSL_get_error(s->ssl, (int)n);
            if (se == SSL_ERROR_SYSCALL && n < 0 && saved == EINTR) continue;
            int out = tt_tls_flush(s->ssl);   /* the answer to a KeyUpdate, or what a writer has left there */
            again = se == SSL_ERROR_WANT_READ && out >= 0;
            if (!out) *events |= POLLOUT;
            tls_over = se == SSL_ERROR_ZERO_RETURN && (SSL_get_shutdown(s->ssl) & SSL_SENT_SHUTDOWN);
        } else {
            n = recv(s->sock, dst.data() + old, want, 0);
            if (n < 0 && errno == EINTR) continue;
            again = n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK);
        }
        if (n > 0) break;
        dst.resize(old);
        if (again) return LDAP_TIMEOUT;
        if (tls_over) {   /* ldap_stop_tls_s and the server's answer to it: from here on the connection is in clear text */
            session_free_tls_locked(s);
            s->in.clear();
            s->sasl_raw_in.clear();
            pthread_cond_broadcast(&s->cond);
            return LDAP_SUCCESS;
        }
        session_close_transport_locked(s);
        return LDAP_SERVER_DOWN;
    }
    dst.resize(old + (size_t)n);
    if (sasl_sec) {
        if (!sasl_unwrap_in_locked(s)) {
            session_close_transport_locked(s);
            return LDAP_LOCAL_ERROR;
        }
    } else if (s->use_udp && (ldap_message_need(s->in.data(), (size_t)n, &need) != LDAP_SUCCESS || need > (size_t)n)) {
        s->in.clear();   /* CLDAP: a datagram is one message or nothing */
    }
    return LDAP_SUCCESS;
}

/* ---- RFC 4515 LDAP Search Filter Parser -> RFC 4511 BER Filter ---- */

static std::string unescape_filter_val(const std::string &s)
{
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); i++) {
        if (s[i] == '\\' && i + 2 < s.size()) {
            int hi = tt_hex_val(static_cast<unsigned char>(s[i + 1]));
            int lo = tt_hex_val(static_cast<unsigned char>(s[i + 2]));
            if (hi >= 0 && lo >= 0) {
                out.push_back((char)((hi << 4) | lo));
                i += 2;
                continue;
            }
        }
        out.push_back(s[i]);
    }
    return out;
}

static bool encode_filter_rec(const std::string &f, size_t &pos, int depth, std::vector<uint8_t> &out)
{
    if (depth > (int)BER_MAX_DEPTH || pos >= f.size()) return false;
    while (pos < f.size() && isspace((unsigned char)f[pos])) pos++;
    bool paren = false;
    if (pos < f.size() && f[pos] == '(') { paren = true; pos++; }
    if (pos >= f.size()) return false;

    auto consume_close = [&]() -> bool {
        if (!paren) return true;
        if (pos >= f.size() || f[pos] != ')') return false;
        pos++;
        return true;
    };

    if (f[pos] == '&' || f[pos] == '|') {
        ULONG tag = (f[pos] == '&') ? 0xA0 : 0xA1;
        pos++;
        std::vector<uint8_t> inner;
        int count = 0;
        while (pos < f.size() && f[pos] != ')') {
            if (!encode_filter_rec(f, pos, depth + 1, inner)) return false;
            count++;
        }
        if (count == 0 || !consume_close()) return false;
        return ber_wrap_constructed(out, tag, inner);
    }
    if (f[pos] == '!') {
        pos++;
        std::vector<uint8_t> inner;
        if (!encode_filter_rec(f, pos, depth + 1, inner)) return false;
        if (!consume_close()) return false;
        return ber_wrap_constructed(out, 0xA2, inner);
    }

    size_t start = pos;
    while (pos < f.size() && f[pos] != ')' && f[pos] != '(') pos++;
    std::string item = f.substr(start, pos - start);
    if (!consume_close() || item.empty()) return false;

    size_t eq = item.find('=');
    if (eq == std::string::npos || eq == 0) return false;

    ULONG op_tag = 0xA3;
    size_t attr_end = eq;
    if (item[eq - 1] == '~') { op_tag = 0xA8; attr_end = eq - 1; }
    else if (item[eq - 1] == '>') { op_tag = 0xA5; attr_end = eq - 1; }
    else if (item[eq - 1] == '<') { op_tag = 0xA6; attr_end = eq - 1; }
    else if (item[eq - 1] == ':') { op_tag = 0xA9; attr_end = eq - 1; }

    std::string attr = item.substr(0, attr_end);
    std::string val = item.substr(eq + 1);
    if (attr.empty()) return false;

    if (op_tag == 0xA3 && val == "*") return ber_write_octets(out, 0x87, attr);
    if (op_tag == 0xA3 && val.find('*') != std::string::npos) {
        std::vector<uint8_t> inner, subs;
        if (!ber_write_octets(inner, 0x04, attr)) return false;
        size_t p = 0;
        bool first = true;
        while (p <= val.size()) {
            size_t star = val.find('*', p);
            std::string part = (star == std::string::npos) ? val.substr(p) : val.substr(p, star - p);
            if (!part.empty()) {
                ULONG stag = first ? 0x80 : (star == std::string::npos ? 0x82 : 0x81);
                if (!ber_write_octets(subs, stag, unescape_filter_val(part))) return false;
            }
            first = false;
            if (star == std::string::npos) break;
            p = star + 1;
        }
        return ber_wrap_constructed(inner, 0x30, subs) && ber_wrap_constructed(out, 0xA4, inner);
    }
    if (op_tag == 0xA9) {
        std::vector<uint8_t> inner;
        bool dn_attrs = false;
        std::string type_part, rule_part;
        size_t c1 = attr.find(':');
        if (c1 == std::string::npos) {
            type_part = attr;
        } else {
            type_part = attr.substr(0, c1);
            std::string rest = attr.substr(c1 + 1);
            if (rest.rfind("dn:", 0) == 0) { dn_attrs = true; rule_part = rest.substr(3); }
            else if (rest == "dn") { dn_attrs = true; }
            else { rule_part = rest; }
        }
        if (!rule_part.empty() && !ber_write_octets(inner, 0x81, rule_part)) return false;
        if (!type_part.empty() && !ber_write_octets(inner, 0x82, type_part)) return false;
        if (!ber_write_octets(inner, 0x83, unescape_filter_val(val))) return false;
        if (dn_attrs && !ber_write_bool(inner, 0x84, true)) return false;
        return ber_wrap_constructed(out, 0xA9, inner);
    }

    std::vector<uint8_t> inner;
    return ber_write_octets(inner, 0x04, attr) &&
           ber_write_octets(inner, 0x04, unescape_filter_val(val)) &&
           ber_wrap_constructed(out, op_tag, inner);
}

static bool encode_ldap_filter(const std::string &filter, std::vector<uint8_t> &out)
{
    std::string f = filter.empty() ? "(objectClass=*)" : filter;
    size_t pos = 0;
    if (!encode_filter_rec(f, pos, 0, out)) return false;
    while (pos < f.size() && isspace((unsigned char)f[pos])) pos++;
    return pos == f.size();
}

/* ---- RFC 4511 Message Encoding & Decoding ---- */

static bool append_controls_ber(std::vector<uint8_t> &msg_body, const std::vector<ParsedControl> &ctrls)
{
    if (ctrls.empty()) return true;
    std::vector<uint8_t> all;
    for (const auto &c : ctrls) {
        std::vector<uint8_t> item;
        if (!ber_write_octets(item, 0x04, c.oid)) return false;
        if (c.critical && !ber_write_bool(item, 0x01, true)) return false;
        if (!c.value.empty() && !ber_write_tlv(item, 0x04, c.value.data(), c.value.size())) return false;
        if (!ber_wrap_constructed(all, 0x30, item)) return false;
    }
    return ber_wrap_constructed(msg_body, 0xA0, all);
}

static bool wrap_ldap_message(ULONG msgid, ULONG op_tag, const std::vector<uint8_t> &op_body,
                              const std::vector<ParsedControl> &ctrls, std::vector<uint8_t> &msg_out)
{
    std::vector<uint8_t> head, tail;
    if (op_body.size() > UINT32_MAX || !ber_write_int(head, 0x02, (int64_t)msgid) || !append_controls_ber(tail, ctrls)) return false;
    if (!ber_check_capacity(head, 16)) return false;
    ber_append_tag(head, op_tag);
    ber_append_len(head, op_body.size());
    size_t size = 0, need = 0;
    if (!tt::checked_add(head.size(), op_body.size(), &size) ||
        !tt::checked_add(size, tail.size(), &size) ||
        size > UINT32_MAX ||
        !tt::checked_add(size, (size_t)10, &need))
        return false;
    msg_out.clear();
    if (!ber_check_capacity(msg_out, need)) return false;
    msg_out.reserve(need);   /* (what grows leaves copies of a password behind) */
    ber_append_tag(msg_out, 0x30);
    ber_append_len(msg_out, size);
    msg_out.insert(msg_out.end(), head.begin(), head.end());
    msg_out.insert(msg_out.end(), op_body.begin(), op_body.end());
    msg_out.insert(msg_out.end(), tail.begin(), tail.end());
    return true;
}

static bool parse_ldap_result_fields(const uint8_t *data, size_t len, MsgData &md)
{
    size_t pos = 0;
    ULONG tag = 0;
    size_t elen = 0, vpos = 0;
    if (!ber_read_tag_len(data, len, pos, &tag, &elen, &vpos)) return false;
    int64_t rc = 0;
    if (!ber_decode_int(data + vpos, elen, &rc)) return false;
    md.result_code = (ULONG)rc;
    pos = vpos + elen;
    if (!ber_read_tag_len(data, len, pos, &tag, &elen, &vpos)) return false;
    md.matched_dn.assign((const char *)(data + vpos), elen);
    pos = vpos + elen;
    if (!ber_read_tag_len(data, len, pos, &tag, &elen, &vpos)) return false;
    md.error_msg.assign((const char *)(data + vpos), elen);
    pos = vpos + elen;
    while (pos < len) {
        if (!ber_read_tag_len(data, len, pos, &tag, &elen, &vpos)) return false;
        if (tag == 0xA3) {
            size_t rp = vpos, rend = vpos + elen;
            while (rp < rend) {
                ULONG rtag = 0; size_t rlen = 0, rvpos = 0;
                if (!ber_read_tag_len(data, rend, rp, &rtag, &rlen, &rvpos)) return false;
                md.referrals.emplace_back((const char *)(data + rvpos), rlen);
                rp = rvpos + rlen;
            }
        } else if (tag == 0x87 || tag == 0x8B) {
            md.ext_val.assign(data + vpos, data + vpos + elen);
            md.has_ext_val = true;
        } else if (tag == 0x8A) {
            md.ext_oid.assign((const char *)(data + vpos), elen);
        }
        pos = vpos + elen;
    }
    return true;
}

static bool parse_ldap_ber_message(const std::vector<uint8_t> &raw, MsgData &md)
{
    ULONG seq_tag = 0; size_t seq_len = 0, seq_vpos = 0;
    if (!ber_read_tag_len(raw.data(), raw.size(), 0, &seq_tag, &seq_len, &seq_vpos) || seq_tag != 0x30)
        return false;
    size_t seq_end = seq_vpos + seq_len;
    size_t pos = seq_vpos;

    ULONG id_tag = 0; size_t id_len = 0, id_vpos = 0;
    if (!ber_read_tag_len(raw.data(), seq_end, pos, &id_tag, &id_len, &id_vpos) || id_tag != 0x02)
        return false;
    int64_t msgid = 0;
    if (!ber_decode_int(raw.data() + id_vpos, id_len, &msgid)) return false;
    md.msgid = (ULONG)msgid;
    pos = id_vpos + id_len;

    ULONG op_tag = 0; size_t op_len = 0, op_vpos = 0;
    if (!ber_read_tag_len(raw.data(), seq_end, pos, &op_tag, &op_len, &op_vpos))
        return false;
    md.msgtype = op_tag;
    const uint8_t *op_data = raw.data() + op_vpos;

    if (op_tag == LDAP_RES_SEARCH_ENTRY_) {
        size_t ep = 0;
        ULONG dtag = 0; size_t dlen = 0, dvpos = 0;
        if (!ber_read_tag_len(op_data, op_len, ep, &dtag, &dlen, &dvpos)) return false;
        md.dn.assign((const char *)(op_data + dvpos), dlen);
        ep = dvpos + dlen;
        ULONG atag = 0; size_t alen = 0, avpos = 0;
        if (ber_read_tag_len(op_data, op_len, ep, &atag, &alen, &avpos)) {
            size_t ap = avpos, aend = avpos + alen;
            while (ap < aend) {
                ULONG ptag = 0; size_t plen = 0, pvpos = 0;
                if (!ber_read_tag_len(op_data, aend, ap, &ptag, &plen, &pvpos)) return false;
                size_t ip = pvpos, iend = pvpos + plen;
                ULONG ntag = 0; size_t nlen = 0, nvpos = 0;
                if (!ber_read_tag_len(op_data, iend, ip, &ntag, &nlen, &nvpos)) return false;
                ParsedAttr pa;
                pa.name.assign((const char *)(op_data + nvpos), nlen);
                ip = nvpos + nlen;
                ULONG vstag = 0; size_t vslen = 0, vsvpos = 0;
                if (ber_read_tag_len(op_data, iend, ip, &vstag, &vslen, &vsvpos)) {
                    size_t vp = vsvpos, vend = vsvpos + vslen;
                    while (vp < vend) {
                        ULONG vtag = 0; size_t vlen = 0, vvpos = 0;
                        if (!ber_read_tag_len(op_data, vend, vp, &vtag, &vlen, &vvpos)) return false;
                        pa.vals.emplace_back(op_data + vvpos, op_data + vvpos + vlen);
                        vp = vvpos + vlen;
                    }
                }
                md.attrs.push_back(std::move(pa));
                ap = pvpos + plen;
            }
        }
    } else if (op_tag == LDAP_RES_REFERRAL_) {
        size_t rp = 0;
        while (rp < op_len) {
            ULONG rtag = 0; size_t rlen = 0, rvpos = 0;
            if (!ber_read_tag_len(op_data, op_len, rp, &rtag, &rlen, &rvpos)) return false;
            md.referrals.emplace_back((const char *)(op_data + rvpos), rlen);
            rp = rvpos + rlen;
        }
    } else {
        /* M3: check parse_ldap_result_fields return value */
        if (!parse_ldap_result_fields(op_data, op_len, md)) return false;
    }

    pos = op_vpos + op_len;
    if (pos < seq_end) {
        ULONG ctag = 0; size_t clen = 0, cvpos = 0;
        if (ber_read_tag_len(raw.data(), seq_end, pos, &ctag, &clen, &cvpos) && ctag == 0xA0) {
            size_t cp = cvpos, cend = cvpos + clen;
            while (cp < cend) {
                ULONG item_tag = 0; size_t item_len = 0, item_vpos = 0;
                if (!ber_read_tag_len(raw.data(), cend, cp, &item_tag, &item_len, &item_vpos)) break;
                size_t ip = item_vpos, iend = item_vpos + item_len;
                ParsedControl pc;
                ULONG ftag = 0; size_t flen = 0, fvpos = 0;
                if (ber_read_tag_len(raw.data(), iend, ip, &ftag, &flen, &fvpos)) {
                    pc.oid.assign((const char *)(raw.data() + fvpos), flen);
                    ip = fvpos + flen;
                    while (ip < iend) {
                        if (!ber_read_tag_len(raw.data(), iend, ip, &ftag, &flen, &fvpos)) break;
                        if (ftag == 0x01 && flen >= 1) pc.critical = raw[fvpos] != 0;
                        else if (ftag == 0x04) pc.value.assign(raw.data() + fvpos, raw.data() + fvpos + flen);
                        ip = fvpos + flen;
                    }
                    md.controls.push_back(std::move(pc));
                }
                cp = item_vpos + item_len;
            }
        }
    }
    return true;
}

static std::string ctrl_oid(const char *oid, bool *ok) { return acp_to_utf8_safe(oid, ok); }
static std::string ctrl_oid(const WCHAR *oid, bool *ok) { return wide_to_utf8_safe(oid, ok); }
template <typename Control>
static bool extract_controls(Control **ctrls, std::vector<ParsedControl> &out)
{
    out.clear();
    if (!ctrls) return true;
    for (size_t i = 0; ; i++) {
        Control *p = nullptr, c;
        /* Non-clamped fault-safe copy: host-calloc LDAPControl* / LDAPControl** may exceed 2 GiB on non-LAA i386 */
        if (!ptr_arr_slot(ctrls, i, &p)) return false;
        if (!p) return true;
        BERVAL_ v;
        bool ok = true;
        if (!tt_peek_copy(&c, p, sizeof(c)) || !berval_read(&c.ldctl_value, v)) return false;
        ParsedControl pc;
        pc.oid = ctrl_oid(c.ldctl_oid, &ok);
        if (!ok) return false;
        pc.critical = c.ldctl_iscritical != 0;
        if (v.bv_len) {
            if (!tt::try_alloc_probe(v.bv_len)) return false;
            pc.value.assign((const uint8_t *)v.bv_val, (const uint8_t *)v.bv_val + v.bv_len);
        }
        out.push_back(std::move(pc));
    }
}

/* Hands the complete messages in s->in to the requests they answer; one without an id goes to msgid (0: none reads) */
static ULONG session_dispatch_locked(LdapSession *s, ULONG msgid)
{
    std::vector<uint8_t> raw;
    bool others = false;
    ULONG rc;
    for (;;) {
        size_t have = s->in.size() - s->in_pos, need = 0;
        rc = ldap_message_need(s->in.data() + s->in_pos, have, &need);
        if (rc != LDAP_SUCCESS) { session_close_transport_locked(s); break; }   /* the next one cannot be found */
        if (have < need) break;
        if (have == need && !s->in_pos) {
            raw.swap(s->in);
            s->in.clear();
        } else {
            if (!tt::try_vec_grow(raw, need)) { rc = LDAP_NO_MEMORY; break; }
            raw.assign(s->in.begin() + (ptrdiff_t)s->in_pos, s->in.begin() + (ptrdiff_t)(s->in_pos + need));
            s->in_pos += need;
            if (s->use_udp) { s->in.clear(); s->in_pos = 0; }
        }
        MsgData *md = new (std::nothrow) MsgData();
        if (!md) { rc = LDAP_NO_MEMORY; break; }
        if (!parse_ldap_ber_message(raw, *md)) {
            delete md;
            if (s->use_udp) continue;
            rc = LDAP_DECODING_ERROR;
            break;
        }
        /* (a message without an id, such as a notice of disconnection, is no answer to StartTLS) */
        const ULONG id = md->msgid || s->start_tls == LdapSession::StartTls::Asked ? md->msgid : msgid;
        /* An answer is one only on the connection its request went out on. (Bug: a yes from another server, with the id of a bind
         * that was lost with its connection, counted for that bind, and the password went to that server.) */
        const auto find = [&](ULONG n) {
            auto it = s->waiting.find(n);
            return it != s->waiting.end() && it->second.gen != s->sock_gen ? s->waiting.end() : it;
        };
        auto to = md->msgtype == LDAP_RES_BIND_ ? find(0) : s->waiting.end();   /* (session_rebind_locked) */
        if (to == s->waiting.end() && (to = find(id)) == s->waiting.end() && s->waiting.count(id)) { delete md; continue; }
        if (md->msgtype == LDAP_RES_BIND_) {   /* (also one whose call has given up: then it cannot be repeated) */
            const bool known = to != s->waiting.end();
            s->lost_bind = false;
            s->bound = md->result_code == LDAP_SUCCESS && (!known || to->second.named);
            if (known) {
                if (s->bound) s->stored_bind = s->repaired ? StoredBind() : to->second.bind;   /* (nobody would send it again) */
                to->second.bind.forget();   /* (its answer may wait long for ldap_result) */
            }
        }
        if (to != s->waiting.end() && !to->second.done) {
            LdapWaiter &w = to->second;
            if (!tt::try_deque_push_ok(w.got)) {
                delete md;
                rc = LDAP_NO_MEMORY;
                break;
            }
            others |= to->first != msgid;
            w.done = !w.search || is_search_result(md);
            w.got.push_back(md);
        } else {
            delete md;   /* a request that was given up */
        }
    }
    if (others) pthread_cond_broadcast(&s->cond);
    return rc;
}

/* Sends what is in s->out as far as the socket takes it. 1: all of it is out, 0: the socket is full, -1: the connection is gone */
static int session_flush_out_locked(LdapSession *s)
{
    for (;;) {
        if (int r = s->ssl ? tt_tls_flush(s->ssl) : 1; r <= 0) return r;
        if (s->out.empty()) return 1;
        ssize_t n;
        if (s->ssl) {
            size_t chunk = s->out_inflight ? std::min(s->out_inflight, s->out.size()) : std::min(s->out.size(), (size_t)16384);
            ERR_clear_error();
            errno = 0;
            n = SSL_write(s->ssl, s->out.data(), (int)chunk);
            int saved = errno;
            if (n <= 0) {
                int se = SSL_get_error(s->ssl, (int)n);
                if (se == SSL_ERROR_SYSCALL && n < 0 && saved == EINTR) continue;
                if (se == SSL_ERROR_WANT_READ || se == SSL_ERROR_WANT_WRITE) {
                    s->out_inflight = chunk;
                    return 0;
                }
                s->out_inflight = 0;
                return -1;
            }
            s->out_inflight = 0;
        } else {
            n = send(s->sock, s->out.data(), s->out.size(), MSG_NOSIGNAL);
            if (n < 0 && errno == EINTR) continue;
            if (n < 0) return errno == EAGAIN || errno == EWOULDBLOCK ? 0 : -1;
        }
        s->out.erase(s->out.begin(), s->out.begin() + n);
    }
}

/* Tells the server that nobody waits for this reply. Never waits: what cannot go out now goes before the next request. */
static void session_abandon_locked(LdapSession *s, ULONG msgid)
{
    if (!s->connected || s->sock < 0) return;
    std::vector<uint8_t> op, body, wire;
    if (!ber_check_capacity(op, 16)) return;
    ber_encode_int_bytes(op, (int64_t)msgid);
    if (!ber_write_int(body, 0x02, (int64_t)s->next_msgid++)) return;
    if (!ber_check_capacity(body, 1 + op.size())) return;
    body.push_back(0x50);
    body.insert(body.end(), op.begin(), op.end());
    if (!ber_wrap_constructed(wire, 0x30, body)) return;
    if (s->use_udp) {
        ssize_t n;
        do { n = send(s->sock, wire.data(), wire.size(), MSG_NOSIGNAL); } while (n < 0 && errno == EINTR);
        return;
    }
    if (s->has_sspi_ctx && (s->sasl_wrap_sign || s->sasl_wrap_encrypt)) {
        std::vector<uint8_t> framed;
        if (!sasl_wrap_pdu_locked(s, wire.data(), wire.size(), framed)) return;
        wire.swap(framed);
    }
    size_t total = 0;
    if (!tt::checked_add(s->out.size(), wire.size(), &total) || !tt::try_vec_grow(s->out, total)) return;
    s->out.insert(s->out.end(), wire.begin(), wire.end());
    if (!s->writer && !s->exclusive_fid && session_flush_out_locked(s) < 0) session_close_transport_locked(s);
}

/* Sends one message (the caller has seen that there is no s->writer). start_deadline: until when its first byte must go out, the session's
 * send timeout is for all of it. */
static ULONG session_send_all_locked(LdapSession *s, const uint8_t *buf, size_t len, int64_t start_deadline)
{
    const uint64_t gen = s->sock_gen;
    const pid_t self = tt_current()->tid;
    int64_t send_ms = 30000;
    if (s->send_timeout) {
        uint64_t tmp = 0;
        send_ms = (tt::checked_mul((uint64_t)s->send_timeout, (uint64_t)1000, &tmp) && tmp <= (uint64_t)INT64_MAX)
                      ? (int64_t)tmp : INT64_MAX;
    }
    int64_t now0 = now_ms();
    int64_t send_deadline = (send_ms > INT64_MAX - now0) ? INT64_MAX : (now0 + send_ms);
    start_deadline = std::min(start_deadline, send_deadline);
    s->writer = self;
    s->lock_since = now_ms();
    ULONG rc = LDAP_SUCCESS;
    size_t off = 0;
    bool begun = false;
    bool out_flushed = false;
    std::vector<uint8_t> sasl_framed;
    for (;;) {
        ssize_t n = 0;
        short events = POLLOUT;
        int out = out_flushed ? (s->ssl ? tt_tls_flush(s->ssl) : 1) : session_flush_out_locked(s);
        bool again = out == 0;
        if (out > 0 && !out_flushed) {
            out_flushed = true;
            if (!s->use_udp && s->has_sspi_ctx && (s->sasl_wrap_sign || s->sasl_wrap_encrypt)) {
                if (!sasl_wrap_pdu_locked(s, buf, len, sasl_framed)) {
                    session_close_transport_locked(s);
                    rc = LDAP_LOCAL_ERROR;
                    break;
                }
                buf = sasl_framed.data();
                len = sasl_framed.size();
            }
        }
        if (s->ssl) {
            if (out > 0) {
                if (off == len) break;
                ERR_clear_error();
                errno = 0;
                n = SSL_write(s->ssl, buf + off, (int)std::min(len - off, (size_t)65536));
                int saved = errno;
                begun = true;   /* also when nothing was accepted: a part of the record may be out */
                if (n <= 0) {
                    int se = SSL_get_error(s->ssl, (int)n);
                    if (se == SSL_ERROR_SYSCALL && n < 0 && saved == EINTR) continue;
                    if (se == SSL_ERROR_WANT_READ) {   /* a renegotiation */
                        int fl = tt_tls_flush(s->ssl);
                        again = fl >= 0;
                        events = (fl == 0) ? (short)(POLLIN | POLLOUT) : POLLIN;
                    } else if (se == SSL_ERROR_WANT_WRITE) {
                        again = tt_tls_flush(s->ssl) >= 0;
                        events = POLLOUT;
                    }
                }
            }
        } else if (out > 0) {
            if (off == len) break;
            n = send(s->sock, buf + off, len - off, MSG_NOSIGNAL);
            if (n < 0 && errno == EINTR) continue;
            again = n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK);
        }
        if (n > 0 && !(s->use_udp && (size_t)n != len)) {
            off += (size_t)n;
            begun = true;
            session_share_lock(s);
            if (session_gone_locked(s, gen)) { rc = session_down(s); break; }
            continue;
        }
        if (!again) {
            session_close_transport_locked(s);
            rc = LDAP_SERVER_DOWN;
            break;
        }
        int64_t now = now_ms(), deadline = begun && !s->unbound ? send_deadline : start_deadline;
        if (now >= deadline) {
            if (begun || !sasl_framed.empty()) session_close_transport_locked(s);   /* half a request or wrapped SASL seq/RC4 state: stream is out of step */
            rc = LDAP_TIMEOUT;
            break;
        }
        /* a server that sends before it reads on waits for a reader: without another one, this thread is it */
        bool reads = !s->reader && !s->use_udp;
        if (reads) {
            short more;
            s->reader = self;
            ULONG got = session_fill_locked(s, &more);
            if (got == LDAP_SUCCESS) session_dispatch_locked(s, 0);
            else if (got == LDAP_TIMEOUT) session_poll_unlocked(s, events | more, deadline);
            if (s->reader == self) s->reader = 0;
            pthread_cond_broadcast(&s->cond);
        } else {
            /* (in slices: the reader may leave, or take the bytes that TLS waits for) */
            session_poll_unlocked(s, events, std::min(deadline, now + 50));
        }
        if (!session_gone_locked(s, gen)) session_share_lock(s);
        if (session_gone_locked(s, gen)) { rc = session_down(s); break; }
    }
    if (rc == LDAP_SUCCESS && !s->exclusive_fid && session_flush_out_locked(s) < 0) session_close_transport_locked(s);
    if (s->writer == self) s->writer = 0;
    pthread_cond_broadcast(&s->cond);
    return rc;
}

/* CLDAP: sends again what is due. When to look again, at the latest at until */
static int64_t session_resend_locked(LdapSession *s, int64_t now, int64_t until)
{
    for (auto &[id, w] : s->waiting) {
        if (!w.tries || w.done || session_gone_locked(s, w.gen)) continue;   /* (a new connection may be to another server) */
        if (now >= w.resend_at) {
            ssize_t n;
            do { n = send(s->sock, w.wire.data(), w.wire.size(), MSG_NOSIGNAL); } while (n < 0 && errno == EINTR);
            w.tries--;
            w.resend_at = now + w.resend_ms;
        }
        until = std::min(until, w.resend_at);
    }
    return until;
}

/* Reads, or lets another thread read, until ready() (msgid: whom a message without an id is for) */
template <typename Ready>
static ULONG session_wait_reply_locked(LdapSession *s, ULONG msgid, uint64_t gen, int64_t deadline, Ready ready)
{
    const pid_t self = tt_current()->tid;
    for (bool looked = false;;) {   /* (once even without any time) */
        if (ready()) return LDAP_SUCCESS;
        if (session_gone_locked(s, gen)) return session_down(s);
        int64_t now = now_ms(), until = deadline;
        if (looked && now >= deadline) return LDAP_TIMEOUT;   /* (half a reply stays: the next call reads the rest and throws it away) */
        if (s->use_udp) until = session_resend_locked(s, now, deadline);
        if (s->reader) {
            session_wait_others_locked(s, until);
            looked = true;
            continue;
        }
        s->reader = self;
        ULONG rc = session_dispatch_locked(s, msgid);
        while (rc == LDAP_SUCCESS && !ready() && (!looked || now_ms() < until)) {
            short events;
            looked = true;
            rc = session_fill_locked(s, &events);
            if (rc == LDAP_SUCCESS) {
                rc = session_dispatch_locked(s, msgid);
            } else if (rc == LDAP_TIMEOUT) {
                rc = LDAP_SUCCESS;
                session_poll_unlocked(s, events, until);
            }
            if (rc != LDAP_SUCCESS || session_gone_locked(s, gen)) break;
            session_share_lock(s);
            if (session_gone_locked(s, gen)) break;
        }
        if (s->reader == self) s->reader = 0;
        pthread_cond_broadcast(&s->cond);   /* the next one reads, or finds its reply */
        if (rc != LDAP_SUCCESS && !ready()) return rc;   /* (a reply that came whole before it counts) */
    }
}

/* What the server has sent meanwhile, above all its end, which gives this request a new connection (Windows reads all the time and
 * knows it already: RECORDED, q1440.ldap.lost.bound.compare). A few steps only: a server may send without a pause. */
static void session_catch_up_locked(LdapSession *s)
{
    short events;
    for (int i = 0; i < 16 && !s->use_udp && !s->reader && s->sock >= 0 && tt_poll_fd_eintr(s->sock, POLLIN, 0) > 0; i++)
        if (session_fill_locked(s, &events) == LDAP_SUCCESS) session_dispatch_locked(s, 0);
}

/* A connection in place of one with a bind: the same bind goes out first (RECORDED: q1440.ldap.lost.bound.compare), and only once,
 * also when the server refuses it, does not answer or answers with something else. (Bug: it went out with every further call.) The
 * caller has its turn; nobody else sends meanwhile. */
static ULONG session_rebind_locked(LdapSession *s, int64_t deadline)
{
    const pid_t self = tt_current()->tid;
    s->exclusive_fid = tt_fiber_id();
    s->exclusive_tid = self;
    LdapWaiter &w = s->waiting[0];   /* (under the bind's own id its first answer may still wait for ldap_result) */
    w.tid = self;
    w.named = true;
    w.gen = s->sock_gen;
    ULONG rc;
    bool sent;
    {
        const StoredBind bind = w.bind = s->stored_bind;   /* (a copy of its own: when the connection ends during the send, w.bind is wiped) */
        const std::vector<uint8_t> *wire = bind.bytes_for(s);
        /* (null: LDAP_OPT_HOST_NAME was set while the first connection was made) */
        sent = wire;
        rc = !wire ? LDAP_SERVER_DOWN : session_send_all_locked(s, wire->data(), wire->size(), deadline);
    }
    if (rc == LDAP_SUCCESS) rc = session_wait_reply_locked(s, 0, w.gen, deadline, [&] { return w.done; });
    s->waiting.erase(0);
    if (rc == LDAP_SUCCESS && !s->bound) rc = LDAP_SERVER_DOWN;
    if (rc != LDAP_SUCCESS) {   /* (closed here, not lost) */
        if (sent) s->stored_bind.forget();
        s->lost_bind = true;
        s->repaired = false;
        session_close_transport_locked(s);
    }
    session_release_locked(s);
    return rc;
}

/* Registers a request and sends it, once it is this thread's turn. interval_ms: CLDAP, when to send it again */
static ULONG session_send_request_locked(LdapSession *s, ULONG msgid, const std::vector<uint8_t> &wire, Op op, bool async,
                                         int64_t deadline, int interval_ms = 0)
{
    const uint64_t self_fid = tt_fiber_id();
    const bool is_bind = op == Op::Bind || op == Op::BindSimple || op == Op::BindSasl;
    using StartTls = LdapSession::StartTls;
    const std::string hosts = is_bind ? s->host : std::string();
    const uint64_t gen = s->sock_gen;
    ULONG rc;
    for (bool looked = false;;) {
        /* RECORDED: the first call behind a lost connection fails and sends nothing if it is a bind, and the session goes on without a
         * bind (q1440.ldap.lost.bound.bind.*, q1440.ldap_b.lost_then.*.bind.*); if it is a StartTLS behind ldap_stop_tls_s, the
         * session is over (q1440.ldap_a.stop.*.StartTLS.*), and behind a second loss whatever it is (q1440.ldap_d.list.*.bind,
         * q1440.ldap_d.set_name.bound_lost_compared_lost_again.*) */
        if (std::exchange(s->lost, false) && s->auto_reconnect && !s->unbound && (s->repaired || (!s->dead && (is_bind || (op == Op::StartTls && s->tls_ended))))) {
            s->dead |= !is_bind;
            s->lost_bind = false;
            s->stored_bind.forget();
            rc = is_bind || s->repaired ? LDAP_UNAVAILABLE : LDAP_OTHER;
            set_ldap_err(&s->pub, rc);
            return rc;
        }
        rc = session_connect_locked(s, nullptr, op);
        if (rc != LDAP_SUCCESS) return rc;
        /* (whoever loses the connection while it waits for its turn has sent nothing yet, and gets a new one) */
        if (s->handshake && s->exclusive_fid == self_fid) { set_ldap_err(&s->pub, LDAP_LOCAL_ERROR); return LDAP_LOCAL_ERROR; }
        if (s->exclusive_fid && s->exclusive_fid != self_fid) session_drop_ended_locked(s);
        /* No request passes here while a StartTLS is open (RECORDED: q1440.ldap.bind_from_another_thread_while_StartTLS_waits, at once and
         * nothing is sent; while the handshake runs it waits below) */
        if (!s->handshake && s->start_tls == StartTls::Asked) {
            rc = s->exclusive_fid && !s->dead ? LDAP_NO_MEMORY : session_down(s);
            set_ldap_err(&s->pub, rc);
            return rc;
        }
        if (!s->writer && (!s->exclusive_fid || s->exclusive_fid == self_fid)) {
            if (!looked) session_catch_up_locked(s);
            looked = true;   /* (once: a server may end every connection at once) */
            if (s->sock < 0) { s->lost = true; continue; }
            /* the password is for the host the session had when the program made the call, not for one set while it waited here */
            if (is_bind && s->sock_gen != gen && s->conn_hosts != hosts) { set_ldap_err(&s->pub, LDAP_SERVER_DOWN); return LDAP_SERVER_DOWN; }
            if (!s->lost_bind || (op != Op::Search && op != Op::Other)) break;
            rc = session_rebind_locked(s, deadline);
            if (rc != LDAP_SUCCESS) { set_ldap_err(&s->pub, rc); return rc; }
            continue;
        }
        if (!session_wait_others_locked(s, deadline)) { set_ldap_err(&s->pub, LDAP_TIMEOUT); return LDAP_TIMEOUT; }
    }
    if (op == Op::StartTls) s->start_tls = StartTls::Asked;
    LdapWaiter &w = s->waiting[msgid];
    w.tid = tt_current()->tid;
    if (is_bind) {
        s->stored_bind.forget();
        w.named = op != Op::Bind;
        if (op == Op::BindSimple) w.bind = StoredBind(wire, s);
    }
    w.search = op == Op::Search;
    w.gen = s->sock_gen;
    if (interval_ms) {
        w.wire = wire;
        w.tries = std::min<ULONG>(s->pub.ld_cldaptries, 100);
        w.resend_ms = interval_ms;
        w.resend_at = now_ms() + interval_ms;
    }
    rc = session_send_all_locked(s, wire.data(), wire.size(), deadline);
    if (async && rc == LDAP_SUCCESS) w.tid = 0;
    set_ldap_err(&s->pub, rc);
    return rc;
}

/* The next message of a request for the program; its result also sets the session's error state */
static LDAPMessage_ *session_take_locked(LdapSession *s, LdapWaiter &w)
{
    MsgData *md = w.got.front();
    w.got.pop_front();
    if (w.done && w.got.empty()) {
        s->server_error = md->error_msg;
        tt_heap_free(s->pub.ld_error);
        s->pub.ld_error = md->error_msg.empty() ? nullptr : dup_cstr_raw(md->error_msg);
        tt_heap_free(s->pub.ld_matched);
        s->pub.ld_matched = md->matched_dn.empty() ? nullptr : dup_cstr_raw(md->matched_dn);
        set_ldap_err(&s->pub, md->result_code);
    }
    return alloc_ldap_msg(&s->pub, md);
}

static ULONG session_new_id(LdapSession *s)
{
    tt::SysvScopedLock l(s->lock);
    return s->pub.ld_msgid = s->next_msgid++;
}

/* Send an LDAP request and read its complete response chain (deadline + message cap) */
static ULONG session_transact(LdapSession *s, ULONG msgid, const std::vector<uint8_t> &wire, Op op, int timeout_ms, LDAPMessage_ **out_chain)
{
    tt::SysvScopedLock l(s->lock);
    if (out_chain) *out_chain = nullptr;
    if (timeout_ms <= 0) timeout_ms = REPLY_WAIT_MS;
    int64_t deadline = now_ms() + timeout_ms;
    int interval_ms = 0;
    if (s->use_udp && op == Op::Search) {
        interval_ms = (int)std::clamp<int64_t>(std::min<int64_t>((int64_t)s->pub.ld_cldaptimeout * 1000, timeout_ms), 1, 300000);
        deadline = std::max(deadline, now_ms() + (int64_t)interval_ms * (std::min<ULONG>(s->pub.ld_cldaptries, 100) + 1));
    }

    struct Request {
        LdapSession *s;
        ULONG msgid;
        ~Request() { s->waiting.erase(msgid); if (s->exclusive_fid || s->waiting.empty()) pthread_cond_broadcast(&s->cond); }
    } request{ s, msgid };
    ULONG rc = session_send_request_locked(s, msgid, wire, op, false, deadline, interval_ms);
    if (rc != LDAP_SUCCESS) return rc;
    auto wit = s->waiting.find(msgid);
    if (wit == s->waiting.end()) {
        if (!tt::try_alloc_probe(sizeof(decltype(s->waiting)::value_type) + 64u)) {
            set_ldap_err(&s->pub, LDAP_NO_MEMORY);
            return LDAP_NO_MEMORY;
        }
        wit = s->waiting.try_emplace(msgid).first;
    }
    LdapWaiter &waiter = wit->second;

    LDAPMessage_ *head = nullptr, *tail = nullptr;
    for (bool last = false; !last;) {
        rc = session_wait_reply_locked(s, msgid, waiter.gen, deadline, [&] { return !waiter.got.empty(); });
        if (rc == LDAP_TIMEOUT && op == Op::Search && !s->use_udp) session_abandon_locked(s, msgid);
        if (rc != LDAP_SUCCESS) {
            free_ldap_msg_chain_untracked(head);
            set_ldap_err(&s->pub, rc);
            return rc;
        }
        last = waiter.done && waiter.got.size() == 1;   /* (nothing is taken after the result) */
        LDAPMessage_ *node = session_take_locked(s, waiter);
        if (!node) { free_ldap_msg_chain_untracked(head); set_ldap_err(&s->pub, LDAP_NO_MEMORY); return LDAP_NO_MEMORY; }
        if (!head) head = tail = node;
        else { tail->lm_chain = node; tail->lm_next = node; tail = node; }
    }
    ULONG final_code = tail->lm_returncode;
    if (out_chain) *out_chain = head;
    else free_ldap_msg_chain_untracked(head);
    return final_code;
}

/* An asynchronous request: it goes out, ldap_result gets the reply */
static ULONG session_post(LdapSession *s, ULONG msgid, const std::vector<uint8_t> &wire, Op op, ULONG *out_msgid)
{
    ULONG rc;
    {
        tt::SysvScopedLock l(s->lock);
        int interval_ms = s->use_udp && op == Op::Search ? (int)std::clamp<ULONG>(s->pub.ld_cldaptimeout, 1, 300) * 1000 : 0;
        rc = session_send_request_locked(s, msgid, wire, op, true, now_ms() + REPLY_WAIT_MS, interval_ms);
        if (rc != LDAP_SUCCESS) s->waiting.erase(msgid);
    }
    if (rc != LDAP_SUCCESS) return out_msgid ? rc : ~0u;
    if (!out_msgid) return msgid;
    *out_msgid = msgid;
    return LDAP_SUCCESS;
}

/* ---- Error mapping & strings ---- */

static const ULONG g_win32_errormap[] = {
    0, 110, 124, 1460, 234, 8341, 8341, 5, 5, 234, 234, 1816, 1003, 8341, 8341, 8341,
    87, 8341, 87, 87, 183, 123, 8341, 8341, 8341, 8341, 8341, 8341, 8341, 8341, 8341, 8341,
    2, 8341, 87, 8341, 8341, 8341, 8341, 8341, 8341, 8341, 8341, 8341, 8341, 8341, 8341, 8341,
    5, 1326, 5, 170, 55, 1003, 8341, 8341, 8341, 8341, 8341, 8341, 8261, 8262, 8341, 8341,
    87, 87, 1003, 5, 183, 5, 122, 1003, 8341, 8341, 8341, 8341, 8341, 8341, 8341, 8341,
    8341, 58, 8341, 59, 59, 1053, 1323, 87, 1223, 87, 8, 1225, 1003, 1168, 234, 234,
    8341, 8341,
};

static const char *ldap_err_text_a(ULONG err)
{
    switch (err) {
    case LDAP_SUCCESS:                    return "Success";
    case LDAP_OPERATIONS_ERROR:           return "Operations Error";
    case LDAP_PROTOCOL_ERROR:             return "Protocol Error";
    case LDAP_TIMELIMIT_EXCEEDED:         return "Time Limit Exceeded";
    case LDAP_SIZELIMIT_EXCEEDED:         return "Size Limit Exceeded";
    case LDAP_COMPARE_FALSE:              return "Compare False";
    case LDAP_COMPARE_TRUE:               return "Compare True";
    case LDAP_AUTH_METHOD_NOT_SUPPORTED:  return "Authentication Method Not Supported";
    case LDAP_STRONG_AUTH_REQUIRED:       return "Strong Authentication Required";
    case LDAP_PARTIAL_RESULTS:            return "Partial Results";
    case LDAP_REFERRAL:                   return "Referral";
    case LDAP_ADMIN_LIMIT_EXCEEDED:       return "Admin Limit Exceeded";
    case LDAP_UNAVAILABLE_CRIT_EXTENSION: return "Unavailable Critical Extension";
    case LDAP_CONFIDENTIALITY_REQUIRED:   return "Confidentiality Required";
    case LDAP_SASL_BIND_IN_PROGRESS:      return "SASL Bind In Progress";
    case LDAP_NO_SUCH_ATTRIBUTE:          return "No Such Attribute";
    case LDAP_UNDEFINED_TYPE:             return "Undefined Attribute Type";
    case LDAP_INAPPROPRIATE_MATCHING:     return "Inappropriate Matching";
    case LDAP_CONSTRAINT_VIOLATION:       return "Constraint Violation";
    case LDAP_ATTRIBUTE_OR_VALUE_EXISTS:  return "Attribute Or Value Exists";
    case LDAP_INVALID_SYNTAX:             return "Invalid Syntax";
    case LDAP_NO_SUCH_OBJECT:             return "No Such Object";
    case LDAP_ALIAS_PROBLEM:              return "Alias Problem";
    case LDAP_INVALID_DN_SYNTAX:          return "Invalid DN Syntax";
    case LDAP_IS_LEAF:                    return "Is Leaf";
    case LDAP_ALIAS_DEREF_PROBLEM:        return "Alias Dereference Problem";
    case LDAP_INAPPROPRIATE_AUTH:         return "Inappropriate Authentication";
    case LDAP_INVALID_CREDENTIALS:        return "Invalid Credentials";
    case LDAP_INSUFFICIENT_RIGHTS:        return "Insufficient Rights";
    case LDAP_BUSY:                       return "Busy";
    case LDAP_UNAVAILABLE:                return "Unavailable";
    case LDAP_UNWILLING_TO_PERFORM:       return "Unwilling To Perform";
    case LDAP_LOOP_DETECT:                return "Loop Detect";
    case LDAP_SORT_CONTROL_MISSING:       return "Sort Control Missing";
    case LDAP_OFFSET_RANGE_ERROR:         return "Offset Range Error";
    case LDAP_NAMING_VIOLATION:           return "Naming Violation";
    case LDAP_OBJECT_CLASS_VIOLATION:     return "Object Class Violation";
    case LDAP_NOT_ALLOWED_ON_NONLEAF:     return "Not Allowed On Non-leaf";
    case LDAP_NOT_ALLOWED_ON_RDN:         return "Not Allowed On RDN";
    case LDAP_ALREADY_EXISTS:             return "Already Exists";
    case LDAP_NO_OBJECT_CLASS_MODS:       return "No Object Class Mods";
    case LDAP_RESULTS_TOO_LARGE:          return "Results Too Large";
    case LDAP_AFFECTS_MULTIPLE_DSAS:      return "Affects Multiple DSAs";
    case LDAP_VIRTUAL_LIST_VIEW_ERROR:    return "Virtual List View Error";
    case LDAP_OTHER:                      return "Other";
    case LDAP_SERVER_DOWN:                return "Server Down";
    case LDAP_LOCAL_ERROR:                return "Local Error";
    case LDAP_ENCODING_ERROR:             return "Encoding Error";
    case LDAP_DECODING_ERROR:             return "Decoding Error";
    case LDAP_TIMEOUT:                    return "Timeout";
    case LDAP_AUTH_UNKNOWN:               return "Auth Unknown";
    case LDAP_FILTER_ERROR:               return "Filter Error";
    case LDAP_USER_CANCELLED:             return "User Cancelled";
    case LDAP_PARAM_ERROR:                return "Parameter Error";
    case LDAP_NO_MEMORY:                  return "No Memory";
    case LDAP_CONNECT_ERROR:              return "Connect Error";
    case LDAP_NOT_SUPPORTED:              return "Not Supported";
    case LDAP_CONTROL_NOT_FOUND:          return "Control Not Found";
    case LDAP_NO_RESULTS_RETURNED:        return "No Results Returned";
    case LDAP_MORE_RESULTS_TO_RETURN:     return "More Results To Return";
    case LDAP_CLIENT_LOOP:                return "Client Loop";
    case LDAP_REFERRAL_LIMIT_EXCEEDED:    return "Referral Limit Exceeded";
    default:                              return "Unknown Error";
    }
}

/* ---- DN / UFN / Filter escaping helpers ---- */

static std::vector<std::string> split_dn_utf8(const std::string &dn, bool notypes)
{
    std::vector<std::string> parts;
    std::string cur;
    bool in_quote = false;
    bool esc = false;
    auto push_part = [&]() {
        size_t s = 0, e = cur.size();
        while (s < e && isspace((unsigned char)cur[s])) s++;
        while (e > s && isspace((unsigned char)cur[e - 1])) e--;
        std::string item = cur.substr(s, e - s);
        if (!item.empty()) {
            if (notypes) {
                size_t eq = item.find('=');
                if (eq != std::string::npos) {
                    size_t vs = eq + 1;
                    while (vs < item.size() && isspace((unsigned char)item[vs])) vs++;
                    item = item.substr(vs);
                }
            }
            parts.push_back(std::move(item));
        }
        cur.clear();
    };
    for (size_t i = 0; i < dn.size(); i++) {
        char c = dn[i];
        if (esc) { cur.push_back(c); esc = false; continue; }
        if (c == '\\') { cur.push_back(c); esc = true; continue; }
        if (c == '"') { in_quote = !in_quote; cur.push_back(c); continue; }
        if (!in_quote && (c == ',' || c == ';')) { push_part(); continue; }
        cur.push_back(c);
    }
    push_part();
    return parts;
}

static bool needs_filter_escape(unsigned char c)
{
    return c == '*' || c == '(' || c == ')' || c == '\\' || c < 0x20 || c >= 0x7F;
}

static bool escape_filter_bytes(const char *src, ULONG srclen, tt::TryBuf &out)
{
    static const char hex[] = "0123456789ABCDEF";
    if (!src || !srclen) return true;
    for (ULONG i = 0; i < srclen; i++) {
        unsigned char c = (unsigned char)src[i];
        if (needs_filter_escape(c)) {
            char esc[3] = { '\\', hex[c >> 4], hex[c & 0x0F] };
            if (!out.append(esc, 3)) return false;
        } else {
            if (!out.append(&c, 1)) return false;
        }
    }
    return true;
}

/* ---- Control encoding helpers ---- */

static LDAPControlA_ *make_control_a(const std::string &oid, const std::vector<uint8_t> &val, BOOLEAN crit)
{
    LDAPControlA_ *c = (LDAPControlA_ *)tt_heap_alloc(sizeof(LDAPControlA_), true);
    if (!c) return nullptr;
    char *oid_p = utf8_to_acp_raw(oid);
    char *val_p = (char *)tt_heap_alloc(val.size() + 1, false);
    if (!oid_p || !val_p) {
        tt_heap_free(oid_p);
        tt_heap_free(val_p);
        tt_heap_free(c);
        return nullptr;
    }
    if (!val.empty()) memcpy(val_p, val.data(), val.size());
    val_p[val.size()] = '\0';
    c->ldctl_oid = oid_p;
    c->ldctl_iscritical = crit;
    c->ldctl_value.bv_len = (ULONG)val.size();
    c->ldctl_value.bv_val = val_p;
    bool ok = false;
    {
        tt::SysvScopedLock l(g_allocs.lock);
        if (tt::try_hash_insert_probe(g_allocs.ctrl_a)) {
            g_allocs.ctrl_a.emplace(c, OwnedCtrl{ oid_p, val_p });
            ok = true;
        }
    }
    if (!ok) {
        tt_heap_free(oid_p);
        tt_heap_free(val_p);
        tt_heap_free(c);
        return nullptr;
    }
    return c;
}

static LDAPControlW_ *make_control_w(const std::string &oid, const std::vector<uint8_t> &val, BOOLEAN crit)
{
    LDAPControlW_ *c = (LDAPControlW_ *)tt_heap_alloc(sizeof(LDAPControlW_), true);
    if (!c) return nullptr;
    WCHAR *oid_p = utf8_to_wide_raw(oid);
    char *val_p = (char *)tt_heap_alloc(val.size() + 1, false);
    if (!oid_p || !val_p) {
        tt_heap_free(oid_p);
        tt_heap_free(val_p);
        tt_heap_free(c);
        return nullptr;
    }
    if (!val.empty()) memcpy(val_p, val.data(), val.size());
    val_p[val.size()] = '\0';
    c->ldctl_oid = oid_p;
    c->ldctl_iscritical = crit;
    c->ldctl_value.bv_len = (ULONG)val.size();
    c->ldctl_value.bv_val = val_p;
    bool ok = false;
    {
        tt::SysvScopedLock l(g_allocs.lock);
        if (tt::try_hash_insert_probe(g_allocs.ctrl_w)) {
            g_allocs.ctrl_w.emplace(c, OwnedCtrl{ oid_p, val_p });
            ok = true;
        }
    }
    if (!ok) {
        tt_heap_free(oid_p);
        tt_heap_free(val_p);
        tt_heap_free(c);
        return nullptr;
    }
    return c;
}

/* ---- Core UTF-8 LDAP operation implementations ---- */

[[gnu::noinline]] static ULONG do_bind(LDAP_ *ld, const std::string &dn, const std::string &cred, ULONG method,
                     const std::string &sasl_mech, const BERVAL_ *sasl_cred,
                     const std::vector<ParsedControl> &ctrls, bool sync, ULONG *out_msgid, BERVAL_ **out_srv_cred)
{
    if (out_srv_cred && !probe_write(out_srv_cred, sizeof(*out_srv_cred))) { set_ldap_err(nullptr, LDAP_PARAM_ERROR); return LDAP_PARAM_ERROR; }
    if (out_msgid && !probe_write(out_msgid, sizeof(*out_msgid))) { set_ldap_err(nullptr, LDAP_PARAM_ERROR); return LDAP_PARAM_ERROR; }
    UnwindSessionRef s(ld);
    if (!s) { set_ldap_err(nullptr, LDAP_PARAM_ERROR); return sync ? LDAP_PARAM_ERROR : (out_msgid ? LDAP_PARAM_ERROR : ~0u); }
    if (method != LDAP_AUTH_SIMPLE_ && method != LDAP_AUTH_SASL_) {
        set_ldap_err(&s->pub, LDAP_AUTH_METHOD_NOT_SUPPORTED);
        return sync ? LDAP_AUTH_METHOD_NOT_SUPPORTED : (out_msgid ? LDAP_AUTH_METHOD_NOT_SUPPORTED : ~0u);
    }
    ULONG msgid = session_new_id(s.get());

    std::vector<uint8_t> body, sasl, wire;
    tt_wipe_on_exit wipe_body{body}, wipe_sasl{sasl}, wipe_wire{wire};
    body.reserve(dn.size() + cred.size() + 32);   /* (what grows leaves copies behind) */
    if (!ber_write_int(body, 0x02, (int64_t)(s->pub.ld_version ? s->pub.ld_version : LDAP_VERSION3_)) ||
        !ber_write_octets(body, 0x04, dn)) {
        set_ldap_err(&s->pub, LDAP_ENCODING_ERROR);
        return sync ? LDAP_ENCODING_ERROR : (out_msgid ? LDAP_ENCODING_ERROR : ~0u);
    }
    if (method == LDAP_AUTH_SASL_) {
        if (!ber_write_octets(sasl, 0x04, sasl_mech)) { set_ldap_err(&s->pub, LDAP_ENCODING_ERROR); return sync ? LDAP_ENCODING_ERROR : (out_msgid ? LDAP_ENCODING_ERROR : ~0u); }
        BERVAL_ c = {};
        if (sasl_cred && (!berval_read(sasl_cred, c) || (c.bv_len && !ber_write_tlv(sasl, 0x04, c.bv_val, c.bv_len)))) {
            set_ldap_err(&s->pub, LDAP_PARAM_ERROR);
            return sync ? LDAP_PARAM_ERROR : (out_msgid ? LDAP_PARAM_ERROR : ~0u);
        }
        if (!ber_wrap_constructed(body, 0xA3, sasl)) { set_ldap_err(&s->pub, LDAP_ENCODING_ERROR); return sync ? LDAP_ENCODING_ERROR : (out_msgid ? LDAP_ENCODING_ERROR : ~0u); }
    } else {
        if (!ber_write_octets(body, 0x80, cred)) { set_ldap_err(&s->pub, LDAP_ENCODING_ERROR); return sync ? LDAP_ENCODING_ERROR : (out_msgid ? LDAP_ENCODING_ERROR : ~0u); }
    }
    if (!wrap_ldap_message(msgid, 0x60, body, ctrls, wire)) {
        set_ldap_err(&s->pub, LDAP_ENCODING_ERROR);
        return sync ? LDAP_ENCODING_ERROR : (out_msgid ? LDAP_ENCODING_ERROR : ~0u);
    }
    const Op op = method == LDAP_AUTH_SASL_ ? Op::BindSasl : dn.empty() ? Op::Bind : Op::BindSimple;
    if (!sync) return session_post(s.get(), msgid, wire, op, out_msgid);
    LDAPMessage_ *resp = nullptr;
    ULONG rc = session_transact(s.get(), msgid, wire, op, REPLY_WAIT_MS, &resp);
    if (out_srv_cred) {
        *out_srv_cred = nullptr;
        if (resp && resp->lm_ber) {
            auto *md = (MsgData *)resp->lm_ber;
            if (md->has_ext_val) *out_srv_cred = alloc_berval(md->ext_val.data(), md->ext_val.size());
        }
    }
    free_ldap_msg_chain_untracked(resp);
    return rc;
}

static ULONG do_search(LDAP_ *ld, const std::string &base, ULONG scope, const std::string &filter,
                       const std::vector<std::string> &attrs, ULONG attrs_only,
                       const std::vector<ParsedControl> &ctrls, const LDAP_TIMEVAL_ *tv, ULONG size_limit,
                       bool sync, ULONG *out_msgid, LDAPMessage_ **out_res, bool is_ext = false)
{
    if (out_res) {
        if (!probe_write(out_res, sizeof(*out_res))) { set_ldap_err(nullptr, LDAP_PARAM_ERROR); return LDAP_PARAM_ERROR; }
        *out_res = nullptr;
    }
    if ((!sync && is_ext && !out_msgid) || (out_msgid && !probe_write(out_msgid, sizeof(*out_msgid)))) {
        set_ldap_err(nullptr, LDAP_PARAM_ERROR);
        return LDAP_PARAM_ERROR;
    }
    UnwindSessionRef s(ld);
    if (!s) { set_ldap_err(nullptr, LDAP_PARAM_ERROR); return (sync || is_ext) ? LDAP_PARAM_ERROR : ~0u; }
    std::vector<uint8_t> fber;
    if (!encode_ldap_filter(filter, fber)) {
        set_ldap_err(&s->pub, LDAP_FILTER_ERROR);
        return sync ? LDAP_FILTER_ERROR : (out_msgid ? LDAP_FILTER_ERROR : ~0u);
    }
    ULONG msgid = session_new_id(s.get());

    std::vector<uint8_t> body, attr_seq;
    LDAP_TIMEVAL_ limit;
    if (tv) tv = tt_peek_copy(&limit, tv, sizeof(limit)) ? &limit : nullptr;
    ULONG tlim = tv && tv->tv_sec > 0 ? (ULONG)tv->tv_sec : s->pub.ld_timelimit;
    bool enc_ok = ber_write_octets(body, 0x04, base) &&
                  ber_write_int(body, 0x0A, (int64_t)(scope <= 2 ? scope : LDAP_SCOPE_SUBTREE_)) &&
                  ber_write_int(body, 0x0A, (int64_t)s->pub.ld_deref) &&
                  ber_write_int(body, 0x02, (int64_t)(size_limit ? size_limit : s->pub.ld_sizelimit)) &&
                  ber_write_int(body, 0x02, (int64_t)tlim) &&
                  ber_write_bool(body, 0x01, attrs_only != 0) &&
                  ber_check_capacity(body, fber.size());
    if (enc_ok) {
        body.insert(body.end(), fber.begin(), fber.end());
        for (const auto &a : attrs) if (!ber_write_octets(attr_seq, 0x04, a)) { enc_ok = false; break; }
    }
    std::vector<uint8_t> wire;
    if (!enc_ok || !ber_wrap_constructed(body, 0x30, attr_seq) || !wrap_ldap_message(msgid, 0x63, body, ctrls, wire)) {
        set_ldap_err(&s->pub, LDAP_ENCODING_ERROR);
        return sync ? LDAP_ENCODING_ERROR : (out_msgid ? LDAP_ENCODING_ERROR : ~0u);
    }
    int def_ms = s->pub.ld_timelimit
        ? (int)std::min<uint64_t>((uint64_t)s->pub.ld_timelimit * 1000ull, 300000ull)
        : 10000;
    if (!sync) return session_post(s.get(), msgid, wire, Op::Search, out_msgid);
    LDAPMessage_ *chain = nullptr;
    ULONG rc = session_transact(s.get(), msgid, wire, Op::Search, timeout_to_ms(tv, def_ms), &chain);
    if (out_res) {
        if (chain) track_add(g_allocs.msgs, chain);
        *out_res = chain;
    } else {
        free_ldap_msg_chain_untracked(chain);
    }
    return rc;
}

struct ModItem {
    ULONG op;
    std::string type;
    std::vector<std::vector<uint8_t>> vals;
};

static bool extract_mods_a(LDAPModA_ **mods, std::vector<ModItem> &out)
{
    out.clear();
    if (!mods) return true;
    for (size_t i = 0; ; i++) {
        LDAPModA_ *m = nullptr;
        if (!ptr_arr_slot(mods, i, &m)) return false;
        if (!m) return true;
        if (!probe_read(m, sizeof(LDAPModA_))) return false;
        ModItem mi;
        mi.op = m->mod_op & LDAP_MOD_OP_MASK_;
        bool ok = true;
        if (m->mod_type) { mi.type = acp_to_utf8_safe(m->mod_type, &ok); if (!ok) return false; }
        if (m->mod_op & LDAP_MOD_BVALUES_) {
            if (m->mod_vals.modv_bvals) {
                for (size_t j = 0; ; j++) {
                    BERVAL_ *bv = nullptr;
                    if (!ptr_arr_slot(m->mod_vals.modv_bvals, j, &bv)) return false;
                    if (!bv) break;
                    BERVAL_ v;
                    if (!berval_read(bv, v)) return false;
                    if (v.bv_len) {
                        if (!tt::try_alloc_probe(v.bv_len)) return false;
                        mi.vals.emplace_back((const uint8_t *)v.bv_val, (const uint8_t *)v.bv_val + v.bv_len);
                    } else mi.vals.emplace_back();
                }
            }
        } else if (m->mod_vals.modv_strvals) {
            for (size_t j = 0; ; j++) {
                char *sv = nullptr;
                if (!ptr_arr_slot(m->mod_vals.modv_strvals, j, &sv)) return false;
                if (!sv) break;
                std::string u = acp_to_utf8_safe(sv, &ok);
                if (!ok) return false;
                mi.vals.emplace_back(u.begin(), u.end());
            }
        }
        out.push_back(std::move(mi));
    }
}

static bool extract_mods_w(LDAPModW_ **mods, std::vector<ModItem> &out)
{
    out.clear();
    if (!mods) return true;
    for (size_t i = 0; ; i++) {
        LDAPModW_ *m = nullptr;
        if (!ptr_arr_slot(mods, i, &m)) return false;
        if (!m) return true;
        if (!probe_read(m, sizeof(LDAPModW_))) return false;
        ModItem mi;
        mi.op = m->mod_op & LDAP_MOD_OP_MASK_;
        bool ok = true;
        if (m->mod_type) { mi.type = wide_to_utf8_safe(m->mod_type, &ok); if (!ok) return false; }
        if (m->mod_op & LDAP_MOD_BVALUES_) {
            if (m->mod_vals.modv_bvals) {
                for (size_t j = 0; ; j++) {
                    BERVAL_ *bv = nullptr;
                    if (!ptr_arr_slot(m->mod_vals.modv_bvals, j, &bv)) return false;
                    if (!bv) break;
                    BERVAL_ v;
                    if (!berval_read(bv, v)) return false;
                    if (v.bv_len) {
                        if (!tt::try_alloc_probe(v.bv_len)) return false;
                        mi.vals.emplace_back((const uint8_t *)v.bv_val, (const uint8_t *)v.bv_val + v.bv_len);
                    } else mi.vals.emplace_back();
                }
            }
        } else if (m->mod_vals.modv_strvals) {
            for (size_t j = 0; ; j++) {
                WCHAR *sv = nullptr;
                if (!ptr_arr_slot(m->mod_vals.modv_strvals, j, &sv)) return false;
                if (!sv) break;
                std::string u = wide_to_utf8_safe(sv, &ok);
                if (!ok) return false;
                mi.vals.emplace_back(u.begin(), u.end());
            }
        }
        out.push_back(std::move(mi));
    }
}

static ULONG do_add(LDAP_ *ld, const std::string &dn, const std::vector<ModItem> &mods,
                    const std::vector<ParsedControl> &ctrls, bool sync, ULONG *out_msgid, bool is_ext = false)
{
    tt_set_last_error(0);
    if ((!sync && is_ext && !out_msgid) || (out_msgid && !probe_write(out_msgid, sizeof(*out_msgid)))) { set_ldap_err(nullptr, LDAP_PARAM_ERROR); return LDAP_PARAM_ERROR; }
    UnwindSessionRef s(ld);
    if (!s) { set_ldap_err(nullptr, LDAP_PARAM_ERROR); return (sync || is_ext) ? LDAP_PARAM_ERROR : ~0u; }
    ULONG msgid = session_new_id(s.get());

    std::vector<uint8_t> body, attr_list, wire;
    bool ok = ber_write_octets(body, 0x04, dn);
    for (const auto &mi : mods) {
        if (!ok) break;
        std::vector<uint8_t> attr_seq, val_set;
        ok = ber_write_octets(attr_seq, 0x04, mi.type);
        for (const auto &v : mi.vals) if (ok) ok = ber_write_tlv(val_set, 0x04, v.empty() ? nullptr : v.data(), v.size());
        if (ok) ok = ber_wrap_constructed(attr_seq, 0x31, val_set) && ber_wrap_constructed(attr_list, 0x30, attr_seq);
    }
    if (!ok || !ber_wrap_constructed(body, 0x30, attr_list) || !wrap_ldap_message(msgid, 0x68, body, ctrls, wire)) {
        set_ldap_err(&s->pub, LDAP_ENCODING_ERROR);
        return sync ? LDAP_ENCODING_ERROR : (out_msgid ? LDAP_ENCODING_ERROR : ~0u);
    }
    if (!sync) return session_post(s.get(), msgid, wire, Op::Other, out_msgid);
    return session_transact(s.get(), msgid, wire, Op::Other, REPLY_WAIT_MS, nullptr);
}

static ULONG do_modify(LDAP_ *ld, const std::string &dn, const std::vector<ModItem> &mods,
                       const std::vector<ParsedControl> &ctrls, bool sync, ULONG *out_msgid, bool is_ext = false)
{
    if ((!sync && is_ext && !out_msgid) || (out_msgid && !probe_write(out_msgid, sizeof(*out_msgid)))) { set_ldap_err(nullptr, LDAP_PARAM_ERROR); return LDAP_PARAM_ERROR; }
    UnwindSessionRef s(ld);
    if (!s) { set_ldap_err(nullptr, LDAP_PARAM_ERROR); return (sync || is_ext) ? LDAP_PARAM_ERROR : ~0u; }
    ULONG msgid = session_new_id(s.get());

    std::vector<uint8_t> body, changes, wire;
    bool ok = ber_write_octets(body, 0x04, dn);
    for (const auto &mi : mods) {
        if (!ok) break;
        std::vector<uint8_t> ch, part, val_set;
        ok = ber_write_int(ch, 0x0A, (int64_t)mi.op) && ber_write_octets(part, 0x04, mi.type);
        for (const auto &v : mi.vals) if (ok) ok = ber_write_tlv(val_set, 0x04, v.empty() ? nullptr : v.data(), v.size());
        if (ok) ok = ber_wrap_constructed(part, 0x31, val_set) && ber_wrap_constructed(ch, 0x30, part) && ber_wrap_constructed(changes, 0x30, ch);
    }
    if (!ok || !ber_wrap_constructed(body, 0x30, changes) || !wrap_ldap_message(msgid, 0x66, body, ctrls, wire)) {
        set_ldap_err(&s->pub, LDAP_ENCODING_ERROR);
        return sync ? LDAP_ENCODING_ERROR : (out_msgid ? LDAP_ENCODING_ERROR : ~0u);
    }
    if (!sync) return session_post(s.get(), msgid, wire, Op::Other, out_msgid);
    return session_transact(s.get(), msgid, wire, Op::Other, REPLY_WAIT_MS, nullptr);
}

static ULONG do_delete(LDAP_ *ld, const std::string &dn, const std::vector<ParsedControl> &ctrls,
                       bool sync, ULONG *out_msgid, bool is_ext = false)
{
    if ((!sync && is_ext && !out_msgid) || (out_msgid && !probe_write(out_msgid, sizeof(*out_msgid)))) { set_ldap_err(nullptr, LDAP_PARAM_ERROR); return LDAP_PARAM_ERROR; }
    UnwindSessionRef s(ld);
    if (!s) { set_ldap_err(nullptr, LDAP_PARAM_ERROR); return (sync || is_ext) ? LDAP_PARAM_ERROR : ~0u; }
    ULONG msgid = session_new_id(s.get());

    std::vector<uint8_t> body(dn.begin(), dn.end()), wire;
    if (!wrap_ldap_message(msgid, 0x4A, body, ctrls, wire)) {
        set_ldap_err(&s->pub, LDAP_ENCODING_ERROR);
        return sync ? LDAP_ENCODING_ERROR : (out_msgid ? LDAP_ENCODING_ERROR : ~0u);
    }
    if (!sync) return session_post(s.get(), msgid, wire, Op::Other, out_msgid);
    return session_transact(s.get(), msgid, wire, Op::Other, REPLY_WAIT_MS, nullptr);
}

static ULONG do_rename(LDAP_ *ld, const std::string &dn, const std::string &newrdn, const std::string &newparent,
                       bool has_parent, bool delete_old, const std::vector<ParsedControl> &ctrls,
                       bool sync, ULONG *out_msgid, bool is_ext = false)
{
    if ((!sync && is_ext && !out_msgid) || (out_msgid && !probe_write(out_msgid, sizeof(*out_msgid)))) { set_ldap_err(nullptr, LDAP_PARAM_ERROR); return LDAP_PARAM_ERROR; }
    UnwindSessionRef s(ld);
    if (!s) { set_ldap_err(nullptr, LDAP_PARAM_ERROR); return (sync || is_ext) ? LDAP_PARAM_ERROR : ~0u; }
    ULONG msgid = session_new_id(s.get());

    std::vector<uint8_t> body, wire;
    bool ok = ber_write_octets(body, 0x04, dn) &&
              ber_write_octets(body, 0x04, newrdn) &&
              ber_write_bool(body, 0x01, delete_old);
    if (ok && has_parent && !newparent.empty()) ok = ber_write_octets(body, 0x80, newparent);
    if (!ok || !wrap_ldap_message(msgid, 0x6C, body, ctrls, wire)) {
        set_ldap_err(&s->pub, LDAP_ENCODING_ERROR);
        return sync ? LDAP_ENCODING_ERROR : (out_msgid ? LDAP_ENCODING_ERROR : ~0u);
    }
    if (!sync) return session_post(s.get(), msgid, wire, Op::Other, out_msgid);
    return session_transact(s.get(), msgid, wire, Op::Other, REPLY_WAIT_MS, nullptr);
}

static ULONG do_compare(LDAP_ *ld, const std::string &dn, const std::string &attr,
                        const std::vector<uint8_t> &val, const std::vector<ParsedControl> &ctrls,
                        bool sync, ULONG *out_msgid, bool is_ext = false)
{
    if ((!sync && is_ext && !out_msgid) || (out_msgid && !probe_write(out_msgid, sizeof(*out_msgid)))) { set_ldap_err(nullptr, LDAP_PARAM_ERROR); return LDAP_PARAM_ERROR; }
    UnwindSessionRef s(ld);
    if (!s) { set_ldap_err(nullptr, LDAP_PARAM_ERROR); return (sync || is_ext) ? LDAP_PARAM_ERROR : ~0u; }
    ULONG msgid = session_new_id(s.get());

    std::vector<uint8_t> body, ava, wire;
    bool ok = ber_write_octets(body, 0x04, dn) &&
              ber_write_octets(ava, 0x04, attr) &&
              ber_write_tlv(ava, 0x04, val.empty() ? nullptr : val.data(), val.size()) &&
              ber_wrap_constructed(body, 0x30, ava) &&
              wrap_ldap_message(msgid, 0x6E, body, ctrls, wire);
    if (!ok) {
        set_ldap_err(&s->pub, LDAP_ENCODING_ERROR);
        return sync ? LDAP_ENCODING_ERROR : (out_msgid ? LDAP_ENCODING_ERROR : ~0u);
    }
    if (!sync) return session_post(s.get(), msgid, wire, Op::Other, out_msgid);
    return session_transact(s.get(), msgid, wire, Op::Other, REPLY_WAIT_MS, nullptr);
}

[[gnu::noinline]] static ULONG do_extended_op(LDAP_ *ld, const std::string &oid, const BERVAL_ *data,
                            const std::vector<ParsedControl> &ctrls, bool sync, ULONG *out_msgid,
                            std::string *out_resp_oid, BERVAL_ **out_resp_val, LDAPMessage_ **out_msg = nullptr, Op op = Op::Other)
{
    if ((!sync && !out_msgid) || (out_msgid && !probe_write(out_msgid, sizeof(*out_msgid)))) { set_ldap_err(nullptr, LDAP_PARAM_ERROR); return LDAP_PARAM_ERROR; }
    if (out_resp_val && !probe_write(out_resp_val, sizeof(*out_resp_val))) { set_ldap_err(nullptr, LDAP_PARAM_ERROR); return LDAP_PARAM_ERROR; }
    UnwindSessionRef s(ld);
    if (!s || oid.empty()) { set_ldap_err(s ? &s->pub : nullptr, LDAP_PARAM_ERROR); return LDAP_PARAM_ERROR; }
    ULONG msgid = session_new_id(s.get());

    std::vector<uint8_t> body, wire;
    if (!ber_write_octets(body, 0x80, oid)) { set_ldap_err(&s->pub, LDAP_ENCODING_ERROR); return LDAP_ENCODING_ERROR; }
    BERVAL_ d = {};
    if (data && (!berval_read(data, d) || (d.bv_len && !ber_write_tlv(body, 0x81, d.bv_val, d.bv_len)))) {
        set_ldap_err(&s->pub, LDAP_PARAM_ERROR);
        return LDAP_PARAM_ERROR;
    }
    if (!wrap_ldap_message(msgid, 0x77, body, ctrls, wire)) { set_ldap_err(&s->pub, LDAP_ENCODING_ERROR); return LDAP_ENCODING_ERROR; }
    if (!sync) return session_post(s.get(), msgid, wire, Op::Other, out_msgid);
    LDAPMessage_ *resp = nullptr;
    ULONG rc = session_transact(s.get(), msgid, wire, op, op == Op::StartTls && !s->use_udp ? start_tls_wait_ms() : REPLY_WAIT_MS, &resp);
    if (resp && resp->lm_ber) {
        auto *md = (MsgData *)resp->lm_ber;
        if (out_resp_oid) *out_resp_oid = md->ext_oid;
        if (out_resp_val) *out_resp_val = md->has_ext_val ? alloc_berval(md->ext_val.data(), md->ext_val.size()) : nullptr;
    } else {
        if (out_resp_val) *out_resp_val = nullptr;
    }
    if (out_msg) {
        if (resp) track_add(g_allocs.msgs, resp);
        *out_msg = resp;
    } else {
        free_ldap_msg_chain_untracked(resp);
    }
    return rc;
}

static bool extract_attrs_a(char **attrs, std::vector<std::string> &out)
{
    out.clear();
    if (!attrs) return true;
    for (size_t i = 0; ; i++) {
        char *a = nullptr;
        if (!ptr_arr_slot(attrs, i, &a)) return false;
        if (!a) return true;
        bool ok = true;
        out.push_back(acp_to_utf8_safe(a, &ok));
        if (!ok) return false;
    }
}

static bool extract_attrs_w(WCHAR **attrs, std::vector<std::string> &out)
{
    out.clear();
    if (!attrs) return true;
    for (size_t i = 0; ; i++) {
        WCHAR *a = nullptr;
        if (!ptr_arr_slot(attrs, i, &a)) return false;
        if (!a) return true;
        bool ok = true;
        out.push_back(wide_to_utf8_safe(a, &ok));
        if (!ok) return false;
    }
}

} // namespace

/* ============================================================================
 * Exported WinBER functions (all CDECL)
 * ============================================================================ */

static CDECL BerElement_ *tt_ber_alloc_t(INT options)
{
    if (!(options & 1 /* LBER_USE_DER */)) return nullptr;
    BerImpl *b = new (std::nothrow) BerImpl();
    if (!b) return nullptr;
    b->options = (ULONG)options;
    return ber_wrap(b);
}

static CDECL BerElement_ *tt_ber_init(BERVAL_ *bv)
{
    BERVAL_ v;
    if (!berval_read(bv, v) || !v.bv_len || !tt::try_alloc_probe(v.bv_len)) return nullptr;
    std::vector<uint8_t> buf((const uint8_t *)v.bv_val, (const uint8_t *)v.bv_val + v.bv_len);
    ULONG tag = 0;
    size_t elen = 0, vpos = 0;
    if (!ber_read_tag_len(buf.data(), buf.size(), 0, &tag, &elen, &vpos) || tag != 0x30)
        return nullptr;
    BerImpl *b = new (std::nothrow) BerImpl();
    if (!b) return nullptr;
    b->buf = std::move(buf);
    return ber_wrap(b);
}

static CDECL void tt_ber_free(BerElement_ *ber, INT freebuf)
{
    (void)freebuf;
    if (!ber) return;
    BerImpl *impl = nullptr;
    {
        tt::SysvScopedLock l(g_allocs.lock);
        auto it = g_allocs.bers.find(ber);
        if (it == g_allocs.bers.end()) return;
        impl = it->second;
        g_allocs.bers.erase(it);
    }
    delete impl;
    tt_heap_free(ber);
}

static CDECL void tt_ber_bvfree(BERVAL_ *bv)
{
    free_berval_owned(bv);
}

static CDECL void tt_ber_bvecfree(BERVAL_ **bvec)
{
    std::vector<BERVAL_ *> children;
    if (!track_vec_take(g_allocs.bvecs, bvec, children)) return;
    for (BERVAL_ *bv : children) tt_ber_bvfree(bv);
    tt_heap_free(bvec);
}

static CDECL BERVAL_ *tt_ber_bvdup(BERVAL_ *bv)
{
    BERVAL_ v;
    return berval_read(bv, v) ? alloc_berval(v.bv_val, v.bv_len) : nullptr;
}

static CDECL INT tt_ber_flatten(BerElement_ *ber, BERVAL_ **out)
{
    BerImpl *b = ber_impl(ber);
    if (!b || !probe_write(out, sizeof(*out))) return -1;
    BERVAL_ *bv = alloc_berval(b->buf.empty() ? nullptr : b->buf.data(), b->buf.size());
    if (!bv) return -1;
    *out = bv;
    return 0;
}

static CDECL ULONG tt_ber_peek_tag(BerElement_ *ber, ULONG *len)
{
    if (!ber) return LDAP_PARAM_ERROR;
    BerImpl *b = ber_impl(ber);
    if (!b || (len && !probe_write(len, sizeof(*len)))) return LBER_DEFAULT_VAL;
    ULONG tag = 0;
    size_t elen = 0, vpos = 0;
    if (!ber_read_tag_len(b->buf.data(), ber_cur_limit(b), b->pos, &tag, &elen, &vpos))
        return LBER_DEFAULT_VAL;
    if (len) *len = (ULONG)elen;
    return tag;
}

static CDECL ULONG tt_ber_skip_tag(BerElement_ *ber, ULONG *len)
{
    if (!ber) return LDAP_PARAM_ERROR;
    BerImpl *b = ber_impl(ber);
    if (!b || (len && !probe_write(len, sizeof(*len)))) return LBER_DEFAULT_VAL;
    ULONG tag = 0;
    size_t elen = 0, vpos = 0;
    if (!ber_read_tag_len(b->buf.data(), ber_cur_limit(b), b->pos, &tag, &elen, &vpos))
        return LBER_DEFAULT_VAL;
    b->pos = vpos;
    if (len) *len = (ULONG)elen;
    return tag;
}

static CDECL ULONG tt_ber_first_element(BerElement_ *ber, ULONG *len, char **cookie)
{
    if (!ber) return LDAP_PARAM_ERROR;
    BerImpl *b = ber_impl(ber);
    if (!b || !probe_write(cookie, sizeof(*cookie)) || (len && !probe_write(len, sizeof(*len))))
        return LBER_DEFAULT_VAL;
    ULONG outer_tag = 0;
    size_t outer_len = 0, vpos = 0;
    size_t lim = ber_cur_limit(b);
    if (!ber_read_tag_len(b->buf.data(), lim, b->pos, &outer_tag, &outer_len, &vpos))
        return LBER_DEFAULT_VAL;
    size_t end_off = 0;
    if (!tt::checked_add(vpos, outer_len, &end_off) || end_off > lim)
        return LBER_DEFAULT_VAL;
    b->pos = vpos;
    *cookie = (char *)(uintptr_t)end_off;
    if (b->pos >= end_off) return LBER_DEFAULT_VAL;
    ULONG itag = 0; size_t ilen = 0, ivpos = 0;
    if (!ber_read_tag_len(b->buf.data(), lim, b->pos, &itag, &ilen, &ivpos))
        return LBER_DEFAULT_VAL;
    if (len) *len = (ULONG)ilen;
    return itag;
}

/* H2: RFC 1823 / WinBER semantics — caller consumes each element via ber_scanf/ber_skip_tag;
 * ber_next_element checks container end and peeks tag/length at current b->pos without skipping. */
static CDECL ULONG tt_ber_next_element(BerElement_ *ber, ULONG *len, char *cookie)
{
    if (!ber) return LDAP_PARAM_ERROR;
    BerImpl *b = ber_impl(ber);
    if (!b || (len && !probe_write(len, sizeof(*len)))) return LBER_DEFAULT_VAL;
    size_t lim = ber_cur_limit(b);
    size_t end_off = std::min((size_t)(uintptr_t)cookie, lim);
    if (b->pos >= end_off) return LBER_DEFAULT_VAL;
    ULONG tag = 0; size_t elen = 0, vpos = 0;
    if (!ber_read_tag_len(b->buf.data(), lim, b->pos, &tag, &elen, &vpos))
        return LBER_DEFAULT_VAL;
    if (len) *len = (ULONG)elen;
    return tag;
}

static CDECL INT tt_ber_printf(BerElement_ *ber, const char *fmt, ...)
{
    BerImpl *b = ber_impl(ber);
    std::string fmt_str;
    if (!b || !fmt || !safe_read_cstr(fmt, fmt_str)) return -1;
    tt_va_list ap;
    tt_va_start(ap, fmt);
    INT ret = 0;
    for (size_t fi = 0; fi < fmt_str.size(); fi++) {
        char ch = fmt_str[fi];
        switch (ch) {
        case 't': {
            b->next_tag = va_arg(ap, ULONG);
            b->has_tag = true;
            break;
        }
        case 'b': {
            int v = va_arg(ap, int);
            if (!ber_write_bool(b->buf, ber_take_tag(b, 0x01), v != 0)) { ret = -1; goto done; }
            break;
        }
        case 'e': {
            int v = va_arg(ap, int);
            if (!ber_write_int(b->buf, ber_take_tag(b, 0x0A), v)) { ret = -1; goto done; }
            break;
        }
        case 'i': {
            int v = va_arg(ap, int);
            ULONG tag = ber_take_tag(b, 0x02);
            if (v < 0) {
                uint32_t u = (uint32_t)v;
                uint8_t raw[4] = { (uint8_t)(u >> 24), (uint8_t)(u >> 16), (uint8_t)(u >> 8), (uint8_t)u };
                if (!ber_write_tlv(b->buf, tag, raw, 4)) { ret = -1; goto done; }
            } else {
                if (!ber_write_int(b->buf, tag, v)) { ret = -1; goto done; }
            }
            break;
        }
        case 'n': {
            if (!ber_write_tlv(b->buf, ber_take_tag(b, 0x05), nullptr, 0)) { ret = -1; goto done; }
            break;
        }
        case 'o': {
            const char *s = va_arg(ap, const char *);
            ULONG n = va_arg(ap, ULONG);
            if (n && !probe_read(s, n)) { ret = -1; goto done; }
            if (!ber_write_tlv(b->buf, ber_take_tag(b, 0x04), n ? s : nullptr, n)) { ret = -1; goto done; }
            break;
        }
        case 'O': {
            const BERVAL_ *bv = va_arg(ap, const BERVAL_ *);
            BERVAL_ v;
            if (!berval_read(bv, v)) { ret = -1; goto done; }
            if (!ber_write_tlv(b->buf, ber_take_tag(b, 0x04), v.bv_len ? v.bv_val : nullptr, v.bv_len)) { ret = -1; goto done; }
            break;
        }
        case 's': {
            const char *s = va_arg(ap, const char *);
            std::string str;
            if (s && !safe_read_cstr(s, str)) { ret = -1; goto done; }
            if (!ber_write_tlv(b->buf, ber_take_tag(b, 0x04), str.empty() ? nullptr : str.data(), str.size())) { ret = -1; goto done; }
            break;
        }
        case 'B':
        case 'X': {
            const char *bits = va_arg(ap, const char *);
            ULONG nbits = va_arg(ap, ULONG);
            uint64_t nbytes = ((uint64_t)nbits + 7u) / 8u;
            size_t tmp_sz = 0;
            if (nbytes > SIZE_MAX || !tt::checked_add((size_t)nbytes, (size_t)1, &tmp_sz) ||
                (nbytes && !probe_read(bits, (size_t)nbytes)) || !tt::try_alloc_probe(tmp_sz)) { ret = -1; goto done; }
            uint8_t unused = (uint8_t)((8u - (nbits & 7u)) & 7u);
            std::vector<uint8_t> tmp;
            tmp.reserve(tmp_sz);
            tmp.push_back(unused);
            if (nbytes) tmp.insert(tmp.end(), (const uint8_t *)bits, (const uint8_t *)bits + (size_t)nbytes);
            if (!ber_write_tlv(b->buf, ber_take_tag(b, 0x03), tmp.data(), tmp.size())) { ret = -1; goto done; }
            break;
        }
        case 'v': {
            char **vec = va_arg(ap, char **);
            b->has_tag = false;
            if (vec) {
                for (size_t i = 0; ; i++) {
                    char *sv = nullptr;
                    if (!ptr_arr_slot(vec, i, &sv)) { ret = -1; goto done; }
                    if (!sv) break;
                    std::string item;
                    if (!safe_read_cstr(sv, item)) { ret = -1; goto done; }
                    if (!ber_write_tlv(b->buf, 0x04, item.empty() ? nullptr : item.data(), item.size())) { ret = -1; goto done; }
                }
            }
            break;
        }
        case 'V': {
            BERVAL_ **vec = va_arg(ap, BERVAL_ **);
            b->has_tag = false;
            if (vec) {
                for (size_t i = 0; ; i++) {
                    BERVAL_ *bv = nullptr;
                    if (!ptr_arr_slot(vec, i, &bv)) { ret = -1; goto done; }
                    if (!bv) break;
                    BERVAL_ v;
                    if (!berval_read(bv, v)) { ret = -1; goto done; }
                    if (!ber_write_tlv(b->buf, 0x04, v.bv_len ? v.bv_val : nullptr, v.bv_len)) { ret = -1; goto done; }
                }
            }
            break;
        }
        case '{':
        case '[': {
            if (b->enc_stack.size() >= BER_MAX_DEPTH) { ret = -1; goto done; }
            ULONG def = (ch == '{') ? 0x30 : 0x31;
            ULONG tag = b->has_tag ? ber_set_constructed_bit(ber_take_tag(b, def)) : def;
            b->enc_stack.push_back({ b->buf.size(), tag });
            break;
        }
        case '}':
        case ']': {
            if (b->enc_stack.empty()) { ret = -1; goto done; }
            BerFrame fr = b->enc_stack.back();
            b->enc_stack.pop_back();
            std::vector<uint8_t> hdr;
            ber_append_tag(hdr, fr.tag);
            size_t clen = b->buf.size() - fr.start_off;
            /* WinBER LBER_USE_DER uses fixed 4-byte definite length (0x84 xx xx xx xx) for constructed containers. */
            if (clen <= 0xFFFFFFFFu) {
                hdr.push_back(0x84);
                hdr.push_back((uint8_t)(clen >> 24));
                hdr.push_back((uint8_t)(clen >> 16));
                hdr.push_back((uint8_t)(clen >> 8));
                hdr.push_back((uint8_t)clen);
            } else {
                ret = -1;
                goto done;
            }
            if (!ber_check_capacity(b->buf, hdr.size())) { ret = -1; goto done; }
            b->buf.insert(b->buf.begin() + (ptrdiff_t)fr.start_off, hdr.begin(), hdr.end());
            break;
        }
        default:
            ret = -1;
            goto done;
        }
    }
done:
    tt_va_end(ap);
    return ret;
}

static CDECL ULONG tt_ber_scanf(BerElement_ *ber, const char *fmt, ...)
{
    BerImpl *b = ber_impl(ber);
    std::string fmt_str;
    if (!b || !fmt || !safe_read_cstr(fmt, fmt_str)) return LBER_ERROR_VAL;
    tt_va_list ap;
    tt_va_start(ap, fmt);
    ULONG last_tag = 0;
    for (size_t fi = 0; fi < fmt_str.size(); fi++) {
        char ch = fmt_str[fi];
        size_t lim = ber_cur_limit(b);
        ULONG tag = 0;
        size_t elen = 0, vpos = 0;
        switch (ch) {
        case 't':
        case 'T': {
            ULONG *out = va_arg(ap, ULONG *);
            if (out && !probe_write(out, sizeof(*out))) { last_tag = LBER_ERROR_VAL; goto done; }
            if (!ber_read_tag_len(b->buf.data(), lim, b->pos, &tag, &elen, &vpos)) { last_tag = LBER_ERROR_VAL; goto done; }
            if (out) *out = tag;
            last_tag = tag;
            break;
        }
        case 'b': {
            int *out = va_arg(ap, int *);
            if (out && !probe_write(out, sizeof(*out))) { last_tag = LBER_ERROR_VAL; goto done; }
            if (!ber_read_tag_len(b->buf.data(), lim, b->pos, &tag, &elen, &vpos) || elen < 1 || elen > 4) { last_tag = LBER_ERROR_VAL; goto done; }
            uint8_t lead = (tag > 0xFFFFFFu) ? (uint8_t)(tag >> 24) : (tag > 0xFFFFu) ? (uint8_t)(tag >> 16) : (tag > 0xFFu) ? (uint8_t)(tag >> 8) : (uint8_t)tag;
            if (lead & 0x20u) { last_tag = LBER_ERROR_VAL; goto done; }
            if (out) {
                if (tag == 0x01 && elen == 1) {
                    *out = b->buf[vpos] ? 1 : 0;
                } else {
                    int64_t v = 0;
                    if (!ber_decode_int(b->buf.data() + vpos, elen, &v)) { last_tag = LBER_ERROR_VAL; goto done; }
                    *out = (int)v;
                }
            }
            b->pos = vpos + elen;
            last_tag = tag;
            break;
        }
        case 'e':
        case 'i': {
            int *out = va_arg(ap, int *);
            if (out && !probe_write(out, sizeof(*out))) { last_tag = LBER_ERROR_VAL; goto done; }
            if (!ber_read_tag_len(b->buf.data(), lim, b->pos, &tag, &elen, &vpos) || elen == 0 || elen > 4) { last_tag = LBER_ERROR_VAL; goto done; }
            uint8_t lead = (tag > 0xFFFFFFu) ? (uint8_t)(tag >> 24) : (tag > 0xFFFFu) ? (uint8_t)(tag >> 16) : (tag > 0xFFu) ? (uint8_t)(tag >> 8) : (uint8_t)tag;
            if (lead & 0x20u) { last_tag = LBER_ERROR_VAL; goto done; }
            int64_t v = 0;
            if (!ber_decode_int(b->buf.data() + vpos, elen, &v)) { last_tag = LBER_ERROR_VAL; goto done; }
            if (out) *out = (int)v;
            b->pos = vpos + elen;
            last_tag = tag;
            break;
        }
        case 'n':
        case 'x': {
            if (!ber_read_tag_len(b->buf.data(), lim, b->pos, &tag, &elen, &vpos)) { last_tag = LBER_ERROR_VAL; goto done; }
            b->pos = vpos + elen;
            last_tag = tag;
            break;
        }
        case 'a':
        case 'A': {
            char **out = va_arg(ap, char **);
            if (out && !probe_write(out, sizeof(*out))) { last_tag = LBER_ERROR_VAL; goto done; }
            if (!ber_read_tag_len(b->buf.data(), lim, b->pos, &tag, &elen, &vpos)) { last_tag = LBER_ERROR_VAL; goto done; }
            if (out) {
                char *s = alloc_str_tracked(elen ? b->buf.data() + vpos : nullptr, elen);
                if (!s) { last_tag = LBER_ERROR_VAL; goto done; }
                *out = s;
            }
            b->pos = vpos + elen;
            last_tag = tag;
            break;
        }
        case 's': {
            char *dst = va_arg(ap, char *);
            ULONG *dstlen = va_arg(ap, ULONG *);
            if (!probe_read(dstlen, sizeof(*dstlen)) || !probe_write(dstlen, sizeof(*dstlen))) { last_tag = LBER_ERROR_VAL; goto done; }
            if (!ber_read_tag_len(b->buf.data(), lim, b->pos, &tag, &elen, &vpos)) { last_tag = LBER_ERROR_VAL; goto done; }
            if (!dst || *dstlen <= elen || !probe_write(dst, elen + 1)) { last_tag = LBER_ERROR_VAL; goto done; }
            if (elen) memcpy(dst, b->buf.data() + vpos, elen);
            dst[elen] = '\0';
            *dstlen = (ULONG)elen;
            b->pos = vpos + elen;
            last_tag = tag;
            break;
        }
        case 'o': {
            BERVAL_ *out = va_arg(ap, BERVAL_ *);
            if (out && !probe_write(out, sizeof(*out))) { last_tag = LBER_ERROR_VAL; goto done; }
            if (!ber_read_tag_len(b->buf.data(), lim, b->pos, &tag, &elen, &vpos)) { last_tag = LBER_ERROR_VAL; goto done; }
            if (out) {
                char *mem = alloc_str_tracked(elen ? b->buf.data() + vpos : nullptr, elen);
                if (!mem) { last_tag = LBER_ERROR_VAL; goto done; }
                out->bv_val = mem;
                out->bv_len = (ULONG)elen;
            }
            b->pos = vpos + elen;
            last_tag = tag;
            break;
        }
        case 'O': {
            BERVAL_ **out = va_arg(ap, BERVAL_ **);
            if (out && !probe_write(out, sizeof(*out))) { last_tag = LBER_ERROR_VAL; goto done; }
            if (!ber_read_tag_len(b->buf.data(), lim, b->pos, &tag, &elen, &vpos)) { last_tag = LBER_ERROR_VAL; goto done; }
            if (out) {
                BERVAL_ *bv = alloc_berval(elen ? b->buf.data() + vpos : nullptr, elen);
                if (!bv) { last_tag = LBER_ERROR_VAL; goto done; }
                *out = bv;
            }
            b->pos = vpos + elen;
            last_tag = tag;
            break;
        }
        case 'B': {
            char **out_bits = va_arg(ap, char **);
            ULONG *out_nbits = va_arg(ap, ULONG *);
            if (out_bits && !probe_write(out_bits, sizeof(*out_bits))) { last_tag = LBER_ERROR_VAL; goto done; }
            if (out_nbits && !probe_write(out_nbits, sizeof(*out_nbits))) { last_tag = LBER_ERROR_VAL; goto done; }
            if (!ber_read_tag_len(b->buf.data(), lim, b->pos, &tag, &elen, &vpos) || elen < 1) { last_tag = LBER_ERROR_VAL; goto done; }
            uint8_t unused = b->buf[vpos];
            if (unused > 7) { last_tag = LBER_ERROR_VAL; goto done; }
            size_t nbytes = elen - 1;
            if (out_bits) {
                char *mem = alloc_str_tracked(nbytes ? b->buf.data() + vpos + 1 : nullptr, nbytes);
                if (!mem) { last_tag = LBER_ERROR_VAL; goto done; }
                *out_bits = mem;
            }
            if (out_nbits) *out_nbits = (ULONG)(nbytes * 8 - (nbytes ? unused : 0));
            b->pos = vpos + elen;
            last_tag = tag;
            break;
        }
        case 'v': {
            char ***out = va_arg(ap, char ***);
            if (out && !probe_write(out, sizeof(*out))) { last_tag = LBER_ERROR_VAL; goto done; }
            std::vector<char *> items;
            while (b->pos < lim) {
                if (!ber_read_tag_len(b->buf.data(), lim, b->pos, &tag, &elen, &vpos)) {
                    for (char *q : items) tt_heap_free(q);
                    last_tag = LBER_ERROR_VAL;
                    goto done;
                }
                if (!tt::try_vec_grow(items, items.size() + 1)) {
                    for (char *q : items) tt_heap_free(q);
                    last_tag = LBER_ERROR_VAL;
                    goto done;
                }
                char *s = (char *)tt_heap_alloc(elen + 1, false);
                if (!s) {
                    for (char *q : items) tt_heap_free(q);
                    last_tag = LBER_ERROR_VAL;
                    goto done;
                }
                if (elen) memcpy(s, b->buf.data() + vpos, elen);
                s[elen] = '\0';
                items.push_back(s);
                b->pos = vpos + elen;
                last_tag = tag;
            }
            if (out) {
                char **arr = finish_strvec(g_allocs.strvec_a, items);
                if (!arr) { last_tag = LBER_ERROR_VAL; goto done; }
                *out = arr;
            } else {
                for (char *q : items) tt_heap_free(q);
            }
            break;
        }
        case 'V': {
            BERVAL_ ***out = va_arg(ap, BERVAL_ ***);
            if (out && !probe_write(out, sizeof(*out))) { last_tag = LBER_ERROR_VAL; goto done; }
            std::vector<BERVAL_ *> items;
            while (b->pos < lim) {
                if (!ber_read_tag_len(b->buf.data(), lim, b->pos, &tag, &elen, &vpos)) {
                    for (BERVAL_ *q : items) tt_ber_bvfree(q);
                    last_tag = LBER_ERROR_VAL;
                    goto done;
                }
                if (!tt::try_vec_grow(items, items.size() + 1)) {
                    for (BERVAL_ *q : items) tt_ber_bvfree(q);
                    last_tag = LBER_ERROR_VAL;
                    goto done;
                }
                BERVAL_ *bv = alloc_berval(elen ? b->buf.data() + vpos : nullptr, elen);
                if (!bv) {
                    for (BERVAL_ *q : items) tt_ber_bvfree(q);
                    last_tag = LBER_ERROR_VAL;
                    goto done;
                }
                items.push_back(bv);
                b->pos = vpos + elen;
                last_tag = tag;
            }
            if (out) {
                BERVAL_ **arr = finish_bvec(items);
                if (!arr) { last_tag = LBER_ERROR_VAL; goto done; }
                *out = arr;
            } else {
                for (BERVAL_ *q : items) tt_ber_bvfree(q);
            }
            break;
        }
        case '{':
        case '[': {
            if (b->dec_end_stack.size() >= BER_MAX_DEPTH) { last_tag = LBER_ERROR_VAL; goto done; }
            if (!ber_read_tag_len(b->buf.data(), lim, b->pos, &tag, &elen, &vpos)) { last_tag = LBER_ERROR_VAL; goto done; }
            size_t end_off = 0;
            if (!tt::checked_add(vpos, elen, &end_off) || end_off > lim) { last_tag = LBER_ERROR_VAL; goto done; }
            b->dec_end_stack.push_back(end_off);
            b->pos = vpos;
            last_tag = tag;
            break;
        }
        case '}':
        case ']': {
            if (b->dec_end_stack.empty()) { last_tag = LBER_ERROR_VAL; goto done; }
            b->pos = b->dec_end_stack.back();
            b->dec_end_stack.pop_back();
            break;
        }
        default:
            last_tag = LBER_ERROR_VAL;
            goto done;
        }
    }
done:
    tt_va_end(ap);
    return last_tag == LBER_ERROR_VAL ? LBER_ERROR_VAL : 0;
}

/* ============================================================================
 * Exported WinLDAP functions (all CDECL)
 * ============================================================================ */

static CDECL ULONG tt_LdapGetLastError(void) { tt_set_last_error(0); return tls_last_error; }

static CDECL ULONG tt_LdapMapErrorToWin32(ULONG err)
{
    if (err >= sizeof(g_win32_errormap) / sizeof(g_win32_errormap[0])) return 8341;
    return g_win32_errormap[err];
}

/* M4: strict parameter validation & ERROR_INSUFFICIENT_BUFFER handling */
static CDECL INT tt_LdapUTF8ToUnicode(LPCSTR src, INT cch_src, LPWSTR dst, INT cch_dst)
{
    if (!src || cch_dst < 0 || (!dst && cch_dst > 0)) {
        tt_set_last_error(87 /* ERROR_INVALID_PARAMETER */);
        return 0;
    }
    int slen = 0;
    if (cch_src < 0) {
        size_t n = 0;
        if (!tt_safe_strnlen(src, 1, (size_t)INT_MAX, &n) || n >= (size_t)INT_MAX) {
            tt_set_last_error(87);
            return 0;
        }
        slen = (int)(n + 1);
    } else {
        if (cch_src > 0 && !probe_read(src, (size_t)cch_src)) {
            tt_set_last_error(87);
            return 0;
        }
        slen = cch_src;
    }
    if (slen == 0) { tt_set_last_error(87); return 0; }
    if (cch_dst == 0) return tt_utf8_to_utf16(src, slen, nullptr, 0);
    size_t dst_bytes = 0;
    if (!tt::checked_mul((size_t)cch_dst, sizeof(WCHAR), &dst_bytes) || !probe_write(dst, dst_bytes)) {
        tt_set_last_error(87);
        return 0;
    }
    int r = tt_utf8_to_utf16(src, slen, dst, cch_dst);
    if (r < 0) { tt_set_last_error(122 /* ERROR_INSUFFICIENT_BUFFER */); return 0; }
    return r;
}

static CDECL INT tt_LdapUnicodeToUTF8(LPCWSTR src, INT cch_src, LPSTR dst, INT cch_dst)
{
    if (!src || cch_dst < 0 || (!dst && cch_dst > 0)) {
        tt_set_last_error(87 /* ERROR_INVALID_PARAMETER */);
        return 0;
    }
    int wlen = 0;
    if (cch_src < 0) {
        size_t n = 0;
        if (!tt_safe_wcsnlen(src, (size_t)INT_MAX, &n) || n >= (size_t)INT_MAX) {
            tt_set_last_error(87);
            return 0;
        }
        wlen = (int)(n + 1);
    } else {
        size_t src_bytes = 0;
        if (!tt::checked_mul((size_t)cch_src, sizeof(WCHAR), &src_bytes) ||
            (src_bytes > 0 && !probe_read(src, src_bytes))) {
            tt_set_last_error(87);
            return 0;
        }
        wlen = cch_src;
    }
    if (wlen == 0) { tt_set_last_error(87); return 0; }
    if (cch_dst == 0) return tt_utf16_to_utf8(src, wlen, nullptr, 0);
    if (!probe_write(dst, (size_t)cch_dst)) {
        tt_set_last_error(87);
        return 0;
    }
    int r = tt_utf16_to_utf8(src, wlen, dst, cch_dst);
    if (r < 0) { tt_set_last_error(122 /* ERROR_INSUFFICIENT_BUFFER */); return 0; }
    return r;
}

static CDECL char *tt_ldap_err2stringA(ULONG err) { return (char *)ldap_err_text_a(err); }

using LdapErrWCache = std::unordered_map<const char *, WCHAR *>;
static LdapErrWCache *g_ldap_err_w_cache = nullptr;
static WINAPI __attribute__((noinline, cold)) LdapErrWCache *ldap_err_w_cache_init_slow()
{
    alignas(LdapErrWCache) static unsigned char buf[sizeof(LdapErrWCache)];
    static LdapErrWCache *c = new (buf) LdapErrWCache();
    __atomic_store_n(&g_ldap_err_w_cache, c, __ATOMIC_RELEASE);
    return c;
}
static CDECL WCHAR *tt_ldap_err2stringW(ULONG err)
{
    static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    LdapErrWCache *cp = __atomic_load_n(&g_ldap_err_w_cache, __ATOMIC_ACQUIRE);
    LdapErrWCache &cache = __builtin_expect(cp != nullptr, 1) ? *cp : *ldap_err_w_cache_init_slow();
    const char *s = ldap_err_text_a(err);
    tt::SysvScopedLock l(lock);
    auto it = cache.find(s);
    if (it != cache.end()) return it->second;
    size_t n = strlen(s);
    WCHAR *w = (WCHAR *)tt_heap_alloc((n + 1) * sizeof(WCHAR), false);
    if (!w) return nullptr;
    for (size_t i = 0; i <= n; i++) w[i] = (WCHAR)(unsigned char)s[i];
    if (!tt::try_hash_insert_probe(cache)) { tt_heap_free(w); return nullptr; }
    cache.emplace(s, w);
    return w;
}

static CDECL void tt_ldap_perror(LDAP_ *ld, const char *msg)
{
    SessionRef s = session_acquire(ld);
    ULONG err = s ? s->pub.ld_errno : tls_last_error;
    std::string m;
    if (!msg || !safe_read_cstr(msg, m)) m = "ldap";
    fprintf(stderr, "%s: %s\n", m.c_str(), ldap_err_text_a(err));
}

/* H1: ownership-tracked free helpers */
static CDECL void tt_ldap_memfreeA(char *p)
{
    if (track_take(g_allocs.str_a, p)) tt_heap_free(p);
}

static CDECL void tt_ldap_memfreeW(WCHAR *p)
{
    if (track_take(g_allocs.str_w, p)) tt_heap_free(p);
}

static CDECL ULONG tt_ldap_value_freeA(char **vals)
{
    std::vector<char *> children;
    if (track_vec_take(g_allocs.strvec_a, vals, children)) {
        for (char *p : children) tt_heap_free(p);
        tt_heap_free(vals);
    }
    return LDAP_SUCCESS;
}

static CDECL ULONG tt_ldap_value_freeW(WCHAR **vals)
{
    std::vector<WCHAR *> children;
    if (track_vec_take(g_allocs.strvec_w, vals, children)) {
        for (WCHAR *p : children) tt_heap_free(p);
        tt_heap_free(vals);
    }
    return LDAP_SUCCESS;
}

static CDECL ULONG tt_ldap_value_free_len(BERVAL_ **vals)
{
    tt_ber_bvecfree(vals);
    return LDAP_SUCCESS;
}

static CDECL ULONG tt_ldap_count_valuesA(char **vals)
{
    if (!vals) return 0;
    ULONG n = 0;
    char *p = nullptr;
    while (n < UINT32_MAX && ptr_arr_slot(vals, n, &p) && p) n++;
    return n;
}

static CDECL ULONG tt_ldap_count_valuesW(WCHAR **vals)
{
    if (!vals) return 0;
    ULONG n = 0;
    WCHAR *p = nullptr;
    while (n < UINT32_MAX && ptr_arr_slot(vals, n, &p) && p) n++;
    return n;
}

static CDECL ULONG tt_ldap_count_values_len(BERVAL_ **vals)
{
    if (!vals) return 0;
    ULONG n = 0;
    BERVAL_ *p = nullptr;
    while (n < UINT32_MAX && ptr_arr_slot(vals, n, &p) && p) n++;
    return n;
}

static CDECL ULONG tt_ldap_control_freeA(LDAPControlA_ *ctrl)
{
    if (!ctrl) return LDAP_SUCCESS;
    OwnedCtrl owned{};
    {
        tt::SysvScopedLock l(g_allocs.lock);
        auto it = g_allocs.ctrl_a.find(ctrl);
        if (it == g_allocs.ctrl_a.end()) return LDAP_SUCCESS;
        owned = it->second;
        g_allocs.ctrl_a.erase(it);
    }
    tt_heap_free(owned.oid);
    tt_heap_free(owned.val);
    tt_heap_free(ctrl);
    return LDAP_SUCCESS;
}

static CDECL ULONG tt_ldap_control_freeW(LDAPControlW_ *ctrl)
{
    if (!ctrl) return LDAP_SUCCESS;
    OwnedCtrl owned{};
    {
        tt::SysvScopedLock l(g_allocs.lock);
        auto it = g_allocs.ctrl_w.find(ctrl);
        if (it == g_allocs.ctrl_w.end()) return LDAP_SUCCESS;
        owned = it->second;
        g_allocs.ctrl_w.erase(it);
    }
    tt_heap_free(owned.oid);
    tt_heap_free(owned.val);
    tt_heap_free(ctrl);
    return LDAP_SUCCESS;
}

static CDECL ULONG tt_ldap_controls_freeA(LDAPControlA_ **ctrls)
{
    std::vector<LDAPControlA_ *> children;
    if (track_vec_take(g_allocs.ctrls_a, ctrls, children)) {
        for (LDAPControlA_ *c : children) tt_ldap_control_freeA(c);
        tt_heap_free(ctrls);
    }
    return LDAP_SUCCESS;
}

static CDECL ULONG tt_ldap_controls_freeW(LDAPControlW_ **ctrls)
{
    std::vector<LDAPControlW_ *> children;
    if (track_vec_take(g_allocs.ctrls_w, ctrls, children)) {
        for (LDAPControlW_ *c : children) tt_ldap_control_freeW(c);
        tt_heap_free(ctrls);
    }
    return LDAP_SUCCESS;
}

static CDECL ULONG tt_ldap_free_controlsA(LDAPControlA_ **ctrls) { return tt_ldap_controls_freeA(ctrls); }
static CDECL ULONG tt_ldap_free_controlsW(LDAPControlW_ **ctrls) { return tt_ldap_controls_freeW(ctrls); }

/* ---- Session open / init / connect / unbind ---- */

static CDECL LDAP_ *tt_ldap_initA(char *host, ULONG port)
{
    bool ok = true;
    std::string h = acp_to_utf8_safe(host, &ok);
    if (!ok) { set_ldap_err(nullptr, LDAP_PARAM_ERROR); return nullptr; }
    LdapSession *s = session_create(h, port, false, false);
    return s ? &s->pub : nullptr;
}

static CDECL LDAP_ *tt_ldap_initW(WCHAR *host, ULONG port)
{
    bool ok = true;
    std::string h = wide_to_utf8_safe(host, &ok);
    if (!ok) { set_ldap_err(nullptr, LDAP_PARAM_ERROR); return nullptr; }
    LdapSession *s = session_create(h, port, false, false);
    return s ? &s->pub : nullptr;
}

static CDECL LDAP_ *tt_ldap_sslinitA(char *host, ULONG port, INT secure)
{
    bool ok = true;
    std::string h = acp_to_utf8_safe(host, &ok);
    if (!ok) { set_ldap_err(nullptr, LDAP_PARAM_ERROR); return nullptr; }
    LdapSession *s = session_create(h, port, secure != 0, false);
    return s ? &s->pub : nullptr;
}

static CDECL LDAP_ *tt_ldap_sslinitW(WCHAR *host, ULONG port, INT secure)
{
    bool ok = true;
    std::string h = wide_to_utf8_safe(host, &ok);
    if (!ok) { set_ldap_err(nullptr, LDAP_PARAM_ERROR); return nullptr; }
    LdapSession *s = session_create(h, port, secure != 0, false);
    return s ? &s->pub : nullptr;
}

static CDECL LDAP_ *tt_ldap_openA(char *host, ULONG port)
{
    bool ok = true;
    std::string h = acp_to_utf8_safe(host, &ok);
    if (!ok) { set_ldap_err(nullptr, LDAP_PARAM_ERROR); return nullptr; }
    LdapSession *s = session_create(h, port, false, false);
    if (!s) return nullptr;
    ULONG crc;
    { tt::SysvScopedLock l(s->lock); crc = session_connect_locked(s, nullptr, Op::Connect); }
    if (crc != LDAP_SUCCESS) {
        { tt::SysvScopedLock l(g_sessions_lock); g_sessions.erase(s); }
        session_destroy_final(s);
        return nullptr;
    }
    return &s->pub;
}

static CDECL LDAP_ *tt_ldap_openW(WCHAR *host, ULONG port)
{
    bool ok = true;
    std::string h = wide_to_utf8_safe(host, &ok);
    if (!ok) { set_ldap_err(nullptr, LDAP_PARAM_ERROR); return nullptr; }
    LdapSession *s = session_create(h, port, false, false);
    if (!s) return nullptr;
    ULONG crc;
    { tt::SysvScopedLock l(s->lock); crc = session_connect_locked(s, nullptr, Op::Connect); }
    if (crc != LDAP_SUCCESS) {
        { tt::SysvScopedLock l(g_sessions_lock); g_sessions.erase(s); }
        session_destroy_final(s);
        return nullptr;
    }
    return &s->pub;
}

static bool cldap_host_valid(const std::string &h)
{
    if (h.empty()) return true;
    for (unsigned char c : h)
        if (c == '\\' || c == '/' || c < 0x20) return false;
    return true;
}
static CDECL LDAP_ *tt_cldap_openA(char *host, ULONG port)
{
    if (!host) { set_ldap_err(nullptr, LDAP_SERVER_DOWN); tt_set_last_error(58 /* ERROR_BAD_NET_RESP */); return nullptr; }
    bool ok = true;
    std::string h = acp_to_utf8_safe(host, &ok);
    if (!ok) { set_ldap_err(nullptr, LDAP_PARAM_ERROR); return nullptr; }
    if (!cldap_host_valid(h)) { set_ldap_err(nullptr, LDAP_SERVER_DOWN); tt_set_last_error(58); return nullptr; }
    LdapSession *s = session_create(h, port, false, true);
    if (s) tt_set_last_error(0);
    return s ? &s->pub : nullptr;
}

static CDECL LDAP_ *tt_cldap_openW(WCHAR *host, ULONG port)
{
    if (!host) { set_ldap_err(nullptr, LDAP_SERVER_DOWN); tt_set_last_error(58 /* ERROR_BAD_NET_RESP */); return nullptr; }
    bool ok = true;
    std::string h = wide_to_utf8_safe(host, &ok);
    if (!ok) { set_ldap_err(nullptr, LDAP_PARAM_ERROR); return nullptr; }
    if (!cldap_host_valid(h)) { set_ldap_err(nullptr, LDAP_SERVER_DOWN); tt_set_last_error(58); return nullptr; }
    LdapSession *s = session_create(h, port, false, true);
    if (s) tt_set_last_error(0);
    return s ? &s->pub : nullptr;
}

static CDECL ULONG tt_ldap_connect(LDAP_ *ld, LDAP_TIMEVAL_ *timeout)
{
    LDAP_TIMEVAL_ limit;
    if (timeout && !tt_probe_read_val(timeout, &limit)) { set_ldap_err(nullptr, LDAP_PARAM_ERROR); return LDAP_PARAM_ERROR; }
    UnwindSessionRef s(ld);
    if (!s) { set_ldap_err(nullptr, LDAP_PARAM_ERROR); return LDAP_PARAM_ERROR; }
    tt::SysvScopedLock l(s->lock);
    return session_connect_locked(s.get(), timeout ? &limit : nullptr, Op::Connect);
}

/* C2: atomic remove from g_sessions + refcounted destruction */
static CDECL ULONG tt_ldap_unbind(LDAP_ *ld)
{
    ldap_drain_retired_sessions();
    if (!ld) { set_ldap_err(nullptr, LDAP_PARAM_ERROR); return LDAP_PARAM_ERROR; }
    SessionRef owned;
    {
        tt::SysvScopedLock l(g_sessions_lock);
        auto *s = (LdapSession *)ld;
        if (!g_sessions.erase(s)) {
            set_ldap_err(nullptr, LDAP_PARAM_ERROR);
            return LDAP_PARAM_ERROR;
        }
        owned = SessionRef(s); /* takes ownership of the table's ref */
    }
    {
        tt::SysvScopedLock l(owned->lock);
        owned->unbound = true;
        owned->stored_bind.forget();
        if (owned->connected && owned->sock >= 0 && !owned->exclusive_fid && !owned->writer) {
            ULONG msgid = owned->next_msgid++;
            std::vector<uint8_t> empty, wire;
            if (wrap_ldap_message(msgid, 0x42, empty, {}, wire))
                session_send_all_locked(owned.get(), wire.data(), wire.size(), now_ms());   /* (one attempt, no wait) */
        }
        session_close_transport_locked(owned.get());
    }
    set_ldap_err(nullptr, LDAP_SUCCESS);
    return LDAP_SUCCESS;
}

static CDECL ULONG tt_ldap_unbind_s(LDAP_ *ld) { return tt_ldap_unbind(ld); }

static CDECL ULONG tt_ldap_startup(LDAP_VERSION_INFO_ *version, HANDLE *instance)
{
    ldap_drain_retired_sessions();
    if (version) {
        if (!probe_read(version, sizeof(*version)) || !probe_write(version, sizeof(*version))) {
            set_ldap_err(nullptr, LDAP_PARAM_ERROR);
            return LDAP_PARAM_ERROR;
        }
        if (version->lv_size != sizeof(LDAP_VERSION_INFO_)) {
            set_ldap_err(nullptr, LDAP_OPERATIONS_ERROR);
            return LDAP_OPERATIONS_ERROR;
        }
        version->lv_major = 1;
        version->lv_minor = 1;
    }
    if (instance) {
        if (!probe_write(instance, sizeof(*instance))) { set_ldap_err(nullptr, LDAP_PARAM_ERROR); return LDAP_PARAM_ERROR; }
        *instance = (HANDLE)(uintptr_t)0x574C4450u;
    }
    set_ldap_err(nullptr, LDAP_SUCCESS);
    return LDAP_SUCCESS;
}

static CDECL ULONG tt_ldap_cleanup(HANDLE instance)
{
    (void)instance;
    set_ldap_err(nullptr, LDAP_SUCCESS);
    tt_set_last_error(0);
    return LDAP_SUCCESS;
}

static CDECL ULONG tt_ldap_set_dbg_flags(ULONG flags)
{
    return g_dbg_flags.exchange(flags, std::memory_order_relaxed);
}

/* L6: exact void return matching winldap.h */
static CDECL void tt_ldap_set_dbg_routine(void *routine)
{
    g_dbg_routine.store(routine, std::memory_order_relaxed);
}

/* ---- Options (C1, C3, H4, M1, L4) ---- */

static void fill_ssl_conn_info(SSL *ssl, SecPkgContext_ConnectionInfo_ *ci)
{
    memset(ci, 0, sizeof(*ci));
    switch (SSL_version(ssl)) {
    case TLS1_3_VERSION: ci->dwProtocol = 0x00002000u; break; /* SP_PROT_TLS1_3_CLIENT */
    case TLS1_2_VERSION: ci->dwProtocol = 0x00000800u; break; /* SP_PROT_TLS1_2_CLIENT */
    case TLS1_1_VERSION: ci->dwProtocol = 0x00000200u; break; /* SP_PROT_TLS1_1_CLIENT */
    case TLS1_VERSION:   ci->dwProtocol = 0x00000080u; break; /* SP_PROT_TLS1_CLIENT */
    default:             ci->dwProtocol = 0x00000800u; break;
    }
    const SSL_CIPHER *c = SSL_get_current_cipher(ssl);
    if (!c) return;
    int bits = SSL_CIPHER_get_bits(c, nullptr);
    ci->dwCipherStrength = bits > 0 ? (DWORD)bits : 128;
    const char *name = SSL_CIPHER_get_name(c);
    if (name) {
        if (strstr(name, "AES_256") || strstr(name, "AES256")) ci->aiCipher = 0x6610u; /* CALG_AES_256 */
        else if (strstr(name, "AES_128") || strstr(name, "AES128")) ci->aiCipher = 0x660eu; /* CALG_AES_128 */
        else ci->aiCipher = 0x6610u;
        if (strstr(name, "SHA384")) { ci->aiHash = 0x800du; ci->dwHashStrength = 384; }
        else { ci->aiHash = 0x800cu; ci->dwHashStrength = 256; }
        if (strstr(name, "ECDHE") || SSL_version(ssl) == TLS1_3_VERSION) { ci->aiExch = 0xae06u; ci->dwExchStrength = 256; }
        else { ci->aiExch = 0xa400u; ci->dwExchStrength = 2048; }
    }
}

static ULONG get_option_common(LDAP_ *ld, INT option, void *outvalue, bool wide)
{
    if (!outvalue) { set_ldap_err(nullptr, LDAP_PARAM_ERROR); return LDAP_PARAM_ERROR; }
    if (option == LDAP_OPT_API_INFO_) {
        if (wide) {
            if (!probe_read(outvalue, sizeof(LDAPAPIInfoW_)) || !probe_write(outvalue, sizeof(LDAPAPIInfoW_))) return LDAP_PARAM_ERROR;
            auto *ai = (LDAPAPIInfoW_ *)outvalue;
            if (ai->ldapai_info_version != 1) return LDAP_UNWILLING_TO_PERFORM;
            ai->ldapai_api_version = 2004;
            ai->ldapai_protocol_version = LDAP_VERSION3_;
            ai->ldapai_extensions = nullptr;
            ai->ldapai_vendor_name = utf8_to_wide_tracked("Microsoft Corporation.");
            ai->ldapai_vendor_version = 510;
        } else {
            if (!probe_read(outvalue, sizeof(LDAPAPIInfoA_)) || !probe_write(outvalue, sizeof(LDAPAPIInfoA_))) return LDAP_PARAM_ERROR;
            auto *ai = (LDAPAPIInfoA_ *)outvalue;
            if (ai->ldapai_info_version != 1) return LDAP_UNWILLING_TO_PERFORM;
            ai->ldapai_api_version = 2004;
            ai->ldapai_protocol_version = LDAP_VERSION3_;
            ai->ldapai_extensions = nullptr;
            ai->ldapai_vendor_name = utf8_to_acp_tracked("Microsoft Corporation.");
            ai->ldapai_vendor_version = 510;
        }
        return LDAP_SUCCESS;
    }
    if (option == LDAP_OPT_API_FEATURE_INFO_) {
        if (wide) {
            if (!probe_read(outvalue, sizeof(LDAPAPIFeatureInfoW_)) || !probe_write(outvalue, sizeof(LDAPAPIFeatureInfoW_))) return LDAP_PARAM_ERROR;
            auto *fi = (LDAPAPIFeatureInfoW_ *)outvalue;
            if (fi->ldapaif_info_version != 1) return LDAP_PARAM_ERROR;
            fi->ldapaif_version = 1;
        } else {
            if (!probe_read(outvalue, sizeof(LDAPAPIFeatureInfoA_)) || !probe_write(outvalue, sizeof(LDAPAPIFeatureInfoA_))) return LDAP_PARAM_ERROR;
            auto *fi = (LDAPAPIFeatureInfoA_ *)outvalue;
            if (fi->ldapaif_info_version != 1) return LDAP_PARAM_ERROR;
            fi->ldapaif_version = 1;
        }
        return LDAP_SUCCESS;
    }
    SessionRef s = session_acquire(ld);
    if (!s) { set_ldap_err(nullptr, LDAP_PARAM_ERROR); return LDAP_PARAM_ERROR; }
    tt::SysvScopedLock l(s->lock);
    auto write_u32 = [&](ULONG v) -> ULONG {
        if (!tt_poke((ULONG *)outvalue, v)) { set_ldap_err(&s->pub, LDAP_PARAM_ERROR); return LDAP_PARAM_ERROR; }
        return LDAP_SUCCESS;
    };
    auto write_ptr = [&](void *v) -> ULONG {
        if (!tt_poke((void **)outvalue, v)) { set_ldap_err(&s->pub, LDAP_PARAM_ERROR); return LDAP_PARAM_ERROR; }
        return LDAP_SUCCESS;
    };
    switch (option) {
    case LDAP_OPT_DESC_:                return write_u32((ULONG)s->sock);
    case LDAP_OPT_DEREF_:               return write_u32(s->pub.ld_deref);
    case LDAP_OPT_SIZELIMIT_:           return write_u32(s->pub.ld_sizelimit);
    case LDAP_OPT_TIMELIMIT_:           return write_u32(s->pub.ld_timelimit);
    /* C1: 4-byte ULONG for flag options per MSDN */
    case LDAP_OPT_REFERRALS_:           return write_u32(s->referrals);
    case LDAP_OPT_RESTART_:             return write_u32(s->restart);
    case LDAP_OPT_SSL_:                 return write_u32(s->use_ssl ? 1u : 0u);
    case LDAP_OPT_AUTO_RECONNECT_:      return write_u32(s->auto_reconnect);
    case LDAP_OPT_REFERRAL_HOP_LIMIT_:  return write_u32(s->pub.ld_refhoplimit);
    case LDAP_OPT_PROTOCOL_VERSION_:    return write_u32(s->pub.ld_version);
    case LDAP_OPT_ERROR_NUMBER_:        return write_u32(s->pub.ld_errno);
    /* L4: session-owned cached host pointer (not freed by caller per MSDN) */
    case LDAP_OPT_HOST_NAME_:
        return write_ptr(wide ? (void *)s->cached_host_w : (void *)s->cached_host_a);
    case LDAP_OPT_ERROR_STRING_:
    case LDAP_OPT_SERVER_ERROR_:
        return write_ptr(wide ? (void *)utf8_to_wide_tracked(s->server_error) : (void *)utf8_to_acp_tracked(s->server_error));
    case LDAP_OPT_SERVER_EXT_ERROR_:    return write_u32(tt_LdapMapErrorToWin32(s->pub.ld_errno));
    case LDAP_OPT_PING_KEEP_ALIVE_:     return write_u32(s->ping_keep_alive);
    case LDAP_OPT_PING_WAIT_TIME_:      return write_u32(s->ping_wait_time);
    case LDAP_OPT_PING_LIMIT_:          return write_u32(s->ping_limit);
    case LDAP_OPT_DNSDOMAIN_NAME_:
        return write_ptr(wide ? (void *)utf8_to_wide_tracked(s->dns_domain) : (void *)utf8_to_acp_tracked(s->dns_domain));
    case LDAP_OPT_GETDSNAME_FLAGS_:     return write_u32(s->getdsname_flags);
    case LDAP_OPT_HOST_REACHABLE_:      return write_u32(s->connected ? 1u : 0u);
    case LDAP_OPT_PROMPT_CREDENTIALS_:  return write_u32(s->prompt_credentials);
    case LDAP_OPT_TCP_KEEPALIVE_:       return write_u32(s->tcp_keepalive);
    case LDAP_OPT_FAST_CONCURRENT_BIND_:return write_u32(s->fast_concurrent_bind);
    case LDAP_OPT_SEND_TIMEOUT_:        return write_u32(s->send_timeout);
    case LDAP_OPT_CLIENT_CERTIFICATE_:  return write_ptr(s->client_cert_cb);
    case LDAP_OPT_SERVER_CERTIFICATE_:  return write_ptr(s->server_cert_cb);
    case LDAP_OPT_SSPI_FLAGS_:          return write_u32(s->sspi_flags);
    case LDAP_OPT_SSL_INFO_: {
        /* M1: SecPkgContext_ConnectionInfo */
        if (!probe_write(outvalue, sizeof(SecPkgContext_ConnectionInfo_))) { set_ldap_err(&s->pub, LDAP_PARAM_ERROR); return LDAP_PARAM_ERROR; }
        if (!s->ssl) { set_ldap_err(&s->pub, LDAP_LOCAL_ERROR); return LDAP_LOCAL_ERROR; }
        SecPkgContext_ConnectionInfo_ ci;
        fill_ssl_conn_info(s->ssl, &ci);
        if (!tt_poke_copy(outvalue, &ci, sizeof(ci))) { set_ldap_err(&s->pub, LDAP_PARAM_ERROR); return LDAP_PARAM_ERROR; }
        return LDAP_SUCCESS;
    }
    case LDAP_OPT_SIGN_:                return write_u32(s->sign);
    case LDAP_OPT_ENCRYPT_:             return write_u32(s->encrypt);
    case LDAP_OPT_SASL_METHOD_:
        return write_ptr(wide ? (void *)utf8_to_wide_tracked(s->sasl_method) : (void *)utf8_to_acp_tracked(s->sasl_method));
    case LDAP_OPT_AREC_EXCLUSIVE_:      return write_u32(s->arec_exclusive);
    case LDAP_OPT_ROOTDSE_CACHE_:       return write_u32(s->rootdse_cache);
    default:
        set_ldap_err(&s->pub, LDAP_PARAM_ERROR);
        return LDAP_PARAM_ERROR;
    }
}

static ULONG set_option_common(LDAP_ *ld, INT option, const void *invalue, bool wide)
{
    SessionRef s = session_acquire(ld);
    if (!s) { set_ldap_err(nullptr, LDAP_PARAM_ERROR); return LDAP_PARAM_ERROR; }
    /* the program's string, before the lock */
    std::string str;
    if (option == LDAP_OPT_HOST_NAME_ || option == LDAP_OPT_DNSDOMAIN_NAME_ || option == LDAP_OPT_SASL_METHOD_) {
        const void *pstr = invalue;
        /* Windows wldap32 expects PCHAR* / PWCHAR* (pointer to string pointer) for the host name */
        bool ok = option != LDAP_OPT_HOST_NAME_ || tt_peek_copy(&pstr, invalue, sizeof(pstr));
        if (ok && pstr) str = wide ? wide_to_utf8_safe((const WCHAR *)pstr, &ok) : acp_to_utf8_safe((const char *)pstr, &ok);
        if (!ok) {
            if (option == LDAP_OPT_HOST_NAME_) set_ldap_err(&s->pub, LDAP_PARAM_ERROR);
            return LDAP_PARAM_ERROR;
        }
    }
    tt::SysvScopedLock l(s->lock);
    auto read_u32 = [&](ULONG &out) -> bool {
        return tt_peek_copy(&out, invalue, sizeof(ULONG));
    };
    auto read_flag_opt = [&](ULONG &out) -> bool {
        if ((uintptr_t)invalue < 0x10000u) { out = (ULONG)(uintptr_t)invalue; return true; }
        return tt_peek_copy(&out, invalue, sizeof(ULONG));
    };
    auto read_bool_opt = [&](ULONG &out) -> bool {
        ULONG v = 0;
        if (!read_flag_opt(v)) return false;
        out = v ? 1u : 0u;
        return true;
    };
    ULONG tmp = 0;
    switch (option) {
    case LDAP_OPT_DEREF_:
        if (!read_u32(tmp) || tmp > 3) { set_ldap_err(&s->pub, LDAP_PARAM_ERROR); return LDAP_PARAM_ERROR; }
        s->pub.ld_deref = tmp;
        return LDAP_SUCCESS;
    case LDAP_OPT_SIZELIMIT_:           if (!read_u32(tmp)) return LDAP_PARAM_ERROR; s->pub.ld_sizelimit = tmp; return LDAP_SUCCESS;
    case LDAP_OPT_TIMELIMIT_:           if (!read_u32(tmp)) return LDAP_PARAM_ERROR; s->pub.ld_timelimit = tmp; return LDAP_SUCCESS;
    /* H4: handles LDAP_OPT_OFF/ON (0/1), LDAP_CHASE_* (0x20/0x40/0x60), and pointer-to-ULONG */
    case LDAP_OPT_REFERRALS_:           if (!read_flag_opt(tmp)) return LDAP_PARAM_ERROR; s->referrals = tmp; return LDAP_SUCCESS;
    case LDAP_OPT_RESTART_:             if (!read_bool_opt(tmp)) return LDAP_PARAM_ERROR; s->restart = tmp; return LDAP_SUCCESS;
    case LDAP_OPT_SSL_:
        if (!read_flag_opt(tmp) || (tmp != 0 && tmp != 1)) { set_ldap_err(&s->pub, LDAP_PARAM_ERROR); return LDAP_PARAM_ERROR; }
        /* RECORDED: an open connection stays as it is, in clear text or not (q1440.ldap.LDAP_OPT_SSL.*) */
        if (s->connected) { set_ldap_err(&s->pub, LDAP_UNWILLING_TO_PERFORM); return LDAP_UNWILLING_TO_PERFORM; }
        s->use_ssl = tmp != 0;
        return LDAP_SUCCESS;
    case LDAP_OPT_REFERRAL_HOP_LIMIT_:  if (!read_u32(tmp)) return LDAP_PARAM_ERROR; s->pub.ld_refhoplimit = tmp; return LDAP_SUCCESS;
    case LDAP_OPT_PROTOCOL_VERSION_:
        if (!read_u32(tmp)) { set_ldap_err(&s->pub, LDAP_PARAM_ERROR); return LDAP_PARAM_ERROR; }
        if (tmp != LDAP_VERSION2_ && tmp != LDAP_VERSION3_) { set_ldap_err(&s->pub, LDAP_LOCAL_ERROR); return LDAP_LOCAL_ERROR; }
        s->pub.ld_version = tmp;
        return LDAP_SUCCESS;
    case LDAP_OPT_HOST_NAME_:
        /* RECORDED: a session that ever had a connection keeps its name, and the last error stays; else that is 82 (q1440.ldap_b.name.*,
         * q1440.ldap_d.set_name.*) */
        if (s->had_connection) return LDAP_UNWILLING_TO_PERFORM;
        s->host = std::move(str);
        session_update_host_pub_locked(s.get());
        set_ldap_err(nullptr, LDAP_LOCAL_ERROR);
        return LDAP_SUCCESS;
    case LDAP_OPT_ERROR_NUMBER_:        if (!read_u32(tmp)) return LDAP_PARAM_ERROR; set_ldap_err(&s->pub, tmp); return LDAP_SUCCESS;
    case LDAP_OPT_PING_KEEP_ALIVE_:     if (!read_u32(tmp)) return LDAP_PARAM_ERROR; s->ping_keep_alive = tmp; return LDAP_SUCCESS;
    case LDAP_OPT_PING_WAIT_TIME_:      if (!read_u32(tmp)) return LDAP_PARAM_ERROR; s->ping_wait_time = tmp; return LDAP_SUCCESS;
    case LDAP_OPT_PING_LIMIT_:          if (!read_u32(tmp)) return LDAP_PARAM_ERROR; s->ping_limit = tmp; return LDAP_SUCCESS;
    case LDAP_OPT_DNSDOMAIN_NAME_: s->dns_domain = std::move(str); return LDAP_SUCCESS;
    case LDAP_OPT_GETDSNAME_FLAGS_:     if (!read_u32(tmp)) return LDAP_PARAM_ERROR; s->getdsname_flags = tmp; return LDAP_SUCCESS;
    case LDAP_OPT_PROMPT_CREDENTIALS_:  if (!read_bool_opt(tmp)) return LDAP_PARAM_ERROR; s->prompt_credentials = tmp; return LDAP_SUCCESS;
    case LDAP_OPT_TCP_KEEPALIVE_:       if (!read_u32(tmp)) return LDAP_PARAM_ERROR; s->tcp_keepalive = tmp; return LDAP_SUCCESS;
    case LDAP_OPT_FAST_CONCURRENT_BIND_:if (!read_bool_opt(tmp)) return LDAP_PARAM_ERROR; s->fast_concurrent_bind = tmp; return LDAP_SUCCESS;
    case LDAP_OPT_SEND_TIMEOUT_:        if (!read_u32(tmp)) return LDAP_PARAM_ERROR; s->send_timeout = tmp; return LDAP_SUCCESS;
    case LDAP_OPT_CLIENT_CERTIFICATE_:  s->client_cert_cb = (void *)invalue; return LDAP_SUCCESS;
    case LDAP_OPT_SERVER_CERTIFICATE_:
        if (invalue && !tt_code_callable(invalue)) { set_ldap_err(&s->pub, LDAP_PARAM_ERROR); return LDAP_PARAM_ERROR; }
        s->server_cert_cb = (void *)invalue;
        return LDAP_SUCCESS;
    case LDAP_OPT_AUTO_RECONNECT_:
        if (!read_flag_opt(tmp) || (tmp != 0 && tmp != 1)) { set_ldap_err(&s->pub, LDAP_PARAM_ERROR); return LDAP_PARAM_ERROR; }
        s->auto_reconnect = tmp;
        return LDAP_SUCCESS;
    case LDAP_OPT_SSPI_FLAGS_:          if (!read_u32(tmp)) return LDAP_PARAM_ERROR; s->sspi_flags = tmp; return LDAP_SUCCESS;
    case LDAP_OPT_SIGN_:                if (!read_bool_opt(tmp)) return LDAP_PARAM_ERROR; s->sign = tmp; return LDAP_SUCCESS;
    case LDAP_OPT_ENCRYPT_:             if (!read_bool_opt(tmp)) return LDAP_PARAM_ERROR; s->encrypt = tmp; return LDAP_SUCCESS;
    case LDAP_OPT_SASL_METHOD_: s->sasl_method = std::move(str); return LDAP_SUCCESS;
    case LDAP_OPT_AREC_EXCLUSIVE_:      if (!read_bool_opt(tmp)) return LDAP_PARAM_ERROR; s->arec_exclusive = tmp; return LDAP_SUCCESS;
    case LDAP_OPT_ROOTDSE_CACHE_:       if (!read_bool_opt(tmp)) return LDAP_PARAM_ERROR; s->rootdse_cache = tmp; return LDAP_SUCCESS;
    default:
        set_ldap_err(&s->pub, LDAP_PARAM_ERROR);
        return LDAP_PARAM_ERROR;
    }
}

static CDECL ULONG tt_ldap_get_optionA(LDAP_ *ld, INT option, void *outvalue) { return get_option_common(ld, option, outvalue, false); }
static CDECL ULONG tt_ldap_get_optionW(LDAP_ *ld, INT option, void *outvalue) { return get_option_common(ld, option, outvalue, true); }
static CDECL ULONG tt_ldap_set_optionA(LDAP_ *ld, INT option, void *invalue)  { return set_option_common(ld, option, invalue, false); }
static CDECL ULONG tt_ldap_set_optionW(LDAP_ *ld, INT option, void *invalue)  { return set_option_common(ld, option, invalue, true); }

/* ---- Bind / Simple Bind / SASL Bind (C4) ---- */

template <typename Char>
static ULONG simple_bind(LDAP_ *ld, LDAP_ *error_ld, const Char *dn, const Char *cred, bool sync)
{
    const auto to_utf8 = [](const Char *t, bool *ok) { if constexpr (sizeof(Char) == 1) return acp_to_utf8_safe(t, ok); else return wide_to_utf8_safe(t, ok); };
    bool ok1 = true, ok2 = true;
    std::string d = to_utf8(dn, &ok1), c = to_utf8(cred, &ok2);
    tt_wipe_on_exit wipe_d{d}, wipe_c{c};
    if (!ok1 || !ok2) { set_ldap_err(error_ld, LDAP_PARAM_ERROR); return sync ? LDAP_PARAM_ERROR : ~0u; }
    return do_bind(ld, d, c, LDAP_AUTH_SIMPLE_, "", nullptr, {}, sync, nullptr, nullptr);
}

/* SASL / SSPI bind loop (LDAP_AUTH_NEGOTIATE / LDAP_AUTH_SSPI / LDAP_AUTH_NTLM / LDAP_AUTH_DIGEST)
 * driving Titania's SSPI AcquireCredentialsHandleW + InitializeSecurityContextW over LDAPv3 SASL bind. */
struct LdapAuthId {
    void *User; ULONG UserLength;
    void *Domain; ULONG DomainLength;
    void *Password; ULONG PasswordLength;
    ULONG Flags;
};
struct LdapAuthIdEx2 {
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
static_assert(sizeof(LdapAuthIdEx2) == 48, "SEC_WINNT_AUTH_IDENTITY_EX2 ABI size");

static bool probe_auth_identity(const void *cred, LdapAuthId &id_out, std::u16string &u, std::u16string &d, std::u16string &p,
                                std::vector<uint8_t> &ex2_snap)
{
    ex2_snap.clear();
    if (!cred) return true;
    ULONG first_dw = 0;
    if (!probe_read(cred, sizeof(ULONG))) return false;
    memcpy(&first_dw, cred, sizeof first_dw);
    if (first_dw == 0x201u /* SEC_WINNT_AUTH_IDENTITY_VERSION_2 */) {
        if (!probe_read(cred, sizeof(LdapAuthIdEx2))) return false;
        LdapAuthIdEx2 h{};
        memcpy(&h, cred, sizeof h);
        if (h.cbHeaderLength < sizeof(LdapAuthIdEx2) || h.cbStructureLength < h.cbHeaderLength ||
            !probe_read(cred, h.cbStructureLength))
            return false;
        auto ok_slice = [&](ULONG off, USHORT len) -> bool {
            if (off == 0) return len == 0;
            size_t end = 0;
            return off >= h.cbHeaderLength && tt::checked_add((size_t)off, (size_t)len, &end) && end <= h.cbStructureLength;
        };
        if (!ok_slice(h.UserOffset, h.UserLength) || !ok_slice(h.DomainOffset, h.DomainLength) ||
            !ok_slice(h.PackedCredentialsOffset, h.PackedCredentialsLength) ||
            !ok_slice(h.PackageListOffset, h.PackageListLength))
            return false;
        if (!tt::try_vec_grow(ex2_snap, h.cbStructureLength)) return false;
        ex2_snap.resize(h.cbStructureLength);
        memcpy(ex2_snap.data(), cred, h.cbStructureLength);
        memcpy(ex2_snap.data(), &h, sizeof h);
        return true;
    }
    const uint8_t *base = (const uint8_t *)cred;
    if (first_dw == 0x200u /* SEC_WINNT_AUTH_IDENTITY_VERSION */) {
        if (!probe_read(cred, sizeof(ULONG) * 2)) return false;
        ULONG len_dw = 0;
        memcpy(&len_dw, base + sizeof(ULONG), sizeof len_dw);
        if (len_dw < (TT_64 ? 56u : 36u) || len_dw > 128u) return false;
        base += sizeof(ULONG) * 2;
    }
    if (!probe_read(base, sizeof(LdapAuthId))) return false;
    memcpy(&id_out, base, sizeof(LdapAuthId));
    const bool is_wide = (id_out.Flags & 2u /* SEC_WINNT_AUTH_IDENTITY_UNICODE */) != 0;
    auto read_field = [&](const void *ptr, ULONG len, std::u16string &dst) -> bool {
        if (!len) return true;
        if (!ptr) return false;
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)len, is_wide ? sizeof(WCHAR) : 1u, &bytes)) return false;
        if (!probe_read(ptr, bytes)) return false;
        if (is_wide) {
            if (!tt::try_str_reset_resize(dst, len)) return false;
            memcpy(dst.data(), ptr, bytes);
        } else {
            std::string tmp;
            tt_wipe_on_exit wipe_tmp{tmp};
            if (!tt::try_str_reset_resize(tmp, len)) return false;
            memcpy(tmp.data(), ptr, bytes);
            WCHAR *w = tt_acp2w(tmp.c_str(), (int)tmp.size());
            if (!w) return false;
            size_t wn = 0;
            while (w[wn]) wn++;
            dst.assign((const char16_t *)w, wn);
            explicit_bzero(w, (wn + 1u) * sizeof(WCHAR));
            free(w);
        }
        return true;
    };
    return read_field(id_out.User, id_out.UserLength, u) &&
           read_field(id_out.Domain, id_out.DomainLength, d) &&
           read_field(id_out.Password, id_out.PasswordLength, p);
}

template <typename Char>
static ULONG sspi_bind(LDAP_ *ld, LdapSession *s, const Char *dn, const void *cred, ULONG method, bool sync)
{
    const auto to_utf8 = [](const Char *t, bool *ok) { if constexpr (sizeof(Char) == 1) return acp_to_utf8_safe(t, ok); else return wide_to_utf8_safe(t, ok); };
    bool ok_dn = true;
    std::string dn_u8 = to_utf8(dn, &ok_dn);
    if (!ok_dn) { set_ldap_err(&s->pub, LDAP_PARAM_ERROR); return sync ? LDAP_PARAM_ERROR : ~0u; }

    /* C4 probe safety: validate SEC_WINNT_AUTH_IDENTITY (legacy/EX1/EX2) before invoking SSPI */
    LdapAuthId raw_id = {};
    std::u16string u_w, d_w, p_w;
    std::vector<uint8_t> ex2_snap;
    tt_wipe_on_exit wipe_p{p_w};
    tt_wipe_on_exit wipe_ex2{ex2_snap};
    if (cred && !probe_auth_identity(cred, raw_id, u_w, d_w, p_w, ex2_snap)) {
        /* Win11 26100 (p8s6/wldap_bounds): invalid SSPI auth identity returns LDAP_UNAVAILABLE (0x34) without AV. */
        set_ldap_err(&s->pub, LDAP_UNAVAILABLE);
        return sync ? LDAP_UNAVAILABLE : ~0u;
    }

    const WCHAR *pkg_w = (const WCHAR *)u"Negotiate";
    const char *sasl_mech = "GSS-SPNEGO";
    if (method == LDAP_AUTH_NTLM_) {
        pkg_w = (const WCHAR *)u"NTLM";
        sasl_mech = "NTLM";
    } else if (method == LDAP_AUTH_DIGEST_) {
        pkg_w = (const WCHAR *)u"WDigest";
        sasl_mech = "DIGEST-MD5";
    }

    typedef LONG (WINAPI *acq_t)(const WCHAR *, const WCHAR *, ULONG, void *, void *, void *, void *, LdapSecHandle *, int64_t *);
    typedef LONG (WINAPI *isc_t)(LdapSecHandle *, LdapSecHandle *, const WCHAR *, ULONG, ULONG, ULONG, LdapSecBufferDesc *, ULONG, LdapSecHandle *, LdapSecBufferDesc *, ULONG *, int64_t *);
    typedef LONG (WINAPI *qca_t)(LdapSecHandle *, ULONG, void *);
    typedef LONG (WINAPI *free_cred_t)(LdapSecHandle *);
    typedef LONG (WINAPI *del_ctx_t)(LdapSecHandle *);
    typedef LONG (WINAPI *free_buf_t)(void *);

    auto pAcq  = (acq_t)TT_CACHED_FN("secur32", "AcquireCredentialsHandleW");
    auto pIsc  = (isc_t)TT_CACHED_FN("secur32", "InitializeSecurityContextW");
    auto pQca  = (qca_t)TT_CACHED_FN("secur32", "QueryContextAttributesW");
    auto pFC   = (free_cred_t)TT_CACHED_FN("secur32", "FreeCredentialsHandle");
    auto pDC   = (del_ctx_t)TT_CACHED_FN("secur32", "DeleteSecurityContext");
    auto pFB   = (free_buf_t)TT_CACHED_FN("secur32", "FreeContextBuffer");
    if (!pAcq || !pIsc || !pFC || !pDC) {
        set_ldap_err(&s->pub, LDAP_LOCAL_ERROR);
        return sync ? LDAP_LOCAL_ERROR : ~0u;
    }

    LdapAuthId wide_id = {};
    void *auth_ptr = nullptr;
    if (cred) {
        if (!ex2_snap.empty()) {
            auth_ptr = ex2_snap.data();
        } else {
            wide_id.User = u_w.empty() ? nullptr : (void *)u_w.data();
            wide_id.UserLength = (ULONG)u_w.size();
            wide_id.Domain = d_w.empty() ? nullptr : (void *)d_w.data();
            wide_id.DomainLength = (ULONG)d_w.size();
            wide_id.Password = p_w.empty() ? nullptr : (void *)p_w.data();
            wide_id.PasswordLength = (ULONG)p_w.size();
            wide_id.Flags = 2u; /* SEC_WINNT_AUTH_IDENTITY_UNICODE */
            auth_ptr = &wide_id;
        }
    }

    LdapSecHandle hcred = { (ULONG_PTR)-1, (ULONG_PTR)-1 };
    LdapSecHandle hctx = { (ULONG_PTR)-1, (ULONG_PTR)-1 };
    bool have_cred = false, have_ctx = false;
    int64_t expiry = 0;

    LONG ss = pAcq(nullptr, pkg_w, 2u /* SECPKG_CRED_OUTBOUND */, nullptr, auth_ptr, nullptr, nullptr, &hcred, &expiry);
    if (ss != 0) {
        ULONG lerr = (ss == (LONG)0x8009030Eu /* SEC_E_NO_CREDENTIALS */) ? LDAP_INVALID_CREDENTIALS : LDAP_LOCAL_ERROR;
        set_ldap_err(&s->pub, lerr);
        return sync ? lerr : ~0u;
    }
    have_cred = true;

    std::string host_copy;
    ULONG sspi_flags_snap = 0;
    bool want_sign = false, want_encrypt = false;
    {
        tt::SysvScopedLock l(s->lock);
        host_copy = s->host;
        sspi_flags_snap = s->sspi_flags;
        want_sign = s->sign != 0;
        want_encrypt = s->encrypt != 0;
    }
    ULONG req_flags = sspi_flags_snap | 0x00000002u /* ISC_REQ_MUTUAL_AUTH */ | 0x00000800u /* ISC_REQ_CONNECTION */;
    if (want_sign)
        req_flags |= 0x00010000u /* ISC_REQ_INTEGRITY */ | 0x00000004u /* ISC_REQ_REPLAY_DETECT */ | 0x00000008u /* ISC_REQ_SEQUENCE_DETECT */;
    if (want_encrypt)
        req_flags |= 0x00000010u /* ISC_REQ_CONFIDENTIALITY */ | 0x00010000u /* ISC_REQ_INTEGRITY */ | 0x00000004u | 0x00000008u;

    std::string spn_u8 = "ldap/" + (host_copy.empty() ? std::string("localhost") : host_copy);
    WCHAR *spn_w = tt_u2w(spn_u8.c_str(), (int)spn_u8.size());

    auto cleanup = [&]() {
        if (spn_w) free(spn_w);
        if (have_ctx) pDC(&hctx);
        if (have_cred) pFC(&hcred);
    };

    std::vector<uint8_t> in_tok;
    ULONG final_rc = LDAP_LOCAL_ERROR;
    ULONG async_msgid = ~0u;
    ULONG last_ctx_attr = 0;

    for (int round = 0; round < 16; round++) {
        LdapSecBuffer in_buf = { (ULONG)in_tok.size(), 2u /* SECBUFFER_TOKEN */, in_tok.empty() ? nullptr : in_tok.data() };
        LdapSecBufferDesc in_desc = { 0u /* SECBUFFER_VERSION */, 1u, &in_buf };

        std::vector<uint8_t> out_storage(16384);
        LdapSecBuffer out_buf = { (ULONG)out_storage.size(), 2u /* SECBUFFER_TOKEN */, out_storage.data() };
        LdapSecBufferDesc out_desc = { 0u, 1u, &out_buf };
        ULONG ctx_attr = 0;

        LONG isc_rc = pIsc(&hcred, have_ctx ? &hctx : nullptr, spn_w ? spn_w : (const WCHAR *)u"ldap/localhost",
                           req_flags,
                           0, 0x10u /* SECURITY_NATIVE_DREP */,
                           have_ctx ? &in_desc : nullptr, 0,
                           &hctx, &out_desc, &ctx_attr, &expiry);
        if (isc_rc < 0) {
            final_rc = (isc_rc == (LONG)0x8009030Cu /* SEC_E_LOGON_DENIED */ ||
                        isc_rc == (LONG)0x8009030Eu /* SEC_E_NO_CREDENTIALS */)
                           ? LDAP_INVALID_CREDENTIALS : LDAP_LOCAL_ERROR;
            break;
        }
        have_ctx = true;
        last_ctx_attr = ctx_attr;

        BERVAL_ bv = { out_buf.cbBuffer, (char *)out_buf.pvBuffer };
        const BERVAL_ *send_bv = out_buf.cbBuffer ? &bv : nullptr;
        if (!sync) {
            ULONG mid = 0;
            ULONG brc = do_bind(ld, dn_u8, "", LDAP_AUTH_SASL_, sasl_mech, send_bv, {}, false, &mid, nullptr);
            if (out_buf.pvBuffer && out_buf.pvBuffer != out_storage.data() && pFB) pFB(out_buf.pvBuffer);
            if (brc == LDAP_SUCCESS) { async_msgid = mid; final_rc = LDAP_SUCCESS; }
            else { final_rc = brc; }
            break;
        }

        BERVAL_ *srv_cred = nullptr;
        ULONG brc = do_bind(ld, dn_u8, "", LDAP_AUTH_SASL_, sasl_mech, send_bv, {}, true, nullptr, &srv_cred);
        if (out_buf.pvBuffer && out_buf.pvBuffer != out_storage.data() && pFB) pFB(out_buf.pvBuffer);
        if (brc == LDAP_SUCCESS) {
            if (srv_cred) tt_ber_bvfree(srv_cred);
            final_rc = LDAP_SUCCESS;
            break;
        }
        if (brc != LDAP_SASL_BIND_IN_PROGRESS) {
            if (srv_cred) tt_ber_bvfree(srv_cred);
            final_rc = brc;
            break;
        }
        in_tok.clear();
        if (srv_cred && srv_cred->bv_len && srv_cred->bv_val) {
            if (!tt::try_vec_grow(in_tok, srv_cred->bv_len)) {
                tt_ber_bvfree(srv_cred);
                final_rc = LDAP_NO_MEMORY;
                break;
            }
            in_tok.assign((const uint8_t *)srv_cred->bv_val, (const uint8_t *)srv_cred->bv_val + srv_cred->bv_len);
        }
        if (srv_cred) tt_ber_bvfree(srv_cred);
        if (isc_rc == 0 /* SEC_E_OK */) {
            final_rc = LDAP_LOCAL_ERROR;
            break;
        }
    }

    if (sync && final_rc == LDAP_SUCCESS && have_ctx) {
        struct SecPkgSizes { ULONG cbMaxToken, cbMaxSignature, cbBlockSize, cbSecurityTrailer; };
        SecPkgSizes sz = { 0, 16, 1, 16 };
        if (pQca) pQca(&hctx, 0u /* SECPKG_ATTR_SIZES */, &sz);
        (void)last_ctx_attr;
        bool enable_enc = want_encrypt || ((sspi_flags_snap & 0x10u /* ISC_REQ_CONFIDENTIALITY */) != 0);
        bool enable_sig = !enable_enc && (want_sign || ((sspi_flags_snap & 0x10000u /* ISC_REQ_INTEGRITY */) != 0));
        SaslCloseBag *new_bag = new (std::nothrow) SaslCloseBag();
        if (!new_bag) {
            final_rc = LDAP_NO_MEMORY;
        } else {
            {
                tt::SysvScopedLock l(s->lock);
                session_free_sasl_locked(s);
                delete s->sasl_bag;
                s->sasl_bag = new_bag;
                s->sspi_ctx = hctx;
                s->sspi_cred = hcred;
                s->has_sspi_ctx = true;
                s->has_sspi_cred = have_cred;
                s->sasl_wrap_encrypt = enable_enc;
                s->sasl_wrap_sign = enable_sig;
                s->sasl_max_sig = sz.cbMaxSignature ? sz.cbMaxSignature : 16u;
                s->sasl_sec_trailer = sz.cbSecurityTrailer ? sz.cbSecurityTrailer : 16u;
                have_ctx = false;
                have_cred = false;
            }
            ldap_drain_retired_sessions();
        }
    }

    cleanup();
    set_ldap_err(&s->pub, final_rc);
    return sync ? final_rc : (final_rc == LDAP_SUCCESS ? async_msgid : ~0u);
}

/* Win11 26100 (p8s6/wldap_bounds): unknown bind method connects first (LDAP_SERVER_DOWN if unreachable)
 * before returning LDAP_AUTH_METHOD_NOT_SUPPORTED. */
static ULONG bind_unsupported_method(LdapSession *s, bool sync)
{
    ULONG rc;
    {
        tt::SysvScopedLock l(s->lock);
        rc = session_connect_locked(s, nullptr, Op::Bind);
    }
    if (rc != LDAP_SUCCESS) return sync ? rc : ~0u;
    set_ldap_err(&s->pub, LDAP_AUTH_METHOD_NOT_SUPPORTED);
    return sync ? LDAP_AUTH_METHOD_NOT_SUPPORTED : ~0u;
}

static CDECL ULONG tt_ldap_bindA(LDAP_ *ld, char *dn, char *cred, ULONG method)
{
    tt_set_last_error(0);
    UnwindSessionRef s(ld);
    if (!s) { set_ldap_err(nullptr, LDAP_PARAM_ERROR); return ~0u; }
    if (method == LDAP_AUTH_SIMPLE_) return simple_bind(ld, &s->pub, dn, cred, false);
    if (is_sspi_auth_method(method)) return sspi_bind(ld, s.get(), dn, cred, method, false);
    return bind_unsupported_method(s.get(), false);
}
static CDECL ULONG tt_ldap_bindW(LDAP_ *ld, WCHAR *dn, WCHAR *cred, ULONG method)
{
    tt_set_last_error(0);
    UnwindSessionRef s(ld);
    if (!s) { set_ldap_err(nullptr, LDAP_PARAM_ERROR); return ~0u; }
    if (method == LDAP_AUTH_SIMPLE_) return simple_bind(ld, &s->pub, dn, cred, false);
    if (is_sspi_auth_method(method)) return sspi_bind(ld, s.get(), dn, cred, method, false);
    return bind_unsupported_method(s.get(), false);
}
static CDECL ULONG tt_ldap_bind_sA(LDAP_ *ld, char *dn, char *cred, ULONG method)
{
    tt_set_last_error(0);
    UnwindSessionRef s(ld);
    if (!s) { set_ldap_err(nullptr, LDAP_PARAM_ERROR); return LDAP_PARAM_ERROR; }
    if (method == LDAP_AUTH_SIMPLE_) return simple_bind(ld, &s->pub, dn, cred, true);
    if (is_sspi_auth_method(method)) return sspi_bind(ld, s.get(), dn, cred, method, true);
    return bind_unsupported_method(s.get(), true);
}
static CDECL ULONG tt_ldap_bind_sW(LDAP_ *ld, WCHAR *dn, WCHAR *cred, ULONG method)
{
    tt_set_last_error(0);
    UnwindSessionRef s(ld);
    if (!s) { set_ldap_err(nullptr, LDAP_PARAM_ERROR); return LDAP_PARAM_ERROR; }
    if (method == LDAP_AUTH_SIMPLE_) return simple_bind(ld, &s->pub, dn, cred, true);
    if (is_sspi_auth_method(method)) return sspi_bind(ld, s.get(), dn, cred, method, true);
    return bind_unsupported_method(s.get(), true);
}
static CDECL ULONG tt_ldap_simple_bindA(LDAP_ *ld, char *dn, char *passwd)
{
    return simple_bind(ld, nullptr, dn, passwd, false);
}
static CDECL ULONG tt_ldap_simple_bindW(LDAP_ *ld, WCHAR *dn, WCHAR *passwd)
{
    return simple_bind(ld, nullptr, dn, passwd, false);
}
static CDECL ULONG tt_ldap_simple_bind_sA(LDAP_ *ld, char *dn, char *passwd)
{
    return simple_bind(ld, nullptr, dn, passwd, true);
}
static CDECL ULONG tt_ldap_simple_bind_sW(LDAP_ *ld, WCHAR *dn, WCHAR *passwd)
{
    return simple_bind(ld, nullptr, dn, passwd, true);
}
static CDECL ULONG tt_ldap_sasl_bindA(LDAP_ *ld, const char *dn, const char *mech, const BERVAL_ *cred,
                                      LDAPControlA_ **sctrls, LDAPControlA_ **cctrls, INT *msgid)
{
    (void)cctrls;
    if (msgid && !probe_write(msgid, sizeof(*msgid))) return LDAP_PARAM_ERROR;
    bool ok1 = true, ok2 = true;
    std::string d = acp_to_utf8_safe(dn, &ok1), m = acp_to_utf8_safe(mech, &ok2);
    std::vector<ParsedControl> sc;
    if (!ok1 || !ok2 || !extract_controls(sctrls, sc)) return LDAP_PARAM_ERROR;
    ULONG id = 0;
    ULONG rc = do_bind(ld, d, "", LDAP_AUTH_SASL_, m, cred, sc, false, &id, nullptr);
    if (msgid) *msgid = (INT)id;
    return rc;
}
static CDECL ULONG tt_ldap_sasl_bindW(LDAP_ *ld, const WCHAR *dn, const WCHAR *mech, const BERVAL_ *cred,
                                      LDAPControlW_ **sctrls, LDAPControlW_ **cctrls, INT *msgid)
{
    (void)cctrls;
    if (msgid && !probe_write(msgid, sizeof(*msgid))) return LDAP_PARAM_ERROR;
    bool ok1 = true, ok2 = true;
    std::string d = wide_to_utf8_safe(dn, &ok1), m = wide_to_utf8_safe(mech, &ok2);
    std::vector<ParsedControl> sc;
    if (!ok1 || !ok2 || !extract_controls(sctrls, sc)) return LDAP_PARAM_ERROR;
    ULONG id = 0;
    ULONG rc = do_bind(ld, d, "", LDAP_AUTH_SASL_, m, cred, sc, false, &id, nullptr);
    if (msgid) *msgid = (INT)id;
    return rc;
}
static CDECL ULONG tt_ldap_sasl_bind_sA(LDAP_ *ld, const char *dn, const char *mech, const BERVAL_ *cred,
                                        LDAPControlA_ **sctrls, LDAPControlA_ **cctrls, BERVAL_ **srvcred)
{
    (void)cctrls;
    bool ok1 = true, ok2 = true;
    std::string d = acp_to_utf8_safe(dn, &ok1), m = acp_to_utf8_safe(mech, &ok2);
    std::vector<ParsedControl> sc;
    if (!ok1 || !ok2 || !extract_controls(sctrls, sc)) return LDAP_PARAM_ERROR;
    return do_bind(ld, d, "", LDAP_AUTH_SASL_, m, cred, sc, true, nullptr, srvcred);
}
static CDECL ULONG tt_ldap_sasl_bind_sW(LDAP_ *ld, const WCHAR *dn, const WCHAR *mech, const BERVAL_ *cred,
                                        LDAPControlW_ **sctrls, LDAPControlW_ **cctrls, BERVAL_ **srvcred)
{
    (void)cctrls;
    bool ok1 = true, ok2 = true;
    std::string d = wide_to_utf8_safe(dn, &ok1), m = wide_to_utf8_safe(mech, &ok2);
    std::vector<ParsedControl> sc;
    if (!ok1 || !ok2 || !extract_controls(sctrls, sc)) return LDAP_PARAM_ERROR;
    return do_bind(ld, d, "", LDAP_AUTH_SASL_, m, cred, sc, true, nullptr, srvcred);
}

/* ---- Search ---- */

static CDECL ULONG tt_ldap_searchA(LDAP_ *ld, char *base, ULONG scope, char *filter, char *attrs[], ULONG attrsonly)
{
    bool ok1 = true, ok2 = true;
    std::string b = acp_to_utf8_safe(base, &ok1), f = acp_to_utf8_safe(filter, &ok2);
    std::vector<std::string> a;
    if (!ok1 || !ok2 || !extract_attrs_a(attrs, a)) return ~0u;
    return do_search(ld, b, scope, f, a, attrsonly, {}, nullptr, 0, false, nullptr, nullptr);
}
static CDECL ULONG tt_ldap_searchW(LDAP_ *ld, WCHAR *base, ULONG scope, WCHAR *filter, WCHAR *attrs[], ULONG attrsonly)
{
    bool ok1 = true, ok2 = true;
    std::string b = wide_to_utf8_safe(base, &ok1), f = wide_to_utf8_safe(filter, &ok2);
    std::vector<std::string> a;
    if (!ok1 || !ok2 || !extract_attrs_w(attrs, a)) return ~0u;
    return do_search(ld, b, scope, f, a, attrsonly, {}, nullptr, 0, false, nullptr, nullptr);
}
static CDECL ULONG tt_ldap_search_sA(LDAP_ *ld, char *base, ULONG scope, char *filter, char *attrs[], ULONG attrsonly, LDAPMessage_ **res)
{
    bool ok1 = true, ok2 = true;
    std::string b = acp_to_utf8_safe(base, &ok1), f = acp_to_utf8_safe(filter, &ok2);
    std::vector<std::string> a;
    if (!ok1 || !ok2 || !extract_attrs_a(attrs, a)) return LDAP_PARAM_ERROR;
    return do_search(ld, b, scope, f, a, attrsonly, {}, nullptr, 0, true, nullptr, res);
}
static CDECL ULONG tt_ldap_search_sW(LDAP_ *ld, WCHAR *base, ULONG scope, WCHAR *filter, WCHAR *attrs[], ULONG attrsonly, LDAPMessage_ **res)
{
    bool ok1 = true, ok2 = true;
    std::string b = wide_to_utf8_safe(base, &ok1), f = wide_to_utf8_safe(filter, &ok2);
    std::vector<std::string> a;
    if (!ok1 || !ok2 || !extract_attrs_w(attrs, a)) return LDAP_PARAM_ERROR;
    return do_search(ld, b, scope, f, a, attrsonly, {}, nullptr, 0, true, nullptr, res);
}
static CDECL ULONG tt_ldap_search_stA(LDAP_ *ld, const char *base, ULONG scope, const char *filter, char *attrs[], ULONG attrsonly, LDAP_TIMEVAL_ *tv, LDAPMessage_ **res)
{
    bool ok1 = true, ok2 = true;
    std::string b = acp_to_utf8_safe(base, &ok1), f = acp_to_utf8_safe(filter, &ok2);
    std::vector<std::string> a;
    if (!ok1 || !ok2 || !extract_attrs_a(attrs, a)) return LDAP_PARAM_ERROR;
    return do_search(ld, b, scope, f, a, attrsonly, {}, tv, 0, true, nullptr, res);
}
static CDECL ULONG tt_ldap_search_stW(LDAP_ *ld, const WCHAR *base, ULONG scope, const WCHAR *filter, WCHAR *attrs[], ULONG attrsonly, LDAP_TIMEVAL_ *tv, LDAPMessage_ **res)
{
    bool ok1 = true, ok2 = true;
    std::string b = wide_to_utf8_safe(base, &ok1), f = wide_to_utf8_safe(filter, &ok2);
    std::vector<std::string> a;
    if (!ok1 || !ok2 || !extract_attrs_w(attrs, a)) return LDAP_PARAM_ERROR;
    return do_search(ld, b, scope, f, a, attrsonly, {}, tv, 0, true, nullptr, res);
}
static CDECL ULONG tt_ldap_search_extA(LDAP_ *ld, char *base, ULONG scope, char *filter, char *attrs[], ULONG attrsonly,
                                       LDAPControlA_ **sctrls, LDAPControlA_ **cctrls, ULONG timelimit, ULONG sizelimit, ULONG *msgid)
{
    (void)cctrls;
    bool ok1 = true, ok2 = true;
    std::string b = acp_to_utf8_safe(base, &ok1), f = acp_to_utf8_safe(filter, &ok2);
    std::vector<std::string> a;
    std::vector<ParsedControl> sc;
    if (!ok1 || !ok2 || !extract_attrs_a(attrs, a) || !extract_controls(sctrls, sc)) return LDAP_PARAM_ERROR;
    LDAP_TIMEVAL_ tv = { (LONG)timelimit, 0 };
    return do_search(ld, b, scope, f, a, attrsonly, sc, timelimit ? &tv : nullptr, sizelimit, false, msgid, nullptr, true);
}
static CDECL ULONG tt_ldap_search_extW(LDAP_ *ld, WCHAR *base, ULONG scope, WCHAR *filter, WCHAR *attrs[], ULONG attrsonly,
                                       LDAPControlW_ **sctrls, LDAPControlW_ **cctrls, ULONG timelimit, ULONG sizelimit, ULONG *msgid)
{
    (void)cctrls;
    bool ok1 = true, ok2 = true;
    std::string b = wide_to_utf8_safe(base, &ok1), f = wide_to_utf8_safe(filter, &ok2);
    std::vector<std::string> a;
    std::vector<ParsedControl> sc;
    if (!ok1 || !ok2 || !extract_attrs_w(attrs, a) || !extract_controls(sctrls, sc)) return LDAP_PARAM_ERROR;
    LDAP_TIMEVAL_ tv = { (LONG)timelimit, 0 };
    return do_search(ld, b, scope, f, a, attrsonly, sc, timelimit ? &tv : nullptr, sizelimit, false, msgid, nullptr, true);
}
static CDECL ULONG tt_ldap_search_ext_sA(LDAP_ *ld, char *base, ULONG scope, char *filter, char *attrs[], ULONG attrsonly,
                                         LDAPControlA_ **sctrls, LDAPControlA_ **cctrls, LDAP_TIMEVAL_ *tv, ULONG sizelimit, LDAPMessage_ **res)
{
    (void)cctrls;
    bool ok1 = true, ok2 = true;
    std::string b = acp_to_utf8_safe(base, &ok1), f = acp_to_utf8_safe(filter, &ok2);
    std::vector<std::string> a;
    std::vector<ParsedControl> sc;
    if (!ok1 || !ok2 || !extract_attrs_a(attrs, a) || !extract_controls(sctrls, sc)) return LDAP_PARAM_ERROR;
    return do_search(ld, b, scope, f, a, attrsonly, sc, tv, sizelimit, true, nullptr, res);
}
static CDECL ULONG tt_ldap_search_ext_sW(LDAP_ *ld, WCHAR *base, ULONG scope, WCHAR *filter, WCHAR *attrs[], ULONG attrsonly,
                                         LDAPControlW_ **sctrls, LDAPControlW_ **cctrls, LDAP_TIMEVAL_ *tv, ULONG sizelimit, LDAPMessage_ **res)
{
    (void)cctrls;
    bool ok1 = true, ok2 = true;
    std::string b = wide_to_utf8_safe(base, &ok1), f = wide_to_utf8_safe(filter, &ok2);
    std::vector<std::string> a;
    std::vector<ParsedControl> sc;
    if (!ok1 || !ok2 || !extract_attrs_w(attrs, a) || !extract_controls(sctrls, sc)) return LDAP_PARAM_ERROR;
    return do_search(ld, b, scope, f, a, attrsonly, sc, tv, sizelimit, true, nullptr, res);
}

/* ---- Add / Modify / Delete / Rename / Compare ---- */

static CDECL ULONG tt_ldap_addA(LDAP_ *ld, char *dn, LDAPModA_ *attrs[]) { tt_set_last_error(0); bool ok = true; std::string d = acp_to_utf8_safe(dn, &ok); std::vector<ModItem> m; return (ok && extract_mods_a(attrs, m)) ? do_add(ld, d, m, {}, false, nullptr) : ~0u; }
static CDECL ULONG tt_ldap_addW(LDAP_ *ld, WCHAR *dn, LDAPModW_ *attrs[]) { tt_set_last_error(0); bool ok = true; std::string d = wide_to_utf8_safe(dn, &ok); std::vector<ModItem> m; return (ok && extract_mods_w(attrs, m)) ? do_add(ld, d, m, {}, false, nullptr) : ~0u; }
static CDECL ULONG tt_ldap_add_sA(LDAP_ *ld, char *dn, LDAPModA_ *attrs[]) { tt_set_last_error(0); bool ok = true; std::string d = acp_to_utf8_safe(dn, &ok); std::vector<ModItem> m; return (ok && extract_mods_a(attrs, m)) ? do_add(ld, d, m, {}, true, nullptr) : LDAP_PARAM_ERROR; }
static CDECL ULONG tt_ldap_add_sW(LDAP_ *ld, WCHAR *dn, LDAPModW_ *attrs[]) { tt_set_last_error(0); bool ok = true; std::string d = wide_to_utf8_safe(dn, &ok); std::vector<ModItem> m; return (ok && extract_mods_w(attrs, m)) ? do_add(ld, d, m, {}, true, nullptr) : LDAP_PARAM_ERROR; }
static CDECL ULONG tt_ldap_add_extA(LDAP_ *ld, char *dn, LDAPModA_ *attrs[], LDAPControlA_ **sc, LDAPControlA_ **cc, ULONG *id) { (void)cc; tt_set_last_error(0); bool ok = true; std::string d = acp_to_utf8_safe(dn, &ok); std::vector<ModItem> m; std::vector<ParsedControl> c; return (ok && extract_mods_a(attrs, m) && extract_controls(sc, c)) ? do_add(ld, d, m, c, false, id, true) : LDAP_PARAM_ERROR; }
static CDECL ULONG tt_ldap_add_extW(LDAP_ *ld, WCHAR *dn, LDAPModW_ *attrs[], LDAPControlW_ **sc, LDAPControlW_ **cc, ULONG *id) { (void)cc; tt_set_last_error(0); bool ok = true; std::string d = wide_to_utf8_safe(dn, &ok); std::vector<ModItem> m; std::vector<ParsedControl> c; return (ok && extract_mods_w(attrs, m) && extract_controls(sc, c)) ? do_add(ld, d, m, c, false, id, true) : LDAP_PARAM_ERROR; }
static CDECL ULONG tt_ldap_add_ext_sA(LDAP_ *ld, char *dn, LDAPModA_ *attrs[], LDAPControlA_ **sc, LDAPControlA_ **cc) { (void)cc; tt_set_last_error(0); bool ok = true; std::string d = acp_to_utf8_safe(dn, &ok); std::vector<ModItem> m; std::vector<ParsedControl> c; return (ok && extract_mods_a(attrs, m) && extract_controls(sc, c)) ? do_add(ld, d, m, c, true, nullptr, true) : LDAP_PARAM_ERROR; }
static CDECL ULONG tt_ldap_add_ext_sW(LDAP_ *ld, WCHAR *dn, LDAPModW_ *attrs[], LDAPControlW_ **sc, LDAPControlW_ **cc) { (void)cc; tt_set_last_error(0); bool ok = true; std::string d = wide_to_utf8_safe(dn, &ok); std::vector<ModItem> m; std::vector<ParsedControl> c; return (ok && extract_mods_w(attrs, m) && extract_controls(sc, c)) ? do_add(ld, d, m, c, true, nullptr, true) : LDAP_PARAM_ERROR; }

static CDECL ULONG tt_ldap_modifyA(LDAP_ *ld, char *dn, LDAPModA_ *mods[]) { bool ok = true; std::string d = acp_to_utf8_safe(dn, &ok); std::vector<ModItem> m; return (ok && extract_mods_a(mods, m)) ? do_modify(ld, d, m, {}, false, nullptr) : ~0u; }
static CDECL ULONG tt_ldap_modifyW(LDAP_ *ld, WCHAR *dn, LDAPModW_ *mods[]) { bool ok = true; std::string d = wide_to_utf8_safe(dn, &ok); std::vector<ModItem> m; return (ok && extract_mods_w(mods, m)) ? do_modify(ld, d, m, {}, false, nullptr) : ~0u; }
static CDECL ULONG tt_ldap_modify_sA(LDAP_ *ld, char *dn, LDAPModA_ *mods[]) { bool ok = true; std::string d = acp_to_utf8_safe(dn, &ok); std::vector<ModItem> m; return (ok && extract_mods_a(mods, m)) ? do_modify(ld, d, m, {}, true, nullptr) : LDAP_PARAM_ERROR; }
static CDECL ULONG tt_ldap_modify_sW(LDAP_ *ld, WCHAR *dn, LDAPModW_ *mods[]) { bool ok = true; std::string d = wide_to_utf8_safe(dn, &ok); std::vector<ModItem> m; return (ok && extract_mods_w(mods, m)) ? do_modify(ld, d, m, {}, true, nullptr) : LDAP_PARAM_ERROR; }
static CDECL ULONG tt_ldap_modify_extA(LDAP_ *ld, char *dn, LDAPModA_ *mods[], LDAPControlA_ **sc, LDAPControlA_ **cc, ULONG *id) { (void)cc; bool ok = true; std::string d = acp_to_utf8_safe(dn, &ok); std::vector<ModItem> m; std::vector<ParsedControl> c; return (ok && extract_mods_a(mods, m) && extract_controls(sc, c)) ? do_modify(ld, d, m, c, false, id, true) : LDAP_PARAM_ERROR; }
static CDECL ULONG tt_ldap_modify_extW(LDAP_ *ld, WCHAR *dn, LDAPModW_ *mods[], LDAPControlW_ **sc, LDAPControlW_ **cc, ULONG *id) { (void)cc; bool ok = true; std::string d = wide_to_utf8_safe(dn, &ok); std::vector<ModItem> m; std::vector<ParsedControl> c; return (ok && extract_mods_w(mods, m) && extract_controls(sc, c)) ? do_modify(ld, d, m, c, false, id, true) : LDAP_PARAM_ERROR; }
static CDECL ULONG tt_ldap_modify_ext_sA(LDAP_ *ld, char *dn, LDAPModA_ *mods[], LDAPControlA_ **sc, LDAPControlA_ **cc) { (void)cc; bool ok = true; std::string d = acp_to_utf8_safe(dn, &ok); std::vector<ModItem> m; std::vector<ParsedControl> c; return (ok && extract_mods_a(mods, m) && extract_controls(sc, c)) ? do_modify(ld, d, m, c, true, nullptr, true) : LDAP_PARAM_ERROR; }
static CDECL ULONG tt_ldap_modify_ext_sW(LDAP_ *ld, WCHAR *dn, LDAPModW_ *mods[], LDAPControlW_ **sc, LDAPControlW_ **cc) { (void)cc; bool ok = true; std::string d = wide_to_utf8_safe(dn, &ok); std::vector<ModItem> m; std::vector<ParsedControl> c; return (ok && extract_mods_w(mods, m) && extract_controls(sc, c)) ? do_modify(ld, d, m, c, true, nullptr, true) : LDAP_PARAM_ERROR; }

static CDECL ULONG tt_ldap_deleteA(LDAP_ *ld, char *dn) { bool ok = true; std::string d = acp_to_utf8_safe(dn, &ok); return ok ? do_delete(ld, d, {}, false, nullptr) : ~0u; }
static CDECL ULONG tt_ldap_deleteW(LDAP_ *ld, WCHAR *dn) { bool ok = true; std::string d = wide_to_utf8_safe(dn, &ok); return ok ? do_delete(ld, d, {}, false, nullptr) : ~0u; }
static CDECL ULONG tt_ldap_delete_sA(LDAP_ *ld, char *dn) { bool ok = true; std::string d = acp_to_utf8_safe(dn, &ok); return ok ? do_delete(ld, d, {}, true, nullptr) : LDAP_PARAM_ERROR; }
static CDECL ULONG tt_ldap_delete_sW(LDAP_ *ld, WCHAR *dn) { bool ok = true; std::string d = wide_to_utf8_safe(dn, &ok); return ok ? do_delete(ld, d, {}, true, nullptr) : LDAP_PARAM_ERROR; }
static CDECL ULONG tt_ldap_delete_extA(LDAP_ *ld, char *dn, LDAPControlA_ **sc, LDAPControlA_ **cc, ULONG *id) { (void)cc; bool ok = true; std::string d = acp_to_utf8_safe(dn, &ok); std::vector<ParsedControl> c; return (ok && extract_controls(sc, c)) ? do_delete(ld, d, c, false, id, true) : LDAP_PARAM_ERROR; }
static CDECL ULONG tt_ldap_delete_extW(LDAP_ *ld, WCHAR *dn, LDAPControlW_ **sc, LDAPControlW_ **cc, ULONG *id) { (void)cc; bool ok = true; std::string d = wide_to_utf8_safe(dn, &ok); std::vector<ParsedControl> c; return (ok && extract_controls(sc, c)) ? do_delete(ld, d, c, false, id, true) : LDAP_PARAM_ERROR; }
static CDECL ULONG tt_ldap_delete_ext_sA(LDAP_ *ld, char *dn, LDAPControlA_ **sc, LDAPControlA_ **cc) { (void)cc; bool ok = true; std::string d = acp_to_utf8_safe(dn, &ok); std::vector<ParsedControl> c; return (ok && extract_controls(sc, c)) ? do_delete(ld, d, c, true, nullptr, true) : LDAP_PARAM_ERROR; }
static CDECL ULONG tt_ldap_delete_ext_sW(LDAP_ *ld, WCHAR *dn, LDAPControlW_ **sc, LDAPControlW_ **cc) { (void)cc; bool ok = true; std::string d = wide_to_utf8_safe(dn, &ok); std::vector<ParsedControl> c; return (ok && extract_controls(sc, c)) ? do_delete(ld, d, c, true, nullptr, true) : LDAP_PARAM_ERROR; }

static CDECL ULONG tt_ldap_modrdnA(LDAP_ *ld, char *dn, char *newrdn) { bool o1 = true, o2 = true; std::string d = acp_to_utf8_safe(dn, &o1), r = acp_to_utf8_safe(newrdn, &o2); return (o1 && o2) ? do_rename(ld, d, r, "", false, true, {}, false, nullptr) : ~0u; }
static CDECL ULONG tt_ldap_modrdnW(LDAP_ *ld, WCHAR *dn, WCHAR *newrdn) { bool o1 = true, o2 = true; std::string d = wide_to_utf8_safe(dn, &o1), r = wide_to_utf8_safe(newrdn, &o2); return (o1 && o2) ? do_rename(ld, d, r, "", false, true, {}, false, nullptr) : ~0u; }
static CDECL ULONG tt_ldap_modrdn_sA(LDAP_ *ld, char *dn, char *newrdn) { bool o1 = true, o2 = true; std::string d = acp_to_utf8_safe(dn, &o1), r = acp_to_utf8_safe(newrdn, &o2); return (o1 && o2) ? do_rename(ld, d, r, "", false, true, {}, true, nullptr) : LDAP_PARAM_ERROR; }
static CDECL ULONG tt_ldap_modrdn_sW(LDAP_ *ld, WCHAR *dn, WCHAR *newrdn) { bool o1 = true, o2 = true; std::string d = wide_to_utf8_safe(dn, &o1), r = wide_to_utf8_safe(newrdn, &o2); return (o1 && o2) ? do_rename(ld, d, r, "", false, true, {}, true, nullptr) : LDAP_PARAM_ERROR; }
static CDECL ULONG tt_ldap_modrdn2A(LDAP_ *ld, char *dn, char *newrdn, INT del) { bool o1 = true, o2 = true; std::string d = acp_to_utf8_safe(dn, &o1), r = acp_to_utf8_safe(newrdn, &o2); return (o1 && o2) ? do_rename(ld, d, r, "", false, del != 0, {}, false, nullptr) : ~0u; }
static CDECL ULONG tt_ldap_modrdn2W(LDAP_ *ld, WCHAR *dn, WCHAR *newrdn, INT del) { bool o1 = true, o2 = true; std::string d = wide_to_utf8_safe(dn, &o1), r = wide_to_utf8_safe(newrdn, &o2); return (o1 && o2) ? do_rename(ld, d, r, "", false, del != 0, {}, false, nullptr) : ~0u; }
static CDECL ULONG tt_ldap_modrdn2_sA(LDAP_ *ld, char *dn, char *newrdn, INT del) { bool o1 = true, o2 = true; std::string d = acp_to_utf8_safe(dn, &o1), r = acp_to_utf8_safe(newrdn, &o2); return (o1 && o2) ? do_rename(ld, d, r, "", false, del != 0, {}, true, nullptr) : LDAP_PARAM_ERROR; }
static CDECL ULONG tt_ldap_modrdn2_sW(LDAP_ *ld, WCHAR *dn, WCHAR *newrdn, INT del) { bool o1 = true, o2 = true; std::string d = wide_to_utf8_safe(dn, &o1), r = wide_to_utf8_safe(newrdn, &o2); return (o1 && o2) ? do_rename(ld, d, r, "", false, del != 0, {}, true, nullptr) : LDAP_PARAM_ERROR; }
static CDECL ULONG tt_ldap_rename_extA(LDAP_ *ld, char *dn, char *newrdn, char *newparent, INT del, LDAPControlA_ **sc, LDAPControlA_ **cc, ULONG *id) { (void)cc; bool o1 = true, o2 = true, o3 = true; std::string d = acp_to_utf8_safe(dn, &o1), r = acp_to_utf8_safe(newrdn, &o2), p = acp_to_utf8_safe(newparent, &o3); std::vector<ParsedControl> c; return (o1 && o2 && o3 && extract_controls(sc, c)) ? do_rename(ld, d, r, p, newparent != nullptr, del != 0, c, false, id, true) : LDAP_PARAM_ERROR; }
static CDECL ULONG tt_ldap_rename_extW(LDAP_ *ld, WCHAR *dn, WCHAR *newrdn, WCHAR *newparent, INT del, LDAPControlW_ **sc, LDAPControlW_ **cc, ULONG *id) { (void)cc; bool o1 = true, o2 = true, o3 = true; std::string d = wide_to_utf8_safe(dn, &o1), r = wide_to_utf8_safe(newrdn, &o2), p = wide_to_utf8_safe(newparent, &o3); std::vector<ParsedControl> c; return (o1 && o2 && o3 && extract_controls(sc, c)) ? do_rename(ld, d, r, p, newparent != nullptr, del != 0, c, false, id, true) : LDAP_PARAM_ERROR; }
static CDECL ULONG tt_ldap_rename_ext_sA(LDAP_ *ld, char *dn, char *newrdn, char *newparent, INT del, LDAPControlA_ **sc, LDAPControlA_ **cc) { (void)cc; bool o1 = true, o2 = true, o3 = true; std::string d = acp_to_utf8_safe(dn, &o1), r = acp_to_utf8_safe(newrdn, &o2), p = acp_to_utf8_safe(newparent, &o3); std::vector<ParsedControl> c; return (o1 && o2 && o3 && extract_controls(sc, c)) ? do_rename(ld, d, r, p, newparent != nullptr, del != 0, c, true, nullptr, true) : LDAP_PARAM_ERROR; }
static CDECL ULONG tt_ldap_rename_ext_sW(LDAP_ *ld, WCHAR *dn, WCHAR *newrdn, WCHAR *newparent, INT del, LDAPControlW_ **sc, LDAPControlW_ **cc) { (void)cc; bool o1 = true, o2 = true, o3 = true; std::string d = wide_to_utf8_safe(dn, &o1), r = wide_to_utf8_safe(newrdn, &o2), p = wide_to_utf8_safe(newparent, &o3); std::vector<ParsedControl> c; return (o1 && o2 && o3 && extract_controls(sc, c)) ? do_rename(ld, d, r, p, newparent != nullptr, del != 0, c, true, nullptr, true) : LDAP_PARAM_ERROR; }

static bool cmp_val_a(const char *v, const BERVAL_ *bv, std::vector<uint8_t> &out)
{
    out.clear();
    if (bv) {
        BERVAL_ b;
        if (!berval_read(bv, b)) return false;
        if (b.bv_len) {
            if (!tt::try_alloc_probe(b.bv_len)) return false;
            out.assign((const uint8_t *)b.bv_val, (const uint8_t *)b.bv_val + b.bv_len);
        }
        return true;
    }
    bool ok = true;
    std::string u = acp_to_utf8_safe(v, &ok);
    if (!ok) return false;
    out.assign(u.begin(), u.end());
    return true;
}

static bool cmp_val_w(const WCHAR *v, const BERVAL_ *bv, std::vector<uint8_t> &out)
{
    out.clear();
    if (bv) {
        BERVAL_ b;
        if (!berval_read(bv, b)) return false;
        if (b.bv_len) {
            if (!tt::try_alloc_probe(b.bv_len)) return false;
            out.assign((const uint8_t *)b.bv_val, (const uint8_t *)b.bv_val + b.bv_len);
        }
        return true;
    }
    bool ok = true;
    std::string u = wide_to_utf8_safe(v, &ok);
    if (!ok) return false;
    out.assign(u.begin(), u.end());
    return true;
}

static CDECL ULONG tt_ldap_compareA(LDAP_ *ld, char *dn, char *attr, char *val)
{
    SessionRef s = session_acquire(ld);
    if (!s) { set_ldap_err(nullptr, LDAP_PARAM_ERROR); return ~0u; }
    if (!attr) { set_ldap_err(&s->pub, LDAP_NO_MEMORY); return ~0u; }
    bool o1 = true, o2 = true;
    std::string d = acp_to_utf8_safe(dn, &o1), a = acp_to_utf8_safe(attr, &o2);
    std::vector<uint8_t> v;
    return (o1 && o2 && cmp_val_a(val, nullptr, v)) ? do_compare(ld, d, a, v, {}, false, nullptr) : ~0u;
}
static CDECL ULONG tt_ldap_compareW(LDAP_ *ld, WCHAR *dn, WCHAR *attr, WCHAR *val)
{
    SessionRef s = session_acquire(ld);
    if (!s) { set_ldap_err(nullptr, LDAP_PARAM_ERROR); return ~0u; }
    if (!attr) { set_ldap_err(&s->pub, LDAP_NO_MEMORY); return ~0u; }
    bool o1 = true, o2 = true;
    std::string d = wide_to_utf8_safe(dn, &o1), a = wide_to_utf8_safe(attr, &o2);
    std::vector<uint8_t> v;
    return (o1 && o2 && cmp_val_w(val, nullptr, v)) ? do_compare(ld, d, a, v, {}, false, nullptr) : ~0u;
}
static CDECL ULONG tt_ldap_compare_sA(LDAP_ *ld, char *dn, char *attr, char *val) { bool o1 = true, o2 = true; std::string d = acp_to_utf8_safe(dn, &o1), a = acp_to_utf8_safe(attr, &o2); std::vector<uint8_t> v; return (o1 && o2 && cmp_val_a(val, nullptr, v)) ? do_compare(ld, d, a, v, {}, true, nullptr) : LDAP_PARAM_ERROR; }
static CDECL ULONG tt_ldap_compare_sW(LDAP_ *ld, WCHAR *dn, WCHAR *attr, WCHAR *val) { bool o1 = true, o2 = true; std::string d = wide_to_utf8_safe(dn, &o1), a = wide_to_utf8_safe(attr, &o2); std::vector<uint8_t> v; return (o1 && o2 && cmp_val_w(val, nullptr, v)) ? do_compare(ld, d, a, v, {}, true, nullptr) : LDAP_PARAM_ERROR; }
static CDECL ULONG tt_ldap_compare_extA(LDAP_ *ld, char *dn, char *attr, char *val, BERVAL_ *data, LDAPControlA_ **sc, LDAPControlA_ **cc, ULONG *id)
{
    (void)cc;
    if (!id || !probe_write(id, sizeof(*id))) { set_ldap_err(nullptr, LDAP_PARAM_ERROR); return LDAP_PARAM_ERROR; }
    SessionRef s = session_acquire(ld);
    if (!s) { set_ldap_err(nullptr, LDAP_PARAM_ERROR); return LDAP_PARAM_ERROR; }
    if (!attr) { set_ldap_err(&s->pub, LDAP_NO_MEMORY); return LDAP_NO_MEMORY; }
    bool o1 = true, o2 = true;
    std::string d = acp_to_utf8_safe(dn, &o1), a = acp_to_utf8_safe(attr, &o2);
    std::vector<uint8_t> v;
    std::vector<ParsedControl> c;
    return (o1 && o2 && cmp_val_a(val, data, v) && extract_controls(sc, c)) ? do_compare(ld, d, a, v, c, false, id, true) : LDAP_PARAM_ERROR;
}
static CDECL ULONG tt_ldap_compare_extW(LDAP_ *ld, WCHAR *dn, WCHAR *attr, WCHAR *val, BERVAL_ *data, LDAPControlW_ **sc, LDAPControlW_ **cc, ULONG *id)
{
    (void)cc;
    if (!id || !probe_write(id, sizeof(*id))) { set_ldap_err(nullptr, LDAP_PARAM_ERROR); return LDAP_PARAM_ERROR; }
    SessionRef s = session_acquire(ld);
    if (!s) { set_ldap_err(nullptr, LDAP_PARAM_ERROR); return LDAP_PARAM_ERROR; }
    if (!attr) { set_ldap_err(&s->pub, LDAP_NO_MEMORY); return LDAP_NO_MEMORY; }
    bool o1 = true, o2 = true;
    std::string d = wide_to_utf8_safe(dn, &o1), a = wide_to_utf8_safe(attr, &o2);
    std::vector<uint8_t> v;
    std::vector<ParsedControl> c;
    return (o1 && o2 && cmp_val_w(val, data, v) && extract_controls(sc, c)) ? do_compare(ld, d, a, v, c, false, id, true) : LDAP_PARAM_ERROR;
}
static CDECL ULONG tt_ldap_compare_ext_sA(LDAP_ *ld, char *dn, char *attr, char *val, BERVAL_ *data, LDAPControlA_ **sc, LDAPControlA_ **cc) { (void)cc; bool o1 = true, o2 = true; std::string d = acp_to_utf8_safe(dn, &o1), a = acp_to_utf8_safe(attr, &o2); std::vector<uint8_t> v; std::vector<ParsedControl> c; return (o1 && o2 && cmp_val_a(val, data, v) && extract_controls(sc, c)) ? do_compare(ld, d, a, v, c, true, nullptr, true) : LDAP_PARAM_ERROR; }
static CDECL ULONG tt_ldap_compare_ext_sW(LDAP_ *ld, WCHAR *dn, WCHAR *attr, WCHAR *val, BERVAL_ *data, LDAPControlW_ **sc, LDAPControlW_ **cc) { (void)cc; bool o1 = true, o2 = true; std::string d = wide_to_utf8_safe(dn, &o1), a = wide_to_utf8_safe(attr, &o2); std::vector<uint8_t> v; std::vector<ParsedControl> c; return (o1 && o2 && cmp_val_w(val, data, v) && extract_controls(sc, c)) ? do_compare(ld, d, a, v, c, true, nullptr, true) : LDAP_PARAM_ERROR; }

/* ---- Abandon / Extended Op / StartTLS / StopTLS ---- */

static CDECL ULONG tt_ldap_abandon(LDAP_ *ld, ULONG msgid)
{
    if (!ld) { set_ldap_err(nullptr, LDAP_PARAM_ERROR); tt_set_last_error(0); return ~0u; }
    SessionRef s = session_acquire(ld);
    if (!s) { set_ldap_err(nullptr, LDAP_PARAM_ERROR); return LDAP_PARAM_ERROR; }
    tt::SysvScopedLock l(s->lock);
    /* (a thread that waits for the reply in a synchronous call goes on waiting) */
    if (auto it = s->waiting.find(msgid); it != s->waiting.end() && !it->second.tid) {
        s->waiting.erase(it);
        pthread_cond_broadcast(&s->cond);
    }
    session_abandon_locked(s.get(), msgid);
    set_ldap_err(&s->pub, LDAP_SUCCESS);
    return LDAP_SUCCESS;
}

static CDECL ULONG tt_ldap_close_extended_op(LDAP_ *ld, ULONG msgid) { return tt_ldap_abandon(ld, msgid); }

static CDECL ULONG tt_ldap_extended_operationA(LDAP_ *ld, char *oid, BERVAL_ *data, LDAPControlA_ **sc, LDAPControlA_ **cc, ULONG *id)
{
    (void)cc;
    bool ok = true;
    std::string o = acp_to_utf8_safe(oid, &ok);
    std::vector<ParsedControl> c;
    if (!ok || !extract_controls(sc, c)) return LDAP_PARAM_ERROR;
    return do_extended_op(ld, o, data, c, false, id, nullptr, nullptr);
}

static CDECL ULONG tt_ldap_extended_operationW(LDAP_ *ld, WCHAR *oid, BERVAL_ *data, LDAPControlW_ **sc, LDAPControlW_ **cc, ULONG *id)
{
    (void)cc;
    bool ok = true;
    std::string o = wide_to_utf8_safe(oid, &ok);
    std::vector<ParsedControl> c;
    if (!ok || !extract_controls(sc, c)) return LDAP_PARAM_ERROR;
    return do_extended_op(ld, o, data, c, false, id, nullptr, nullptr);
}

static CDECL ULONG tt_ldap_extended_operation_sA(LDAP_ *ld, char *oid, BERVAL_ *data, LDAPControlA_ **sc, LDAPControlA_ **cc, char **ret_oid, BERVAL_ **ret_data)
{
    (void)cc;
    if (ret_oid && !probe_write(ret_oid, sizeof(*ret_oid))) return LDAP_PARAM_ERROR;
    bool ok = true;
    std::string o = acp_to_utf8_safe(oid, &ok);
    std::vector<ParsedControl> c;
    if (!ok || !extract_controls(sc, c)) return LDAP_PARAM_ERROR;
    std::string roid;
    ULONG rc = do_extended_op(ld, o, data, c, true, nullptr, &roid, ret_data);
    if (ret_oid) *ret_oid = roid.empty() ? nullptr : utf8_to_acp_tracked(roid);
    return rc;
}

static CDECL ULONG tt_ldap_extended_operation_sW(LDAP_ *ld, WCHAR *oid, BERVAL_ *data, LDAPControlW_ **sc, LDAPControlW_ **cc, WCHAR **ret_oid, BERVAL_ **ret_data)
{
    (void)cc;
    if (ret_oid && !probe_write(ret_oid, sizeof(*ret_oid))) return LDAP_PARAM_ERROR;
    bool ok = true;
    std::string o = wide_to_utf8_safe(oid, &ok);
    std::vector<ParsedControl> c;
    if (!ok || !extract_controls(sc, c)) return LDAP_PARAM_ERROR;
    std::string roid;
    ULONG rc = do_extended_op(ld, o, data, c, true, nullptr, &roid, ret_data);
    if (ret_oid) *ret_oid = roid.empty() ? nullptr : utf8_to_wide_tracked(roid);
    return rc;
}

/* Host-only at_end=true unwind release: plain lock, no network/TLS/SSPI/heap cleanup under tt_nosuspend >= 1 / TerminateThread. */
static void session_exclusive_unwind(LdapSession *s)
{
    if (!s) return;
    tt_mutex_lock_plain(&s->lock);
    s->exclusive_fid = 0;
    s->exclusive_tid = 0;
    s->handshake = false;
    if (s->start_tls == LdapSession::StartTls::Asked) {
        if (s->sock >= 0) {
            shutdown(s->sock, SHUT_RDWR);
            close(s->sock);
            s->sock = -1;
            s->sock_gen++;
        }
        s->dead = true;
        if (s->bound) s->lost_bind = true;
        s->bound = false;
        s->pub.ld_sb.sb_sd = (UINT_PTR)-1;
        s->connected = false;
        s->needs_transport_cleanup = true;
    }
    pthread_cond_broadcast(&s->cond);
    tt_mutex_unlock_plain(&s->lock);
}

/* The connection for one thread alone (StartTLS, StopTLS); what comes later waits. */
struct SessionExclusive {
    LdapSession *s = nullptr;
    tt::UnwindUndo *undo = nullptr;
    /* StartTLS: not beside a request that is on its way, nor one whose reply ldap_result has not fetched yet */
    __attribute__((always_inline)) bool try_claim_locked(LdapSession *session, tt::UnwindUndo *u = nullptr)
    {
        session_drop_ended_locked(session);
        if (session->exclusive_fid || session->writer) return false;
        for (const auto &[id, w] : session->waiting)
            if (w.done || w.gen == session->sock_gen) return false;
        s = session;
        s->exclusive_fid = tt_fiber_id();
        s->exclusive_tid = u ? 0 : tt_current()->tid;
        undo = u;
        if (undo) undo->held(s);
        return true;
    }
    /* StopTLS: what is on its way ends first */
    void claim_locked(LdapSession *session, tt::UnwindUndo *u = nullptr)
    {
        const uint64_t self_fid = tt_fiber_id();
        while (!session->unbound && session->exclusive_fid && session->exclusive_fid != self_fid)
            session_wait_others_locked(session, -1);
        if (session->unbound || session->exclusive_fid == self_fid) return;
        s = session;
        s->exclusive_fid = self_fid;   /* before the wait for the others, or new requests could keep it waiting */
        s->exclusive_tid = u ? 0 : tt_current()->tid;
        undo = u;
        if (undo) undo->held(s);
        auto busy = [&] {
            for (const auto &[id, w] : s->waiting) if (w.tid) return true;
            return s->writer != 0;
        };
        while (!s->unbound && busy()) session_wait_others_locked(s, -1);
    }
    __attribute__((always_inline)) ~SessionExclusive()
    {
        if (!s) return;
        LdapSession *p = s;
        s = nullptr;
        tt::SysvScopedLock l(p->lock);
        session_release_locked(p);
        if (undo) { undo->end(); undo = nullptr; }
        if (p->connected && !p->writer && session_flush_out_locked(p) < 0) session_close_transport_locked(p);
    }
};

[[gnu::noinline]] static ULONG do_start_tls(LDAP_ *ld, ULONG *srv_ret, LDAPMessage_ **result, const std::vector<ParsedControl> &ctrls)
{
    ldap_drain_retired_sessions();
    if (srv_ret) {
        if (!probe_write(srv_ret, sizeof(*srv_ret))) { set_ldap_err(nullptr, LDAP_PARAM_ERROR); return LDAP_PARAM_ERROR; }
        *srv_ret = LDAP_SUCCESS;
    }
    if (result) {
        if (!probe_write(result, sizeof(*result))) { set_ldap_err(nullptr, LDAP_PARAM_ERROR); return LDAP_PARAM_ERROR; }
        *result = nullptr;
    }
    UnwindSessionRef s(ld);
    if (!s) { set_ldap_err(nullptr, LDAP_PARAM_ERROR); return LDAP_PARAM_ERROR; }
    using StartTls = LdapSession::StartTls;
    tt::UnwindUndo excl_undo(nullptr, [](void *p) { session_exclusive_unwind((LdapSession *)p); }, true);
    SessionExclusive exclusive;   /* (destroyed before excl_undo; ends excl_undo atomically under s->lock) */
    bool was_bound;
    {
        tt::SysvScopedLock l(s->lock);
        ULONG rc = LDAP_SUCCESS;
        was_bound = s->bound;
        if (s->start_tls == StartTls::On) rc = LDAP_UNWILLING_TO_PERFORM;   /* RECORDED: .StartTLS_twice.agreed_both, .lost.StartTLS.StartTLS */
        else if (s->unbound || s->ssl || s->exclusive_fid == tt_fiber_id()) rc = LDAP_LOCAL_ERROR;   /* (the last: its own certificate callback) */
        else if (!exclusive.try_claim_locked(s.get(), &excl_undo)) rc = LDAP_UNWILLING_TO_PERFORM;
        else if (s->dead) rc = LDAP_SERVER_DOWN;
        if (rc != LDAP_SUCCESS) { set_ldap_err(&s->pub, rc); return rc; }
    }
    LDAPMessage_ *msg = nullptr;
    ULONG rc = do_extended_op(ld, OID_START_TLS, nullptr, ctrls, true, nullptr, nullptr, nullptr, &msg, Op::StartTls);
    struct MsgOwner { LDAPMessage_ *&m; ~MsgOwner() { free_ldap_msg_chain_tracked(m); } } owner{ msg };
    if (srv_ret) *srv_ret = rc;
    if (rc != LDAP_SUCCESS) {
        tt::SysvScopedLock l(s->lock);
        /* RECORDED: refused, 80 and the connection goes on; closed without an answer, 52, or 80 if there was a bind */
        if (msg) { s->start_tls = StartTls::None; rc = LDAP_OTHER; }
        else if (s->start_tls == StartTls::Asked && rc == LDAP_SERVER_DOWN) rc = was_bound ? LDAP_OTHER : LDAP_UNAVAILABLE;
        set_ldap_err(&s->pub, rc);
        return rc;
    }
    /* L3: use parsed connected_host as SNI; Win11 returns LDAP_LOCAL_ERROR on StartTLS handshake/verify failure.
     * Dup fd under lock and run handshake + VERIFYSERVERCERT callback WITHOUT holding s->lock. */
    auto *sni = new (std::nothrow) std::string();
    if (!sni) { set_ldap_err(&s->pub, LDAP_NO_MEMORY); return LDAP_NO_MEMORY; }
    struct StrOwner { std::string *p; ~StrOwner() { delete p; } } sni_owner{ sni };
    void *cert_cb = nullptr;
    void *cli_cb = nullptr;
    uint64_t orig_gen = 0;
    tt::UnwindUndo fd_undo(nullptr, start_tls_pending_unwind, true);
    StartTlsPending *tp = nullptr;
    {
        tt::SysvScopedLock l(s->lock);
        int dup_fd = -1;
        /* (plain bytes behind the answer must not pass for TLS data) */
        if (!s->unbound && !s->ssl && s->sock >= 0 && s->in_pos == s->in.size()) dup_fd = fcntl(s->sock, F_DUPFD_CLOEXEC, 0);
        if (dup_fd < 0) { set_ldap_err(&s->pub, LDAP_LOCAL_ERROR); return LDAP_LOCAL_ERROR; }
        tp = new (std::nothrow) StartTlsPending();
        if (!tp) { close(dup_fd); set_ldap_err(&s->pub, LDAP_NO_MEMORY); return LDAP_NO_MEMORY; }
        tp->fd = dup_fd;
        fd_undo.held(tp);
        *sni = s->connected_host.empty() ? s->host : s->connected_host;
        cert_cb = s->server_cert_cb;
        cli_cb = s->client_cert_cb;
        orig_gen = s->sock_gen;
        s->handshake = true;
    }
    {
        tt::UnwindUndo sni_undo(sni, [](void *p) { delete (std::string *)p; });
        tt::UnwindUndo msg_undo(msg, [](void *p) { free_ldap_msg_chain_tracked((LDAPMessage_ *)p); }, false);
        rc = session_tls_handshake_fd(tp->fd, s.get(), cert_cb, cli_cb, *sni, 5000, &tp->ctx, &tp->ssl);
    }
    bool need_drain_tp = false;
    {
        tt::SysvScopedLock l(s->lock);
        SSL_CTX *new_ctx = tp->ctx;
        SSL *new_ssl = tp->ssl;
        int dup_fd = tp->fd;
        tp->fd = -1;
        if (dup_fd >= 0) close(dup_fd);
        if (rc == LDAP_SUCCESS && !s->unbound && !s->ssl && s->sock >= 0 &&
            s->sock_gen == orig_gen && SSL_set_rfd(new_ssl, s->sock) == 1) {
            tp->ctx = nullptr;
            tp->ssl = nullptr;
            fd_undo.end();
            delete tp;
            tp = nullptr;
            s->ssl_ctx = new_ctx;
            s->ssl = new_ssl;
            s->use_ssl = true;
            s->start_tls = StartTls::On;
            s->tls_ended = false;
        } else {
            fd_undo.end();
            StartTlsPending *h = __atomic_load_n(&g_retired_tls_pending, __ATOMIC_RELAXED);
            do { tp->next_retired = h; }
            while (!__atomic_compare_exchange_n(&g_retired_tls_pending, &h, tp, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
            tp = nullptr;
            need_drain_tp = true;
            rc = LDAP_LOCAL_ERROR;
        }
        set_ldap_err(&s->pub, rc);
    }
    if (need_drain_tp) ldap_drain_retired_sessions();
    if (rc == LDAP_SUCCESS && result) { *result = msg; msg = nullptr; }
    return rc;
}

static CDECL ULONG tt_ldap_start_tls_sA(LDAP_ *ld, ULONG *srv_ret, LDAPMessage_ **result, LDAPControlA_ **sc, LDAPControlA_ **cc)
{
    (void)cc;
    auto *c = new (std::nothrow) std::vector<ParsedControl>();
    if (!c) return LDAP_NO_MEMORY;
    struct VecOwner { std::vector<ParsedControl> *p; ~VecOwner() { delete p; } } owner{ c };
    tt::UnwindUndo c_undo(c, [](void *p) { delete (std::vector<ParsedControl> *)p; });
    if (!extract_controls(sc, *c)) return LDAP_PARAM_ERROR;
    return do_start_tls(ld, srv_ret, result, *c);
}

static CDECL ULONG tt_ldap_start_tls_sW(LDAP_ *ld, ULONG *srv_ret, LDAPMessage_ **result, LDAPControlW_ **sc, LDAPControlW_ **cc)
{
    (void)cc;
    auto *c = new (std::nothrow) std::vector<ParsedControl>();
    if (!c) return LDAP_NO_MEMORY;
    struct VecOwner { std::vector<ParsedControl> *p; ~VecOwner() { delete p; } } owner{ c };
    tt::UnwindUndo c_undo(c, [](void *p) { delete (std::vector<ParsedControl> *)p; });
    if (!extract_controls(sc, *c)) return LDAP_PARAM_ERROR;
    return do_start_tls(ld, srv_ret, result, *c);
}

static CDECL BOOLEAN tt_ldap_stop_tls_s(LDAP_ *ld)
{
    UnwindSessionRef s(ld);
    if (!s) { set_ldap_err(nullptr, LDAP_PARAM_ERROR); return FALSE; }
    tt::UnwindUndo excl_undo(nullptr, [](void *p) { session_exclusive_unwind((LdapSession *)p); }, true);
    SessionExclusive exclusive;   /* (destroyed before excl_undo; ends excl_undo atomically under s->lock) */
    tt::SysvScopedLock l(s->lock);
    if (!s->ssl) return FALSE;   /* RECORDED: q1440.ldap.ldap_stop_tls_s.on_a_plain_connection */
    if (s->exclusive_fid == tt_fiber_id()) { set_ldap_err(&s->pub, LDAP_LOCAL_ERROR); return FALSE; }
    exclusive.claim_locked(s.get(), &excl_undo);
    if (!s->ssl) return TRUE;
    /* RECORDED (q1440.ldap.ldap_stop_tls_s.*.a_search_waits, .an_answer_not_fetched): what ldap_result has not fetched is abandoned */
    for (auto it = s->waiting.begin(); it != s->waiting.end();) {
        if (it->second.tid) { ++it; continue; }
        session_abandon_locked(s.get(), it->first);
        it = s->waiting.erase(it);
    }
    session_flush_out_locked(s.get());
    /* As on Windows 11 (RECORDED: q1440.ldap_a.stop.*; decision of the project owner, 2026-12-23): TRUE when the server ends the TLS as
     * well, and the connection goes on in clear text; FALSE when it closes without an answer. When the connection ends here or later,
     * a new one begins in clear text, with the bind that was made inside TLS (LDAPS has none). */
    const uint64_t gen = s->sock_gen;
    s->start_tls = LdapSession::StartTls::None;
    s->use_ssl = false;
    s->tls_ended = true;
    SSL_shutdown(s->ssl);
    ULONG rc = session_wait_reply_locked(s.get(), 0, gen, now_ms() + start_tls_wait_ms(), [&] { return !s->ssl && !session_gone_locked(s.get(), gen); });
    if (rc == LDAP_SUCCESS) return TRUE;
    if (rc == LDAP_TIMEOUT) {   /* INFERRED: Windows waits on (recorded for 20 s, q1440.ldap.ldap_stop_tls_s.*); here nothing goes out any more */
        s->dead = true;
        session_close_transport_locked(s.get());
        s->stored_bind.forget();
    }
    s->lost = true;
    return FALSE;
}

/* ---- Result retrieval & message traversal ---- */

static CDECL ULONG tt_ldap_result(LDAP_ *ld, ULONG msgid, ULONG all, LDAP_TIMEVAL_ *tv, LDAPMessage_ **res)
{
    if (!probe_write(res, sizeof(*res))) { set_ldap_err(nullptr, LDAP_PARAM_ERROR); return ~0u; }
    *res = nullptr;
    LDAP_TIMEVAL_ limit;
    if (tv) tv = tt_probe_read_val(tv, &limit) ? &limit : nullptr;
    const int64_t deadline = now_ms() + timeout_to_ms(tv, 300000);
    SessionRef s = session_acquire(ld);
    if (!s) { set_ldap_err(nullptr, LDAP_PARAM_ERROR); return ~0u; }
    LDAPMessage_ *head = nullptr, *tail = nullptr;
    {
        tt::SysvScopedLock l(s->lock);
        const bool part = all == LDAP_MSG_ONE_ || all == LDAP_MSG_RECEIVED_;
        /* a request with something to fetch; else one whose connection is gone */
        bool outstanding = false;
        auto pick = [&] {
            auto lost = s->waiting.end();
            outstanding = false;
            const bool any = msgid == LDAP_RES_ANY_;
            for (auto it = any ? s->waiting.begin() : s->waiting.find(msgid), end = s->waiting.end(); it != end; it = any ? std::next(it) : end) {
                const LdapWaiter &w = it->second;
                if (w.tid) continue;
                outstanding = true;
                if (w.done || (part && !w.got.empty())) return it;
                if (session_gone_locked(s.get(), w.gen)) lost = it;
            }
            return lost;
        };
        auto it = pick();
        if (!outstanding && (msgid == LDAP_RES_ANY_ || !msgid)) return 0;   /* (not recorded) */
        if (!outstanding) { set_ldap_err(&s->pub, LDAP_PARAM_ERROR); return ~0u; }   /* RECORDED: q1440.ldap.ldap_result.* */
        ULONG rc = it != s->waiting.end() ? LDAP_SUCCESS
                 : session_wait_reply_locked(s.get(), 0, s->sock_gen, deadline, [&] { it = pick(); return it != s->waiting.end() || !outstanding; });
        if (s->unbound || (rc == LDAP_SUCCESS && !outstanding)) rc = LDAP_USER_CANCELLED;   /* (or ldap_abandon) */
        else if (rc == LDAP_SUCCESS && !it->second.done && (!part || it->second.got.empty())) { s->waiting.erase(it); rc = LDAP_SERVER_DOWN; }
        if (rc != LDAP_SUCCESS) {
            set_ldap_err(&s->pub, rc);
            return rc == LDAP_TIMEOUT ? 0 : ~0u;
        }
        LdapWaiter &w = it->second;
        do {
            LDAPMessage_ *node = session_take_locked(s.get(), w);
            if (!node) { set_ldap_err(&s->pub, LDAP_NO_MEMORY); break; }
            if (!head) head = tail = node;
            else { tail->lm_chain = node; tail->lm_next = node; tail = node; }
        } while (all != LDAP_MSG_ONE_ && !w.got.empty());
        if (w.done && w.got.empty()) s->waiting.erase(it);
    }
    if (!head) return ~0u;
    track_add(g_allocs.msgs, head);
    ULONG type = tail->lm_msgtype;
    *res = head;
    return type;
}

static CDECL ULONG tt_ldap_msgfree(LDAPMessage_ *res)
{
    if (!res || !track_take(g_allocs.msgs, res)) return LDAP_SUCCESS;
    ULONG t = probe_read(res, sizeof(*res)) ? res->lm_msgtype : LDAP_SUCCESS;
    free_ldap_msg_chain_untracked(res);
    return t;
}

static CDECL ULONG tt_ldap_result2error(LDAP_ *ld, LDAPMessage_ *res, ULONG freeit)
{
    if (!ld && !res) { set_ldap_err(nullptr, LDAP_LOCAL_ERROR); return LDAP_LOCAL_ERROR; }
    SessionRef s = session_acquire(ld);
    if (!s || !res || !track_has(g_allocs.msgs, res) || !probe_read(res, sizeof(*res))) {
        set_ldap_err(s ? &s->pub : nullptr, LDAP_PARAM_ERROR);
        return LDAP_PARAM_ERROR;
    }
    LDAPMessage_ *cur = res;
    while (cur->lm_chain && (cur->lm_msgtype == LDAP_RES_SEARCH_ENTRY_ || cur->lm_msgtype == LDAP_RES_REFERRAL_))
        cur = cur->lm_chain;
    ULONG rc = cur->lm_returncode;
    set_ldap_err(&s->pub, rc);
    if (freeit) free_ldap_msg_chain_tracked(res);
    return rc;
}

static CDECL LDAP_ *tt_ldap_conn_from_msg(LDAP_ *ld, LDAPMessage_ *res)
{
    if (!res || !track_has(g_allocs.msgs, res) || !probe_read(res, sizeof(*res))) {
        SessionRef s = session_acquire(ld);
        set_ldap_err(s ? &s->pub : nullptr, LDAP_PARAM_ERROR);
        return nullptr;
    }
    return res->Connection ? res->Connection : ld;
}

static CDECL ULONG tt_ldap_count_entries(LDAP_ *ld, LDAPMessage_ *res)
{
    (void)ld;
    ULONG n = 0;
    for (LDAPMessage_ *m = res; m && probe_read(m, sizeof(*m)); m = m->lm_chain)
        if (m->lm_msgtype == LDAP_RES_SEARCH_ENTRY_) n++;
    return n;
}

static CDECL LDAPMessage_ *tt_ldap_first_entry(LDAP_ *ld, LDAPMessage_ *res)
{
    (void)ld;
    for (LDAPMessage_ *m = res; m && probe_read(m, sizeof(*m)); m = m->lm_chain)
        if (m->lm_msgtype == LDAP_RES_SEARCH_ENTRY_) return m;
    return nullptr;
}

static CDECL LDAPMessage_ *tt_ldap_next_entry(LDAP_ *ld, LDAPMessage_ *entry)
{
    (void)ld;
    if (!probe_read(entry, sizeof(*entry))) return nullptr;
    for (LDAPMessage_ *m = entry->lm_chain; m && probe_read(m, sizeof(*m)); m = m->lm_chain)
        if (m->lm_msgtype == LDAP_RES_SEARCH_ENTRY_) return m;
    return nullptr;
}

static CDECL ULONG tt_ldap_count_references(LDAP_ *ld, LDAPMessage_ *res)
{
    (void)ld;
    ULONG n = 0;
    for (LDAPMessage_ *m = res; m && probe_read(m, sizeof(*m)); m = m->lm_chain)
        if (m->lm_msgtype == LDAP_RES_REFERRAL_) n++;
    return n;
}

static CDECL LDAPMessage_ *tt_ldap_first_reference(LDAP_ *ld, LDAPMessage_ *res)
{
    (void)ld;
    for (LDAPMessage_ *m = res; m && probe_read(m, sizeof(*m)); m = m->lm_chain)
        if (m->lm_msgtype == LDAP_RES_REFERRAL_) return m;
    return nullptr;
}

static CDECL LDAPMessage_ *tt_ldap_next_reference(LDAP_ *ld, LDAPMessage_ *entry)
{
    (void)ld;
    if (!probe_read(entry, sizeof(*entry))) return nullptr;
    for (LDAPMessage_ *m = entry->lm_chain; m && probe_read(m, sizeof(*m)); m = m->lm_chain)
        if (m->lm_msgtype == LDAP_RES_REFERRAL_) return m;
    return nullptr;
}

static CDECL char *tt_ldap_get_dnA(LDAP_ *ld, LDAPMessage_ *entry)
{
    (void)ld;
    MsgDataRef md = msg_data_acquire(entry);
    if (!md) return nullptr;
    return utf8_to_acp_tracked(md->dn);
}

static CDECL WCHAR *tt_ldap_get_dnW(LDAP_ *ld, LDAPMessage_ *entry)
{
    (void)ld;
    MsgDataRef md = msg_data_acquire(entry);
    if (!md) return nullptr;
    return utf8_to_wide_tracked(md->dn);
}

static CDECL char *tt_ldap_first_attributeA(LDAP_ *ld, LDAPMessage_ *entry, BerElement_ **ptr)
{
    (void)ld;
    if (ptr) {
        if (!probe_write(ptr, sizeof(*ptr))) return nullptr;
        *ptr = nullptr;
    }
    MsgDataRef md = msg_data_acquire(entry);
    if (!md || md->attrs.empty()) return nullptr;
    if (ptr) {
        BerImpl *b = new (std::nothrow) BerImpl();
        if (b) { b->is_attr_iter = true; b->attr_idx = 1; *ptr = ber_wrap(b); }
    }
    return utf8_to_acp_tracked(md->attrs[0].name);
}

static CDECL WCHAR *tt_ldap_first_attributeW(LDAP_ *ld, LDAPMessage_ *entry, BerElement_ **ptr)
{
    (void)ld;
    if (ptr) {
        if (!probe_write(ptr, sizeof(*ptr))) return nullptr;
        *ptr = nullptr;
    }
    MsgDataRef md = msg_data_acquire(entry);
    if (!md || md->attrs.empty()) return nullptr;
    if (ptr) {
        BerImpl *b = new (std::nothrow) BerImpl();
        if (b) { b->is_attr_iter = true; b->attr_idx = 1; *ptr = ber_wrap(b); }
    }
    return utf8_to_wide_tracked(md->attrs[0].name);
}

static CDECL char *tt_ldap_next_attributeA(LDAP_ *ld, LDAPMessage_ *entry, BerElement_ *ptr)
{
    (void)ld;
    BerImpl *b = ber_impl(ptr);
    MsgDataRef md = msg_data_acquire(entry);
    if (!md || !b || !b->is_attr_iter) return nullptr;
    if (b->attr_idx >= md->attrs.size()) return nullptr;
    return utf8_to_acp_tracked(md->attrs[b->attr_idx++].name);
}

static CDECL WCHAR *tt_ldap_next_attributeW(LDAP_ *ld, LDAPMessage_ *entry, BerElement_ *ptr)
{
    (void)ld;
    BerImpl *b = ber_impl(ptr);
    MsgDataRef md = msg_data_acquire(entry);
    if (!md || !b || !b->is_attr_iter) return nullptr;
    if (b->attr_idx >= md->attrs.size()) return nullptr;
    return utf8_to_wide_tracked(md->attrs[b->attr_idx++].name);
}

static const ParsedAttr *find_attr_ci(const MsgData *md, const std::string &name)
{
    for (const auto &a : md->attrs)
        if (!strcasecmp(a.name.c_str(), name.c_str())) return &a;
    return nullptr;
}

static CDECL char **tt_ldap_get_valuesA(LDAP_ *ld, LDAPMessage_ *entry, char *attr)
{
    (void)ld;
    bool ok = true;
    std::string a = acp_to_utf8_safe(attr, &ok);
    MsgDataRef md = msg_data_acquire(entry);
    if (!ok || !attr || !md) return nullptr;
    const ParsedAttr *pa = find_attr_ci(md.get(), a);
    if (!pa || pa->vals.empty()) return nullptr;
    std::vector<char *> items;
    if (!tt::try_vec_grow(items, pa->vals.size())) return nullptr;
    for (size_t i = 0; i < pa->vals.size(); i++) {
        std::string u((const char *)pa->vals[i].data(), pa->vals[i].size());
        char *s = utf8_to_acp_raw(u);
        if (!s) { for (char *p : items) tt_heap_free(p); return nullptr; }
        items.push_back(s);
    }
    return finish_strvec(g_allocs.strvec_a, items);
}

static CDECL WCHAR **tt_ldap_get_valuesW(LDAP_ *ld, LDAPMessage_ *entry, WCHAR *attr)
{
    (void)ld;
    bool ok = true;
    std::string a = wide_to_utf8_safe(attr, &ok);
    MsgDataRef md = msg_data_acquire(entry);
    if (!ok || !attr || !md) return nullptr;
    const ParsedAttr *pa = find_attr_ci(md.get(), a);
    if (!pa || pa->vals.empty()) return nullptr;
    std::vector<WCHAR *> items;
    if (!tt::try_vec_grow(items, pa->vals.size())) return nullptr;
    for (size_t i = 0; i < pa->vals.size(); i++) {
        std::string u((const char *)pa->vals[i].data(), pa->vals[i].size());
        WCHAR *s = utf8_to_wide_raw(u);
        if (!s) { for (WCHAR *p : items) tt_heap_free(p); return nullptr; }
        items.push_back(s);
    }
    return finish_strvec(g_allocs.strvec_w, items);
}

static CDECL BERVAL_ **tt_ldap_get_values_lenA(LDAP_ *ld, LDAPMessage_ *entry, char *attr)
{
    (void)ld;
    bool ok = true;
    std::string a = acp_to_utf8_safe(attr, &ok);
    MsgDataRef md = msg_data_acquire(entry);
    if (!ok || !attr || !md) return nullptr;
    const ParsedAttr *pa = find_attr_ci(md.get(), a);
    if (!pa || pa->vals.empty()) return nullptr;
    std::vector<BERVAL_ *> items;
    if (!tt::try_vec_grow(items, pa->vals.size())) return nullptr;
    for (size_t i = 0; i < pa->vals.size(); i++) {
        BERVAL_ *bv = alloc_berval(pa->vals[i].empty() ? nullptr : pa->vals[i].data(), pa->vals[i].size());
        if (!bv) { for (BERVAL_ *q : items) tt_ber_bvfree(q); return nullptr; }
        items.push_back(bv);
    }
    return finish_bvec(items);
}

static CDECL BERVAL_ **tt_ldap_get_values_lenW(LDAP_ *ld, LDAPMessage_ *entry, WCHAR *attr)
{
    (void)ld;
    bool ok = true;
    std::string a = wide_to_utf8_safe(attr, &ok);
    MsgDataRef md = msg_data_acquire(entry);
    if (!ok || !attr || !md) return nullptr;
    const ParsedAttr *pa = find_attr_ci(md.get(), a);
    if (!pa || pa->vals.empty()) return nullptr;
    std::vector<BERVAL_ *> items;
    if (!tt::try_vec_grow(items, pa->vals.size())) return nullptr;
    for (size_t i = 0; i < pa->vals.size(); i++) {
        BERVAL_ *bv = alloc_berval(pa->vals[i].empty() ? nullptr : pa->vals[i].data(), pa->vals[i].size());
        if (!bv) { for (BERVAL_ *q : items) tt_ber_bvfree(q); return nullptr; }
        items.push_back(bv);
    }
    return finish_bvec(items);
}

/* ---- Result & Reference Parsing ---- */

/* Walk LDAPMessage::lm_chain to the terminal result message using Floyd cycle detection. */
static MsgDataRef msg_chain_find_result(LDAPMessage_ *head)
{
    LDAPMessage_ *cur = head, *slow = head;
    MsgDataRef md = msg_data_acquire(cur);
    for (size_t steps = 0; md; ++steps) {
        LDAPMessage_ snap{};
        if (!tt_peek_copy(&snap, cur, sizeof(snap))) return {};
        if (!snap.lm_chain ||
            (snap.lm_msgtype != LDAP_RES_SEARCH_ENTRY_ && snap.lm_msgtype != LDAP_RES_REFERRAL_))
            return md;
        cur = snap.lm_chain;
        if (steps & 1) {
            LDAPMessage_ ssnap{};
            if (!tt_peek_copy(&ssnap, slow, sizeof(ssnap))) return {};
            slow = ssnap.lm_chain;
        }
        if (cur == slow) return {}; /* cycle in lm_chain */
        md = msg_data_acquire(cur);
    }
    return {};
}

static CDECL ULONG tt_ldap_parse_resultA(LDAP_ *ld, LDAPMessage_ *res, ULONG *retcode, char **matched,
                                         char **errmsg, char ***referrals, LDAPControlA_ ***sctrls, BOOLEAN freeit)
{
    SessionRef s = session_acquire(ld);
    if (!s) {
        set_ldap_err(nullptr, LDAP_PARAM_ERROR);
        return LDAP_PARAM_ERROR;
    }
    if (!res) {
        set_ldap_err(&s->pub, LDAP_NO_RESULTS_RETURNED);
        return LDAP_NO_RESULTS_RETURNED;
    }
    if (!track_has(g_allocs.msgs, res) || !probe_read(res, sizeof(*res))) {
        set_ldap_err(&s->pub, LDAP_PARAM_ERROR);
        return LDAP_PARAM_ERROR;
    }
    if ((retcode && !probe_write(retcode, sizeof(*retcode))) ||
        (matched && !probe_write(matched, sizeof(*matched))) ||
        (errmsg && !probe_write(errmsg, sizeof(*errmsg))) ||
        (referrals && !probe_write(referrals, sizeof(*referrals))) ||
        (sctrls && !probe_write(sctrls, sizeof(*sctrls)))) {
        set_ldap_err(s ? &s->pub : nullptr, LDAP_PARAM_ERROR);
        return LDAP_PARAM_ERROR;
    }
    MsgDataRef md = msg_chain_find_result(res);
    if (!md) { set_ldap_err(s ? &s->pub : nullptr, LDAP_DECODING_ERROR); return LDAP_DECODING_ERROR; }
    if (retcode) *retcode = md->result_code;
    if (matched) *matched = md->matched_dn.empty() ? nullptr : utf8_to_acp_tracked(md->matched_dn);
    if (errmsg) *errmsg = md->error_msg.empty() ? nullptr : utf8_to_acp_tracked(md->error_msg);
    if (referrals) {
        if (md->referrals.empty()) *referrals = nullptr;
        else {
            std::vector<char *> items;
            char **arr = nullptr;
            if (tt::try_vec_grow(items, md->referrals.size())) {
                bool ok = true;
                for (size_t i = 0; i < md->referrals.size(); i++) {
                    char *p = utf8_to_acp_raw(md->referrals[i]);
                    if (!p) { ok = false; break; }
                    items.push_back(p);
                }
                if (ok) arr = finish_strvec(g_allocs.strvec_a, items);
                else for (char *p : items) tt_heap_free(p);
            }
            *referrals = arr;
        }
    }
    if (sctrls) {
        if (md->controls.empty()) *sctrls = nullptr;
        else {
            std::vector<LDAPControlA_ *> items;
            LDAPControlA_ **arr = nullptr;
            if (tt::try_vec_grow(items, md->controls.size())) {
                bool ok = true;
                for (size_t i = 0; i < md->controls.size(); i++) {
                    LDAPControlA_ *c = make_control_a(md->controls[i].oid, md->controls[i].value, md->controls[i].critical ? 1 : 0);
                    if (!c) { ok = false; break; }
                    items.push_back(c);
                }
                size_t n = 0, bytes = 0;
                if (ok && tt::checked_add(items.size(), (size_t)1, &n) &&
                    tt::checked_mul(n, sizeof(LDAPControlA_ *), &bytes)) {
                    arr = (LDAPControlA_ **)tt_heap_alloc(bytes, true);
                    if (arr) {
                        for (size_t i = 0; i < items.size(); i++) arr[i] = items[i];
                        if (!track_vec_put(g_allocs.ctrls_a, arr, items)) {
                            tt_heap_free(arr);
                            arr = nullptr;
                        }
                    }
                }
                if (!arr) for (LDAPControlA_ *c : items) tt_ldap_control_freeA(c);
            }
            *sctrls = arr;
        }
    }
    if (freeit) free_ldap_msg_chain_tracked(res);
    set_ldap_err(s ? &s->pub : nullptr, LDAP_SUCCESS);
    return LDAP_SUCCESS;
}

static CDECL ULONG tt_ldap_parse_resultW(LDAP_ *ld, LDAPMessage_ *res, ULONG *retcode, WCHAR **matched,
                                         WCHAR **errmsg, WCHAR ***referrals, LDAPControlW_ ***sctrls, BOOLEAN freeit)
{
    SessionRef s = session_acquire(ld);
    if (!s) {
        set_ldap_err(nullptr, LDAP_PARAM_ERROR);
        return LDAP_PARAM_ERROR;
    }
    if (!res) {
        set_ldap_err(&s->pub, LDAP_NO_RESULTS_RETURNED);
        return LDAP_NO_RESULTS_RETURNED;
    }
    if (!track_has(g_allocs.msgs, res) || !probe_read(res, sizeof(*res))) {
        set_ldap_err(&s->pub, LDAP_PARAM_ERROR);
        return LDAP_PARAM_ERROR;
    }
    if ((retcode && !probe_write(retcode, sizeof(*retcode))) ||
        (matched && !probe_write(matched, sizeof(*matched))) ||
        (errmsg && !probe_write(errmsg, sizeof(*errmsg))) ||
        (referrals && !probe_write(referrals, sizeof(*referrals))) ||
        (sctrls && !probe_write(sctrls, sizeof(*sctrls)))) {
        set_ldap_err(s ? &s->pub : nullptr, LDAP_PARAM_ERROR);
        return LDAP_PARAM_ERROR;
    }
    MsgDataRef md = msg_chain_find_result(res);
    if (!md) { set_ldap_err(s ? &s->pub : nullptr, LDAP_DECODING_ERROR); return LDAP_DECODING_ERROR; }
    if (retcode) *retcode = md->result_code;
    if (matched) *matched = md->matched_dn.empty() ? nullptr : utf8_to_wide_tracked(md->matched_dn);
    if (errmsg) *errmsg = md->error_msg.empty() ? nullptr : utf8_to_wide_tracked(md->error_msg);
    if (referrals) {
        if (md->referrals.empty()) *referrals = nullptr;
        else {
            std::vector<WCHAR *> items;
            WCHAR **arr = nullptr;
            if (tt::try_vec_grow(items, md->referrals.size())) {
                bool ok = true;
                for (size_t i = 0; i < md->referrals.size(); i++) {
                    WCHAR *p = utf8_to_wide_raw(md->referrals[i]);
                    if (!p) { ok = false; break; }
                    items.push_back(p);
                }
                if (ok) arr = finish_strvec(g_allocs.strvec_w, items);
                else for (WCHAR *p : items) tt_heap_free(p);
            }
            *referrals = arr;
        }
    }
    if (sctrls) {
        if (md->controls.empty()) *sctrls = nullptr;
        else {
            std::vector<LDAPControlW_ *> items;
            LDAPControlW_ **arr = nullptr;
            if (tt::try_vec_grow(items, md->controls.size())) {
                bool ok = true;
                for (size_t i = 0; i < md->controls.size(); i++) {
                    LDAPControlW_ *c = make_control_w(md->controls[i].oid, md->controls[i].value, md->controls[i].critical ? 1 : 0);
                    if (!c) { ok = false; break; }
                    items.push_back(c);
                }
                size_t n = 0, bytes = 0;
                if (ok && tt::checked_add(items.size(), (size_t)1, &n) &&
                    tt::checked_mul(n, sizeof(LDAPControlW_ *), &bytes)) {
                    arr = (LDAPControlW_ **)tt_heap_alloc(bytes, true);
                    if (arr) {
                        for (size_t i = 0; i < items.size(); i++) arr[i] = items[i];
                        if (!track_vec_put(g_allocs.ctrls_w, arr, items)) {
                            tt_heap_free(arr);
                            arr = nullptr;
                        }
                    }
                }
                if (!arr) for (LDAPControlW_ *c : items) tt_ldap_control_freeW(c);
            }
            *sctrls = arr;
        }
    }
    if (freeit) free_ldap_msg_chain_tracked(res);
    set_ldap_err(s ? &s->pub : nullptr, LDAP_SUCCESS);
    return LDAP_SUCCESS;
}

static CDECL ULONG tt_ldap_parse_referenceA(LDAP_ *ld, LDAPMessage_ *msg, char ***referrals)
{
    SessionRef s = session_acquire(ld);
    MsgDataRef md = msg_data_acquire(msg);
    if (!s || !md || !probe_write(referrals, sizeof(*referrals))) {
        set_ldap_err(s ? &s->pub : nullptr, LDAP_PARAM_ERROR);
        return LDAP_PARAM_ERROR;
    }
    if (md->referrals.empty()) { *referrals = nullptr; set_ldap_err(&s->pub, LDAP_SUCCESS); return LDAP_SUCCESS; }
    std::vector<char *> items;
    if (!tt::try_vec_grow(items, md->referrals.size())) { set_ldap_err(&s->pub, LDAP_NO_MEMORY); return LDAP_NO_MEMORY; }
    for (size_t i = 0; i < md->referrals.size(); i++) {
        char *p = utf8_to_acp_raw(md->referrals[i]);
        if (!p) { for (char *q : items) tt_heap_free(q); set_ldap_err(&s->pub, LDAP_NO_MEMORY); return LDAP_NO_MEMORY; }
        items.push_back(p);
    }
    char **arr = finish_strvec(g_allocs.strvec_a, items);
    if (!arr) { set_ldap_err(&s->pub, LDAP_NO_MEMORY); return LDAP_NO_MEMORY; }
    *referrals = arr;
    set_ldap_err(&s->pub, LDAP_SUCCESS);
    return LDAP_SUCCESS;
}

static CDECL ULONG tt_ldap_parse_referenceW(LDAP_ *ld, LDAPMessage_ *msg, WCHAR ***referrals)
{
    SessionRef s = session_acquire(ld);
    MsgDataRef md = msg_data_acquire(msg);
    if (!s || !md || !probe_write(referrals, sizeof(*referrals))) {
        set_ldap_err(s ? &s->pub : nullptr, LDAP_PARAM_ERROR);
        return LDAP_PARAM_ERROR;
    }
    if (md->referrals.empty()) { *referrals = nullptr; set_ldap_err(&s->pub, LDAP_SUCCESS); return LDAP_SUCCESS; }
    std::vector<WCHAR *> items;
    if (!tt::try_vec_grow(items, md->referrals.size())) { set_ldap_err(&s->pub, LDAP_NO_MEMORY); return LDAP_NO_MEMORY; }
    for (size_t i = 0; i < md->referrals.size(); i++) {
        WCHAR *p = utf8_to_wide_raw(md->referrals[i]);
        if (!p) { for (WCHAR *q : items) tt_heap_free(q); set_ldap_err(&s->pub, LDAP_NO_MEMORY); return LDAP_NO_MEMORY; }
        items.push_back(p);
    }
    WCHAR **arr = finish_strvec(g_allocs.strvec_w, items);
    if (!arr) { set_ldap_err(&s->pub, LDAP_NO_MEMORY); return LDAP_NO_MEMORY; }
    *referrals = arr;
    set_ldap_err(&s->pub, LDAP_SUCCESS);
    return LDAP_SUCCESS;
}

static CDECL ULONG tt_ldap_parse_extended_resultA(LDAP_ *ld, LDAPMessage_ *res, char **oid, BERVAL_ **data, BOOLEAN freeit)
{
    SessionRef s = session_acquire(ld);
    if (!s) {
        set_ldap_err(nullptr, LDAP_PARAM_ERROR);
        return LDAP_PARAM_ERROR;
    }
    if (!res) {
        set_ldap_err(&s->pub, LDAP_NO_RESULTS_RETURNED);
        return LDAP_NO_RESULTS_RETURNED;
    }
    MsgDataRef md = track_has(g_allocs.msgs, res) ? msg_data_acquire(res) : MsgDataRef{};
    if (!md ||
        (oid && !probe_write(oid, sizeof(*oid))) ||
        (data && !probe_write(data, sizeof(*data)))) {
        set_ldap_err(&s->pub, LDAP_PARAM_ERROR);
        return LDAP_PARAM_ERROR;
    }
    if (oid) *oid = md->ext_oid.empty() ? nullptr : utf8_to_acp_tracked(md->ext_oid);
    if (data) *data = md->has_ext_val ? alloc_berval(md->ext_val.empty() ? nullptr : md->ext_val.data(), md->ext_val.size()) : nullptr;
    if (freeit) free_ldap_msg_chain_tracked(res);
    set_ldap_err(&s->pub, LDAP_SUCCESS);
    return LDAP_SUCCESS;
}

static CDECL ULONG tt_ldap_parse_extended_resultW(LDAP_ *ld, LDAPMessage_ *res, WCHAR **oid, BERVAL_ **data, BOOLEAN freeit)
{
    SessionRef s = session_acquire(ld);
    if (!s) {
        set_ldap_err(nullptr, LDAP_PARAM_ERROR);
        return LDAP_PARAM_ERROR;
    }
    if (!res) {
        set_ldap_err(&s->pub, LDAP_NO_RESULTS_RETURNED);
        return LDAP_NO_RESULTS_RETURNED;
    }
    MsgDataRef md = track_has(g_allocs.msgs, res) ? msg_data_acquire(res) : MsgDataRef{};
    if (!md ||
        (oid && !probe_write(oid, sizeof(*oid))) ||
        (data && !probe_write(data, sizeof(*data)))) {
        set_ldap_err(&s->pub, LDAP_PARAM_ERROR);
        return LDAP_PARAM_ERROR;
    }
    if (oid) *oid = md->ext_oid.empty() ? nullptr : utf8_to_wide_tracked(md->ext_oid);
    if (data) *data = md->has_ext_val ? alloc_berval(md->ext_val.empty() ? nullptr : md->ext_val.data(), md->ext_val.size()) : nullptr;
    if (freeit) free_ldap_msg_chain_tracked(res);
    set_ldap_err(&s->pub, LDAP_SUCCESS);
    return LDAP_SUCCESS;
}

/* ---- DN / UFN / Filter Helpers ---- */

static CDECL char **tt_ldap_explode_dnA(char *dn, ULONG notypes)
{
    if (!dn) return nullptr;
    bool ok = true;
    std::string u = acp_to_utf8_safe(dn, &ok);
    if (!ok) return nullptr;
    auto parts = split_dn_utf8(u, notypes != 0);
    std::vector<char *> items;
    if (!tt::try_vec_grow(items, parts.size())) return nullptr;
    for (size_t i = 0; i < parts.size(); i++) {
        char *p = utf8_to_acp_raw(parts[i]);
        if (!p) { for (char *q : items) tt_heap_free(q); return nullptr; }
        items.push_back(p);
    }
    return finish_strvec(g_allocs.strvec_a, items);
}

static CDECL WCHAR **tt_ldap_explode_dnW(WCHAR *dn, ULONG notypes)
{
    if (!dn) return nullptr;
    std::u16string raw_w;
    if (!safe_read_wstr(dn, raw_w) || raw_w.empty()) return nullptr;
    /* Windows wldap32 ldap_explode_dnW requires a writable buffer (fails with NULL on read-only literals). */
    if (!probe_write(dn, (raw_w.size() + 1) * sizeof(WCHAR))) return nullptr;
    bool ok = true;
    std::string u = wide_to_utf8_safe(dn, &ok);
    if (!ok || u.empty() || u.find('=') == std::string::npos) return nullptr;
    auto parts = split_dn_utf8(u, notypes != 0);
    std::vector<WCHAR *> items;
    if (!tt::try_vec_grow(items, parts.size())) return nullptr;
    for (size_t i = 0; i < parts.size(); i++) {
        WCHAR *p = utf8_to_wide_raw(parts[i]);
        if (!p) { for (WCHAR *q : items) tt_heap_free(q); return nullptr; }
        items.push_back(p);
    }
    return finish_strvec(g_allocs.strvec_w, items);
}

static CDECL char *tt_ldap_dn2ufnA(char *dn)
{
    if (!dn) return nullptr;
    bool ok = true;
    std::string u = acp_to_utf8_safe(dn, &ok);
    if (!ok) return nullptr;
    auto parts = split_dn_utf8(u, false);
    std::string out;
    for (size_t i = 0; i < parts.size(); i++) {
        if (i) out += ", ";
        out += parts[i];
    }
    return utf8_to_acp_tracked(out);
}

static CDECL WCHAR *tt_ldap_dn2ufnW(WCHAR *dn)
{
    if (!dn) return nullptr;
    bool ok = true;
    std::string u = wide_to_utf8_safe(dn, &ok);
    if (!ok) return nullptr;
    auto parts = split_dn_utf8(u, false);
    std::string out;
    for (size_t i = 0; i < parts.size(); i++) {
        if (i) out += ", ";
        out += parts[i];
    }
    return utf8_to_wide_tracked(out);
}

static std::string ufn_to_dn_utf8(const std::string &ufn)
{
    if (ufn.find('=') != std::string::npos) return ufn;
    auto parts = split_dn_utf8(ufn, false);
    std::string out;
    size_t n = parts.size();
    for (size_t i = 0; i < n; i++) {
        if (i) out += ',';
        if (i == 0) {
            out += "CN=" + parts[i];
        } else if (i + 1 == n) {
            out += "C=" + parts[i];
        } else if (i + 2 == n) {
            out += "O=" + parts[i];
        } else {
            out += "OU=" + parts[i];
        }
    }
    return out;
}

static CDECL ULONG tt_ldap_ufn2dnA(char *ufn, char **dn)
{
    if (!probe_write(dn, sizeof(*dn))) return LDAP_PARAM_ERROR;
    *dn = nullptr;
    if (!ufn) return LDAP_SUCCESS;
    bool ok = true;
    std::string u = acp_to_utf8_safe(ufn, &ok);
    if (!ok) return LDAP_PARAM_ERROR;
    char *res = utf8_to_acp_tracked(ufn_to_dn_utf8(u));
    if (!res) return LDAP_NO_MEMORY;
    if (!tt_probe_poke_copy(dn, &res, sizeof(res))) { tt_ldap_memfreeA(res); return LDAP_PARAM_ERROR; }
    return LDAP_SUCCESS;
}

static CDECL ULONG tt_ldap_ufn2dnW(WCHAR *ufn, WCHAR **dn)
{
    if (!probe_write(dn, sizeof(*dn))) return LDAP_PARAM_ERROR;
    *dn = nullptr;
    if (!ufn) return LDAP_SUCCESS;
    bool ok = true;
    std::string u = wide_to_utf8_safe(ufn, &ok);
    if (!ok) return LDAP_PARAM_ERROR;
    WCHAR *res = utf8_to_wide_tracked(ufn_to_dn_utf8(u));
    if (!res) return LDAP_NO_MEMORY;
    if (!tt_probe_poke_copy(dn, &res, sizeof(res))) { tt_ldap_memfreeW(res); return LDAP_PARAM_ERROR; }
    return LDAP_SUCCESS;
}

static CDECL ULONG tt_ldap_escape_filter_elementA(char *src, ULONG srclen, char *dst, ULONG dstlen)
{
    if (srclen && !probe_read(src, srclen)) return LDAP_PARAM_ERROR;
    tt::TryBuf esc;
    if (!escape_filter_bytes(src, srclen, esc)) return LDAP_NO_MEMORY;
    size_t need = 0;
    if (!tt::checked_add(esc.size(), (size_t)1, &need) || need > UINT32_MAX) return LDAP_PARAM_ERROR;
    if (!dst) return (ULONG)need;
    if (!src || dstlen < (ULONG)need || !probe_write(dst, need)) return LDAP_PARAM_ERROR;
    if (esc.size()) memcpy(dst, esc.data(), esc.size());
    dst[esc.size()] = '\0';
    return LDAP_SUCCESS;
}

static CDECL ULONG tt_ldap_escape_filter_elementW(char *src, ULONG srclen, WCHAR *dst, ULONG dstlen)
{
    if (srclen && !probe_read(src, srclen)) return LDAP_PARAM_ERROR;
    tt::TryBuf esc;
    if (!escape_filter_bytes(src, srclen, esc)) return LDAP_NO_MEMORY;
    size_t need_chars = 0, need_bytes = 0;
    if (!tt::checked_add(esc.size(), (size_t)1, &need_chars) ||
        !tt::checked_mul(need_chars, sizeof(WCHAR), &need_bytes) || need_bytes > 0xFFFFFFFFu)
        return LDAP_PARAM_ERROR;
    if (!dst) return (ULONG)need_bytes;
    if (!src || dstlen < (ULONG)need_bytes || !probe_write(dst, need_bytes)) return LDAP_PARAM_ERROR;
    for (size_t i = 0; i < esc.size(); i++) dst[i] = (WCHAR)(unsigned char)esc.data()[i];
    dst[esc.size()] = 0;
    return LDAP_SUCCESS;
}

static CDECL ULONG tt_ldap_check_filterA(LDAP_ *ld, char *filter)
{
    SessionRef s = ld ? session_acquire(ld) : SessionRef();
    if (ld && !s) {
        bool ok0 = true;
        std::string f0 = acp_to_utf8_safe(filter, &ok0);
        if (ok0 && filter && f0.empty()) tt_set_last_error(87);
        set_ldap_err(nullptr, LDAP_PARAM_ERROR);
        return LDAP_PARAM_ERROR;
    }
    if (!filter) { set_ldap_err(s ? &s->pub : nullptr, LDAP_PARAM_ERROR); return LDAP_PARAM_ERROR; }
    bool ok = true;
    std::string f = acp_to_utf8_safe(filter, &ok);
    if (!ok || f.empty()) { set_ldap_err(s ? &s->pub : nullptr, LDAP_PARAM_ERROR); return LDAP_PARAM_ERROR; }
    std::vector<uint8_t> tmp;
    ULONG rc = encode_ldap_filter(f, tmp) ? LDAP_SUCCESS : LDAP_FILTER_ERROR;
    set_ldap_err(s ? &s->pub : nullptr, rc);
    return rc;
}

static CDECL ULONG tt_ldap_check_filterW(LDAP_ *ld, WCHAR *filter)
{
    SessionRef s = ld ? session_acquire(ld) : SessionRef();
    if ((ld && !s) || !filter) { set_ldap_err(s ? &s->pub : nullptr, LDAP_PARAM_ERROR); return LDAP_PARAM_ERROR; }
    bool ok = true;
    std::string f = wide_to_utf8_safe(filter, &ok);
    if (!ok || f.empty()) { set_ldap_err(s ? &s->pub : nullptr, LDAP_PARAM_ERROR); return LDAP_PARAM_ERROR; }
    std::vector<uint8_t> tmp;
    ULONG rc = encode_ldap_filter(f, tmp) ? LDAP_SUCCESS : LDAP_FILTER_ERROR;
    set_ldap_err(s ? &s->pub : nullptr, rc);
    return rc;
}

/* ---- Paged Results, Sort, and VLV Controls ---- */

static bool encode_page_control_val(ULONG page_size, const BERVAL_ *cookie, std::vector<uint8_t> &seq)
{
    seq.clear();
    std::vector<uint8_t> inner;
    if (!ber_write_int(inner, 0x02, (int64_t)page_size)) return false;
    if (cookie) {
        BERVAL_ v;
        if (!berval_read(cookie, v) || !ber_write_tlv(inner, 0x04, v.bv_len ? v.bv_val : nullptr, v.bv_len)) return false;
    } else {
        if (!ber_write_tlv(inner, 0x04, nullptr, 0)) return false;
    }
    return ber_wrap_constructed(seq, 0x30, inner);
}

static CDECL ULONG tt_ldap_create_page_controlA(LDAP_ *ld, ULONG page_size, BERVAL_ *cookie, UCHAR is_crit, LDAPControlA_ **ctrl)
{
    SessionRef s = session_acquire(ld);
    if (!s || !probe_write(ctrl, sizeof(*ctrl))) { set_ldap_err(s ? &s->pub : nullptr, LDAP_PARAM_ERROR); return LDAP_PARAM_ERROR; }
    std::vector<uint8_t> val;
    if (!encode_page_control_val(page_size, cookie, val)) { set_ldap_err(&s->pub, LDAP_PARAM_ERROR); return LDAP_PARAM_ERROR; }
    LDAPControlA_ *c = make_control_a(OID_PAGED_RESULT, val, is_crit);
    if (!c) return LDAP_NO_MEMORY;
    if (!tt_probe_poke_copy(ctrl, &c, sizeof(c))) { tt_ldap_control_freeA(c); set_ldap_err(&s->pub, LDAP_PARAM_ERROR); return LDAP_PARAM_ERROR; }
    return LDAP_SUCCESS;
}

static CDECL ULONG tt_ldap_create_page_controlW(LDAP_ *ld, ULONG page_size, BERVAL_ *cookie, UCHAR is_crit, LDAPControlW_ **ctrl)
{
    SessionRef s = session_acquire(ld);
    if (!s || !probe_write(ctrl, sizeof(*ctrl))) { set_ldap_err(s ? &s->pub : nullptr, LDAP_PARAM_ERROR); return LDAP_PARAM_ERROR; }
    std::vector<uint8_t> val;
    if (!encode_page_control_val(page_size, cookie, val)) { set_ldap_err(&s->pub, LDAP_PARAM_ERROR); return LDAP_PARAM_ERROR; }
    LDAPControlW_ *c = make_control_w(OID_PAGED_RESULT, val, is_crit);
    if (!c) return LDAP_NO_MEMORY;
    if (!tt_probe_poke_copy(ctrl, &c, sizeof(c))) { tt_ldap_control_freeW(c); set_ldap_err(&s->pub, LDAP_PARAM_ERROR); return LDAP_PARAM_ERROR; }
    return LDAP_SUCCESS;
}

static ULONG parse_page_control_val(const uint8_t *data, size_t len, ULONG *total_count, BERVAL_ **cookie)
{
    if (len && !probe_read(data, len)) return LDAP_PARAM_ERROR;
    ULONG stag = 0; size_t slen = 0, svpos = 0;
    if (!ber_read_tag_len(data, len, 0, &stag, &slen, &svpos) || stag != 0x30) return LDAP_DECODING_ERROR;
    size_t send = svpos + slen, pos = svpos;
    ULONG t1 = 0; size_t l1 = 0, v1 = 0;
    if (!ber_read_tag_len(data, send, pos, &t1, &l1, &v1)) return LDAP_DECODING_ERROR;
    int64_t cnt = 0;
    if (!ber_decode_int(data + v1, l1, &cnt)) return LDAP_DECODING_ERROR;
    if (total_count) *total_count = (ULONG)cnt;
    pos = v1 + l1;
    ULONG t2 = 0; size_t l2 = 0, v2 = 0;
    if (!ber_read_tag_len(data, send, pos, &t2, &l2, &v2)) return LDAP_DECODING_ERROR;
    if (cookie) *cookie = alloc_berval(l2 ? data + v2 : nullptr, l2);
    return LDAP_SUCCESS;
}

static CDECL ULONG tt_ldap_parse_page_controlA(LDAP_ *ld, LDAPControlA_ **sctrls, ULONG *total_count, BERVAL_ **cookie)
{
    SessionRef s = session_acquire(ld);
    if (!s || (total_count && !probe_write(total_count, sizeof(*total_count))) ||
        (cookie && !probe_write(cookie, sizeof(*cookie)))) {
        set_ldap_err(s ? &s->pub : nullptr, LDAP_PARAM_ERROR);
        return LDAP_PARAM_ERROR;
    }
    if (cookie) *cookie = nullptr;
    if (!sctrls) { set_ldap_err(s ? &s->pub : nullptr, LDAP_CONTROL_NOT_FOUND); return LDAP_CONTROL_NOT_FOUND; }
    for (size_t i = 0; ; i++) {
        LDAPControlA_ *c = nullptr;
        if (!ptr_arr_slot(sctrls, i, &c) || !c) break;
        if (!probe_read(c, sizeof(LDAPControlA_))) return LDAP_PARAM_ERROR;
        std::string oid;
        if (c->ldctl_oid && safe_read_cstr(c->ldctl_oid, oid) && oid == OID_PAGED_RESULT)
            return parse_page_control_val((const uint8_t *)c->ldctl_value.bv_val, c->ldctl_value.bv_len, total_count, cookie);
    }
    set_ldap_err(s ? &s->pub : nullptr, LDAP_CONTROL_NOT_FOUND);
    return LDAP_CONTROL_NOT_FOUND;
}

static CDECL ULONG tt_ldap_parse_page_controlW(LDAP_ *ld, LDAPControlW_ **sctrls, ULONG *total_count, BERVAL_ **cookie)
{
    SessionRef s = session_acquire(ld);
    if (!s || (total_count && !probe_write(total_count, sizeof(*total_count))) ||
        (cookie && !probe_write(cookie, sizeof(*cookie)))) {
        set_ldap_err(s ? &s->pub : nullptr, LDAP_PARAM_ERROR);
        return LDAP_PARAM_ERROR;
    }
    if (cookie) *cookie = nullptr;
    if (!sctrls) { set_ldap_err(s ? &s->pub : nullptr, LDAP_CONTROL_NOT_FOUND); return LDAP_CONTROL_NOT_FOUND; }
    for (size_t i = 0; ; i++) {
        LDAPControlW_ *c = nullptr;
        if (!ptr_arr_slot(sctrls, i, &c) || !c) break;
        if (!probe_read(c, sizeof(LDAPControlW_))) return LDAP_PARAM_ERROR;
        bool ok = true;
        if (c->ldctl_oid && wide_to_utf8_safe(c->ldctl_oid, &ok) == OID_PAGED_RESULT && ok)
            return parse_page_control_val((const uint8_t *)c->ldctl_value.bv_val, c->ldctl_value.bv_len, total_count, cookie);
    }
    set_ldap_err(s ? &s->pub : nullptr, LDAP_CONTROL_NOT_FOUND);
    return LDAP_CONTROL_NOT_FOUND;
}

static bool encode_sort_keys_a(LDAPSortKeyA_ **keys, std::vector<uint8_t> &seq)
{
    seq.clear();
    std::vector<uint8_t> all;
    for (size_t i = 0; keys; i++) {
        LDAPSortKeyA_ *k = nullptr;
        if (!ptr_arr_slot(keys, i, &k)) return false;
        if (!k) break;
        if (!probe_read(k, sizeof(LDAPSortKeyA_))) return false;
        bool o1 = true, o2 = true;
        std::string a = acp_to_utf8_safe(k->sk_attrtype, &o1);
        std::string r = acp_to_utf8_safe(k->sk_matchruleoid, &o2);
        if (!o1 || !o2) return false;
        std::vector<uint8_t> item;
        if (!ber_write_octets(item, 0x04, a)) return false;
        if (k->sk_matchruleoid && !ber_write_octets(item, 0x80, r)) return false;
        if (k->sk_reverseorder && !ber_write_bool(item, 0x81, true)) return false;
        if (!ber_wrap_constructed(all, 0x30, item)) return false;
    }
    return ber_wrap_constructed(seq, 0x30, all);
}

static bool encode_sort_keys_w(LDAPSortKeyW_ **keys, std::vector<uint8_t> &seq)
{
    seq.clear();
    std::vector<uint8_t> all;
    for (size_t i = 0; keys; i++) {
        LDAPSortKeyW_ *k = nullptr;
        if (!ptr_arr_slot(keys, i, &k)) return false;
        if (!k) break;
        if (!probe_read(k, sizeof(LDAPSortKeyW_))) return false;
        bool o1 = true, o2 = true;
        std::string a = wide_to_utf8_safe(k->sk_attrtype, &o1);
        std::string r = wide_to_utf8_safe(k->sk_matchruleoid, &o2);
        if (!o1 || !o2) return false;
        std::vector<uint8_t> item;
        if (!ber_write_octets(item, 0x04, a)) return false;
        if (k->sk_matchruleoid && !ber_write_octets(item, 0x80, r)) return false;
        if (k->sk_reverseorder && !ber_write_bool(item, 0x81, true)) return false;
        if (!ber_wrap_constructed(all, 0x30, item)) return false;
    }
    return ber_wrap_constructed(seq, 0x30, all);
}

static CDECL ULONG tt_ldap_create_sort_controlA(LDAP_ *ld, LDAPSortKeyA_ **keys, UCHAR is_crit, LDAPControlA_ **ctrl)
{
    SessionRef s = session_acquire(ld);
    std::vector<uint8_t> val;
    if (!s || !keys || !probe_write(ctrl, sizeof(*ctrl)) || !encode_sort_keys_a(keys, val)) {
        set_ldap_err(s ? &s->pub : nullptr, LDAP_PARAM_ERROR);
        return LDAP_PARAM_ERROR;
    }
    LDAPControlA_ *out_ctrl = make_control_a(OID_SORT_REQ, val, is_crit);
    if (!out_ctrl) return LDAP_NO_MEMORY;
    if (!tt_poke(ctrl, out_ctrl)) {
        tt_ldap_control_freeA(out_ctrl);
        set_ldap_err(&s->pub, LDAP_PARAM_ERROR);
        return LDAP_PARAM_ERROR;
    }
    { tt::SysvScopedLock l(s->lock); if (s->pub.ld_version < LDAP_VERSION3_) s->pub.ld_version = LDAP_VERSION3_; }
    return LDAP_SUCCESS;
}

static CDECL ULONG tt_ldap_create_sort_controlW(LDAP_ *ld, LDAPSortKeyW_ **keys, UCHAR is_crit, LDAPControlW_ **ctrl)
{
    SessionRef s = session_acquire(ld);
    std::vector<uint8_t> val;
    if (!s || !keys || !probe_write(ctrl, sizeof(*ctrl)) || !encode_sort_keys_w(keys, val)) {
        set_ldap_err(s ? &s->pub : nullptr, LDAP_PARAM_ERROR);
        return LDAP_PARAM_ERROR;
    }
    LDAPControlW_ *out_ctrl = make_control_w(OID_SORT_REQ, val, is_crit);
    if (!out_ctrl) return LDAP_NO_MEMORY;
    if (!tt_poke(ctrl, out_ctrl)) {
        tt_ldap_control_freeW(out_ctrl);
        set_ldap_err(&s->pub, LDAP_PARAM_ERROR);
        return LDAP_PARAM_ERROR;
    }
    { tt::SysvScopedLock l(s->lock); if (s->pub.ld_version < LDAP_VERSION3_) s->pub.ld_version = LDAP_VERSION3_; }
    return LDAP_SUCCESS;
}

/* M5: no partial OOM leak on ctrl */
static CDECL ULONG tt_ldap_encode_sort_controlA(LDAP_ *ld, LDAPSortKeyA_ **keys, LDAPControlA_ *ctrl, BOOLEAN is_crit)
{
    SessionRef s = session_acquire(ld);
    std::vector<uint8_t> val;
    if (!s || !keys || !probe_write(ctrl, sizeof(*ctrl)) || !encode_sort_keys_a(keys, val)) {
        set_ldap_err(s ? &s->pub : nullptr, LDAP_PARAM_ERROR);
        return LDAP_PARAM_ERROR;
    }
    char *oid = utf8_to_acp_raw(OID_SORT_REQ);
    char *bv = (char *)tt_heap_alloc(val.size() + 1, false);
    if (!oid || !bv) {
        tt_heap_free(oid);
        tt_heap_free(bv);
        ctrl->ldctl_oid = nullptr;
        ctrl->ldctl_value.bv_val = nullptr;
        ctrl->ldctl_value.bv_len = 0;
        return LDAP_NO_MEMORY;
    }
    if (!val.empty()) memcpy(bv, val.data(), val.size());
    bv[val.size()] = '\0';
    track_add(g_allocs.str_a, oid);
    track_add(g_allocs.str_a, bv);
    ctrl->ldctl_oid = oid;
    ctrl->ldctl_iscritical = is_crit;
    ctrl->ldctl_value.bv_len = (ULONG)val.size();
    ctrl->ldctl_value.bv_val = bv;
    return LDAP_SUCCESS;
}

static CDECL ULONG tt_ldap_encode_sort_controlW(LDAP_ *ld, LDAPSortKeyW_ **keys, LDAPControlW_ *ctrl, BOOLEAN is_crit)
{
    SessionRef s = session_acquire(ld);
    std::vector<uint8_t> val;
    if (!s || !keys || !probe_write(ctrl, sizeof(*ctrl)) || !encode_sort_keys_w(keys, val)) {
        set_ldap_err(s ? &s->pub : nullptr, LDAP_PARAM_ERROR);
        return LDAP_PARAM_ERROR;
    }
    WCHAR *oid = utf8_to_wide_raw(OID_SORT_REQ);
    char *bv = (char *)tt_heap_alloc(val.size() + 1, false);
    if (!oid || !bv) {
        tt_heap_free(oid);
        tt_heap_free(bv);
        ctrl->ldctl_oid = nullptr;
        ctrl->ldctl_value.bv_val = nullptr;
        ctrl->ldctl_value.bv_len = 0;
        return LDAP_NO_MEMORY;
    }
    if (!val.empty()) memcpy(bv, val.data(), val.size());
    bv[val.size()] = '\0';
    track_add(g_allocs.str_w, oid);
    track_add(g_allocs.str_a, bv);
    ctrl->ldctl_oid = oid;
    ctrl->ldctl_iscritical = is_crit;
    ctrl->ldctl_value.bv_len = (ULONG)val.size();
    ctrl->ldctl_value.bv_val = bv;
    return LDAP_SUCCESS;
}

static ULONG parse_sort_control_val(const uint8_t *data, size_t len, ULONG *result, std::string &attr_out)
{
    if (len && !probe_read(data, len)) return LDAP_PARAM_ERROR;
    ULONG stag = 0; size_t slen = 0, svpos = 0;
    if (!ber_read_tag_len(data, len, 0, &stag, &slen, &svpos) || stag != 0x30) return LDAP_DECODING_ERROR;
    size_t send = svpos + slen, pos = svpos;
    ULONG t1 = 0; size_t l1 = 0, v1 = 0;
    if (!ber_read_tag_len(data, send, pos, &t1, &l1, &v1)) return LDAP_DECODING_ERROR;
    int64_t rc = 0;
    if (!ber_decode_int(data + v1, l1, &rc)) return LDAP_DECODING_ERROR;
    if (result) *result = (ULONG)rc;
    pos = v1 + l1;
    if (pos < send) {
        ULONG t2 = 0; size_t l2 = 0, v2 = 0;
        if (ber_read_tag_len(data, send, pos, &t2, &l2, &v2))
            attr_out.assign((const char *)(data + v2), l2);
    }
    return LDAP_SUCCESS;
}

static CDECL ULONG tt_ldap_parse_sort_controlA(LDAP_ *ld, LDAPControlA_ **ctrls, ULONG *result, char **attr)
{
    SessionRef s = session_acquire(ld);
    if (!s || (result && !probe_write(result, sizeof(*result))) || (attr && !probe_write(attr, sizeof(*attr)))) {
        set_ldap_err(s ? &s->pub : nullptr, LDAP_PARAM_ERROR);
        return LDAP_PARAM_ERROR;
    }
    if (attr) *attr = nullptr;
    if (!ctrls) { set_ldap_err(s ? &s->pub : nullptr, LDAP_CONTROL_NOT_FOUND); return LDAP_CONTROL_NOT_FOUND; }
    for (size_t i = 0; ; i++) {
        LDAPControlA_ *c = nullptr;
        if (!ptr_arr_slot(ctrls, i, &c) || !c) break;
        if (!probe_read(c, sizeof(LDAPControlA_))) return LDAP_PARAM_ERROR;
        std::string oid;
        if (c->ldctl_oid && safe_read_cstr(c->ldctl_oid, oid) && oid == OID_SORT_RESP) {
            std::string a;
            ULONG rc = parse_sort_control_val((const uint8_t *)c->ldctl_value.bv_val, c->ldctl_value.bv_len, result, a);
            if (rc == LDAP_SUCCESS && attr && !a.empty()) *attr = utf8_to_acp_tracked(a);
            return rc;
        }
    }
    set_ldap_err(s ? &s->pub : nullptr, LDAP_CONTROL_NOT_FOUND);
    return LDAP_CONTROL_NOT_FOUND;
}

static CDECL ULONG tt_ldap_parse_sort_controlW(LDAP_ *ld, LDAPControlW_ **ctrls, ULONG *result, WCHAR **attr)
{
    SessionRef s = session_acquire(ld);
    if (!s || (result && !probe_write(result, sizeof(*result))) || (attr && !probe_write(attr, sizeof(*attr)))) {
        set_ldap_err(s ? &s->pub : nullptr, LDAP_PARAM_ERROR);
        return LDAP_PARAM_ERROR;
    }
    if (attr) *attr = nullptr;
    if (!ctrls) { set_ldap_err(s ? &s->pub : nullptr, LDAP_CONTROL_NOT_FOUND); return LDAP_CONTROL_NOT_FOUND; }
    for (size_t i = 0; ; i++) {
        LDAPControlW_ *c = nullptr;
        if (!ptr_arr_slot(ctrls, i, &c) || !c) break;
        if (!probe_read(c, sizeof(LDAPControlW_))) return LDAP_PARAM_ERROR;
        bool ok = true;
        if (c->ldctl_oid && wide_to_utf8_safe(c->ldctl_oid, &ok) == OID_SORT_RESP && ok) {
            std::string a;
            ULONG rc = parse_sort_control_val((const uint8_t *)c->ldctl_value.bv_val, c->ldctl_value.bv_len, result, a);
            if (rc == LDAP_SUCCESS && attr && !a.empty()) *attr = utf8_to_wide_tracked(a);
            return rc;
        }
    }
    set_ldap_err(s ? &s->pub : nullptr, LDAP_CONTROL_NOT_FOUND);
    return LDAP_CONTROL_NOT_FOUND;
}

static bool encode_vlv_val(const LDAPVLVInfo_ *info, std::vector<uint8_t> &seq)
{
    seq.clear();
    if (!probe_read(info, sizeof(*info))) return false;
    std::vector<uint8_t> inner;
    if (!ber_write_int(inner, 0x02, (int64_t)info->ldvlv_before_count) ||
        !ber_write_int(inner, 0x02, (int64_t)info->ldvlv_after_count)) return false;
    if (info->ldvlv_attrvalue) {
        BERVAL_ v;
        if (!berval_read(info->ldvlv_attrvalue, v) || !ber_write_tlv(inner, 0x81, v.bv_len ? v.bv_val : nullptr, v.bv_len)) return false;
    } else {
        std::vector<uint8_t> byoff;
        if (!ber_write_int(byoff, 0x02, (int64_t)info->ldvlv_offset) ||
            !ber_write_int(byoff, 0x02, (int64_t)info->ldvlv_count) ||
            !ber_wrap_constructed(inner, 0xA0, byoff)) return false;
    }
    if (info->ldvlv_context) {
        BERVAL_ v;
        if (!berval_read(info->ldvlv_context, v) || !ber_write_tlv(inner, 0x04, v.bv_len ? v.bv_val : nullptr, v.bv_len)) return false;
    }
    return ber_wrap_constructed(seq, 0x30, inner);
}

static CDECL INT tt_ldap_create_vlv_controlA(LDAP_ *ld, LDAPVLVInfo_ *info, UCHAR is_crit, LDAPControlA_ **ctrl)
{
    SessionRef s = session_acquire(ld);
    std::vector<uint8_t> val;
    if (!s || !probe_write(ctrl, sizeof(*ctrl)) || !encode_vlv_val(info, val)) {
        set_ldap_err(s ? &s->pub : nullptr, LDAP_PARAM_ERROR);
        return (INT)LDAP_PARAM_ERROR;
    }
    LDAPControlA_ *c = make_control_a(OID_VLV_REQ, val, is_crit);
    if (!c) return (INT)LDAP_NO_MEMORY;
    if (!tt_probe_poke_copy(ctrl, &c, sizeof(c))) { tt_ldap_control_freeA(c); set_ldap_err(&s->pub, LDAP_PARAM_ERROR); return (INT)LDAP_PARAM_ERROR; }
    return (INT)LDAP_SUCCESS;
}

static CDECL INT tt_ldap_create_vlv_controlW(LDAP_ *ld, LDAPVLVInfo_ *info, UCHAR is_crit, LDAPControlW_ **ctrl)
{
    SessionRef s = session_acquire(ld);
    std::vector<uint8_t> val;
    if (!s || !probe_write(ctrl, sizeof(*ctrl)) || !encode_vlv_val(info, val)) {
        set_ldap_err(s ? &s->pub : nullptr, LDAP_PARAM_ERROR);
        return (INT)LDAP_PARAM_ERROR;
    }
    LDAPControlW_ *c = make_control_w(OID_VLV_REQ, val, is_crit);
    if (!c) return (INT)LDAP_NO_MEMORY;
    if (!tt_probe_poke_copy(ctrl, &c, sizeof(c))) { tt_ldap_control_freeW(c); set_ldap_err(&s->pub, LDAP_PARAM_ERROR); return (INT)LDAP_PARAM_ERROR; }
    return (INT)LDAP_SUCCESS;
}

static INT parse_vlv_val(const uint8_t *data, size_t len, ULONG *target_pos, ULONG *list_count, BERVAL_ **context, INT *errcode)
{
    if (len && !probe_read(data, len)) return (INT)LDAP_PARAM_ERROR;
    ULONG stag = 0; size_t slen = 0, svpos = 0;
    if (!ber_read_tag_len(data, len, 0, &stag, &slen, &svpos) || stag != 0x30) return (INT)LDAP_DECODING_ERROR;
    size_t send = svpos + slen, pos = svpos;
    ULONG t = 0; size_t l = 0, v = 0;
    int64_t n = 0;
    if (!ber_read_tag_len(data, send, pos, &t, &l, &v) || !ber_decode_int(data + v, l, &n)) return (INT)LDAP_DECODING_ERROR;
    if (target_pos) *target_pos = (ULONG)n;
    pos = v + l;
    if (!ber_read_tag_len(data, send, pos, &t, &l, &v) || !ber_decode_int(data + v, l, &n)) return (INT)LDAP_DECODING_ERROR;
    if (list_count) *list_count = (ULONG)n;
    pos = v + l;
    if (!ber_read_tag_len(data, send, pos, &t, &l, &v) || !ber_decode_int(data + v, l, &n)) return (INT)LDAP_DECODING_ERROR;
    if (errcode) *errcode = (INT)n;
    pos = v + l;
    if (context) {
        *context = nullptr;
        if (pos < send && ber_read_tag_len(data, send, pos, &t, &l, &v))
            *context = alloc_berval(l ? data + v : nullptr, l);
    }
    return (INT)LDAP_SUCCESS;
}

static CDECL INT tt_ldap_parse_vlv_controlA(LDAP_ *ld, LDAPControlA_ **ctrls, ULONG *target_pos, ULONG *list_count, BERVAL_ **context, INT *errcode)
{
    SessionRef s = session_acquire(ld);
    if (!s || (target_pos && !probe_write(target_pos, sizeof(*target_pos))) ||
        (list_count && !probe_write(list_count, sizeof(*list_count))) ||
        (context && !probe_write(context, sizeof(*context))) ||
        (errcode && !probe_write(errcode, sizeof(*errcode)))) {
        set_ldap_err(s ? &s->pub : nullptr, LDAP_PARAM_ERROR);
        return (INT)LDAP_PARAM_ERROR;
    }
    if (!ctrls) { set_ldap_err(s ? &s->pub : nullptr, LDAP_CONTROL_NOT_FOUND); return (INT)LDAP_CONTROL_NOT_FOUND; }
    for (size_t i = 0; ; i++) {
        LDAPControlA_ *c = nullptr;
        if (!ptr_arr_slot(ctrls, i, &c) || !c) break;
        if (!probe_read(c, sizeof(LDAPControlA_))) return (INT)LDAP_PARAM_ERROR;
        std::string oid;
        if (c->ldctl_oid && safe_read_cstr(c->ldctl_oid, oid) && oid == OID_VLV_RESP)
            return parse_vlv_val((const uint8_t *)c->ldctl_value.bv_val, c->ldctl_value.bv_len, target_pos, list_count, context, errcode);
    }
    set_ldap_err(s ? &s->pub : nullptr, LDAP_CONTROL_NOT_FOUND);
    return (INT)LDAP_CONTROL_NOT_FOUND;
}

static CDECL INT tt_ldap_parse_vlv_controlW(LDAP_ *ld, LDAPControlW_ **ctrls, ULONG *target_pos, ULONG *list_count, BERVAL_ **context, INT *errcode)
{
    SessionRef s = session_acquire(ld);
    if (!s || (target_pos && !probe_write(target_pos, sizeof(*target_pos))) ||
        (list_count && !probe_write(list_count, sizeof(*list_count))) ||
        (context && !probe_write(context, sizeof(*context))) ||
        (errcode && !probe_write(errcode, sizeof(*errcode)))) {
        set_ldap_err(s ? &s->pub : nullptr, LDAP_PARAM_ERROR);
        return (INT)LDAP_PARAM_ERROR;
    }
    if (!ctrls) { set_ldap_err(s ? &s->pub : nullptr, LDAP_CONTROL_NOT_FOUND); return (INT)LDAP_CONTROL_NOT_FOUND; }
    for (size_t i = 0; ; i++) {
        LDAPControlW_ *c = nullptr;
        if (!ptr_arr_slot(ctrls, i, &c) || !c) break;
        if (!probe_read(c, sizeof(LDAPControlW_))) return (INT)LDAP_PARAM_ERROR;
        bool ok = true;
        if (c->ldctl_oid && wide_to_utf8_safe(c->ldctl_oid, &ok) == OID_VLV_RESP && ok)
            return parse_vlv_val((const uint8_t *)c->ldctl_value.bv_val, c->ldctl_value.bv_len, target_pos, list_count, context, errcode);
    }
    set_ldap_err(s ? &s->pub : nullptr, LDAP_CONTROL_NOT_FOUND);
    return (INT)LDAP_CONTROL_NOT_FOUND;
}

/* ---- Paged Search Helpers (refcounted, C2) ---- */

static CDECL void *tt_ldap_search_init_pageA(LDAP_ *ld, char *base, ULONG scope, char *filter, char *attrs[], ULONG attrsonly,
                                             LDAPControlA_ **sctrls, LDAPControlA_ **cctrls, ULONG timelimit, ULONG sizelimit, LDAPSortKeyA_ **sortkeys)
{
    (void)cctrls;
    SessionRef s = session_acquire(ld);
    if (!s) { set_ldap_err(nullptr, LDAP_PARAM_ERROR); return nullptr; }
    bool o1 = true, o2 = true;
    std::string b = acp_to_utf8_safe(base, &o1), f = acp_to_utf8_safe(filter, &o2);
    std::vector<std::string> a;
    std::vector<ParsedControl> sc;
    std::vector<uint8_t> sk;
    if (!o1 || !o2 || !extract_attrs_a(attrs, a) || !extract_controls(sctrls, sc) ||
        (sortkeys && !encode_sort_keys_a(sortkeys, sk))) {
        set_ldap_err(&s->pub, LDAP_PARAM_ERROR);
        return nullptr;
    }
    auto *st = new (std::nothrow) LdapSearchState();
    if (!st) { set_ldap_err(&s->pub, LDAP_NO_MEMORY); return nullptr; }
    st->ld = ld;
    st->base = std::move(b);
    st->scope = scope;
    st->filter = std::move(f);
    st->attrs = std::move(a);
    st->attrs_only = attrsonly;
    st->server_ctrls = std::move(sc);
    if (sortkeys) {
        if (!tt::try_vec_grow(st->server_ctrls, st->server_ctrls.size() + 1u)) {
            delete st;
            set_ldap_err(&s->pub, LDAP_NO_MEMORY);
            return nullptr;
        }
        st->server_ctrls.push_back({ OID_SORT_REQ, false, std::move(sk) });
    }
    st->time_limit = timelimit;
    st->size_limit = sizelimit;
    bool ins_ok = false;
    {
        tt::SysvScopedLock l(g_searches_lock);
        if (tt::try_hash_insert_probe(g_searches)) {
            g_searches.insert(st);
            ins_ok = true;
        }
    }
    if (!ins_ok) { delete st; set_ldap_err(&s->pub, LDAP_NO_MEMORY); return nullptr; }
    return st;
}

static CDECL void *tt_ldap_search_init_pageW(LDAP_ *ld, WCHAR *base, ULONG scope, WCHAR *filter, WCHAR *attrs[], ULONG attrsonly,
                                             LDAPControlW_ **sctrls, LDAPControlW_ **cctrls, ULONG timelimit, ULONG sizelimit, LDAPSortKeyW_ **sortkeys)
{
    (void)cctrls;
    SessionRef s = session_acquire(ld);
    if (!s) { set_ldap_err(nullptr, LDAP_PARAM_ERROR); return nullptr; }
    bool o1 = true, o2 = true;
    std::string b = wide_to_utf8_safe(base, &o1), f = wide_to_utf8_safe(filter, &o2);
    std::vector<std::string> a;
    std::vector<ParsedControl> sc;
    std::vector<uint8_t> sk;
    if (!o1 || !o2 || !extract_attrs_w(attrs, a) || !extract_controls(sctrls, sc) ||
        (sortkeys && !encode_sort_keys_w(sortkeys, sk))) {
        set_ldap_err(&s->pub, LDAP_PARAM_ERROR);
        return nullptr;
    }
    auto *st = new (std::nothrow) LdapSearchState();
    if (!st) { set_ldap_err(&s->pub, LDAP_NO_MEMORY); return nullptr; }
    st->ld = ld;
    st->base = std::move(b);
    st->scope = scope;
    st->filter = std::move(f);
    st->attrs = std::move(a);
    st->attrs_only = attrsonly;
    st->server_ctrls = std::move(sc);
    if (sortkeys) {
        if (!tt::try_vec_grow(st->server_ctrls, st->server_ctrls.size() + 1u)) {
            delete st;
            set_ldap_err(&s->pub, LDAP_NO_MEMORY);
            return nullptr;
        }
        st->server_ctrls.push_back({ OID_SORT_REQ, false, std::move(sk) });
    }
    st->time_limit = timelimit;
    st->size_limit = sizelimit;
    bool ins_ok = false;
    {
        tt::SysvScopedLock l(g_searches_lock);
        if (tt::try_hash_insert_probe(g_searches)) {
            g_searches.insert(st);
            ins_ok = true;
        }
    }
    if (!ins_ok) { delete st; set_ldap_err(&s->pub, LDAP_NO_MEMORY); return nullptr; }
    return st;
}

static bool snapshot_paged_search_locked(const LdapSearchState &st, std::string &base, std::string &filter,
                                         ULONG &scope, ULONG &attrs_only, ULONG &tlim, ULONG &slim,
                                         std::vector<std::string> &attrs, std::vector<ParsedControl> &ctrls,
                                         std::vector<uint8_t> &cookie)
{
    if (!tt::try_str_reserve(base, st.base.size()) || !tt::try_str_reserve(filter, st.filter.size()) ||
        !tt::try_vec_grow(attrs, st.attrs.size()) || !tt::try_vec_grow(ctrls, st.server_ctrls.size() + 1u) ||
        !tt::try_vec_grow(cookie, st.cookie.size()))
        return false;
    base.assign(st.base);
    filter.assign(st.filter);
    scope = st.scope;
    attrs_only = st.attrs_only;
    tlim = st.time_limit;
    slim = st.size_limit;
    for (const auto &a : st.attrs) {
        std::string ac;
        if (!tt::try_str_reserve(ac, a.size())) return false;
        ac.assign(a);
        attrs.push_back(std::move(ac));
    }
    for (const auto &c : st.server_ctrls) {
        ParsedControl pc;
        if (!tt::try_str_reserve(pc.oid, c.oid.size()) || !tt::try_vec_grow(pc.value, c.value.size()))
            return false;
        pc.oid.assign(c.oid);
        pc.critical = c.critical;
        pc.value.assign(c.value.begin(), c.value.end());
        ctrls.push_back(std::move(pc));
    }
    cookie.assign(st.cookie.begin(), st.cookie.end());
    return true;
}

static CDECL ULONG tt_ldap_get_next_page(LDAP_ *ld, void *search_block, ULONG page_size, ULONG *msgid)
{
    SessionRef s = session_acquire(ld);
    if (!s || !probe_write(msgid, sizeof(*msgid))) { set_ldap_err(s ? &s->pub : nullptr, LDAP_PARAM_ERROR); return LDAP_PARAM_ERROR; }
    SearchRef st = search_acquire(search_block);
    if (!st) { set_ldap_err(&s->pub, LDAP_PARAM_ERROR); return LDAP_PARAM_ERROR; }
    std::string base, filter;
    ULONG scope = 0, attrs_only = 0, tlim = 0, slim = 0;
    std::vector<std::string> attrs;
    std::vector<ParsedControl> ctrls;
    std::vector<uint8_t> cookie;
    {
        tt::SysvScopedLock l(st->lock);
        if (st->done) { set_ldap_err(&s->pub, LDAP_NO_RESULTS_RETURNED); return LDAP_NO_RESULTS_RETURNED; }
        if (!snapshot_paged_search_locked(*st.st, base, filter, scope, attrs_only, tlim, slim, attrs, ctrls, cookie)) {
            set_ldap_err(&s->pub, LDAP_NO_MEMORY);
            return LDAP_NO_MEMORY;
        }
    }
    BERVAL_ ck = { (ULONG)cookie.size(), cookie.empty() ? nullptr : (char *)cookie.data() };
    std::vector<uint8_t> pval;
    if (!encode_page_control_val(page_size, &ck, pval)) return LDAP_ENCODING_ERROR;
    std::string poid;
    if (!tt::try_str_reserve(poid, strlen(OID_PAGED_RESULT)) || !tt::try_vec_grow(ctrls, ctrls.size() + 1u)) {
        set_ldap_err(&s->pub, LDAP_NO_MEMORY);
        return LDAP_NO_MEMORY;
    }
    poid.assign(OID_PAGED_RESULT);
    ctrls.push_back({ std::move(poid), true, std::move(pval) });
    LDAP_TIMEVAL_ tv = { (LONG)tlim, 0 };
    return do_search(ld, base, scope, filter, attrs, attrs_only, ctrls, tlim ? &tv : nullptr, slim, false, msgid, nullptr);
}

static CDECL ULONG tt_ldap_get_paged_count(LDAP_ *ld, void *search_block, ULONG *total_count, LDAPMessage_ *results)
{
    SessionRef s = session_acquire(ld);
    SearchRef st = search_acquire(search_block);
    if (!st || !results ||
        (total_count && !probe_write(total_count, sizeof(*total_count)))) {
        set_ldap_err(s ? &s->pub : nullptr, LDAP_PARAM_ERROR);
        return LDAP_PARAM_ERROR;
    }
    MsgDataRef md = msg_chain_find_result(results);
    if (!md) {
        set_ldap_err(s ? &s->pub : nullptr, LDAP_PARAM_ERROR);
        return LDAP_PARAM_ERROR;
    }
    ULONG out_count = 0;
    {
        tt::SysvScopedLock l(st->lock);
        bool matched = false;
        for (const auto &c : md->controls) {
            if (c.oid == OID_PAGED_RESULT) {
                BERVAL_ *ck = nullptr;
                ULONG cnt = 0;
                if (parse_page_control_val(c.value.data(), c.value.size(), &cnt, &ck) == LDAP_SUCCESS) {
                    if (ck && ck->bv_len) {
                        if (!tt::try_vec_grow(st->cookie, ck->bv_len)) {
                            tt_ber_bvfree(ck);
                            set_ldap_err(s ? &s->pub : nullptr, LDAP_NO_MEMORY);
                            return LDAP_NO_MEMORY;
                        }
                        st->cookie.assign((const uint8_t *)ck->bv_val, (const uint8_t *)ck->bv_val + ck->bv_len);
                    } else {
                        st->cookie.clear();
                        st->done = true;
                    }
                    st->total_count = cnt;
                    tt_ber_bvfree(ck);
                    out_count = cnt;
                    matched = true;
                    break;
                }
            }
        }
        if (!matched) {
            st->done = true;
            out_count = st->total_count;
        }
    }
    if (total_count) tt_poke(total_count, out_count);
    return LDAP_SUCCESS;
}

static CDECL ULONG tt_ldap_get_next_page_s(LDAP_ *ld, void *search_block, LDAP_TIMEVAL_ *tv, ULONG page_size, ULONG *total_count, LDAPMessage_ **results)
{
    SessionRef s = session_acquire(ld);
    if ((results && !probe_write(results, sizeof(*results))) ||
        (total_count && !probe_write(total_count, sizeof(*total_count)))) {
        set_ldap_err(s ? &s->pub : nullptr, LDAP_PARAM_ERROR);
        return LDAP_PARAM_ERROR;
    }
    if (results) *results = nullptr;
    if (total_count) *total_count = 0;
    SearchRef st = search_acquire(search_block);
    if (!st || !s) { set_ldap_err(s ? &s->pub : nullptr, LDAP_PARAM_ERROR); return LDAP_PARAM_ERROR; }
    std::string base, filter;
    ULONG scope = 0, attrs_only = 0, tlim = 0, slim = 0;
    std::vector<std::string> attrs;
    std::vector<ParsedControl> ctrls;
    std::vector<uint8_t> cookie;
    {
        tt::SysvScopedLock l(st->lock);
        if (st->done) { set_ldap_err(&s->pub, LDAP_NO_RESULTS_RETURNED); return LDAP_NO_RESULTS_RETURNED; }
        if (!snapshot_paged_search_locked(*st.st, base, filter, scope, attrs_only, tlim, slim, attrs, ctrls, cookie)) {
            set_ldap_err(&s->pub, LDAP_NO_MEMORY);
            return LDAP_NO_MEMORY;
        }
    }
    BERVAL_ ck = { (ULONG)cookie.size(), cookie.empty() ? nullptr : (char *)cookie.data() };
    std::vector<uint8_t> pval;
    if (!encode_page_control_val(page_size, &ck, pval)) return LDAP_ENCODING_ERROR;
    std::string poid;
    if (!tt::try_str_reserve(poid, strlen(OID_PAGED_RESULT)) || !tt::try_vec_grow(ctrls, ctrls.size() + 1u)) {
        set_ldap_err(&s->pub, LDAP_NO_MEMORY);
        return LDAP_NO_MEMORY;
    }
    poid.assign(OID_PAGED_RESULT);
    ctrls.push_back({ std::move(poid), true, std::move(pval) });
    LDAPMessage_ *res = nullptr;
    ULONG rc = do_search(ld, base, scope, filter, attrs, attrs_only, ctrls, tv, slim, true, nullptr, &res);
    if (rc == LDAP_SUCCESS && res) tt_ldap_get_paged_count(ld, search_block, total_count, res);
    if (results) *results = res;
    else free_ldap_msg_chain_tracked(res);
    return rc;
}

static CDECL ULONG tt_ldap_search_abandon_page(LDAP_ *ld, void *search_block)
{
    (void)ld;
    if (!search_block) return LDAP_PARAM_ERROR;
    SearchRef owned;
    {
        tt::SysvScopedLock l(g_searches_lock);
        auto *st = (LdapSearchState *)search_block;
        if (!g_searches.erase(st)) return LDAP_PARAM_ERROR;
        owned = SearchRef(st);
    }
    return LDAP_SUCCESS;
}

/* ============================================================================
 * Export table: ALL 245 wldap32 exports (exact match to src/ordinals.inc)
 * ============================================================================ */

TT_EXPORTS("wldap32", wldap32_core,
    TT_X(LdapGetLastError), TT_X(LdapMapErrorToWin32), TT_X(LdapUTF8ToUnicode), TT_X(LdapUnicodeToUTF8),
    { "ldap_err2string", (void *)tt_ldap_err2stringA }, TT_X(ldap_err2stringA), TT_X(ldap_err2stringW), TT_X(ldap_perror),
    TT_X(ber_init), TT_X(ber_free), TT_X(ber_bvfree), TT_X(ber_bvecfree), TT_X(ber_bvdup), TT_X(ber_alloc_t),
    TT_X(ber_skip_tag), TT_X(ber_peek_tag), TT_X(ber_first_element), TT_X(ber_next_element), TT_X(ber_flatten),
    TT_X(ber_printf), TT_X(ber_scanf),
    { "ldap_init", (void *)tt_ldap_initA }, TT_X(ldap_initA), TT_X(ldap_initW),
    { "ldap_open", (void *)tt_ldap_openA }, TT_X(ldap_openA), TT_X(ldap_openW),
    { "ldap_sslinit", (void *)tt_ldap_sslinitA }, TT_X(ldap_sslinitA), TT_X(ldap_sslinitW),
    { "cldap_open", (void *)tt_cldap_openA }, TT_X(cldap_openA), TT_X(cldap_openW),
    TT_X(ldap_connect), TT_X(ldap_unbind), TT_X(ldap_unbind_s), TT_X(ldap_startup), TT_X(ldap_cleanup),
    TT_X(ldap_set_dbg_flags), TT_X(ldap_set_dbg_routine),
    { "ldap_get_option", (void *)tt_ldap_get_optionA }, TT_X(ldap_get_optionA), TT_X(ldap_get_optionW),
    { "ldap_set_option", (void *)tt_ldap_set_optionA }, TT_X(ldap_set_optionA), TT_X(ldap_set_optionW),
    { "ldap_bind", (void *)tt_ldap_bindA }, TT_X(ldap_bindA), TT_X(ldap_bindW),
    { "ldap_bind_s", (void *)tt_ldap_bind_sA }, TT_X(ldap_bind_sA), TT_X(ldap_bind_sW),
    { "ldap_simple_bind", (void *)tt_ldap_simple_bindA }, TT_X(ldap_simple_bindA), TT_X(ldap_simple_bindW),
    { "ldap_simple_bind_s", (void *)tt_ldap_simple_bind_sA }, TT_X(ldap_simple_bind_sA), TT_X(ldap_simple_bind_sW),
    TT_X(ldap_sasl_bindA), TT_X(ldap_sasl_bindW), TT_X(ldap_sasl_bind_sA), TT_X(ldap_sasl_bind_sW),
    { "ldap_search", (void *)tt_ldap_searchA }, TT_X(ldap_searchA), TT_X(ldap_searchW),
    { "ldap_search_s", (void *)tt_ldap_search_sA }, TT_X(ldap_search_sA), TT_X(ldap_search_sW),
    { "ldap_search_st", (void *)tt_ldap_search_stA }, TT_X(ldap_search_stA), TT_X(ldap_search_stW),
    { "ldap_search_ext", (void *)tt_ldap_search_extA }, TT_X(ldap_search_extA), TT_X(ldap_search_extW),
    { "ldap_search_ext_s", (void *)tt_ldap_search_ext_sA }, TT_X(ldap_search_ext_sA), TT_X(ldap_search_ext_sW),
    { "ldap_add", (void *)tt_ldap_addA }, TT_X(ldap_addA), TT_X(ldap_addW),
    { "ldap_add_s", (void *)tt_ldap_add_sA }, TT_X(ldap_add_sA), TT_X(ldap_add_sW),
    { "ldap_add_ext", (void *)tt_ldap_add_extA }, TT_X(ldap_add_extA), TT_X(ldap_add_extW),
    { "ldap_add_ext_s", (void *)tt_ldap_add_ext_sA }, TT_X(ldap_add_ext_sA), TT_X(ldap_add_ext_sW),
    { "ldap_modify", (void *)tt_ldap_modifyA }, TT_X(ldap_modifyA), TT_X(ldap_modifyW),
    { "ldap_modify_s", (void *)tt_ldap_modify_sA }, TT_X(ldap_modify_sA), TT_X(ldap_modify_sW),
    { "ldap_modify_ext", (void *)tt_ldap_modify_extA }, TT_X(ldap_modify_extA), TT_X(ldap_modify_extW),
    { "ldap_modify_ext_s", (void *)tt_ldap_modify_ext_sA }, TT_X(ldap_modify_ext_sA), TT_X(ldap_modify_ext_sW),
    { "ldap_delete", (void *)tt_ldap_deleteA }, TT_X(ldap_deleteA), TT_X(ldap_deleteW),
    { "ldap_delete_s", (void *)tt_ldap_delete_sA }, TT_X(ldap_delete_sA), TT_X(ldap_delete_sW),
    { "ldap_delete_ext", (void *)tt_ldap_delete_extA }, TT_X(ldap_delete_extA), TT_X(ldap_delete_extW),
    { "ldap_delete_ext_s", (void *)tt_ldap_delete_ext_sA }, TT_X(ldap_delete_ext_sA), TT_X(ldap_delete_ext_sW),
    { "ldap_modrdn", (void *)tt_ldap_modrdnA }, TT_X(ldap_modrdnA), TT_X(ldap_modrdnW),
    { "ldap_modrdn_s", (void *)tt_ldap_modrdn_sA }, TT_X(ldap_modrdn_sA), TT_X(ldap_modrdn_sW),
    { "ldap_modrdn2", (void *)tt_ldap_modrdn2A }, TT_X(ldap_modrdn2A), TT_X(ldap_modrdn2W),
    { "ldap_modrdn2_s", (void *)tt_ldap_modrdn2_sA }, TT_X(ldap_modrdn2_sA), TT_X(ldap_modrdn2_sW),
    { "ldap_rename_ext", (void *)tt_ldap_rename_extA }, TT_X(ldap_rename_extA), TT_X(ldap_rename_extW),
    { "ldap_rename_ext_s", (void *)tt_ldap_rename_ext_sA }, TT_X(ldap_rename_ext_sA), TT_X(ldap_rename_ext_sW),
    { "ldap_compare", (void *)tt_ldap_compareA }, TT_X(ldap_compareA), TT_X(ldap_compareW),
    { "ldap_compare_s", (void *)tt_ldap_compare_sA }, TT_X(ldap_compare_sA), TT_X(ldap_compare_sW),
    { "ldap_compare_ext", (void *)tt_ldap_compare_extA }, TT_X(ldap_compare_extA), TT_X(ldap_compare_extW),
    { "ldap_compare_ext_s", (void *)tt_ldap_compare_ext_sA }, TT_X(ldap_compare_ext_sA), TT_X(ldap_compare_ext_sW),
    TT_X(ldap_abandon), TT_X(ldap_close_extended_op),
    { "ldap_extended_operation", (void *)tt_ldap_extended_operationA }, TT_X(ldap_extended_operationA), TT_X(ldap_extended_operationW),
    TT_X(ldap_extended_operation_sA), TT_X(ldap_extended_operation_sW),
    TT_X(ldap_start_tls_sA), TT_X(ldap_start_tls_sW), TT_X(ldap_stop_tls_s),
    TT_X(ldap_result), TT_X(ldap_msgfree), TT_X(ldap_result2error), TT_X(ldap_conn_from_msg),
    TT_X(ldap_count_entries), TT_X(ldap_first_entry), TT_X(ldap_next_entry),
    TT_X(ldap_count_references), TT_X(ldap_first_reference), TT_X(ldap_next_reference),
    { "ldap_get_dn", (void *)tt_ldap_get_dnA }, TT_X(ldap_get_dnA), TT_X(ldap_get_dnW),
    { "ldap_first_attribute", (void *)tt_ldap_first_attributeA }, TT_X(ldap_first_attributeA), TT_X(ldap_first_attributeW),
    { "ldap_next_attribute", (void *)tt_ldap_next_attributeA }, TT_X(ldap_next_attributeA), TT_X(ldap_next_attributeW),
    { "ldap_get_values", (void *)tt_ldap_get_valuesA }, TT_X(ldap_get_valuesA), TT_X(ldap_get_valuesW),
    { "ldap_get_values_len", (void *)tt_ldap_get_values_lenA }, TT_X(ldap_get_values_lenA), TT_X(ldap_get_values_lenW),
    { "ldap_count_values", (void *)tt_ldap_count_valuesA }, TT_X(ldap_count_valuesA), TT_X(ldap_count_valuesW),
    TT_X(ldap_count_values_len),
    { "ldap_value_free", (void *)tt_ldap_value_freeA }, TT_X(ldap_value_freeA), TT_X(ldap_value_freeW),
    TT_X(ldap_value_free_len),
    { "ldap_memfree", (void *)tt_ldap_memfreeA }, TT_X(ldap_memfreeA), TT_X(ldap_memfreeW),
    { "ldap_parse_result", (void *)tt_ldap_parse_resultA }, TT_X(ldap_parse_resultA), TT_X(ldap_parse_resultW),
    { "ldap_parse_reference", (void *)tt_ldap_parse_referenceA }, TT_X(ldap_parse_referenceA), TT_X(ldap_parse_referenceW),
    TT_X(ldap_parse_extended_resultA), TT_X(ldap_parse_extended_resultW),
    { "ldap_explode_dn", (void *)tt_ldap_explode_dnA }, TT_X(ldap_explode_dnA), TT_X(ldap_explode_dnW),
    { "ldap_dn2ufn", (void *)tt_ldap_dn2ufnA }, TT_X(ldap_dn2ufnA), TT_X(ldap_dn2ufnW),
    { "ldap_ufn2dn", (void *)tt_ldap_ufn2dnA }, TT_X(ldap_ufn2dnA), TT_X(ldap_ufn2dnW),
    { "ldap_escape_filter_element", (void *)tt_ldap_escape_filter_elementA }, TT_X(ldap_escape_filter_elementA), TT_X(ldap_escape_filter_elementW),
    TT_X(ldap_check_filterA), TT_X(ldap_check_filterW),
    { "ldap_control_free", (void *)tt_ldap_control_freeA }, TT_X(ldap_control_freeA), TT_X(ldap_control_freeW),
    { "ldap_controls_free", (void *)tt_ldap_controls_freeA }, TT_X(ldap_controls_freeA), TT_X(ldap_controls_freeW),
    { "ldap_free_controls", (void *)tt_ldap_free_controlsA }, TT_X(ldap_free_controlsA), TT_X(ldap_free_controlsW),
    { "ldap_create_page_control", (void *)tt_ldap_create_page_controlA }, TT_X(ldap_create_page_controlA), TT_X(ldap_create_page_controlW),
    { "ldap_parse_page_control", (void *)tt_ldap_parse_page_controlA }, TT_X(ldap_parse_page_controlA), TT_X(ldap_parse_page_controlW),
    { "ldap_create_sort_control", (void *)tt_ldap_create_sort_controlA }, TT_X(ldap_create_sort_controlA), TT_X(ldap_create_sort_controlW),
    TT_X(ldap_encode_sort_controlA), TT_X(ldap_encode_sort_controlW),
    { "ldap_parse_sort_control", (void *)tt_ldap_parse_sort_controlA }, TT_X(ldap_parse_sort_controlA), TT_X(ldap_parse_sort_controlW),
    TT_X(ldap_create_vlv_controlA), TT_X(ldap_create_vlv_controlW),
    TT_X(ldap_parse_vlv_controlA), TT_X(ldap_parse_vlv_controlW),
    { "ldap_search_init_page", (void *)tt_ldap_search_init_pageA }, TT_X(ldap_search_init_pageA), TT_X(ldap_search_init_pageW),
    TT_X(ldap_get_next_page), TT_X(ldap_get_next_page_s), TT_X(ldap_get_paged_count), TT_X(ldap_search_abandon_page))
