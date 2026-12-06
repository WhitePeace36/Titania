/*
 * wldap32.dll: Windows Lightweight Directory Access Protocol (WinLDAP + WinBER).
 *
 * Implements:
 *  - RFC 4511 / X.690 ASN.1 BER encoder & decoder (ber_alloc_t, ber_init, ber_free,
 *    ber_bvfree, ber_bvecfree, ber_bvdup, ber_flatten, ber_peek_tag, ber_skip_tag,
 *    ber_first_element, ber_next_element, ber_printf, ber_scanf).
 *  - LDAPv3 client session management, options, RFC 4514 DN/UFN parsing, RFC 4515
 *    search filter validation/escaping/BER encoding, RFC 2696 paged results, RFC 2891
 *    server-side sort, VLV controls, and UTF-8/UTF-16 helpers.
 *  - Real TCP / UDP / TLS (OpenSSL) LDAPv3 wire protocol (bind, SASL bind, unbind,
 *    search, add, modify, delete, modifyDN/rename, compare, abandon, extended ops,
 *    StartTLS/StopTLS) over POSIX sockets.
 *  - All 245 WinLDAP/WinBER exports mapped to their exact Windows ordinals in
 *    src/ordinals.inc (all using CDECL calling convention, matching Windows LDAPAPI).
 */
#include "titania.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstring>
#include <deque>
#include <new>
#include <string>
#include <unordered_map>
#include <unordered_set>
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

constexpr ULONG LDAP_MSG_ONE_      = 0;
constexpr ULONG LDAP_MSG_ALL_      = 1;
constexpr ULONG LDAP_MSG_RECEIVED_ = 2;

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

constexpr ULONG LDAP_AUTH_SIMPLE_ = 0x80;
constexpr ULONG LDAP_AUTH_SASL_   = 0x83;

constexpr ULONG LDAP_MOD_OP_MASK_ = 0x07;
constexpr ULONG LDAP_MOD_ADD_     = 0x00;
constexpr ULONG LDAP_MOD_DELETE_  = 0x01;
constexpr ULONG LDAP_MOD_REPLACE_ = 0x02;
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

constexpr size_t BER_MAX_BYTES = 16u * 1024u * 1024u;

/* ---- Windows ABI structs (winldap.h / winber.h) ---- */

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

static std::string acp_to_utf8(const char *s)
{
    if (!s) return {};
    WCHAR *w = tt_acp2w(s, -1);
    if (!w) return std::string(s);
    char *u = tt_w2u(w, -1);
    free(w);
    if (!u) return std::string(s);
    std::string r(u);
    free(u);
    return r;
}

static std::string wide_to_utf8(const WCHAR *w)
{
    if (!w) return {};
    char *u = tt_w2u(w, -1);
    if (!u) return {};
    std::string r(u);
    free(u);
    return r;
}

static char *utf8_to_acp_alloc(const std::string &u)
{
    WCHAR *w = tt_u2w(u.c_str(), -1);
    if (!w) return strdup(u.c_str());
    char *a = tt_w2acp(w, -1);
    free(w);
    return a ? a : strdup(u.c_str());
}

static WCHAR *utf8_to_wide_alloc(const std::string &u)
{
    return tt_u2w(u.c_str(), -1);
}

static char *dup_cstr(const std::string &s)
{
    char *p = (char *)malloc(s.size() + 1);
    if (!p) return nullptr;
    memcpy(p, s.data(), s.size());
    p[s.size()] = '\0';
    return p;
}

static BERVAL_ *alloc_berval(const void *data, size_t len)
{
    if (len > BER_MAX_BYTES) return nullptr;
    BERVAL_ *bv = (BERVAL_ *)calloc(1, sizeof(BERVAL_));
    if (!bv) return nullptr;
    bv->bv_len = (ULONG)len;
    bv->bv_val = (char *)malloc(len + 1);
    if (!bv->bv_val) { free(bv); return nullptr; }
    if (len && data) memcpy(bv->bv_val, data, len);
    bv->bv_val[len] = '\0';
    return bv;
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
    /* When used as an attribute iterator by ldap_first_attribute/ldap_next_attribute */
    bool is_attr_iter = false;
    size_t attr_idx = 0;
};

static BerImpl *ber_impl(BerElement_ *ber)
{
    return ber ? (BerImpl *)ber->opaque : nullptr;
}

static BerElement_ *ber_wrap(BerImpl *impl)
{
    if (!impl) return nullptr;
    BerElement_ *b = (BerElement_ *)calloc(1, sizeof(BerElement_));
    if (!b) { delete impl; return nullptr; }
    b->opaque = (char *)impl;
    return b;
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
    if (len < 0x80) {
        out.push_back((uint8_t)len);
    } else if (len <= 0xFF) {
        out.push_back(0x81);
        out.push_back((uint8_t)len);
    } else if (len <= 0xFFFF) {
        out.push_back(0x82);
        out.push_back((uint8_t)(len >> 8));
        out.push_back((uint8_t)(len & 0xFF));
    } else if (len <= 0xFFFFFF) {
        out.push_back(0x83);
        out.push_back((uint8_t)(len >> 16));
        out.push_back((uint8_t)((len >> 8) & 0xFF));
        out.push_back((uint8_t)(len & 0xFF));
    } else {
        out.push_back(0x84);
        out.push_back((uint8_t)(len >> 24));
        out.push_back((uint8_t)((len >> 16) & 0xFF));
        out.push_back((uint8_t)((len >> 8) & 0xFF));
        out.push_back((uint8_t)(len & 0xFF));
    }
}

static void ber_encode_int_bytes(std::vector<uint8_t> &out, int64_t v)
{
    uint8_t tmp[8];
    for (int i = 7; i >= 0; i--) {
        tmp[i] = (uint8_t)(v & 0xFF);
        v >>= 8;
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

static void ber_write_tlv(std::vector<uint8_t> &out, ULONG tag, const void *data, size_t len)
{
    ber_append_tag(out, tag);
    ber_append_len(out, len);
    if (len && data) {
        const uint8_t *p = (const uint8_t *)data;
        out.insert(out.end(), p, p + len);
    }
}

static void ber_write_int(std::vector<uint8_t> &out, ULONG tag, int64_t v)
{
    ber_append_tag(out, tag);
    ber_encode_int_bytes(out, v);
}

static void ber_write_bool(std::vector<uint8_t> &out, ULONG tag, bool v)
{
    uint8_t b = v ? 0xFF : 0x00;
    ber_write_tlv(out, tag, &b, 1);
}

static void ber_write_octets(std::vector<uint8_t> &out, ULONG tag, const std::string &s)
{
    ber_write_tlv(out, tag, s.data(), s.size());
}

static void ber_wrap_constructed(std::vector<uint8_t> &out, ULONG tag, const std::vector<uint8_t> &inner)
{
    ber_append_tag(out, tag);
    ber_append_len(out, inner.size());
    out.insert(out.end(), inner.begin(), inner.end());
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
    if (len > BER_MAX_BYTES || len > limit - pos) return false;
    if (tag_out) *tag_out = tag;
    if (len_out) *len_out = len;
    if (val_pos_out) *val_pos_out = pos;
    return true;
}

static bool ber_decode_int(const uint8_t *data, size_t len, int64_t *out)
{
    if (!data || len == 0 || len > 8) return false;
    int64_t v = (data[0] & 0x80u) ? -1 : 0;
    for (size_t i = 0; i < len; i++) v = (v << 8) | data[i];
    *out = v;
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

static LDAPMessage_ *alloc_ldap_msg(LDAP_ *ld, MsgData *data)
{
    LDAPMessage_ *m = (LDAPMessage_ *)calloc(1, sizeof(LDAPMessage_));
    if (!m) { delete data; return nullptr; }
    m->lm_msgid = data->msgid;
    m->lm_msgtype = data->msgtype;
    m->lm_ber = data;
    m->Connection = ld;
    m->lm_returncode = data->result_code;
    return m;
}

static void free_ldap_msg_chain(LDAPMessage_ *m)
{
    while (m) {
        LDAPMessage_ *next = m->lm_chain ? m->lm_chain : m->lm_next;
        delete (MsgData *)m->lm_ber;
        free(m);
        m = next;
    }
}

/* ---- Session handle table ---- */

struct LdapSession {
    LDAP_ pub;
    pthread_mutex_t lock;
    std::string host;
    ULONG port = LDAP_PORT_DEFAULT;
    bool use_ssl = false;
    bool use_udp = false;
    bool connected = false;
    int sock = -1;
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
    std::unordered_map<ULONG, LDAPMessage_ *> pending;
};

static pthread_mutex_t g_sessions_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_set<LdapSession *> g_sessions;

static LdapSession *session_of(LDAP_ *ld)
{
    if (!ld) return nullptr;
    tt::ScopedLock l(g_sessions_lock);
    auto *s = (LdapSession *)ld;
    return g_sessions.count(s) ? s : nullptr;
}

static void session_close_transport_locked(LdapSession *s)
{
    if (s->ssl) {
        SSL_shutdown(s->ssl);
        SSL_free(s->ssl);
        s->ssl = nullptr;
    }
    if (s->ssl_ctx) {
        SSL_CTX_free(s->ssl_ctx);
        s->ssl_ctx = nullptr;
    }
    if (s->sock >= 0) {
        close(s->sock);
        s->sock = -1;
    }
    s->pub.ld_sb.sb_sd = (UINT_PTR)-1;
    s->connected = false;
}

static void session_update_host_pub_locked(LdapSession *s)
{
    free(s->pub.ld_host);
    s->pub.ld_host = s->host.empty() ? nullptr : dup_cstr(s->host);
}

static LdapSession *session_create(const std::string &host, ULONG port, bool ssl, bool udp)
{
    LdapSession *s = new (std::nothrow) LdapSession();
    if (!s) { set_ldap_err(nullptr, LDAP_NO_MEMORY); return nullptr; }
    memset(&s->pub, 0, sizeof(s->pub));
    pthread_mutexattr_t attr;
    pthread_mutexattr_init(&attr);
    pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE);
    pthread_mutex_init(&s->lock, &attr);
    pthread_mutexattr_destroy(&attr);
    s->host = host.empty() ? "localhost" : host;
    s->port = port ? port : (ssl ? LDAP_SSL_PORT_DEFAULT : LDAP_PORT_DEFAULT);
    s->use_ssl = ssl;
    s->use_udp = udp;
    s->pub.ld_sb.sb_sd = (UINT_PTR)-1;
    s->pub.ld_version = LDAP_VERSION3_;
    s->pub.ld_deref = 0;
    s->pub.ld_timelimit = 0;
    s->pub.ld_sizelimit = 0;
    s->pub.ld_errno = LDAP_SUCCESS;
    s->pub.ld_refhoplimit = 32;
    s->pub.ld_cldaptries = 4;
    s->pub.ld_cldaptimeout = 3;
    session_update_host_pub_locked(s);
    {
        tt::ScopedLock l(g_sessions_lock);
        g_sessions.insert(s);
    }
    set_ldap_err(&s->pub, LDAP_SUCCESS);
    return s;
}

static void session_destroy(LdapSession *s)
{
    {
        tt::ScopedLock l(g_sessions_lock);
        g_sessions.erase(s);
    }
    pthread_mutex_lock(&s->lock);
    session_close_transport_locked(s);
    for (auto &kv : s->pending) free_ldap_msg_chain(kv.second);
    s->pending.clear();
    free(s->pub.ld_host);
    free(s->pub.ld_matched);
    free(s->pub.ld_error);
    pthread_mutex_unlock(&s->lock);
    pthread_mutex_destroy(&s->lock);
    delete s;
}

/* ---- Paged search state ---- */

struct LdapSearchState {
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
};

static pthread_mutex_t g_searches_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_set<LdapSearchState *> g_searches;

static LdapSearchState *search_of(void *p)
{
    if (!p) return nullptr;
    tt::ScopedLock l(g_searches_lock);
    auto *st = (LdapSearchState *)p;
    return g_searches.count(st) ? st : nullptr;
}

/* ---- Network transport (POSIX sockets + OpenSSL TLS) ---- */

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

static ULONG session_upgrade_tls_locked(LdapSession *s, const std::string &sni_host)
{
    if (s->ssl) return LDAP_SUCCESS;
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) return LDAP_LOCAL_ERROR;
    SSL_CTX_set_default_verify_paths(ctx);
    SSL *ssl = SSL_new(ctx);
    if (!ssl) { SSL_CTX_free(ctx); return LDAP_LOCAL_ERROR; }
    SSL_set_fd(ssl, s->sock);
    if (!sni_host.empty()) SSL_set_tlsext_host_name(ssl, sni_host.c_str());
    int rc = SSL_connect(ssl);
    if (rc != 1) {
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        return LDAP_SERVER_DOWN;
    }
    s->ssl_ctx = ctx;
    s->ssl = ssl;
    s->use_ssl = true;
    return LDAP_SUCCESS;
}

static ULONG session_connect_locked(LdapSession *s, const LDAP_TIMEVAL_ *timeout)
{
    if (s->connected && s->sock >= 0) return LDAP_SUCCESS;
    int ms = timeout_to_ms(timeout, 5000);
    std::vector<std::string> tokens;
    size_t i = 0;
    while (i < s->host.size()) {
        while (i < s->host.size() && isspace((unsigned char)s->host[i])) i++;
        size_t j = i;
        while (j < s->host.size() && !isspace((unsigned char)s->host[j])) j++;
        if (j > i) tokens.push_back(s->host.substr(i, j - i));
        i = j;
    }
    if (tokens.empty()) tokens.push_back("localhost");

    for (const std::string &tok : tokens) {
        std::string h;
        ULONG p = s->port;
        if (!parse_host_port(tok, s->port, h, p)) continue;
        char port_str[16];
        snprintf(port_str, sizeof(port_str), "%u", (unsigned)p);
        struct addrinfo hints = {}, *res = nullptr;
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = s->use_udp ? SOCK_DGRAM : SOCK_STREAM;
        if (getaddrinfo(h.c_str(), port_str, &hints, &res) != 0 || !res) continue;

        int fd = -1;
        for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
            fd = socket(ai->ai_family, ai->ai_socktype | SOCK_CLOEXEC | SOCK_NONBLOCK, ai->ai_protocol);
            if (fd < 0) continue;
            int one = 1;
            if (!s->use_udp) setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
            int rc = connect(fd, ai->ai_addr, ai->ai_addrlen);
            if (rc < 0 && errno == EINPROGRESS) {
                struct pollfd pfd = { fd, POLLOUT, 0 };
                int pr = poll(&pfd, 1, ms > 0 ? ms : 100);
                int soerr = 0;
                socklen_t slen = sizeof(soerr);
                if (pr > 0 && getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &slen) == 0 && soerr == 0) {
                    rc = 0;
                }
            }
            if (rc == 0) {
                /* Switch back to blocking with timeouts for TLS/I/O */
                int fl = fcntl(fd, F_GETFL, 0);
                if (fl >= 0) fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
                break;
            }
            close(fd);
            fd = -1;
        }
        freeaddrinfo(res);

        if (fd >= 0) {
            s->sock = fd;
            s->pub.ld_sb.sb_sd = (UINT_PTR)fd;
            if (s->use_ssl && !s->use_udp) {
                ULONG tls_rc = session_upgrade_tls_locked(s, h);
                if (tls_rc != LDAP_SUCCESS) {
                    session_close_transport_locked(s);
                    continue;
                }
            }
            s->connected = true;
            set_ldap_err(&s->pub, LDAP_SUCCESS);
            return LDAP_SUCCESS;
        }
    }
    set_ldap_err(&s->pub, LDAP_SERVER_DOWN);
    return LDAP_SERVER_DOWN;
}

static ULONG session_send_all_locked(LdapSession *s, const uint8_t *buf, size_t len)
{
    size_t off = 0;
    while (off < len) {
        ssize_t n;
        if (s->ssl) n = SSL_write(s->ssl, buf + off, (int)std::min(len - off, (size_t)65536));
        else n = send(s->sock, buf + off, len - off, MSG_NOSIGNAL);
        if (n <= 0) {
            if (!s->ssl && errno == EINTR) continue;
            session_close_transport_locked(s);
            return LDAP_SERVER_DOWN;
        }
        off += (size_t)n;
    }
    return LDAP_SUCCESS;
}

static ULONG session_recv_exact_locked(LdapSession *s, uint8_t *buf, size_t len, int timeout_ms)
{
    size_t off = 0;
    while (off < len) {
        if (!s->ssl || SSL_pending(s->ssl) == 0) {
            struct pollfd pfd = { s->sock, POLLIN, 0 };
            int pr = poll(&pfd, 1, timeout_ms);
            if (pr == 0) return LDAP_TIMEOUT;
            if (pr < 0) {
                if (errno == EINTR) continue;
                session_close_transport_locked(s);
                return LDAP_SERVER_DOWN;
            }
        }
        ssize_t n;
        if (s->ssl) n = SSL_read(s->ssl, buf + off, (int)std::min(len - off, (size_t)65536));
        else n = recv(s->sock, buf + off, len - off, 0);
        if (n <= 0) {
            if (!s->ssl && errno == EINTR) continue;
            session_close_transport_locked(s);
            return LDAP_SERVER_DOWN;
        }
        off += (size_t)n;
    }
    return LDAP_SUCCESS;
}

static ULONG session_recv_ber_locked(LdapSession *s, int timeout_ms, std::vector<uint8_t> &out)
{
    out.clear();
    uint8_t hdr[2];
    ULONG rc = session_recv_exact_locked(s, hdr, 2, timeout_ms);
    if (rc != LDAP_SUCCESS) return rc;
    if (hdr[0] != 0x30) return LDAP_DECODING_ERROR;
    out.push_back(hdr[0]);
    out.push_back(hdr[1]);
    size_t body_len = 0;
    if (!(hdr[1] & 0x80u)) {
        body_len = hdr[1];
    } else {
        unsigned nbytes = hdr[1] & 0x7Fu;
        if (nbytes == 0 || nbytes > 4) return LDAP_DECODING_ERROR;
        uint8_t lbuf[4];
        rc = session_recv_exact_locked(s, lbuf, nbytes, timeout_ms);
        if (rc != LDAP_SUCCESS) return rc;
        for (unsigned i = 0; i < nbytes; i++) {
            out.push_back(lbuf[i]);
            body_len = (body_len << 8) | lbuf[i];
        }
    }
    if (body_len > BER_MAX_BYTES) return LDAP_RESULTS_TOO_LARGE;
    size_t old_sz = out.size();
    size_t total_sz = 0;
    if (!tt::checked_add(old_sz, body_len, &total_sz)) return LDAP_DECODING_ERROR;
    out.resize(total_sz);
    if (body_len > 0) {
        rc = session_recv_exact_locked(s, out.data() + old_sz, body_len, timeout_ms);
        if (rc != LDAP_SUCCESS) return rc;
    }
    return LDAP_SUCCESS;
}

/* ---- RFC 4515 LDAP Search Filter Parser -> RFC 4511 BER Filter ---- */

static int hex_val(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static std::string unescape_filter_val(const std::string &s)
{
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); i++) {
        if (s[i] == '\\' && i + 2 < s.size()) {
            int hi = hex_val(s[i + 1]), lo = hex_val(s[i + 2]);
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
    if (depth > 64 || pos >= f.size()) return false;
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
        ber_wrap_constructed(out, tag, inner);
        return true;
    }
    if (f[pos] == '!') {
        pos++;
        std::vector<uint8_t> inner;
        if (!encode_filter_rec(f, pos, depth + 1, inner)) return false;
        if (!consume_close()) return false;
        ber_wrap_constructed(out, 0xA2, inner);
        return true;
    }

    size_t start = pos;
    while (pos < f.size() && f[pos] != ')' && f[pos] != '(') pos++;
    std::string item = f.substr(start, pos - start);
    if (!consume_close() || item.empty()) return false;

    size_t eq = item.find('=');
    if (eq == std::string::npos || eq == 0) return false;

    ULONG op_tag = 0xA3; /* equalityMatch */
    size_t attr_end = eq;
    if (item[eq - 1] == '~') { op_tag = 0xA8; attr_end = eq - 1; }
    else if (item[eq - 1] == '>') { op_tag = 0xA5; attr_end = eq - 1; }
    else if (item[eq - 1] == '<') { op_tag = 0xA6; attr_end = eq - 1; }
    else if (item[eq - 1] == ':') { op_tag = 0xA9; attr_end = eq - 1; }

    std::string attr = item.substr(0, attr_end);
    std::string val = item.substr(eq + 1);
    if (attr.empty()) return false;

    if (op_tag == 0xA3 && val == "*") {
        /* present [7] IMPLICIT AttributeDescription */
        ber_write_octets(out, 0x87, attr);
        return true;
    }
    if (op_tag == 0xA3 && val.find('*') != std::string::npos) {
        /* substrings [4] SEQUENCE { type, SEQUENCE OF CHOICE { initial [0], any [1], final [2] } } */
        std::vector<uint8_t> inner, subs;
        ber_write_octets(inner, 0x04, attr);
        size_t p = 0;
        bool first = true;
        while (p <= val.size()) {
            size_t star = val.find('*', p);
            std::string part = (star == std::string::npos) ? val.substr(p) : val.substr(p, star - p);
            if (!part.empty()) {
                ULONG stag = first ? 0x80 : (star == std::string::npos ? 0x82 : 0x81);
                ber_write_octets(subs, stag, unescape_filter_val(part));
            }
            first = false;
            if (star == std::string::npos) break;
            p = star + 1;
        }
        ber_wrap_constructed(inner, 0x30, subs);
        ber_wrap_constructed(out, 0xA4, inner);
        return true;
    }
    if (op_tag == 0xA9) {
        /* extensibleMatch [9] */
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
        if (!rule_part.empty()) ber_write_octets(inner, 0x81, rule_part);
        if (!type_part.empty()) ber_write_octets(inner, 0x82, type_part);
        ber_write_octets(inner, 0x83, unescape_filter_val(val));
        if (dn_attrs) ber_write_bool(inner, 0x84, true);
        ber_wrap_constructed(out, 0xA9, inner);
        return true;
    }

    std::vector<uint8_t> inner;
    ber_write_octets(inner, 0x04, attr);
    ber_write_octets(inner, 0x04, unescape_filter_val(val));
    ber_wrap_constructed(out, op_tag, inner);
    return true;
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

static void append_controls_ber(std::vector<uint8_t> &msg_body, const std::vector<ParsedControl> &ctrls)
{
    if (ctrls.empty()) return;
    std::vector<uint8_t> all;
    for (const auto &c : ctrls) {
        std::vector<uint8_t> item;
        ber_write_octets(item, 0x04, c.oid);
        if (c.critical) ber_write_bool(item, 0x01, true);
        if (!c.value.empty()) ber_write_tlv(item, 0x04, c.value.data(), c.value.size());
        ber_wrap_constructed(all, 0x30, item);
    }
    ber_wrap_constructed(msg_body, 0xA0, all);
}

static std::vector<uint8_t> wrap_ldap_message(ULONG msgid, ULONG op_tag, const std::vector<uint8_t> &op_body,
                                              const std::vector<ParsedControl> &ctrls, bool primitive_op = false)
{
    std::vector<uint8_t> body;
    ber_write_int(body, 0x02, (int64_t)msgid);
    if (primitive_op) ber_write_tlv(body, op_tag, op_body.data(), op_body.size());
    else ber_wrap_constructed(body, op_tag, op_body);
    append_controls_ber(body, ctrls);
    std::vector<uint8_t> msg;
    ber_wrap_constructed(msg, 0x30, body);
    return msg;
}

static bool parse_ldap_result_fields(const uint8_t *data, size_t len, MsgData &md)
{
    size_t pos = 0;
    ULONG tag = 0;
    size_t elen = 0, vpos = 0;
    /* resultCode ENUMERATED */
    if (!ber_read_tag_len(data, len, pos, &tag, &elen, &vpos)) return false;
    int64_t rc = 0;
    if (!ber_decode_int(data + vpos, elen, &rc)) return false;
    md.result_code = (ULONG)rc;
    pos = vpos + elen;
    /* matchedDN OCTET STRING */
    if (!ber_read_tag_len(data, len, pos, &tag, &elen, &vpos)) return false;
    md.matched_dn.assign((const char *)(data + vpos), elen);
    pos = vpos + elen;
    /* diagnosticMessage OCTET STRING */
    if (!ber_read_tag_len(data, len, pos, &tag, &elen, &vpos)) return false;
    md.error_msg.assign((const char *)(data + vpos), elen);
    pos = vpos + elen;
    /* Optional referral [3], serverSaslCreds [7], responseName [10], responseValue [11] */
    while (pos < len) {
        if (!ber_read_tag_len(data, len, pos, &tag, &elen, &vpos)) break;
        if (tag == 0xA3) {
            size_t rp = vpos, rend = vpos + elen;
            while (rp < rend) {
                ULONG rtag = 0; size_t rlen = 0, rvpos = 0;
                if (!ber_read_tag_len(data, rend, rp, &rtag, &rlen, &rvpos)) break;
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

    /* messageID INTEGER */
    ULONG id_tag = 0; size_t id_len = 0, id_vpos = 0;
    if (!ber_read_tag_len(raw.data(), seq_end, pos, &id_tag, &id_len, &id_vpos) || id_tag != 0x02)
        return false;
    int64_t msgid = 0;
    if (!ber_decode_int(raw.data() + id_vpos, id_len, &msgid)) return false;
    md.msgid = (ULONG)msgid;
    pos = id_vpos + id_len;

    /* protocolOp */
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
                if (!ber_read_tag_len(op_data, aend, ap, &ptag, &plen, &pvpos)) break;
                size_t ip = pvpos, iend = pvpos + plen;
                ULONG ntag = 0; size_t nlen = 0, nvpos = 0;
                if (ber_read_tag_len(op_data, iend, ip, &ntag, &nlen, &nvpos)) {
                    ParsedAttr pa;
                    pa.name.assign((const char *)(op_data + nvpos), nlen);
                    ip = nvpos + nlen;
                    ULONG vstag = 0; size_t vslen = 0, vsvpos = 0;
                    if (ber_read_tag_len(op_data, iend, ip, &vstag, &vslen, &vsvpos)) {
                        size_t vp = vsvpos, vend = vsvpos + vslen;
                        while (vp < vend) {
                            ULONG vtag = 0; size_t vlen = 0, vvpos = 0;
                            if (!ber_read_tag_len(op_data, vend, vp, &vtag, &vlen, &vvpos)) break;
                            pa.vals.emplace_back(op_data + vvpos, op_data + vvpos + vlen);
                            vp = vvpos + vlen;
                        }
                    }
                    md.attrs.push_back(std::move(pa));
                }
                ap = pvpos + plen;
            }
        }
    } else if (op_tag == LDAP_RES_REFERRAL_) {
        size_t rp = 0;
        while (rp < op_len) {
            ULONG rtag = 0; size_t rlen = 0, rvpos = 0;
            if (!ber_read_tag_len(op_data, op_len, rp, &rtag, &rlen, &rvpos)) break;
            md.referrals.emplace_back((const char *)(op_data + rvpos), rlen);
            rp = rvpos + rlen;
        }
    } else {
        parse_ldap_result_fields(op_data, op_len, md);
    }

    pos = op_vpos + op_len;
    /* Optional controls [0] */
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

static std::vector<ParsedControl> extract_controls_a(LDAPControlA_ **ctrls)
{
    std::vector<ParsedControl> out;
    if (!ctrls) return out;
    for (size_t i = 0; ctrls[i]; i++) {
        ParsedControl pc;
        if (ctrls[i]->ldctl_oid) pc.oid = acp_to_utf8(ctrls[i]->ldctl_oid);
        pc.critical = ctrls[i]->ldctl_iscritical != 0;
        if (ctrls[i]->ldctl_value.bv_val && ctrls[i]->ldctl_value.bv_len)
            pc.value.assign((const uint8_t *)ctrls[i]->ldctl_value.bv_val,
                            (const uint8_t *)ctrls[i]->ldctl_value.bv_val + ctrls[i]->ldctl_value.bv_len);
        out.push_back(std::move(pc));
    }
    return out;
}

static std::vector<ParsedControl> extract_controls_w(LDAPControlW_ **ctrls)
{
    std::vector<ParsedControl> out;
    if (!ctrls) return out;
    for (size_t i = 0; ctrls[i]; i++) {
        ParsedControl pc;
        if (ctrls[i]->ldctl_oid) pc.oid = wide_to_utf8(ctrls[i]->ldctl_oid);
        pc.critical = ctrls[i]->ldctl_iscritical != 0;
        if (ctrls[i]->ldctl_value.bv_val && ctrls[i]->ldctl_value.bv_len)
            pc.value.assign((const uint8_t *)ctrls[i]->ldctl_value.bv_val,
                            (const uint8_t *)ctrls[i]->ldctl_value.bv_val + ctrls[i]->ldctl_value.bv_len);
        out.push_back(std::move(pc));
    }
    return out;
}

/* Send an LDAP request and read its complete response chain (handling multi-message Search responses) */
static ULONG session_transact_locked(LdapSession *s, ULONG msgid, const std::vector<uint8_t> &wire,
                                     bool multi_search, int timeout_ms, LDAPMessage_ **out_chain)
{
    if (out_chain) *out_chain = nullptr;
    ULONG rc = session_connect_locked(s, nullptr);
    if (rc != LDAP_SUCCESS) return rc;
    rc = session_send_all_locked(s, wire.data(), wire.size());
    if (rc != LDAP_SUCCESS) { set_ldap_err(&s->pub, rc); return rc; }

    LDAPMessage_ *head = nullptr, *tail = nullptr;
    ULONG final_code = LDAP_SUCCESS;
    for (;;) {
        std::vector<uint8_t> resp;
        rc = session_recv_ber_locked(s, timeout_ms, resp);
        if (rc != LDAP_SUCCESS) {
            free_ldap_msg_chain(head);
            set_ldap_err(&s->pub, rc);
            return rc;
        }
        MsgData *md = new (std::nothrow) MsgData();
        if (!md) { free_ldap_msg_chain(head); set_ldap_err(&s->pub, LDAP_NO_MEMORY); return LDAP_NO_MEMORY; }
        if (!parse_ldap_ber_message(resp, *md)) {
            delete md;
            free_ldap_msg_chain(head);
            set_ldap_err(&s->pub, LDAP_DECODING_ERROR);
            return LDAP_DECODING_ERROR;
        }
        ULONG mtype = md->msgtype;
        ULONG rcode = md->result_code;
        ULONG rmid = md->msgid;
        std::string err_str = md->error_msg;
        std::string match_str = md->matched_dn;
        LDAPMessage_ *node = alloc_ldap_msg(&s->pub, md);
        if (!node) { free_ldap_msg_chain(head); set_ldap_err(&s->pub, LDAP_NO_MEMORY); return LDAP_NO_MEMORY; }

        if (rmid != msgid && rmid != 0) {
            /* Unsolicited or another msgid: queue or discard */
            free_ldap_msg_chain(node);
            continue;
        }
        if (!head) head = tail = node;
        else { tail->lm_chain = node; tail->lm_next = node; tail = node; }

        if (!multi_search || (mtype != LDAP_RES_SEARCH_ENTRY_ && mtype != LDAP_RES_REFERRAL_)) {
            final_code = rcode;
            s->server_error = err_str;
            free(s->pub.ld_error);
            s->pub.ld_error = err_str.empty() ? nullptr : dup_cstr(err_str);
            free(s->pub.ld_matched);
            s->pub.ld_matched = match_str.empty() ? nullptr : dup_cstr(match_str);
            break;
        }
    }
    if (out_chain) *out_chain = head;
    else free_ldap_msg_chain(head);
    set_ldap_err(&s->pub, final_code);
    return final_code;
}

/* ---- Error mapping & strings ---- */

static const ULONG g_win32_errormap[] = {
    /* 0x00 LDAP_SUCCESS */                      0,     /* ERROR_SUCCESS */
    /* 0x01 LDAP_OPERATIONS_ERROR */             110,   /* ERROR_OPEN_FAILED */
    /* 0x02 LDAP_PROTOCOL_ERROR */               124,   /* ERROR_INVALID_LEVEL */
    /* 0x03 LDAP_TIMELIMIT_EXCEEDED */           1460,  /* ERROR_TIMEOUT */
    /* 0x04 LDAP_SIZELIMIT_EXCEEDED */           234,   /* ERROR_MORE_DATA */
    /* 0x05 LDAP_COMPARE_FALSE */                8341,  /* ERROR_DS_GENERIC_ERROR */
    /* 0x06 LDAP_COMPARE_TRUE */                 8341,  /* ERROR_DS_GENERIC_ERROR */
    /* 0x07 LDAP_AUTH_METHOD_NOT_SUPPORTED */    5,     /* ERROR_ACCESS_DENIED */
    /* 0x08 LDAP_STRONG_AUTH_REQUIRED */         5,     /* ERROR_ACCESS_DENIED */
    /* 0x09 LDAP_REFERRAL_V2 */                  234,   /* ERROR_MORE_DATA */
    /* 0x0a LDAP_REFERRAL */                     234,   /* ERROR_MORE_DATA */
    /* 0x0b LDAP_ADMIN_LIMIT_EXCEEDED */         1816,  /* ERROR_NOT_ENOUGH_QUOTA */
    /* 0x0c LDAP_UNAVAILABLE_CRIT_EXTENSION */   1003,  /* ERROR_CAN_NOT_COMPLETE */
    /* 0x0d LDAP_CONFIDENTIALITY_REQUIRED */     8341,
    /* 0x0e LDAP_SASL_BIND_IN_PROGRESS */        8341,
    /* 0x0f */                                   8341,
    /* 0x10 LDAP_NO_SUCH_ATTRIBUTE */            87,    /* ERROR_INVALID_PARAMETER */
    /* 0x11 LDAP_UNDEFINED_TYPE */               8341,
    /* 0x12 LDAP_INAPPROPRIATE_MATCHING */       87,
    /* 0x13 LDAP_CONSTRAINT_VIOLATION */         87,
    /* 0x14 LDAP_ATTRIBUTE_OR_VALUE_EXISTS */    183,   /* ERROR_ALREADY_EXISTS */
    /* 0x15 LDAP_INVALID_SYNTAX */               123,   /* ERROR_INVALID_NAME */
    /* 0x16..0x1f */                             8341, 8341, 8341, 8341, 8341, 8341, 8341, 8341, 8341, 8341,
    /* 0x20 LDAP_NO_SUCH_OBJECT */               2,     /* ERROR_FILE_NOT_FOUND */
    /* 0x21 LDAP_ALIAS_PROBLEM */                8341,
    /* 0x22 LDAP_INVALID_DN_SYNTAX */            87,
    /* 0x23 LDAP_IS_LEAF */                      8341,
    /* 0x24 LDAP_ALIAS_DEREF_PROBLEM */          8341,
    /* 0x25..0x2f */                             8341, 8341, 8341, 8341, 8341, 8341, 8341, 8341, 8341, 8341, 8341,
    /* 0x30 LDAP_INAPPROPRIATE_AUTH */           5,
    /* 0x31 LDAP_INVALID_CREDENTIALS */          1323,  /* ERROR_WRONG_PASSWORD */
    /* 0x32 LDAP_INSUFFICIENT_RIGHTS */          5,
    /* 0x33 LDAP_BUSY */                         170,   /* ERROR_BUSY */
    /* 0x34 LDAP_UNAVAILABLE */                  55,    /* ERROR_DEV_NOT_EXIST */
    /* 0x35 LDAP_UNWILLING_TO_PERFORM */         1003,
    /* 0x36 LDAP_LOOP_DETECT */                  8341,
    /* 0x37..0x3b */                             8341, 8341, 8341, 8341, 8341,
    /* 0x3c LDAP_SORT_CONTROL_MISSING */         8261,
    /* 0x3d LDAP_OFFSET_RANGE_ERROR */           8262,
    /* 0x3e..0x3f */                             8341, 8341,
    /* 0x40 LDAP_NAMING_VIOLATION */             87,
    /* 0x41 LDAP_OBJECT_CLASS_VIOLATION */       87,
    /* 0x42 LDAP_NOT_ALLOWED_ON_NONLEAF */       1003,
    /* 0x43 LDAP_NOT_ALLOWED_ON_RDN */           5,
    /* 0x44 LDAP_ALREADY_EXISTS */               183,
    /* 0x45 LDAP_NO_OBJECT_CLASS_MODS */         5,
    /* 0x46 LDAP_RESULTS_TOO_LARGE */            122,   /* ERROR_INSUFFICIENT_BUFFER */
    /* 0x47 LDAP_AFFECTS_MULTIPLE_DSAS */        1003,
    /* 0x48..0x4f */                             8341, 8341, 8341, 8341, 8341, 8341, 8341, 8341,
    /* 0x50 LDAP_OTHER */                        8341,
    /* 0x51 LDAP_SERVER_DOWN */                  58,    /* ERROR_BAD_NET_RESP */
    /* 0x52 LDAP_LOCAL_ERROR */                  8341,
    /* 0x53 LDAP_ENCODING_ERROR */               59,    /* ERROR_UNEXP_NET_ERR */
    /* 0x54 LDAP_DECODING_ERROR */               59,
    /* 0x55 LDAP_TIMEOUT */                      1053,  /* ERROR_SERVICE_REQUEST_TIMEOUT */
    /* 0x56 LDAP_AUTH_UNKNOWN */                 1323,
    /* 0x57 LDAP_FILTER_ERROR */                 87,
    /* 0x58 LDAP_USER_CANCELLED */               1223,  /* ERROR_CANCELLED */
    /* 0x59 LDAP_PARAM_ERROR */                  87,
    /* 0x5a LDAP_NO_MEMORY */                    8,     /* ERROR_NOT_ENOUGH_MEMORY */
    /* 0x5b LDAP_CONNECT_ERROR */                1225,  /* ERROR_CONNECTION_REFUSED */
    /* 0x5c LDAP_NOT_SUPPORTED */                1003,
    /* 0x5d LDAP_CONTROL_NOT_FOUND */            1168,  /* ERROR_NOT_FOUND */
    /* 0x5e LDAP_NO_RESULTS_RETURNED */          234,
    /* 0x5f LDAP_MORE_RESULTS_TO_RETURN */       234,
    /* 0x60 LDAP_CLIENT_LOOP */                  8341,
    /* 0x61 LDAP_REFERRAL_LIMIT_EXCEEDED */      8341,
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
    case LDAP_PARAM_ERROR:                return "Param Error";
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

static std::string escape_filter_bytes(const char *src, ULONG srclen)
{
    static const char hex[] = "0123456789ABCDEF";
    std::string out;
    if (!src || !srclen) return out;
    out.reserve(srclen);
    for (ULONG i = 0; i < srclen; i++) {
        unsigned char c = (unsigned char)src[i];
        if (needs_filter_escape(c)) {
            out.push_back('\\');
            out.push_back(hex[c >> 4]);
            out.push_back(hex[c & 0x0F]);
        } else {
            out.push_back((char)c);
        }
    }
    return out;
}

/* ---- Control encoding helpers ---- */

static LDAPControlA_ *make_control_a(const std::string &oid, const std::vector<uint8_t> &val, BOOLEAN crit)
{
    LDAPControlA_ *c = (LDAPControlA_ *)calloc(1, sizeof(LDAPControlA_));
    if (!c) return nullptr;
    c->ldctl_oid = utf8_to_acp_alloc(oid);
    c->ldctl_iscritical = crit;
    c->ldctl_value.bv_len = (ULONG)val.size();
    c->ldctl_value.bv_val = (char *)malloc(val.size() + 1);
    if (!c->ldctl_oid || !c->ldctl_value.bv_val) {
        free(c->ldctl_oid);
        free(c->ldctl_value.bv_val);
        free(c);
        return nullptr;
    }
    if (!val.empty()) memcpy(c->ldctl_value.bv_val, val.data(), val.size());
    c->ldctl_value.bv_val[val.size()] = '\0';
    return c;
}

static LDAPControlW_ *make_control_w(const std::string &oid, const std::vector<uint8_t> &val, BOOLEAN crit)
{
    LDAPControlW_ *c = (LDAPControlW_ *)calloc(1, sizeof(LDAPControlW_));
    if (!c) return nullptr;
    c->ldctl_oid = utf8_to_wide_alloc(oid);
    c->ldctl_iscritical = crit;
    c->ldctl_value.bv_len = (ULONG)val.size();
    c->ldctl_value.bv_val = (char *)malloc(val.size() + 1);
    if (!c->ldctl_oid || !c->ldctl_value.bv_val) {
        free(c->ldctl_oid);
        free(c->ldctl_value.bv_val);
        free(c);
        return nullptr;
    }
    if (!val.empty()) memcpy(c->ldctl_value.bv_val, val.data(), val.size());
    c->ldctl_value.bv_val[val.size()] = '\0';
    return c;
}

/* ---- Core UTF-8 LDAP operation implementations ---- */

static ULONG do_bind(LDAP_ *ld, const std::string &dn, const std::string &cred, ULONG method,
                     const std::string &sasl_mech, const BERVAL_ *sasl_cred,
                     const std::vector<ParsedControl> &ctrls, bool sync, ULONG *out_msgid, BERVAL_ **out_srv_cred)
{
    LdapSession *s = session_of(ld);
    if (!s) { set_ldap_err(nullptr, LDAP_PARAM_ERROR); return sync ? LDAP_PARAM_ERROR : ~0u; }
    tt::ScopedLock l(s->lock);
    ULONG msgid = s->next_msgid++;
    s->pub.ld_msgid = msgid;

    std::vector<uint8_t> body;
    ber_write_int(body, 0x02, (int64_t)(s->pub.ld_version ? s->pub.ld_version : LDAP_VERSION3_));
    ber_write_octets(body, 0x04, dn);
    if (method == LDAP_AUTH_SASL_) {
        std::vector<uint8_t> sasl;
        ber_write_octets(sasl, 0x04, sasl_mech);
        if (sasl_cred && sasl_cred->bv_val && sasl_cred->bv_len)
            ber_write_tlv(sasl, 0x04, sasl_cred->bv_val, sasl_cred->bv_len);
        ber_wrap_constructed(body, 0xA3, sasl);
    } else {
        /* Simple bind [0] IMPLICIT OCTET STRING */
        ber_write_octets(body, 0x80, cred);
    }
    std::vector<uint8_t> wire = wrap_ldap_message(msgid, 0x60, body, ctrls);
    LDAPMessage_ *resp = nullptr;
    ULONG rc = session_transact_locked(s, msgid, wire, false, 5000, &resp);
    if (sync) {
        if (out_srv_cred) {
            *out_srv_cred = nullptr;
            if (resp && resp->lm_ber) {
                auto *md = (MsgData *)resp->lm_ber;
                if (md->has_ext_val) *out_srv_cred = alloc_berval(md->ext_val.data(), md->ext_val.size());
            }
        }
        free_ldap_msg_chain(resp);
        return rc;
    }
    if (rc == LDAP_SUCCESS || resp) {
        if (resp) s->pending[msgid] = resp;
        if (out_msgid) *out_msgid = msgid;
        return out_msgid ? LDAP_SUCCESS : msgid;
    }
    return out_msgid ? rc : ~0u;
}

static ULONG do_search(LDAP_ *ld, const std::string &base, ULONG scope, const std::string &filter,
                       const std::vector<std::string> &attrs, ULONG attrs_only,
                       const std::vector<ParsedControl> &ctrls, const LDAP_TIMEVAL_ *tv, ULONG size_limit,
                       bool sync, ULONG *out_msgid, LDAPMessage_ **out_res)
{
    if (out_res) *out_res = nullptr;
    LdapSession *s = session_of(ld);
    if (!s) { set_ldap_err(nullptr, LDAP_PARAM_ERROR); return sync ? LDAP_PARAM_ERROR : ~0u; }
    std::vector<uint8_t> fber;
    if (!encode_ldap_filter(filter, fber)) {
        set_ldap_err(&s->pub, LDAP_FILTER_ERROR);
        return sync ? LDAP_FILTER_ERROR : (out_msgid ? LDAP_FILTER_ERROR : ~0u);
    }
    tt::ScopedLock l(s->lock);
    ULONG msgid = s->next_msgid++;
    s->pub.ld_msgid = msgid;

    std::vector<uint8_t> body;
    ber_write_octets(body, 0x04, base);
    ber_write_int(body, 0x0A, (int64_t)(scope <= 2 ? scope : LDAP_SCOPE_SUBTREE_));
    ber_write_int(body, 0x0A, (int64_t)s->pub.ld_deref);
    ber_write_int(body, 0x02, (int64_t)(size_limit ? size_limit : s->pub.ld_sizelimit));
    ULONG tlim = (tv && tv->tv_sec > 0) ? (ULONG)tv->tv_sec : s->pub.ld_timelimit;
    ber_write_int(body, 0x02, (int64_t)tlim);
    ber_write_bool(body, 0x01, attrs_only != 0);
    body.insert(body.end(), fber.begin(), fber.end());
    std::vector<uint8_t> attr_seq;
    for (const auto &a : attrs) ber_write_octets(attr_seq, 0x04, a);
    ber_wrap_constructed(body, 0x30, attr_seq);

    std::vector<uint8_t> wire = wrap_ldap_message(msgid, 0x63, body, ctrls);
    int ms = timeout_to_ms(tv, s->pub.ld_timelimit ? (int)(s->pub.ld_timelimit * 1000) : 10000);
    LDAPMessage_ *chain = nullptr;
    ULONG rc = session_transact_locked(s, msgid, wire, true, ms, &chain);
    if (sync) {
        if (out_res) *out_res = chain;
        else free_ldap_msg_chain(chain);
        return rc;
    }
    if (rc == LDAP_SUCCESS || chain) {
        if (chain) s->pending[msgid] = chain;
        if (out_msgid) *out_msgid = msgid;
        return out_msgid ? LDAP_SUCCESS : msgid;
    }
    return out_msgid ? rc : ~0u;
}

struct ModItem {
    ULONG op;
    std::string type;
    std::vector<std::vector<uint8_t>> vals;
};

static std::vector<ModItem> extract_mods_a(LDAPModA_ **mods)
{
    std::vector<ModItem> out;
    if (!mods) return out;
    for (size_t i = 0; mods[i]; i++) {
        ModItem mi;
        mi.op = mods[i]->mod_op & LDAP_MOD_OP_MASK_;
        if (mods[i]->mod_type) mi.type = acp_to_utf8(mods[i]->mod_type);
        if (mods[i]->mod_op & LDAP_MOD_BVALUES_) {
            if (mods[i]->mod_vals.modv_bvals) {
                for (size_t j = 0; mods[i]->mod_vals.modv_bvals[j]; j++) {
                    BERVAL_ *bv = mods[i]->mod_vals.modv_bvals[j];
                    if (bv->bv_val && bv->bv_len)
                        mi.vals.emplace_back((const uint8_t *)bv->bv_val, (const uint8_t *)bv->bv_val + bv->bv_len);
                    else mi.vals.emplace_back();
                }
            }
        } else if (mods[i]->mod_vals.modv_strvals) {
            for (size_t j = 0; mods[i]->mod_vals.modv_strvals[j]; j++) {
                std::string u = acp_to_utf8(mods[i]->mod_vals.modv_strvals[j]);
                mi.vals.emplace_back(u.begin(), u.end());
            }
        }
        out.push_back(std::move(mi));
    }
    return out;
}

static std::vector<ModItem> extract_mods_w(LDAPModW_ **mods)
{
    std::vector<ModItem> out;
    if (!mods) return out;
    for (size_t i = 0; mods[i]; i++) {
        ModItem mi;
        mi.op = mods[i]->mod_op & LDAP_MOD_OP_MASK_;
        if (mods[i]->mod_type) mi.type = wide_to_utf8(mods[i]->mod_type);
        if (mods[i]->mod_op & LDAP_MOD_BVALUES_) {
            if (mods[i]->mod_vals.modv_bvals) {
                for (size_t j = 0; mods[i]->mod_vals.modv_bvals[j]; j++) {
                    BERVAL_ *bv = mods[i]->mod_vals.modv_bvals[j];
                    if (bv->bv_val && bv->bv_len)
                        mi.vals.emplace_back((const uint8_t *)bv->bv_val, (const uint8_t *)bv->bv_val + bv->bv_len);
                    else mi.vals.emplace_back();
                }
            }
        } else if (mods[i]->mod_vals.modv_strvals) {
            for (size_t j = 0; mods[i]->mod_vals.modv_strvals[j]; j++) {
                std::string u = wide_to_utf8(mods[i]->mod_vals.modv_strvals[j]);
                mi.vals.emplace_back(u.begin(), u.end());
            }
        }
        out.push_back(std::move(mi));
    }
    return out;
}

static ULONG do_add(LDAP_ *ld, const std::string &dn, const std::vector<ModItem> &mods,
                    const std::vector<ParsedControl> &ctrls, bool sync, ULONG *out_msgid)
{
    LdapSession *s = session_of(ld);
    if (!s) { set_ldap_err(nullptr, LDAP_PARAM_ERROR); return sync ? LDAP_PARAM_ERROR : (out_msgid ? LDAP_PARAM_ERROR : ~0u); }
    tt::ScopedLock l(s->lock);
    ULONG msgid = s->next_msgid++;
    s->pub.ld_msgid = msgid;

    std::vector<uint8_t> body, attr_list;
    ber_write_octets(body, 0x04, dn);
    for (const auto &mi : mods) {
        std::vector<uint8_t> attr_seq, val_set;
        ber_write_octets(attr_seq, 0x04, mi.type);
        for (const auto &v : mi.vals) ber_write_tlv(val_set, 0x04, v.data(), v.size());
        ber_wrap_constructed(attr_seq, 0x31, val_set);
        ber_wrap_constructed(attr_list, 0x30, attr_seq);
    }
    ber_wrap_constructed(body, 0x30, attr_list);

    std::vector<uint8_t> wire = wrap_ldap_message(msgid, 0x68, body, ctrls);
    LDAPMessage_ *resp = nullptr;
    ULONG rc = session_transact_locked(s, msgid, wire, false, 5000, &resp);
    if (sync) { free_ldap_msg_chain(resp); return rc; }
    if (rc == LDAP_SUCCESS || resp) {
        if (resp) s->pending[msgid] = resp;
        if (out_msgid) *out_msgid = msgid;
        return out_msgid ? LDAP_SUCCESS : msgid;
    }
    return out_msgid ? rc : ~0u;
}

static ULONG do_modify(LDAP_ *ld, const std::string &dn, const std::vector<ModItem> &mods,
                       const std::vector<ParsedControl> &ctrls, bool sync, ULONG *out_msgid)
{
    LdapSession *s = session_of(ld);
    if (!s) { set_ldap_err(nullptr, LDAP_PARAM_ERROR); return sync ? LDAP_PARAM_ERROR : (out_msgid ? LDAP_PARAM_ERROR : ~0u); }
    tt::ScopedLock l(s->lock);
    ULONG msgid = s->next_msgid++;
    s->pub.ld_msgid = msgid;

    std::vector<uint8_t> body, changes;
    ber_write_octets(body, 0x04, dn);
    for (const auto &mi : mods) {
        std::vector<uint8_t> ch, part, val_set;
        ber_write_int(ch, 0x0A, (int64_t)mi.op);
        ber_write_octets(part, 0x04, mi.type);
        for (const auto &v : mi.vals) ber_write_tlv(val_set, 0x04, v.data(), v.size());
        ber_wrap_constructed(part, 0x31, val_set);
        ber_wrap_constructed(ch, 0x30, part);
        ber_wrap_constructed(changes, 0x30, ch);
    }
    ber_wrap_constructed(body, 0x30, changes);

    std::vector<uint8_t> wire = wrap_ldap_message(msgid, 0x66, body, ctrls);
    LDAPMessage_ *resp = nullptr;
    ULONG rc = session_transact_locked(s, msgid, wire, false, 5000, &resp);
    if (sync) { free_ldap_msg_chain(resp); return rc; }
    if (rc == LDAP_SUCCESS || resp) {
        if (resp) s->pending[msgid] = resp;
        if (out_msgid) *out_msgid = msgid;
        return out_msgid ? LDAP_SUCCESS : msgid;
    }
    return out_msgid ? rc : ~0u;
}

static ULONG do_delete(LDAP_ *ld, const std::string &dn, const std::vector<ParsedControl> &ctrls,
                       bool sync, ULONG *out_msgid)
{
    LdapSession *s = session_of(ld);
    if (!s) { set_ldap_err(nullptr, LDAP_PARAM_ERROR); return sync ? LDAP_PARAM_ERROR : (out_msgid ? LDAP_PARAM_ERROR : ~0u); }
    tt::ScopedLock l(s->lock);
    ULONG msgid = s->next_msgid++;
    s->pub.ld_msgid = msgid;

    std::vector<uint8_t> body(dn.begin(), dn.end());
    std::vector<uint8_t> wire = wrap_ldap_message(msgid, 0x4A, body, ctrls, true);
    LDAPMessage_ *resp = nullptr;
    ULONG rc = session_transact_locked(s, msgid, wire, false, 5000, &resp);
    if (sync) { free_ldap_msg_chain(resp); return rc; }
    if (rc == LDAP_SUCCESS || resp) {
        if (resp) s->pending[msgid] = resp;
        if (out_msgid) *out_msgid = msgid;
        return out_msgid ? LDAP_SUCCESS : msgid;
    }
    return out_msgid ? rc : ~0u;
}

static ULONG do_rename(LDAP_ *ld, const std::string &dn, const std::string &newrdn, const std::string &newparent,
                       bool has_parent, bool delete_old, const std::vector<ParsedControl> &ctrls,
                       bool sync, ULONG *out_msgid)
{
    LdapSession *s = session_of(ld);
    if (!s) { set_ldap_err(nullptr, LDAP_PARAM_ERROR); return sync ? LDAP_PARAM_ERROR : (out_msgid ? LDAP_PARAM_ERROR : ~0u); }
    tt::ScopedLock l(s->lock);
    ULONG msgid = s->next_msgid++;
    s->pub.ld_msgid = msgid;

    std::vector<uint8_t> body;
    ber_write_octets(body, 0x04, dn);
    ber_write_octets(body, 0x04, newrdn);
    ber_write_bool(body, 0x01, delete_old);
    if (has_parent && !newparent.empty()) ber_write_octets(body, 0x80, newparent);

    std::vector<uint8_t> wire = wrap_ldap_message(msgid, 0x6C, body, ctrls);
    LDAPMessage_ *resp = nullptr;
    ULONG rc = session_transact_locked(s, msgid, wire, false, 5000, &resp);
    if (sync) { free_ldap_msg_chain(resp); return rc; }
    if (rc == LDAP_SUCCESS || resp) {
        if (resp) s->pending[msgid] = resp;
        if (out_msgid) *out_msgid = msgid;
        return out_msgid ? LDAP_SUCCESS : msgid;
    }
    return out_msgid ? rc : ~0u;
}

static ULONG do_compare(LDAP_ *ld, const std::string &dn, const std::string &attr,
                        const std::vector<uint8_t> &val, const std::vector<ParsedControl> &ctrls,
                        bool sync, ULONG *out_msgid)
{
    LdapSession *s = session_of(ld);
    if (!s) { set_ldap_err(nullptr, LDAP_PARAM_ERROR); return sync ? LDAP_PARAM_ERROR : (out_msgid ? LDAP_PARAM_ERROR : ~0u); }
    tt::ScopedLock l(s->lock);
    ULONG msgid = s->next_msgid++;
    s->pub.ld_msgid = msgid;

    std::vector<uint8_t> body, ava;
    ber_write_octets(body, 0x04, dn);
    ber_write_octets(ava, 0x04, attr);
    ber_write_tlv(ava, 0x04, val.data(), val.size());
    ber_wrap_constructed(body, 0x30, ava);

    std::vector<uint8_t> wire = wrap_ldap_message(msgid, 0x6E, body, ctrls);
    LDAPMessage_ *resp = nullptr;
    ULONG rc = session_transact_locked(s, msgid, wire, false, 5000, &resp);
    if (sync) { free_ldap_msg_chain(resp); return rc; }
    if (rc == LDAP_SUCCESS || resp) {
        if (resp) s->pending[msgid] = resp;
        if (out_msgid) *out_msgid = msgid;
        return out_msgid ? LDAP_SUCCESS : msgid;
    }
    return out_msgid ? rc : ~0u;
}

static ULONG do_extended_op(LDAP_ *ld, const std::string &oid, const BERVAL_ *data,
                            const std::vector<ParsedControl> &ctrls, bool sync, ULONG *out_msgid,
                            std::string *out_resp_oid, BERVAL_ **out_resp_val, LDAPMessage_ **out_msg = nullptr)
{
    LdapSession *s = session_of(ld);
    if (!s || oid.empty()) { set_ldap_err(ld, LDAP_PARAM_ERROR); return LDAP_PARAM_ERROR; }
    tt::ScopedLock l(s->lock);
    ULONG msgid = s->next_msgid++;
    s->pub.ld_msgid = msgid;

    std::vector<uint8_t> body;
    ber_write_octets(body, 0x80, oid);
    if (data && data->bv_val && data->bv_len) ber_write_tlv(body, 0x81, data->bv_val, data->bv_len);

    std::vector<uint8_t> wire = wrap_ldap_message(msgid, 0x77, body, ctrls);
    LDAPMessage_ *resp = nullptr;
    ULONG rc = session_transact_locked(s, msgid, wire, false, 5000, &resp);
    if (sync) {
        if (resp && resp->lm_ber) {
            auto *md = (MsgData *)resp->lm_ber;
            if (out_resp_oid) *out_resp_oid = md->ext_oid;
            if (out_resp_val) *out_resp_val = md->has_ext_val ? alloc_berval(md->ext_val.data(), md->ext_val.size()) : nullptr;
        } else {
            if (out_resp_val) *out_resp_val = nullptr;
        }
        if (out_msg) *out_msg = resp;
        else free_ldap_msg_chain(resp);
        return rc;
    }
    if (rc == LDAP_SUCCESS || resp) {
        if (resp) s->pending[msgid] = resp;
        if (out_msgid) *out_msgid = msgid;
        return LDAP_SUCCESS;
    }
    return rc;
}

} // namespace

/* ============================================================================
 * Exported WinBER functions (all CDECL)
 * ============================================================================ */

static CDECL BerElement_ *tt_ber_alloc_t(INT options)
{
    BerImpl *b = new (std::nothrow) BerImpl();
    if (!b) return nullptr;
    b->options = (ULONG)options;
    return ber_wrap(b);
}

static CDECL BerElement_ *tt_ber_init(BERVAL_ *bv)
{
    if (!bv || (bv->bv_len && !bv->bv_val) || bv->bv_len > BER_MAX_BYTES) return nullptr;
    BerImpl *b = new (std::nothrow) BerImpl();
    if (!b) return nullptr;
    if (bv->bv_len) b->buf.assign((const uint8_t *)bv->bv_val, (const uint8_t *)bv->bv_val + bv->bv_len);
    return ber_wrap(b);
}

static CDECL void tt_ber_free(BerElement_ *ber, INT freebuf)
{
    (void)freebuf;
    if (!ber) return;
    delete ber_impl(ber);
    ber->opaque = nullptr;
    free(ber);
}

static CDECL void tt_ber_bvfree(BERVAL_ *bv)
{
    if (!bv) return;
    free(bv->bv_val);
    free(bv);
}

static CDECL void tt_ber_bvecfree(BERVAL_ **bvec)
{
    if (!bvec) return;
    for (size_t i = 0; bvec[i]; i++) tt_ber_bvfree(bvec[i]);
    free(bvec);
}

static CDECL BERVAL_ *tt_ber_bvdup(BERVAL_ *bv)
{
    if (!bv) return nullptr;
    return alloc_berval(bv->bv_val, bv->bv_len);
}

static CDECL INT tt_ber_flatten(BerElement_ *ber, BERVAL_ **out)
{
    BerImpl *b = ber_impl(ber);
    if (!b || !out) return -1;
    BERVAL_ *bv = alloc_berval(b->buf.data(), b->buf.size());
    if (!bv) return -1;
    *out = bv;
    return 0;
}

static CDECL ULONG tt_ber_peek_tag(BerElement_ *ber, ULONG *len)
{
    BerImpl *b = ber_impl(ber);
    if (!b) return LBER_DEFAULT_VAL;
    ULONG tag = 0;
    size_t elen = 0, vpos = 0;
    if (!ber_read_tag_len(b->buf.data(), ber_cur_limit(b), b->pos, &tag, &elen, &vpos))
        return LBER_DEFAULT_VAL;
    if (len) *len = (ULONG)elen;
    return tag;
}

static CDECL ULONG tt_ber_skip_tag(BerElement_ *ber, ULONG *len)
{
    BerImpl *b = ber_impl(ber);
    if (!b) return LBER_DEFAULT_VAL;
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
    BerImpl *b = ber_impl(ber);
    if (!b || !cookie) return LBER_DEFAULT_VAL;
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
    if (!ber_read_tag_len(b->buf.data(), end_off, b->pos, &itag, &ilen, &ivpos))
        return LBER_DEFAULT_VAL;
    if (len) *len = (ULONG)ilen;
    return itag;
}

static CDECL ULONG tt_ber_next_element(BerElement_ *ber, ULONG *len, char *cookie)
{
    BerImpl *b = ber_impl(ber);
    if (!b) return LBER_DEFAULT_VAL;
    size_t end_off = std::min((size_t)(uintptr_t)cookie, b->buf.size());
    if (b->pos >= end_off) return LBER_DEFAULT_VAL;
    ULONG tag = 0; size_t elen = 0, vpos = 0;
    if (!ber_read_tag_len(b->buf.data(), end_off, b->pos, &tag, &elen, &vpos))
        return LBER_DEFAULT_VAL;
    if (!tt::checked_add(vpos, elen, &b->pos) || b->pos >= end_off)
        return LBER_DEFAULT_VAL;
    if (!ber_read_tag_len(b->buf.data(), end_off, b->pos, &tag, &elen, &vpos))
        return LBER_DEFAULT_VAL;
    if (len) *len = (ULONG)elen;
    return tag;
}

static CDECL INT tt_ber_printf(BerElement_ *ber, const char *fmt, ...)
{
    BerImpl *b = ber_impl(ber);
    if (!b || !fmt) return -1;
    tt_va_list ap;
    tt_va_start(ap, fmt);
    INT ret = 0;
    for (const char *p = fmt; *p; p++) {
        switch (*p) {
        case 't': {
            b->next_tag = va_arg(ap, ULONG);
            b->has_tag = true;
            break;
        }
        case 'b': {
            int v = va_arg(ap, int);
            ber_write_bool(b->buf, ber_take_tag(b, 0x01), v != 0);
            break;
        }
        case 'e': {
            int v = va_arg(ap, int);
            ber_write_int(b->buf, ber_take_tag(b, 0x0A), v);
            break;
        }
        case 'i': {
            int v = va_arg(ap, int);
            ber_write_int(b->buf, ber_take_tag(b, 0x02), v);
            break;
        }
        case 'n': {
            ber_write_tlv(b->buf, ber_take_tag(b, 0x05), nullptr, 0);
            break;
        }
        case 'o': {
            const char *s = va_arg(ap, const char *);
            ULONG n = va_arg(ap, ULONG);
            if (n && !s) { ret = -1; goto done; }
            ber_write_tlv(b->buf, ber_take_tag(b, 0x04), s, n);
            break;
        }
        case 'O': {
            const BERVAL_ *bv = va_arg(ap, const BERVAL_ *);
            if (!bv) { ret = -1; goto done; }
            ber_write_tlv(b->buf, ber_take_tag(b, 0x04), bv->bv_val, bv->bv_len);
            break;
        }
        case 's': {
            const char *s = va_arg(ap, const char *);
            if (!s) s = "";
            ber_write_tlv(b->buf, ber_take_tag(b, 0x04), s, strlen(s));
            break;
        }
        case 'B':
        case 'X': {
            const char *bits = va_arg(ap, const char *);
            ULONG nbits = va_arg(ap, ULONG);
            uint64_t nbytes = ((uint64_t)nbits + 7u) / 8u;
            if (nbytes > BER_MAX_BYTES || (nbytes && !bits)) { ret = -1; goto done; }
            uint8_t unused = (uint8_t)((8u - (nbits & 7u)) & 7u);
            std::vector<uint8_t> tmp;
            tmp.reserve((size_t)nbytes + 1);
            tmp.push_back(unused);
            if (nbytes) tmp.insert(tmp.end(), (const uint8_t *)bits, (const uint8_t *)bits + (size_t)nbytes);
            ber_write_tlv(b->buf, ber_take_tag(b, 0x03), tmp.data(), tmp.size());
            break;
        }
        case 'v': {
            char **vec = va_arg(ap, char **);
            if (vec) {
                for (size_t i = 0; vec[i]; i++)
                    ber_write_tlv(b->buf, 0x04, vec[i], strlen(vec[i]));
            }
            b->has_tag = false;
            break;
        }
        case 'V': {
            BERVAL_ **vec = va_arg(ap, BERVAL_ **);
            if (vec) {
                for (size_t i = 0; vec[i]; i++)
                    ber_write_tlv(b->buf, 0x04, vec[i]->bv_val, vec[i]->bv_len);
            }
            b->has_tag = false;
            break;
        }
        case '{':
        case '[': {
            ULONG def = (*p == '{') ? 0x30 : 0x31;
            ULONG tag = b->has_tag ? (ber_take_tag(b, def) | 0x20u) : def;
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
            ber_append_len(hdr, b->buf.size() - fr.start_off);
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
    if (!b || !fmt) return LBER_ERROR_VAL;
    tt_va_list ap;
    tt_va_start(ap, fmt);
    ULONG last_tag = 0;
    for (const char *p = fmt; *p; p++) {
        size_t lim = ber_cur_limit(b);
        ULONG tag = 0;
        size_t elen = 0, vpos = 0;
        switch (*p) {
        case 't':
        case 'T': {
            ULONG *out = va_arg(ap, ULONG *);
            if (!ber_read_tag_len(b->buf.data(), lim, b->pos, &tag, &elen, &vpos)) { last_tag = LBER_ERROR_VAL; goto done; }
            if (out) *out = tag;
            last_tag = tag;
            break;
        }
        case 'b': {
            int *out = va_arg(ap, int *);
            if (!ber_read_tag_len(b->buf.data(), lim, b->pos, &tag, &elen, &vpos) || elen < 1) { last_tag = LBER_ERROR_VAL; goto done; }
            if (out) *out = b->buf[vpos] ? 1 : 0;
            b->pos = vpos + elen;
            last_tag = tag;
            break;
        }
        case 'e':
        case 'i': {
            int *out = va_arg(ap, int *);
            if (!ber_read_tag_len(b->buf.data(), lim, b->pos, &tag, &elen, &vpos)) { last_tag = LBER_ERROR_VAL; goto done; }
            int64_t v = 0;
            if (!ber_decode_int(b->buf.data() + vpos, elen, &v)) { last_tag = LBER_ERROR_VAL; goto done; }
            if (out) *out = (int)v;
            b->pos = vpos + elen;
            last_tag = tag;
            break;
        }
        case 'n': {
            if (!ber_read_tag_len(b->buf.data(), lim, b->pos, &tag, &elen, &vpos)) { last_tag = LBER_ERROR_VAL; goto done; }
            b->pos = vpos + elen;
            last_tag = tag;
            break;
        }
        case 'x': {
            if (!ber_read_tag_len(b->buf.data(), lim, b->pos, &tag, &elen, &vpos)) { last_tag = LBER_ERROR_VAL; goto done; }
            b->pos = vpos + elen;
            last_tag = tag;
            break;
        }
        case 'a':
        case 'A': {
            char **out = va_arg(ap, char **);
            if (!ber_read_tag_len(b->buf.data(), lim, b->pos, &tag, &elen, &vpos)) { last_tag = LBER_ERROR_VAL; goto done; }
            char *s = (char *)malloc(elen + 1);
            if (!s) { last_tag = LBER_ERROR_VAL; goto done; }
            if (elen) memcpy(s, b->buf.data() + vpos, elen);
            s[elen] = '\0';
            if (out) *out = s; else free(s);
            b->pos = vpos + elen;
            last_tag = tag;
            break;
        }
        case 's': {
            char *dst = va_arg(ap, char *);
            ULONG *dstlen = va_arg(ap, ULONG *);
            if (!ber_read_tag_len(b->buf.data(), lim, b->pos, &tag, &elen, &vpos)) { last_tag = LBER_ERROR_VAL; goto done; }
            if (!dst || !dstlen || *dstlen <= elen) { last_tag = LBER_ERROR_VAL; goto done; }
            if (elen) memcpy(dst, b->buf.data() + vpos, elen);
            dst[elen] = '\0';
            *dstlen = (ULONG)elen;
            b->pos = vpos + elen;
            last_tag = tag;
            break;
        }
        case 'o': {
            BERVAL_ *out = va_arg(ap, BERVAL_ *);
            if (!ber_read_tag_len(b->buf.data(), lim, b->pos, &tag, &elen, &vpos)) { last_tag = LBER_ERROR_VAL; goto done; }
            if (out) {
                out->bv_val = (char *)malloc(elen + 1);
                if (!out->bv_val) { last_tag = LBER_ERROR_VAL; goto done; }
                if (elen) memcpy(out->bv_val, b->buf.data() + vpos, elen);
                out->bv_val[elen] = '\0';
                out->bv_len = (ULONG)elen;
            }
            b->pos = vpos + elen;
            last_tag = tag;
            break;
        }
        case 'O': {
            BERVAL_ **out = va_arg(ap, BERVAL_ **);
            if (!ber_read_tag_len(b->buf.data(), lim, b->pos, &tag, &elen, &vpos)) { last_tag = LBER_ERROR_VAL; goto done; }
            BERVAL_ *bv = alloc_berval(b->buf.data() + vpos, elen);
            if (!bv) { last_tag = LBER_ERROR_VAL; goto done; }
            if (out) *out = bv; else tt_ber_bvfree(bv);
            b->pos = vpos + elen;
            last_tag = tag;
            break;
        }
        case 'B': {
            char **out_bits = va_arg(ap, char **);
            ULONG *out_nbits = va_arg(ap, ULONG *);
            if (!ber_read_tag_len(b->buf.data(), lim, b->pos, &tag, &elen, &vpos) || elen < 1) { last_tag = LBER_ERROR_VAL; goto done; }
            uint8_t unused = b->buf[vpos];
            if (unused > 7) { last_tag = LBER_ERROR_VAL; goto done; }
            size_t nbytes = elen - 1;
            char *mem = (char *)malloc(nbytes ? nbytes : 1);
            if (!mem) { last_tag = LBER_ERROR_VAL; goto done; }
            if (nbytes) memcpy(mem, b->buf.data() + vpos + 1, nbytes);
            if (out_bits) *out_bits = mem; else free(mem);
            if (out_nbits) *out_nbits = (ULONG)(nbytes * 8 - (nbytes ? unused : 0));
            b->pos = vpos + elen;
            last_tag = tag;
            break;
        }
        case 'v': {
            char ***out = va_arg(ap, char ***);
            std::vector<char *> items;
            while (b->pos < lim) {
                if (!ber_read_tag_len(b->buf.data(), lim, b->pos, &tag, &elen, &vpos)) break;
                char *s = (char *)malloc(elen + 1);
                if (!s) {
                    for (char *q : items) free(q);
                    last_tag = LBER_ERROR_VAL;
                    goto done;
                }
                if (elen) memcpy(s, b->buf.data() + vpos, elen);
                s[elen] = '\0';
                items.push_back(s);
                b->pos = vpos + elen;
                last_tag = tag;
            }
            char **arr = (char **)calloc(items.size() + 1, sizeof(char *));
            if (!arr) { for (char *q : items) free(q); last_tag = LBER_ERROR_VAL; goto done; }
            for (size_t i = 0; i < items.size(); i++) arr[i] = items[i];
            if (out) *out = arr; else { for (char *q : items) free(q); free(arr); }
            break;
        }
        case 'V': {
            BERVAL_ ***out = va_arg(ap, BERVAL_ ***);
            std::vector<BERVAL_ *> items;
            while (b->pos < lim) {
                if (!ber_read_tag_len(b->buf.data(), lim, b->pos, &tag, &elen, &vpos)) break;
                BERVAL_ *bv = alloc_berval(b->buf.data() + vpos, elen);
                if (!bv) {
                    for (BERVAL_ *q : items) tt_ber_bvfree(q);
                    last_tag = LBER_ERROR_VAL;
                    goto done;
                }
                items.push_back(bv);
                b->pos = vpos + elen;
                last_tag = tag;
            }
            BERVAL_ **arr = (BERVAL_ **)calloc(items.size() + 1, sizeof(BERVAL_ *));
            if (!arr) { for (BERVAL_ *q : items) tt_ber_bvfree(q); last_tag = LBER_ERROR_VAL; goto done; }
            for (size_t i = 0; i < items.size(); i++) arr[i] = items[i];
            if (out) *out = arr; else { for (BERVAL_ *q : items) tt_ber_bvfree(q); free(arr); }
            break;
        }
        case '{':
        case '[': {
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
    return last_tag;
}

/* ============================================================================
 * Exported WinLDAP functions (all CDECL)
 * ============================================================================ */

static CDECL ULONG tt_LdapGetLastError(void) { return tls_last_error; }

static CDECL ULONG tt_LdapMapErrorToWin32(ULONG err)
{
    if (err >= sizeof(g_win32_errormap) / sizeof(g_win32_errormap[0])) return 8341 /* ERROR_DS_GENERIC_ERROR */;
    return g_win32_errormap[err];
}

static CDECL INT tt_LdapUTF8ToUnicode(LPCSTR src, INT cch_src, LPWSTR dst, INT cch_dst)
{
    if (!src) return 0;
    int slen = cch_src < 0 ? (int)strlen(src) + 1 : cch_src;
    if (slen == 0) return 0;
    if (!dst || cch_dst <= 0) return tt_utf8_to_utf16(src, slen, nullptr, 0);
    int r = tt_utf8_to_utf16(src, slen, dst, cch_dst);
    return r < 0 ? 0 : r;
}

static CDECL INT tt_LdapUnicodeToUTF8(LPCWSTR src, INT cch_src, LPSTR dst, INT cch_dst)
{
    if (!src) return 0;
    int wlen = cch_src;
    if (wlen < 0) {
        wlen = 0;
        while (src[wlen]) wlen++;
        wlen++;
    }
    if (wlen == 0) return 0;
    if (!dst || cch_dst <= 0) return tt_utf16_to_utf8(src, wlen, nullptr, 0);
    int r = tt_utf16_to_utf8(src, wlen, dst, cch_dst);
    return r < 0 ? 0 : r;
}

static CDECL char *tt_ldap_err2stringA(ULONG err)
{
    return (char *)ldap_err_text_a(err);
}

static CDECL WCHAR *tt_ldap_err2stringW(ULONG err)
{
    static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    static std::unordered_map<ULONG, std::u16string> cache;
    tt::ScopedLock l(lock);
    auto it = cache.find(err);
    if (it != cache.end()) return (WCHAR *)it->second.c_str();
    const char *s = ldap_err_text_a(err);
    std::u16string w;
    for (const char *p = s; *p; p++) w.push_back((char16_t)(unsigned char)*p);
    auto ins = cache.emplace(err, std::move(w));
    return (WCHAR *)ins.first->second.c_str();
}

static CDECL void tt_ldap_perror(LDAP_ *ld, const char *msg)
{
    ULONG err = ld ? ld->ld_errno : tls_last_error;
    fprintf(stderr, "%s: %s\n", msg ? msg : "ldap", ldap_err_text_a(err));
}

static CDECL void tt_ldap_memfreeA(char *p) { free(p); }
static CDECL void tt_ldap_memfreeW(WCHAR *p) { free(p); }

static CDECL ULONG tt_ldap_value_freeA(char **vals)
{
    if (vals) {
        for (size_t i = 0; vals[i]; i++) free(vals[i]);
        free(vals);
    }
    return LDAP_SUCCESS;
}

static CDECL ULONG tt_ldap_value_freeW(WCHAR **vals)
{
    if (vals) {
        for (size_t i = 0; vals[i]; i++) free(vals[i]);
        free(vals);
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
    while (vals[n]) n++;
    return n;
}

static CDECL ULONG tt_ldap_count_valuesW(WCHAR **vals)
{
    if (!vals) return 0;
    ULONG n = 0;
    while (vals[n]) n++;
    return n;
}

static CDECL ULONG tt_ldap_count_values_len(BERVAL_ **vals)
{
    if (!vals) return 0;
    ULONG n = 0;
    while (vals[n]) n++;
    return n;
}

static CDECL ULONG tt_ldap_control_freeA(LDAPControlA_ *ctrl)
{
    if (ctrl) {
        free(ctrl->ldctl_oid);
        free(ctrl->ldctl_value.bv_val);
        free(ctrl);
    }
    return LDAP_SUCCESS;
}

static CDECL ULONG tt_ldap_control_freeW(LDAPControlW_ *ctrl)
{
    if (ctrl) {
        free(ctrl->ldctl_oid);
        free(ctrl->ldctl_value.bv_val);
        free(ctrl);
    }
    return LDAP_SUCCESS;
}

static CDECL ULONG tt_ldap_controls_freeA(LDAPControlA_ **ctrls)
{
    if (ctrls) {
        for (size_t i = 0; ctrls[i]; i++) tt_ldap_control_freeA(ctrls[i]);
        free(ctrls);
    }
    return LDAP_SUCCESS;
}

static CDECL ULONG tt_ldap_controls_freeW(LDAPControlW_ **ctrls)
{
    if (ctrls) {
        for (size_t i = 0; ctrls[i]; i++) tt_ldap_control_freeW(ctrls[i]);
        free(ctrls);
    }
    return LDAP_SUCCESS;
}

static CDECL ULONG tt_ldap_free_controlsA(LDAPControlA_ **ctrls) { return tt_ldap_controls_freeA(ctrls); }
static CDECL ULONG tt_ldap_free_controlsW(LDAPControlW_ **ctrls) { return tt_ldap_controls_freeW(ctrls); }

/* ---- Session open / init / connect / unbind ---- */

static CDECL LDAP_ *tt_ldap_initA(char *host, ULONG port)
{
    LdapSession *s = session_create(acp_to_utf8(host), port, false, false);
    return s ? &s->pub : nullptr;
}

static CDECL LDAP_ *tt_ldap_initW(WCHAR *host, ULONG port)
{
    LdapSession *s = session_create(wide_to_utf8(host), port, false, false);
    return s ? &s->pub : nullptr;
}

static CDECL LDAP_ *tt_ldap_sslinitA(char *host, ULONG port, INT secure)
{
    LdapSession *s = session_create(acp_to_utf8(host), port, secure != 0, false);
    return s ? &s->pub : nullptr;
}

static CDECL LDAP_ *tt_ldap_sslinitW(WCHAR *host, ULONG port, INT secure)
{
    LdapSession *s = session_create(wide_to_utf8(host), port, secure != 0, false);
    return s ? &s->pub : nullptr;
}

static CDECL LDAP_ *tt_ldap_openA(char *host, ULONG port)
{
    LdapSession *s = session_create(acp_to_utf8(host), port, false, false);
    if (!s) return nullptr;
    if (session_connect_locked(s, nullptr) != LDAP_SUCCESS) {
        session_destroy(s);
        return nullptr;
    }
    return &s->pub;
}

static CDECL LDAP_ *tt_ldap_openW(WCHAR *host, ULONG port)
{
    LdapSession *s = session_create(wide_to_utf8(host), port, false, false);
    if (!s) return nullptr;
    if (session_connect_locked(s, nullptr) != LDAP_SUCCESS) {
        session_destroy(s);
        return nullptr;
    }
    return &s->pub;
}

static CDECL LDAP_ *tt_cldap_openA(char *host, ULONG port)
{
    LdapSession *s = session_create(acp_to_utf8(host), port, false, true);
    return s ? &s->pub : nullptr;
}

static CDECL LDAP_ *tt_cldap_openW(WCHAR *host, ULONG port)
{
    LdapSession *s = session_create(wide_to_utf8(host), port, false, true);
    return s ? &s->pub : nullptr;
}

static CDECL ULONG tt_ldap_connect(LDAP_ *ld, LDAP_TIMEVAL_ *timeout)
{
    LdapSession *s = session_of(ld);
    if (!s) { set_ldap_err(nullptr, LDAP_PARAM_ERROR); return LDAP_PARAM_ERROR; }
    tt::ScopedLock l(s->lock);
    return session_connect_locked(s, timeout);
}

static CDECL ULONG tt_ldap_unbind(LDAP_ *ld)
{
    LdapSession *s = session_of(ld);
    if (!s) { set_ldap_err(nullptr, LDAP_PARAM_ERROR); return LDAP_PARAM_ERROR; }
    {
        tt::ScopedLock l(s->lock);
        if (s->connected && s->sock >= 0) {
            ULONG msgid = s->next_msgid++;
            std::vector<uint8_t> empty;
            std::vector<uint8_t> wire = wrap_ldap_message(msgid, 0x42, empty, {}, true);
            session_send_all_locked(s, wire.data(), wire.size());
        }
    }
    session_destroy(s);
    set_ldap_err(nullptr, LDAP_SUCCESS);
    return LDAP_SUCCESS;
}

static CDECL ULONG tt_ldap_unbind_s(LDAP_ *ld) { return tt_ldap_unbind(ld); }

static CDECL ULONG tt_ldap_startup(LDAP_VERSION_INFO_ *version, HANDLE *instance)
{
    if (version) {
        if (version->lv_size < sizeof(LDAP_VERSION_INFO_)) {
            set_ldap_err(nullptr, LDAP_PARAM_ERROR);
            return LDAP_PARAM_ERROR;
        }
        version->lv_major = 1;
        version->lv_minor = 1;
    }
    if (instance) *instance = (HANDLE)(uintptr_t)0x574C4450u;
    set_ldap_err(nullptr, LDAP_SUCCESS);
    return LDAP_SUCCESS;
}

static CDECL ULONG tt_ldap_cleanup(HANDLE instance)
{
    (void)instance;
    set_ldap_err(nullptr, LDAP_SUCCESS);
    return LDAP_SUCCESS;
}

static CDECL ULONG tt_ldap_set_dbg_flags(ULONG flags)
{
    g_dbg_flags.store(flags, std::memory_order_relaxed);
    return LDAP_SUCCESS;
}

static CDECL ULONG tt_ldap_set_dbg_routine(void *routine)
{
    g_dbg_routine.store(routine, std::memory_order_relaxed);
    return LDAP_SUCCESS;
}

/* ---- Options ---- */

static ULONG get_option_common(LDAP_ *ld, INT option, void *outvalue, bool wide)
{
    if (!outvalue) { set_ldap_err(ld, LDAP_PARAM_ERROR); return LDAP_PARAM_ERROR; }
    LdapSession *s = session_of(ld);
    if (option == LDAP_OPT_API_INFO_) {
        if (wide) {
            auto *ai = (LDAPAPIInfoW_ *)outvalue;
            if (ai->ldapai_info_version != 1) return LDAP_PARAM_ERROR;
            ai->ldapai_api_version = 2004;
            ai->ldapai_protocol_version = LDAP_VERSION3_;
            ai->ldapai_extensions = nullptr;
            ai->ldapai_vendor_name = utf8_to_wide_alloc("Microsoft Corporation.");
            ai->ldapai_vendor_version = 510;
        } else {
            auto *ai = (LDAPAPIInfoA_ *)outvalue;
            if (ai->ldapai_info_version != 1) return LDAP_PARAM_ERROR;
            ai->ldapai_api_version = 2004;
            ai->ldapai_protocol_version = LDAP_VERSION3_;
            ai->ldapai_extensions = nullptr;
            ai->ldapai_vendor_name = utf8_to_acp_alloc("Microsoft Corporation.");
            ai->ldapai_vendor_version = 510;
        }
        return LDAP_SUCCESS;
    }
    if (option == LDAP_OPT_API_FEATURE_INFO_) {
        if (wide) {
            auto *fi = (LDAPAPIFeatureInfoW_ *)outvalue;
            if (fi->ldapaif_info_version != 1) return LDAP_PARAM_ERROR;
            fi->ldapaif_version = 1;
        } else {
            auto *fi = (LDAPAPIFeatureInfoA_ *)outvalue;
            if (fi->ldapaif_info_version != 1) return LDAP_PARAM_ERROR;
            fi->ldapaif_version = 1;
        }
        return LDAP_SUCCESS;
    }
    if (!s) { set_ldap_err(nullptr, LDAP_PARAM_ERROR); return LDAP_PARAM_ERROR; }
    tt::ScopedLock l(s->lock);
    switch (option) {
    case LDAP_OPT_DESC_:                *(ULONG *)outvalue = (ULONG)s->sock; return LDAP_SUCCESS;
    case LDAP_OPT_DEREF_:               *(ULONG *)outvalue = s->pub.ld_deref; return LDAP_SUCCESS;
    case LDAP_OPT_SIZELIMIT_:           *(ULONG *)outvalue = s->pub.ld_sizelimit; return LDAP_SUCCESS;
    case LDAP_OPT_TIMELIMIT_:           *(ULONG *)outvalue = s->pub.ld_timelimit; return LDAP_SUCCESS;
    case LDAP_OPT_REFERRALS_:           *(void **)outvalue = (void *)(uintptr_t)s->referrals; return LDAP_SUCCESS;
    case LDAP_OPT_RESTART_:             *(void **)outvalue = (void *)(uintptr_t)s->restart; return LDAP_SUCCESS;
    case LDAP_OPT_SSL_:                 *(void **)outvalue = (void *)(uintptr_t)(s->use_ssl ? 1 : 0); return LDAP_SUCCESS;
    case LDAP_OPT_REFERRAL_HOP_LIMIT_:  *(ULONG *)outvalue = s->pub.ld_refhoplimit; return LDAP_SUCCESS;
    case LDAP_OPT_PROTOCOL_VERSION_:    *(ULONG *)outvalue = s->pub.ld_version; return LDAP_SUCCESS;
    case LDAP_OPT_ERROR_NUMBER_:        *(ULONG *)outvalue = s->pub.ld_errno; return LDAP_SUCCESS;
    case LDAP_OPT_HOST_NAME_:
        if (wide) *(WCHAR **)outvalue = utf8_to_wide_alloc(s->host);
        else *(char **)outvalue = utf8_to_acp_alloc(s->host);
        return LDAP_SUCCESS;
    case LDAP_OPT_ERROR_STRING_:
    case LDAP_OPT_SERVER_ERROR_:
        if (wide) *(WCHAR **)outvalue = utf8_to_wide_alloc(s->server_error);
        else *(char **)outvalue = utf8_to_acp_alloc(s->server_error);
        return LDAP_SUCCESS;
    case LDAP_OPT_SERVER_EXT_ERROR_:    *(ULONG *)outvalue = tt_LdapMapErrorToWin32(s->pub.ld_errno); return LDAP_SUCCESS;
    case LDAP_OPT_PING_KEEP_ALIVE_:     *(ULONG *)outvalue = s->ping_keep_alive; return LDAP_SUCCESS;
    case LDAP_OPT_PING_WAIT_TIME_:      *(ULONG *)outvalue = s->ping_wait_time; return LDAP_SUCCESS;
    case LDAP_OPT_PING_LIMIT_:          *(ULONG *)outvalue = s->ping_limit; return LDAP_SUCCESS;
    case LDAP_OPT_DNSDOMAIN_NAME_:
        if (wide) *(WCHAR **)outvalue = utf8_to_wide_alloc(s->dns_domain);
        else *(char **)outvalue = utf8_to_acp_alloc(s->dns_domain);
        return LDAP_SUCCESS;
    case LDAP_OPT_GETDSNAME_FLAGS_:     *(ULONG *)outvalue = s->getdsname_flags; return LDAP_SUCCESS;
    case LDAP_OPT_HOST_REACHABLE_:      *(ULONG *)outvalue = s->connected ? 1 : 0; return LDAP_SUCCESS;
    case LDAP_OPT_PROMPT_CREDENTIALS_:  *(ULONG *)outvalue = s->prompt_credentials; return LDAP_SUCCESS;
    case LDAP_OPT_TCP_KEEPALIVE_:       *(ULONG *)outvalue = s->tcp_keepalive; return LDAP_SUCCESS;
    case LDAP_OPT_FAST_CONCURRENT_BIND_:*(ULONG *)outvalue = s->fast_concurrent_bind; return LDAP_SUCCESS;
    case LDAP_OPT_SEND_TIMEOUT_:        *(ULONG *)outvalue = s->send_timeout; return LDAP_SUCCESS;
    case LDAP_OPT_CLIENT_CERTIFICATE_:  *(void **)outvalue = s->client_cert_cb; return LDAP_SUCCESS;
    case LDAP_OPT_SERVER_CERTIFICATE_:  *(void **)outvalue = s->server_cert_cb; return LDAP_SUCCESS;
    case LDAP_OPT_AUTO_RECONNECT_:      *(void **)outvalue = (void *)(uintptr_t)s->auto_reconnect; return LDAP_SUCCESS;
    case LDAP_OPT_SSPI_FLAGS_:          *(ULONG *)outvalue = s->sspi_flags; return LDAP_SUCCESS;
    case LDAP_OPT_SIGN_:                *(ULONG *)outvalue = s->sign; return LDAP_SUCCESS;
    case LDAP_OPT_ENCRYPT_:             *(ULONG *)outvalue = s->encrypt; return LDAP_SUCCESS;
    case LDAP_OPT_SASL_METHOD_:
        if (wide) *(WCHAR **)outvalue = utf8_to_wide_alloc(s->sasl_method);
        else *(char **)outvalue = utf8_to_acp_alloc(s->sasl_method);
        return LDAP_SUCCESS;
    case LDAP_OPT_AREC_EXCLUSIVE_:      *(ULONG *)outvalue = s->arec_exclusive; return LDAP_SUCCESS;
    case LDAP_OPT_ROOTDSE_CACHE_:       *(ULONG *)outvalue = s->rootdse_cache; return LDAP_SUCCESS;
    default:
        set_ldap_err(&s->pub, LDAP_PARAM_ERROR);
        return LDAP_PARAM_ERROR;
    }
}

static ULONG set_option_common(LDAP_ *ld, INT option, const void *invalue, bool wide)
{
    LdapSession *s = session_of(ld);
    if (!s) { set_ldap_err(nullptr, LDAP_PARAM_ERROR); return LDAP_PARAM_ERROR; }
    tt::ScopedLock l(s->lock);
    auto read_bool_opt = [&]() -> ULONG {
        if (invalue == nullptr) return 0;
        if (invalue == (const void *)1) return 1;
        return *(const ULONG *)invalue ? 1 : 0;
    };
    switch (option) {
    case LDAP_OPT_DEREF_:
        if (!invalue) return LDAP_PARAM_ERROR;
        s->pub.ld_deref = *(const ULONG *)invalue;
        return LDAP_SUCCESS;
    case LDAP_OPT_SIZELIMIT_:
        if (!invalue) return LDAP_PARAM_ERROR;
        s->pub.ld_sizelimit = *(const ULONG *)invalue;
        return LDAP_SUCCESS;
    case LDAP_OPT_TIMELIMIT_:
        if (!invalue) return LDAP_PARAM_ERROR;
        s->pub.ld_timelimit = *(const ULONG *)invalue;
        return LDAP_SUCCESS;
    case LDAP_OPT_REFERRALS_:
        if (invalue == nullptr || invalue == (const void *)1) s->referrals = (ULONG)(uintptr_t)invalue;
        else s->referrals = *(const ULONG *)invalue;
        return LDAP_SUCCESS;
    case LDAP_OPT_RESTART_:
        s->restart = read_bool_opt();
        return LDAP_SUCCESS;
    case LDAP_OPT_SSL_:
        s->use_ssl = read_bool_opt() != 0;
        return LDAP_SUCCESS;
    case LDAP_OPT_REFERRAL_HOP_LIMIT_:
        if (!invalue) return LDAP_PARAM_ERROR;
        s->pub.ld_refhoplimit = *(const ULONG *)invalue;
        return LDAP_SUCCESS;
    case LDAP_OPT_PROTOCOL_VERSION_: {
        if (!invalue) return LDAP_PARAM_ERROR;
        ULONG v = *(const ULONG *)invalue;
        if (v != LDAP_VERSION2_ && v != LDAP_VERSION3_) { set_ldap_err(&s->pub, LDAP_PARAM_ERROR); return LDAP_PARAM_ERROR; }
        s->pub.ld_version = v;
        return LDAP_SUCCESS;
    }
    case LDAP_OPT_HOST_NAME_:
        if (!invalue) return LDAP_PARAM_ERROR;
        s->host = wide ? wide_to_utf8(*(const WCHAR *const *)invalue) : acp_to_utf8(*(const char *const *)invalue);
        session_update_host_pub_locked(s);
        return LDAP_SUCCESS;
    case LDAP_OPT_ERROR_NUMBER_:
        if (!invalue) return LDAP_PARAM_ERROR;
        set_ldap_err(&s->pub, *(const ULONG *)invalue);
        return LDAP_SUCCESS;
    case LDAP_OPT_PING_KEEP_ALIVE_:     if (!invalue) return LDAP_PARAM_ERROR; s->ping_keep_alive = *(const ULONG *)invalue; return LDAP_SUCCESS;
    case LDAP_OPT_PING_WAIT_TIME_:      if (!invalue) return LDAP_PARAM_ERROR; s->ping_wait_time = *(const ULONG *)invalue; return LDAP_SUCCESS;
    case LDAP_OPT_PING_LIMIT_:          if (!invalue) return LDAP_PARAM_ERROR; s->ping_limit = *(const ULONG *)invalue; return LDAP_SUCCESS;
    case LDAP_OPT_DNSDOMAIN_NAME_:
        s->dns_domain = invalue ? (wide ? wide_to_utf8((const WCHAR *)invalue) : acp_to_utf8((const char *)invalue)) : "";
        return LDAP_SUCCESS;
    case LDAP_OPT_GETDSNAME_FLAGS_:     if (!invalue) return LDAP_PARAM_ERROR; s->getdsname_flags = *(const ULONG *)invalue; return LDAP_SUCCESS;
    case LDAP_OPT_PROMPT_CREDENTIALS_:  s->prompt_credentials = read_bool_opt(); return LDAP_SUCCESS;
    case LDAP_OPT_TCP_KEEPALIVE_:       if (!invalue) return LDAP_PARAM_ERROR; s->tcp_keepalive = *(const ULONG *)invalue; return LDAP_SUCCESS;
    case LDAP_OPT_FAST_CONCURRENT_BIND_:s->fast_concurrent_bind = read_bool_opt(); return LDAP_SUCCESS;
    case LDAP_OPT_SEND_TIMEOUT_:        if (!invalue) return LDAP_PARAM_ERROR; s->send_timeout = *(const ULONG *)invalue; return LDAP_SUCCESS;
    case LDAP_OPT_CLIENT_CERTIFICATE_:  s->client_cert_cb = (void *)invalue; return LDAP_SUCCESS;
    case LDAP_OPT_SERVER_CERTIFICATE_:  s->server_cert_cb = (void *)invalue; return LDAP_SUCCESS;
    case LDAP_OPT_AUTO_RECONNECT_:      s->auto_reconnect = read_bool_opt(); return LDAP_SUCCESS;
    case LDAP_OPT_SSPI_FLAGS_:          if (!invalue) return LDAP_PARAM_ERROR; s->sspi_flags = *(const ULONG *)invalue; return LDAP_SUCCESS;
    case LDAP_OPT_SIGN_:                s->sign = read_bool_opt(); return LDAP_SUCCESS;
    case LDAP_OPT_ENCRYPT_:             s->encrypt = read_bool_opt(); return LDAP_SUCCESS;
    case LDAP_OPT_SASL_METHOD_:
        s->sasl_method = invalue ? (wide ? wide_to_utf8((const WCHAR *)invalue) : acp_to_utf8((const char *)invalue)) : "";
        return LDAP_SUCCESS;
    case LDAP_OPT_AREC_EXCLUSIVE_:      s->arec_exclusive = read_bool_opt(); return LDAP_SUCCESS;
    case LDAP_OPT_ROOTDSE_CACHE_:       s->rootdse_cache = read_bool_opt(); return LDAP_SUCCESS;
    default:
        set_ldap_err(&s->pub, LDAP_PARAM_ERROR);
        return LDAP_PARAM_ERROR;
    }
}

static CDECL ULONG tt_ldap_get_optionA(LDAP_ *ld, INT option, void *outvalue) { return get_option_common(ld, option, outvalue, false); }
static CDECL ULONG tt_ldap_get_optionW(LDAP_ *ld, INT option, void *outvalue) { return get_option_common(ld, option, outvalue, true); }
static CDECL ULONG tt_ldap_set_optionA(LDAP_ *ld, INT option, void *invalue)  { return set_option_common(ld, option, invalue, false); }
static CDECL ULONG tt_ldap_set_optionW(LDAP_ *ld, INT option, void *invalue)  { return set_option_common(ld, option, invalue, true); }

/* ---- Bind / Simple Bind / SASL Bind ---- */

static CDECL ULONG tt_ldap_bindA(LDAP_ *ld, char *dn, char *cred, ULONG method)
{
    return do_bind(ld, acp_to_utf8(dn), acp_to_utf8(cred), method, "", nullptr, {}, false, nullptr, nullptr);
}
static CDECL ULONG tt_ldap_bindW(LDAP_ *ld, WCHAR *dn, WCHAR *cred, ULONG method)
{
    return do_bind(ld, wide_to_utf8(dn), wide_to_utf8(cred), method, "", nullptr, {}, false, nullptr, nullptr);
}
static CDECL ULONG tt_ldap_bind_sA(LDAP_ *ld, char *dn, char *cred, ULONG method)
{
    return do_bind(ld, acp_to_utf8(dn), acp_to_utf8(cred), method, "", nullptr, {}, true, nullptr, nullptr);
}
static CDECL ULONG tt_ldap_bind_sW(LDAP_ *ld, WCHAR *dn, WCHAR *cred, ULONG method)
{
    return do_bind(ld, wide_to_utf8(dn), wide_to_utf8(cred), method, "", nullptr, {}, true, nullptr, nullptr);
}
static CDECL ULONG tt_ldap_simple_bindA(LDAP_ *ld, char *dn, char *passwd)
{
    return do_bind(ld, acp_to_utf8(dn), acp_to_utf8(passwd), LDAP_AUTH_SIMPLE_, "", nullptr, {}, false, nullptr, nullptr);
}
static CDECL ULONG tt_ldap_simple_bindW(LDAP_ *ld, WCHAR *dn, WCHAR *passwd)
{
    return do_bind(ld, wide_to_utf8(dn), wide_to_utf8(passwd), LDAP_AUTH_SIMPLE_, "", nullptr, {}, false, nullptr, nullptr);
}
static CDECL ULONG tt_ldap_simple_bind_sA(LDAP_ *ld, char *dn, char *passwd)
{
    return do_bind(ld, acp_to_utf8(dn), acp_to_utf8(passwd), LDAP_AUTH_SIMPLE_, "", nullptr, {}, true, nullptr, nullptr);
}
static CDECL ULONG tt_ldap_simple_bind_sW(LDAP_ *ld, WCHAR *dn, WCHAR *passwd)
{
    return do_bind(ld, wide_to_utf8(dn), wide_to_utf8(passwd), LDAP_AUTH_SIMPLE_, "", nullptr, {}, true, nullptr, nullptr);
}
static CDECL ULONG tt_ldap_sasl_bindA(LDAP_ *ld, const char *dn, const char *mech, const BERVAL_ *cred,
                                      LDAPControlA_ **sctrls, LDAPControlA_ **cctrls, INT *msgid)
{
    (void)cctrls;
    ULONG id = 0;
    ULONG rc = do_bind(ld, acp_to_utf8(dn), "", LDAP_AUTH_SASL_, acp_to_utf8(mech), cred, extract_controls_a(sctrls), false, &id, nullptr);
    if (msgid) *msgid = (INT)id;
    return rc;
}
static CDECL ULONG tt_ldap_sasl_bindW(LDAP_ *ld, const WCHAR *dn, const WCHAR *mech, const BERVAL_ *cred,
                                      LDAPControlW_ **sctrls, LDAPControlW_ **cctrls, INT *msgid)
{
    (void)cctrls;
    ULONG id = 0;
    ULONG rc = do_bind(ld, wide_to_utf8(dn), "", LDAP_AUTH_SASL_, wide_to_utf8(mech), cred, extract_controls_w(sctrls), false, &id, nullptr);
    if (msgid) *msgid = (INT)id;
    return rc;
}
static CDECL ULONG tt_ldap_sasl_bind_sA(LDAP_ *ld, const char *dn, const char *mech, const BERVAL_ *cred,
                                        LDAPControlA_ **sctrls, LDAPControlA_ **cctrls, BERVAL_ **srvcred)
{
    (void)cctrls;
    return do_bind(ld, acp_to_utf8(dn), "", LDAP_AUTH_SASL_, acp_to_utf8(mech), cred, extract_controls_a(sctrls), true, nullptr, srvcred);
}
static CDECL ULONG tt_ldap_sasl_bind_sW(LDAP_ *ld, const WCHAR *dn, const WCHAR *mech, const BERVAL_ *cred,
                                        LDAPControlW_ **sctrls, LDAPControlW_ **cctrls, BERVAL_ **srvcred)
{
    (void)cctrls;
    return do_bind(ld, wide_to_utf8(dn), "", LDAP_AUTH_SASL_, wide_to_utf8(mech), cred, extract_controls_w(sctrls), true, nullptr, srvcred);
}

/* ---- Search ---- */

static std::vector<std::string> extract_attrs_a(char **attrs)
{
    std::vector<std::string> out;
    if (attrs) for (size_t i = 0; attrs[i]; i++) out.push_back(acp_to_utf8(attrs[i]));
    return out;
}

static std::vector<std::string> extract_attrs_w(WCHAR **attrs)
{
    std::vector<std::string> out;
    if (attrs) for (size_t i = 0; attrs[i]; i++) out.push_back(wide_to_utf8(attrs[i]));
    return out;
}

static CDECL ULONG tt_ldap_searchA(LDAP_ *ld, char *base, ULONG scope, char *filter, char *attrs[], ULONG attrsonly)
{
    return do_search(ld, acp_to_utf8(base), scope, acp_to_utf8(filter), extract_attrs_a(attrs), attrsonly, {}, nullptr, 0, false, nullptr, nullptr);
}
static CDECL ULONG tt_ldap_searchW(LDAP_ *ld, WCHAR *base, ULONG scope, WCHAR *filter, WCHAR *attrs[], ULONG attrsonly)
{
    return do_search(ld, wide_to_utf8(base), scope, wide_to_utf8(filter), extract_attrs_w(attrs), attrsonly, {}, nullptr, 0, false, nullptr, nullptr);
}
static CDECL ULONG tt_ldap_search_sA(LDAP_ *ld, char *base, ULONG scope, char *filter, char *attrs[], ULONG attrsonly, LDAPMessage_ **res)
{
    return do_search(ld, acp_to_utf8(base), scope, acp_to_utf8(filter), extract_attrs_a(attrs), attrsonly, {}, nullptr, 0, true, nullptr, res);
}
static CDECL ULONG tt_ldap_search_sW(LDAP_ *ld, WCHAR *base, ULONG scope, WCHAR *filter, WCHAR *attrs[], ULONG attrsonly, LDAPMessage_ **res)
{
    return do_search(ld, wide_to_utf8(base), scope, wide_to_utf8(filter), extract_attrs_w(attrs), attrsonly, {}, nullptr, 0, true, nullptr, res);
}
static CDECL ULONG tt_ldap_search_stA(LDAP_ *ld, const char *base, ULONG scope, const char *filter, char *attrs[], ULONG attrsonly, LDAP_TIMEVAL_ *tv, LDAPMessage_ **res)
{
    return do_search(ld, acp_to_utf8(base), scope, acp_to_utf8(filter), extract_attrs_a(attrs), attrsonly, {}, tv, 0, true, nullptr, res);
}
static CDECL ULONG tt_ldap_search_stW(LDAP_ *ld, const WCHAR *base, ULONG scope, const WCHAR *filter, WCHAR *attrs[], ULONG attrsonly, LDAP_TIMEVAL_ *tv, LDAPMessage_ **res)
{
    return do_search(ld, wide_to_utf8(base), scope, wide_to_utf8(filter), extract_attrs_w(attrs), attrsonly, {}, tv, 0, true, nullptr, res);
}
static CDECL ULONG tt_ldap_search_extA(LDAP_ *ld, char *base, ULONG scope, char *filter, char *attrs[], ULONG attrsonly,
                                       LDAPControlA_ **sctrls, LDAPControlA_ **cctrls, ULONG timelimit, ULONG sizelimit, ULONG *msgid)
{
    (void)cctrls;
    LDAP_TIMEVAL_ tv = { (LONG)timelimit, 0 };
    return do_search(ld, acp_to_utf8(base), scope, acp_to_utf8(filter), extract_attrs_a(attrs), attrsonly,
                     extract_controls_a(sctrls), timelimit ? &tv : nullptr, sizelimit, false, msgid, nullptr);
}
static CDECL ULONG tt_ldap_search_extW(LDAP_ *ld, WCHAR *base, ULONG scope, WCHAR *filter, WCHAR *attrs[], ULONG attrsonly,
                                       LDAPControlW_ **sctrls, LDAPControlW_ **cctrls, ULONG timelimit, ULONG sizelimit, ULONG *msgid)
{
    (void)cctrls;
    LDAP_TIMEVAL_ tv = { (LONG)timelimit, 0 };
    return do_search(ld, wide_to_utf8(base), scope, wide_to_utf8(filter), extract_attrs_w(attrs), attrsonly,
                     extract_controls_w(sctrls), timelimit ? &tv : nullptr, sizelimit, false, msgid, nullptr);
}
static CDECL ULONG tt_ldap_search_ext_sA(LDAP_ *ld, char *base, ULONG scope, char *filter, char *attrs[], ULONG attrsonly,
                                         LDAPControlA_ **sctrls, LDAPControlA_ **cctrls, LDAP_TIMEVAL_ *tv, ULONG sizelimit, LDAPMessage_ **res)
{
    (void)cctrls;
    return do_search(ld, acp_to_utf8(base), scope, acp_to_utf8(filter), extract_attrs_a(attrs), attrsonly,
                     extract_controls_a(sctrls), tv, sizelimit, true, nullptr, res);
}
static CDECL ULONG tt_ldap_search_ext_sW(LDAP_ *ld, WCHAR *base, ULONG scope, WCHAR *filter, WCHAR *attrs[], ULONG attrsonly,
                                         LDAPControlW_ **sctrls, LDAPControlW_ **cctrls, LDAP_TIMEVAL_ *tv, ULONG sizelimit, LDAPMessage_ **res)
{
    (void)cctrls;
    return do_search(ld, wide_to_utf8(base), scope, wide_to_utf8(filter), extract_attrs_w(attrs), attrsonly,
                     extract_controls_w(sctrls), tv, sizelimit, true, nullptr, res);
}

/* ---- Add / Modify / Delete / Rename / Compare ---- */

static CDECL ULONG tt_ldap_addA(LDAP_ *ld, char *dn, LDAPModA_ *attrs[]) { return do_add(ld, acp_to_utf8(dn), extract_mods_a(attrs), {}, false, nullptr); }
static CDECL ULONG tt_ldap_addW(LDAP_ *ld, WCHAR *dn, LDAPModW_ *attrs[]) { return do_add(ld, wide_to_utf8(dn), extract_mods_w(attrs), {}, false, nullptr); }
static CDECL ULONG tt_ldap_add_sA(LDAP_ *ld, char *dn, LDAPModA_ *attrs[]) { return do_add(ld, acp_to_utf8(dn), extract_mods_a(attrs), {}, true, nullptr); }
static CDECL ULONG tt_ldap_add_sW(LDAP_ *ld, WCHAR *dn, LDAPModW_ *attrs[]) { return do_add(ld, wide_to_utf8(dn), extract_mods_w(attrs), {}, true, nullptr); }
static CDECL ULONG tt_ldap_add_extA(LDAP_ *ld, char *dn, LDAPModA_ *attrs[], LDAPControlA_ **sc, LDAPControlA_ **cc, ULONG *id) { (void)cc; return do_add(ld, acp_to_utf8(dn), extract_mods_a(attrs), extract_controls_a(sc), false, id); }
static CDECL ULONG tt_ldap_add_extW(LDAP_ *ld, WCHAR *dn, LDAPModW_ *attrs[], LDAPControlW_ **sc, LDAPControlW_ **cc, ULONG *id) { (void)cc; return do_add(ld, wide_to_utf8(dn), extract_mods_w(attrs), extract_controls_w(sc), false, id); }
static CDECL ULONG tt_ldap_add_ext_sA(LDAP_ *ld, char *dn, LDAPModA_ *attrs[], LDAPControlA_ **sc, LDAPControlA_ **cc) { (void)cc; return do_add(ld, acp_to_utf8(dn), extract_mods_a(attrs), extract_controls_a(sc), true, nullptr); }
static CDECL ULONG tt_ldap_add_ext_sW(LDAP_ *ld, WCHAR *dn, LDAPModW_ *attrs[], LDAPControlW_ **sc, LDAPControlW_ **cc) { (void)cc; return do_add(ld, wide_to_utf8(dn), extract_mods_w(attrs), extract_controls_w(sc), true, nullptr); }

static CDECL ULONG tt_ldap_modifyA(LDAP_ *ld, char *dn, LDAPModA_ *mods[]) { return do_modify(ld, acp_to_utf8(dn), extract_mods_a(mods), {}, false, nullptr); }
static CDECL ULONG tt_ldap_modifyW(LDAP_ *ld, WCHAR *dn, LDAPModW_ *mods[]) { return do_modify(ld, wide_to_utf8(dn), extract_mods_w(mods), {}, false, nullptr); }
static CDECL ULONG tt_ldap_modify_sA(LDAP_ *ld, char *dn, LDAPModA_ *mods[]) { return do_modify(ld, acp_to_utf8(dn), extract_mods_a(mods), {}, true, nullptr); }
static CDECL ULONG tt_ldap_modify_sW(LDAP_ *ld, WCHAR *dn, LDAPModW_ *mods[]) { return do_modify(ld, wide_to_utf8(dn), extract_mods_w(mods), {}, true, nullptr); }
static CDECL ULONG tt_ldap_modify_extA(LDAP_ *ld, char *dn, LDAPModA_ *mods[], LDAPControlA_ **sc, LDAPControlA_ **cc, ULONG *id) { (void)cc; return do_modify(ld, acp_to_utf8(dn), extract_mods_a(mods), extract_controls_a(sc), false, id); }
static CDECL ULONG tt_ldap_modify_extW(LDAP_ *ld, WCHAR *dn, LDAPModW_ *mods[], LDAPControlW_ **sc, LDAPControlW_ **cc, ULONG *id) { (void)cc; return do_modify(ld, wide_to_utf8(dn), extract_mods_w(mods), extract_controls_w(sc), false, id); }
static CDECL ULONG tt_ldap_modify_ext_sA(LDAP_ *ld, char *dn, LDAPModA_ *mods[], LDAPControlA_ **sc, LDAPControlA_ **cc) { (void)cc; return do_modify(ld, acp_to_utf8(dn), extract_mods_a(mods), extract_controls_a(sc), true, nullptr); }
static CDECL ULONG tt_ldap_modify_ext_sW(LDAP_ *ld, WCHAR *dn, LDAPModW_ *mods[], LDAPControlW_ **sc, LDAPControlW_ **cc) { (void)cc; return do_modify(ld, wide_to_utf8(dn), extract_mods_w(mods), extract_controls_w(sc), true, nullptr); }

static CDECL ULONG tt_ldap_deleteA(LDAP_ *ld, char *dn) { return do_delete(ld, acp_to_utf8(dn), {}, false, nullptr); }
static CDECL ULONG tt_ldap_deleteW(LDAP_ *ld, WCHAR *dn) { return do_delete(ld, wide_to_utf8(dn), {}, false, nullptr); }
static CDECL ULONG tt_ldap_delete_sA(LDAP_ *ld, char *dn) { return do_delete(ld, acp_to_utf8(dn), {}, true, nullptr); }
static CDECL ULONG tt_ldap_delete_sW(LDAP_ *ld, WCHAR *dn) { return do_delete(ld, wide_to_utf8(dn), {}, true, nullptr); }
static CDECL ULONG tt_ldap_delete_extA(LDAP_ *ld, char *dn, LDAPControlA_ **sc, LDAPControlA_ **cc, ULONG *id) { (void)cc; return do_delete(ld, acp_to_utf8(dn), extract_controls_a(sc), false, id); }
static CDECL ULONG tt_ldap_delete_extW(LDAP_ *ld, WCHAR *dn, LDAPControlW_ **sc, LDAPControlW_ **cc, ULONG *id) { (void)cc; return do_delete(ld, wide_to_utf8(dn), extract_controls_w(sc), false, id); }
static CDECL ULONG tt_ldap_delete_ext_sA(LDAP_ *ld, char *dn, LDAPControlA_ **sc, LDAPControlA_ **cc) { (void)cc; return do_delete(ld, acp_to_utf8(dn), extract_controls_a(sc), true, nullptr); }
static CDECL ULONG tt_ldap_delete_ext_sW(LDAP_ *ld, WCHAR *dn, LDAPControlW_ **sc, LDAPControlW_ **cc) { (void)cc; return do_delete(ld, wide_to_utf8(dn), extract_controls_w(sc), true, nullptr); }

static CDECL ULONG tt_ldap_modrdnA(LDAP_ *ld, char *dn, char *newrdn) { return do_rename(ld, acp_to_utf8(dn), acp_to_utf8(newrdn), "", false, true, {}, false, nullptr); }
static CDECL ULONG tt_ldap_modrdnW(LDAP_ *ld, WCHAR *dn, WCHAR *newrdn) { return do_rename(ld, wide_to_utf8(dn), wide_to_utf8(newrdn), "", false, true, {}, false, nullptr); }
static CDECL ULONG tt_ldap_modrdn_sA(LDAP_ *ld, char *dn, char *newrdn) { return do_rename(ld, acp_to_utf8(dn), acp_to_utf8(newrdn), "", false, true, {}, true, nullptr); }
static CDECL ULONG tt_ldap_modrdn_sW(LDAP_ *ld, WCHAR *dn, WCHAR *newrdn) { return do_rename(ld, wide_to_utf8(dn), wide_to_utf8(newrdn), "", false, true, {}, true, nullptr); }
static CDECL ULONG tt_ldap_modrdn2A(LDAP_ *ld, char *dn, char *newrdn, INT del) { return do_rename(ld, acp_to_utf8(dn), acp_to_utf8(newrdn), "", false, del != 0, {}, false, nullptr); }
static CDECL ULONG tt_ldap_modrdn2W(LDAP_ *ld, WCHAR *dn, WCHAR *newrdn, INT del) { return do_rename(ld, wide_to_utf8(dn), wide_to_utf8(newrdn), "", false, del != 0, {}, false, nullptr); }
static CDECL ULONG tt_ldap_modrdn2_sA(LDAP_ *ld, char *dn, char *newrdn, INT del) { return do_rename(ld, acp_to_utf8(dn), acp_to_utf8(newrdn), "", false, del != 0, {}, true, nullptr); }
static CDECL ULONG tt_ldap_modrdn2_sW(LDAP_ *ld, WCHAR *dn, WCHAR *newrdn, INT del) { return do_rename(ld, wide_to_utf8(dn), wide_to_utf8(newrdn), "", false, del != 0, {}, true, nullptr); }
static CDECL ULONG tt_ldap_rename_extA(LDAP_ *ld, char *dn, char *newrdn, char *newparent, INT del, LDAPControlA_ **sc, LDAPControlA_ **cc, ULONG *id) { (void)cc; return do_rename(ld, acp_to_utf8(dn), acp_to_utf8(newrdn), acp_to_utf8(newparent), newparent != nullptr, del != 0, extract_controls_a(sc), false, id); }
static CDECL ULONG tt_ldap_rename_extW(LDAP_ *ld, WCHAR *dn, WCHAR *newrdn, WCHAR *newparent, INT del, LDAPControlW_ **sc, LDAPControlW_ **cc, ULONG *id) { (void)cc; return do_rename(ld, wide_to_utf8(dn), wide_to_utf8(newrdn), wide_to_utf8(newparent), newparent != nullptr, del != 0, extract_controls_w(sc), false, id); }
static CDECL ULONG tt_ldap_rename_ext_sA(LDAP_ *ld, char *dn, char *newrdn, char *newparent, INT del, LDAPControlA_ **sc, LDAPControlA_ **cc) { (void)cc; return do_rename(ld, acp_to_utf8(dn), acp_to_utf8(newrdn), acp_to_utf8(newparent), newparent != nullptr, del != 0, extract_controls_a(sc), true, nullptr); }
static CDECL ULONG tt_ldap_rename_ext_sW(LDAP_ *ld, WCHAR *dn, WCHAR *newrdn, WCHAR *newparent, INT del, LDAPControlW_ **sc, LDAPControlW_ **cc) { (void)cc; return do_rename(ld, wide_to_utf8(dn), wide_to_utf8(newrdn), wide_to_utf8(newparent), newparent != nullptr, del != 0, extract_controls_w(sc), true, nullptr); }

static std::vector<uint8_t> cmp_val_a(const char *v, const BERVAL_ *bv)
{
    if (bv && bv->bv_val && bv->bv_len) return std::vector<uint8_t>((const uint8_t *)bv->bv_val, (const uint8_t *)bv->bv_val + bv->bv_len);
    std::string u = acp_to_utf8(v);
    return std::vector<uint8_t>(u.begin(), u.end());
}
static std::vector<uint8_t> cmp_val_w(const WCHAR *v, const BERVAL_ *bv)
{
    if (bv && bv->bv_val && bv->bv_len) return std::vector<uint8_t>((const uint8_t *)bv->bv_val, (const uint8_t *)bv->bv_val + bv->bv_len);
    std::string u = wide_to_utf8(v);
    return std::vector<uint8_t>(u.begin(), u.end());
}

static CDECL ULONG tt_ldap_compareA(LDAP_ *ld, char *dn, char *attr, char *val) { return do_compare(ld, acp_to_utf8(dn), acp_to_utf8(attr), cmp_val_a(val, nullptr), {}, false, nullptr); }
static CDECL ULONG tt_ldap_compareW(LDAP_ *ld, WCHAR *dn, WCHAR *attr, WCHAR *val) { return do_compare(ld, wide_to_utf8(dn), wide_to_utf8(attr), cmp_val_w(val, nullptr), {}, false, nullptr); }
static CDECL ULONG tt_ldap_compare_sA(LDAP_ *ld, char *dn, char *attr, char *val) { return do_compare(ld, acp_to_utf8(dn), acp_to_utf8(attr), cmp_val_a(val, nullptr), {}, true, nullptr); }
static CDECL ULONG tt_ldap_compare_sW(LDAP_ *ld, WCHAR *dn, WCHAR *attr, WCHAR *val) { return do_compare(ld, wide_to_utf8(dn), wide_to_utf8(attr), cmp_val_w(val, nullptr), {}, true, nullptr); }
static CDECL ULONG tt_ldap_compare_extA(LDAP_ *ld, char *dn, char *attr, char *val, BERVAL_ *data, LDAPControlA_ **sc, LDAPControlA_ **cc, ULONG *id) { (void)cc; return do_compare(ld, acp_to_utf8(dn), acp_to_utf8(attr), cmp_val_a(val, data), extract_controls_a(sc), false, id); }
static CDECL ULONG tt_ldap_compare_extW(LDAP_ *ld, WCHAR *dn, WCHAR *attr, WCHAR *val, BERVAL_ *data, LDAPControlW_ **sc, LDAPControlW_ **cc, ULONG *id) { (void)cc; return do_compare(ld, wide_to_utf8(dn), wide_to_utf8(attr), cmp_val_w(val, data), extract_controls_w(sc), false, id); }
static CDECL ULONG tt_ldap_compare_ext_sA(LDAP_ *ld, char *dn, char *attr, char *val, BERVAL_ *data, LDAPControlA_ **sc, LDAPControlA_ **cc) { (void)cc; return do_compare(ld, acp_to_utf8(dn), acp_to_utf8(attr), cmp_val_a(val, data), extract_controls_a(sc), true, nullptr); }
static CDECL ULONG tt_ldap_compare_ext_sW(LDAP_ *ld, WCHAR *dn, WCHAR *attr, WCHAR *val, BERVAL_ *data, LDAPControlW_ **sc, LDAPControlW_ **cc) { (void)cc; return do_compare(ld, wide_to_utf8(dn), wide_to_utf8(attr), cmp_val_w(val, data), extract_controls_w(sc), true, nullptr); }

/* ---- Abandon / Extended Op / StartTLS / StopTLS ---- */

static CDECL ULONG tt_ldap_abandon(LDAP_ *ld, ULONG msgid)
{
    LdapSession *s = session_of(ld);
    if (!s) { set_ldap_err(nullptr, LDAP_PARAM_ERROR); return LDAP_PARAM_ERROR; }
    tt::ScopedLock l(s->lock);
    auto it = s->pending.find(msgid);
    if (it != s->pending.end()) {
        free_ldap_msg_chain(it->second);
        s->pending.erase(it);
    }
    if (s->connected && s->sock >= 0) {
        ULONG aid = s->next_msgid++;
        std::vector<uint8_t> op;
        ber_encode_int_bytes(op, (int64_t)msgid);
        /* AbandonRequest [APPLICATION 16] IMPLICIT MessageID (primitive 0x50) */
        std::vector<uint8_t> body;
        ber_write_int(body, 0x02, (int64_t)aid);
        body.push_back(0x50);
        body.insert(body.end(), op.begin(), op.end());
        std::vector<uint8_t> wire;
        ber_wrap_constructed(wire, 0x30, body);
        session_send_all_locked(s, wire.data(), wire.size());
    }
    set_ldap_err(&s->pub, LDAP_SUCCESS);
    return LDAP_SUCCESS;
}

static CDECL ULONG tt_ldap_close_extended_op(LDAP_ *ld, ULONG msgid)
{
    return tt_ldap_abandon(ld, msgid);
}

static CDECL ULONG tt_ldap_extended_operationA(LDAP_ *ld, char *oid, BERVAL_ *data, LDAPControlA_ **sc, LDAPControlA_ **cc, ULONG *id)
{
    (void)cc;
    return do_extended_op(ld, acp_to_utf8(oid), data, extract_controls_a(sc), false, id, nullptr, nullptr);
}

static CDECL ULONG tt_ldap_extended_operationW(LDAP_ *ld, WCHAR *oid, BERVAL_ *data, LDAPControlW_ **sc, LDAPControlW_ **cc, ULONG *id)
{
    (void)cc;
    return do_extended_op(ld, wide_to_utf8(oid), data, extract_controls_w(sc), false, id, nullptr, nullptr);
}

static CDECL ULONG tt_ldap_extended_operation_sA(LDAP_ *ld, char *oid, BERVAL_ *data, LDAPControlA_ **sc, LDAPControlA_ **cc, char **ret_oid, BERVAL_ **ret_data)
{
    (void)cc;
    std::string roid;
    ULONG rc = do_extended_op(ld, acp_to_utf8(oid), data, extract_controls_a(sc), true, nullptr, &roid, ret_data);
    if (ret_oid) *ret_oid = roid.empty() ? nullptr : utf8_to_acp_alloc(roid);
    return rc;
}

static CDECL ULONG tt_ldap_extended_operation_sW(LDAP_ *ld, WCHAR *oid, BERVAL_ *data, LDAPControlW_ **sc, LDAPControlW_ **cc, WCHAR **ret_oid, BERVAL_ **ret_data)
{
    (void)cc;
    std::string roid;
    ULONG rc = do_extended_op(ld, wide_to_utf8(oid), data, extract_controls_w(sc), true, nullptr, &roid, ret_data);
    if (ret_oid) *ret_oid = roid.empty() ? nullptr : utf8_to_wide_alloc(roid);
    return rc;
}

static ULONG do_start_tls(LDAP_ *ld, ULONG *srv_ret, LDAPMessage_ **result, const std::vector<ParsedControl> &ctrls)
{
    if (srv_ret) *srv_ret = LDAP_SUCCESS;
    if (result) *result = nullptr;
    LdapSession *s = session_of(ld);
    if (!s) { set_ldap_err(nullptr, LDAP_PARAM_ERROR); return LDAP_PARAM_ERROR; }
    tt::ScopedLock l(s->lock);
    if (s->ssl) { set_ldap_err(&s->pub, LDAP_LOCAL_ERROR); return LDAP_LOCAL_ERROR; }
    LDAPMessage_ *msg = nullptr;
    ULONG rc = do_extended_op(ld, OID_START_TLS, nullptr, ctrls, true, nullptr, nullptr, nullptr, &msg);
    if (srv_ret) *srv_ret = rc;
    if (result) *result = msg;
    else free_ldap_msg_chain(msg);
    if (rc != LDAP_SUCCESS) return rc;
    rc = session_upgrade_tls_locked(s, s->host);
    set_ldap_err(&s->pub, rc);
    return rc;
}

static CDECL ULONG tt_ldap_start_tls_sA(LDAP_ *ld, ULONG *srv_ret, LDAPMessage_ **result, LDAPControlA_ **sc, LDAPControlA_ **cc)
{
    (void)cc;
    return do_start_tls(ld, srv_ret, result, extract_controls_a(sc));
}

static CDECL ULONG tt_ldap_start_tls_sW(LDAP_ *ld, ULONG *srv_ret, LDAPMessage_ **result, LDAPControlW_ **sc, LDAPControlW_ **cc)
{
    (void)cc;
    return do_start_tls(ld, srv_ret, result, extract_controls_w(sc));
}

static CDECL BOOLEAN tt_ldap_stop_tls_s(LDAP_ *ld)
{
    LdapSession *s = session_of(ld);
    if (!s) { set_ldap_err(nullptr, LDAP_PARAM_ERROR); return FALSE; }
    tt::ScopedLock l(s->lock);
    if (!s->ssl) return TRUE;
    SSL_shutdown(s->ssl);
    SSL_free(s->ssl);
    s->ssl = nullptr;
    if (s->ssl_ctx) { SSL_CTX_free(s->ssl_ctx); s->ssl_ctx = nullptr; }
    s->use_ssl = false;
    return TRUE;
}

/* ---- Result retrieval & message traversal ---- */

static CDECL ULONG tt_ldap_result(LDAP_ *ld, ULONG msgid, ULONG all, LDAP_TIMEVAL_ *tv, LDAPMessage_ **res)
{
    (void)all; (void)tv;
    if (res) *res = nullptr;
    LdapSession *s = session_of(ld);
    if (!s || !res) { set_ldap_err(ld, LDAP_PARAM_ERROR); return ~0u; }
    tt::ScopedLock l(s->lock);
    LDAPMessage_ *m = nullptr;
    if (msgid == ~0u) {
        if (!s->pending.empty()) {
            auto it = s->pending.begin();
            m = it->second;
            s->pending.erase(it);
        }
    } else {
        auto it = s->pending.find(msgid);
        if (it != s->pending.end()) {
            m = it->second;
            s->pending.erase(it);
        }
    }
    if (!m) return 0; /* timeout / no pending result */
    *res = m;
    /* Return last message's type in the chain (e.g. LDAP_RES_SEARCH_RESULT) or first if single */
    LDAPMessage_ *cur = m;
    while (cur->lm_chain) cur = cur->lm_chain;
    return cur->lm_msgtype;
}

static CDECL ULONG tt_ldap_msgfree(LDAPMessage_ *res)
{
    if (!res) return LDAP_SUCCESS;
    ULONG t = res->lm_msgtype;
    free_ldap_msg_chain(res);
    return t;
}

static CDECL ULONG tt_ldap_result2error(LDAP_ *ld, LDAPMessage_ *res, ULONG freeit)
{
    if (!res) { set_ldap_err(ld, LDAP_PARAM_ERROR); return LDAP_PARAM_ERROR; }
    LDAPMessage_ *cur = res;
    while (cur->lm_chain && (cur->lm_msgtype == LDAP_RES_SEARCH_ENTRY_ || cur->lm_msgtype == LDAP_RES_REFERRAL_))
        cur = cur->lm_chain;
    ULONG rc = cur->lm_returncode;
    set_ldap_err(ld, rc);
    if (freeit) free_ldap_msg_chain(res);
    return rc;
}

static CDECL LDAP_ *tt_ldap_conn_from_msg(LDAP_ *ld, LDAPMessage_ *res)
{
    if (!res) { set_ldap_err(ld, LDAP_PARAM_ERROR); return nullptr; }
    return res->Connection ? res->Connection : ld;
}

static CDECL ULONG tt_ldap_count_entries(LDAP_ *ld, LDAPMessage_ *res)
{
    (void)ld;
    ULONG n = 0;
    for (LDAPMessage_ *m = res; m; m = m->lm_chain)
        if (m->lm_msgtype == LDAP_RES_SEARCH_ENTRY_) n++;
    return n;
}

static CDECL LDAPMessage_ *tt_ldap_first_entry(LDAP_ *ld, LDAPMessage_ *res)
{
    (void)ld;
    for (LDAPMessage_ *m = res; m; m = m->lm_chain)
        if (m->lm_msgtype == LDAP_RES_SEARCH_ENTRY_) return m;
    return nullptr;
}

static CDECL LDAPMessage_ *tt_ldap_next_entry(LDAP_ *ld, LDAPMessage_ *entry)
{
    (void)ld;
    if (!entry) return nullptr;
    for (LDAPMessage_ *m = entry->lm_chain; m; m = m->lm_chain)
        if (m->lm_msgtype == LDAP_RES_SEARCH_ENTRY_) return m;
    return nullptr;
}

static CDECL ULONG tt_ldap_count_references(LDAP_ *ld, LDAPMessage_ *res)
{
    (void)ld;
    ULONG n = 0;
    for (LDAPMessage_ *m = res; m; m = m->lm_chain)
        if (m->lm_msgtype == LDAP_RES_REFERRAL_) n++;
    return n;
}

static CDECL LDAPMessage_ *tt_ldap_first_reference(LDAP_ *ld, LDAPMessage_ *res)
{
    (void)ld;
    for (LDAPMessage_ *m = res; m; m = m->lm_chain)
        if (m->lm_msgtype == LDAP_RES_REFERRAL_) return m;
    return nullptr;
}

static CDECL LDAPMessage_ *tt_ldap_next_reference(LDAP_ *ld, LDAPMessage_ *entry)
{
    (void)ld;
    if (!entry) return nullptr;
    for (LDAPMessage_ *m = entry->lm_chain; m; m = m->lm_chain)
        if (m->lm_msgtype == LDAP_RES_REFERRAL_) return m;
    return nullptr;
}

static CDECL char *tt_ldap_get_dnA(LDAP_ *ld, LDAPMessage_ *entry)
{
    (void)ld;
    if (!entry || !entry->lm_ber) return nullptr;
    return utf8_to_acp_alloc(((MsgData *)entry->lm_ber)->dn);
}

static CDECL WCHAR *tt_ldap_get_dnW(LDAP_ *ld, LDAPMessage_ *entry)
{
    (void)ld;
    if (!entry || !entry->lm_ber) return nullptr;
    return utf8_to_wide_alloc(((MsgData *)entry->lm_ber)->dn);
}

static CDECL char *tt_ldap_first_attributeA(LDAP_ *ld, LDAPMessage_ *entry, BerElement_ **ptr)
{
    (void)ld;
    if (ptr) *ptr = nullptr;
    if (!entry || !entry->lm_ber) return nullptr;
    auto *md = (MsgData *)entry->lm_ber;
    if (md->attrs.empty()) return nullptr;
    if (ptr) {
        BerImpl *b = new (std::nothrow) BerImpl();
        if (b) { b->is_attr_iter = true; b->attr_idx = 1; *ptr = ber_wrap(b); }
    }
    return utf8_to_acp_alloc(md->attrs[0].name);
}

static CDECL WCHAR *tt_ldap_first_attributeW(LDAP_ *ld, LDAPMessage_ *entry, BerElement_ **ptr)
{
    (void)ld;
    if (ptr) *ptr = nullptr;
    if (!entry || !entry->lm_ber) return nullptr;
    auto *md = (MsgData *)entry->lm_ber;
    if (md->attrs.empty()) return nullptr;
    if (ptr) {
        BerImpl *b = new (std::nothrow) BerImpl();
        if (b) { b->is_attr_iter = true; b->attr_idx = 1; *ptr = ber_wrap(b); }
    }
    return utf8_to_wide_alloc(md->attrs[0].name);
}

static CDECL char *tt_ldap_next_attributeA(LDAP_ *ld, LDAPMessage_ *entry, BerElement_ *ptr)
{
    (void)ld;
    BerImpl *b = ber_impl(ptr);
    if (!entry || !entry->lm_ber || !b || !b->is_attr_iter) return nullptr;
    auto *md = (MsgData *)entry->lm_ber;
    if (b->attr_idx >= md->attrs.size()) return nullptr;
    return utf8_to_acp_alloc(md->attrs[b->attr_idx++].name);
}

static CDECL WCHAR *tt_ldap_next_attributeW(LDAP_ *ld, LDAPMessage_ *entry, BerElement_ *ptr)
{
    (void)ld;
    BerImpl *b = ber_impl(ptr);
    if (!entry || !entry->lm_ber || !b || !b->is_attr_iter) return nullptr;
    auto *md = (MsgData *)entry->lm_ber;
    if (b->attr_idx >= md->attrs.size()) return nullptr;
    return utf8_to_wide_alloc(md->attrs[b->attr_idx++].name);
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
    if (!entry || !entry->lm_ber || !attr) return nullptr;
    const ParsedAttr *pa = find_attr_ci((MsgData *)entry->lm_ber, acp_to_utf8(attr));
    if (!pa || pa->vals.empty()) return nullptr;
    char **arr = (char **)calloc(pa->vals.size() + 1, sizeof(char *));
    if (!arr) return nullptr;
    for (size_t i = 0; i < pa->vals.size(); i++) {
        std::string u((const char *)pa->vals[i].data(), pa->vals[i].size());
        arr[i] = utf8_to_acp_alloc(u);
    }
    return arr;
}

static CDECL WCHAR **tt_ldap_get_valuesW(LDAP_ *ld, LDAPMessage_ *entry, WCHAR *attr)
{
    (void)ld;
    if (!entry || !entry->lm_ber || !attr) return nullptr;
    const ParsedAttr *pa = find_attr_ci((MsgData *)entry->lm_ber, wide_to_utf8(attr));
    if (!pa || pa->vals.empty()) return nullptr;
    WCHAR **arr = (WCHAR **)calloc(pa->vals.size() + 1, sizeof(WCHAR *));
    if (!arr) return nullptr;
    for (size_t i = 0; i < pa->vals.size(); i++) {
        std::string u((const char *)pa->vals[i].data(), pa->vals[i].size());
        arr[i] = utf8_to_wide_alloc(u);
    }
    return arr;
}

static CDECL BERVAL_ **tt_ldap_get_values_lenA(LDAP_ *ld, LDAPMessage_ *entry, char *attr)
{
    (void)ld;
    if (!entry || !entry->lm_ber || !attr) return nullptr;
    const ParsedAttr *pa = find_attr_ci((MsgData *)entry->lm_ber, acp_to_utf8(attr));
    if (!pa || pa->vals.empty()) return nullptr;
    BERVAL_ **arr = (BERVAL_ **)calloc(pa->vals.size() + 1, sizeof(BERVAL_ *));
    if (!arr) return nullptr;
    for (size_t i = 0; i < pa->vals.size(); i++)
        arr[i] = alloc_berval(pa->vals[i].data(), pa->vals[i].size());
    return arr;
}

static CDECL BERVAL_ **tt_ldap_get_values_lenW(LDAP_ *ld, LDAPMessage_ *entry, WCHAR *attr)
{
    (void)ld;
    if (!entry || !entry->lm_ber || !attr) return nullptr;
    const ParsedAttr *pa = find_attr_ci((MsgData *)entry->lm_ber, wide_to_utf8(attr));
    if (!pa || pa->vals.empty()) return nullptr;
    BERVAL_ **arr = (BERVAL_ **)calloc(pa->vals.size() + 1, sizeof(BERVAL_ *));
    if (!arr) return nullptr;
    for (size_t i = 0; i < pa->vals.size(); i++)
        arr[i] = alloc_berval(pa->vals[i].data(), pa->vals[i].size());
    return arr;
}

/* ---- Result & Reference Parsing ---- */

static CDECL ULONG tt_ldap_parse_resultA(LDAP_ *ld, LDAPMessage_ *res, ULONG *retcode, char **matched,
                                         char **errmsg, char ***referrals, LDAPControlA_ ***sctrls, BOOLEAN freeit)
{
    if (!res) { set_ldap_err(ld, LDAP_PARAM_ERROR); return LDAP_PARAM_ERROR; }
    LDAPMessage_ *cur = res;
    while (cur->lm_chain && (cur->lm_msgtype == LDAP_RES_SEARCH_ENTRY_ || cur->lm_msgtype == LDAP_RES_REFERRAL_))
        cur = cur->lm_chain;
    auto *md = (MsgData *)cur->lm_ber;
    if (!md) { set_ldap_err(ld, LDAP_DECODING_ERROR); return LDAP_DECODING_ERROR; }
    if (retcode) *retcode = md->result_code;
    if (matched) *matched = md->matched_dn.empty() ? nullptr : utf8_to_acp_alloc(md->matched_dn);
    if (errmsg) *errmsg = md->error_msg.empty() ? nullptr : utf8_to_acp_alloc(md->error_msg);
    if (referrals) {
        if (md->referrals.empty()) *referrals = nullptr;
        else {
            char **arr = (char **)calloc(md->referrals.size() + 1, sizeof(char *));
            for (size_t i = 0; arr && i < md->referrals.size(); i++) arr[i] = utf8_to_acp_alloc(md->referrals[i]);
            *referrals = arr;
        }
    }
    if (sctrls) {
        if (md->controls.empty()) *sctrls = nullptr;
        else {
            auto **arr = (LDAPControlA_ **)calloc(md->controls.size() + 1, sizeof(LDAPControlA_ *));
            for (size_t i = 0; arr && i < md->controls.size(); i++)
                arr[i] = make_control_a(md->controls[i].oid, md->controls[i].value, md->controls[i].critical ? 1 : 0);
            *sctrls = arr;
        }
    }
    if (freeit) free_ldap_msg_chain(res);
    set_ldap_err(ld, LDAP_SUCCESS);
    return LDAP_SUCCESS;
}

static CDECL ULONG tt_ldap_parse_resultW(LDAP_ *ld, LDAPMessage_ *res, ULONG *retcode, WCHAR **matched,
                                         WCHAR **errmsg, WCHAR ***referrals, LDAPControlW_ ***sctrls, BOOLEAN freeit)
{
    if (!res) { set_ldap_err(ld, LDAP_PARAM_ERROR); return LDAP_PARAM_ERROR; }
    LDAPMessage_ *cur = res;
    while (cur->lm_chain && (cur->lm_msgtype == LDAP_RES_SEARCH_ENTRY_ || cur->lm_msgtype == LDAP_RES_REFERRAL_))
        cur = cur->lm_chain;
    auto *md = (MsgData *)cur->lm_ber;
    if (!md) { set_ldap_err(ld, LDAP_DECODING_ERROR); return LDAP_DECODING_ERROR; }
    if (retcode) *retcode = md->result_code;
    if (matched) *matched = md->matched_dn.empty() ? nullptr : utf8_to_wide_alloc(md->matched_dn);
    if (errmsg) *errmsg = md->error_msg.empty() ? nullptr : utf8_to_wide_alloc(md->error_msg);
    if (referrals) {
        if (md->referrals.empty()) *referrals = nullptr;
        else {
            WCHAR **arr = (WCHAR **)calloc(md->referrals.size() + 1, sizeof(WCHAR *));
            for (size_t i = 0; arr && i < md->referrals.size(); i++) arr[i] = utf8_to_wide_alloc(md->referrals[i]);
            *referrals = arr;
        }
    }
    if (sctrls) {
        if (md->controls.empty()) *sctrls = nullptr;
        else {
            auto **arr = (LDAPControlW_ **)calloc(md->controls.size() + 1, sizeof(LDAPControlW_ *));
            for (size_t i = 0; arr && i < md->controls.size(); i++)
                arr[i] = make_control_w(md->controls[i].oid, md->controls[i].value, md->controls[i].critical ? 1 : 0);
            *sctrls = arr;
        }
    }
    if (freeit) free_ldap_msg_chain(res);
    set_ldap_err(ld, LDAP_SUCCESS);
    return LDAP_SUCCESS;
}

static CDECL ULONG tt_ldap_parse_referenceA(LDAP_ *ld, LDAPMessage_ *msg, char ***referrals)
{
    if (!msg || !msg->lm_ber || !referrals) { set_ldap_err(ld, LDAP_PARAM_ERROR); return LDAP_PARAM_ERROR; }
    auto *md = (MsgData *)msg->lm_ber;
    if (md->referrals.empty()) { *referrals = nullptr; return LDAP_SUCCESS; }
    char **arr = (char **)calloc(md->referrals.size() + 1, sizeof(char *));
    if (!arr) return LDAP_NO_MEMORY;
    for (size_t i = 0; i < md->referrals.size(); i++) arr[i] = utf8_to_acp_alloc(md->referrals[i]);
    *referrals = arr;
    return LDAP_SUCCESS;
}

static CDECL ULONG tt_ldap_parse_referenceW(LDAP_ *ld, LDAPMessage_ *msg, WCHAR ***referrals)
{
    if (!msg || !msg->lm_ber || !referrals) { set_ldap_err(ld, LDAP_PARAM_ERROR); return LDAP_PARAM_ERROR; }
    auto *md = (MsgData *)msg->lm_ber;
    if (md->referrals.empty()) { *referrals = nullptr; return LDAP_SUCCESS; }
    WCHAR **arr = (WCHAR **)calloc(md->referrals.size() + 1, sizeof(WCHAR *));
    if (!arr) return LDAP_NO_MEMORY;
    for (size_t i = 0; i < md->referrals.size(); i++) arr[i] = utf8_to_wide_alloc(md->referrals[i]);
    *referrals = arr;
    return LDAP_SUCCESS;
}

static CDECL ULONG tt_ldap_parse_extended_resultA(LDAP_ *ld, LDAPMessage_ *res, char **oid, BERVAL_ **data, BOOLEAN freeit)
{
    if (!res || !res->lm_ber) { set_ldap_err(ld, LDAP_PARAM_ERROR); return LDAP_PARAM_ERROR; }
    auto *md = (MsgData *)res->lm_ber;
    if (oid) *oid = md->ext_oid.empty() ? nullptr : utf8_to_acp_alloc(md->ext_oid);
    if (data) *data = md->has_ext_val ? alloc_berval(md->ext_val.data(), md->ext_val.size()) : nullptr;
    if (freeit) free_ldap_msg_chain(res);
    return LDAP_SUCCESS;
}

static CDECL ULONG tt_ldap_parse_extended_resultW(LDAP_ *ld, LDAPMessage_ *res, WCHAR **oid, BERVAL_ **data, BOOLEAN freeit)
{
    if (!res || !res->lm_ber) { set_ldap_err(ld, LDAP_PARAM_ERROR); return LDAP_PARAM_ERROR; }
    auto *md = (MsgData *)res->lm_ber;
    if (oid) *oid = md->ext_oid.empty() ? nullptr : utf8_to_wide_alloc(md->ext_oid);
    if (data) *data = md->has_ext_val ? alloc_berval(md->ext_val.data(), md->ext_val.size()) : nullptr;
    if (freeit) free_ldap_msg_chain(res);
    return LDAP_SUCCESS;
}

/* ---- DN / UFN / Filter Helpers ---- */

static CDECL char **tt_ldap_explode_dnA(char *dn, ULONG notypes)
{
    if (!dn) return nullptr;
    auto parts = split_dn_utf8(acp_to_utf8(dn), notypes != 0);
    char **arr = (char **)calloc(parts.size() + 1, sizeof(char *));
    if (!arr) return nullptr;
    for (size_t i = 0; i < parts.size(); i++) arr[i] = utf8_to_acp_alloc(parts[i]);
    return arr;
}

static CDECL WCHAR **tt_ldap_explode_dnW(WCHAR *dn, ULONG notypes)
{
    if (!dn) return nullptr;
    auto parts = split_dn_utf8(wide_to_utf8(dn), notypes != 0);
    WCHAR **arr = (WCHAR **)calloc(parts.size() + 1, sizeof(WCHAR *));
    if (!arr) return nullptr;
    for (size_t i = 0; i < parts.size(); i++) arr[i] = utf8_to_wide_alloc(parts[i]);
    return arr;
}

static CDECL char *tt_ldap_dn2ufnA(char *dn)
{
    if (!dn) return nullptr;
    auto parts = split_dn_utf8(acp_to_utf8(dn), true);
    std::string out;
    for (size_t i = 0; i < parts.size(); i++) {
        if (i) out += ", ";
        out += parts[i];
    }
    return utf8_to_acp_alloc(out);
}

static CDECL WCHAR *tt_ldap_dn2ufnW(WCHAR *dn)
{
    if (!dn) return nullptr;
    auto parts = split_dn_utf8(wide_to_utf8(dn), true);
    std::string out;
    for (size_t i = 0; i < parts.size(); i++) {
        if (i) out += ", ";
        out += parts[i];
    }
    return utf8_to_wide_alloc(out);
}

static std::string ufn_to_dn_utf8(const std::string &ufn)
{
    if (ufn.find('=') != std::string::npos) return ufn;
    auto parts = split_dn_utf8(ufn, false);
    std::string out;
    for (size_t i = 0; i < parts.size(); i++) {
        if (i) out += ',';
        if (i == 0) {
            out += "cn=" + parts[i];
        } else if (i + 1 == parts.size() && parts[i].find('.') != std::string::npos) {
            /* Split domain labels into dc=... */
            size_t p = 0;
            bool first = true;
            while (p <= parts[i].size()) {
                size_t dot = parts[i].find('.', p);
                std::string lbl = (dot == std::string::npos) ? parts[i].substr(p) : parts[i].substr(p, dot - p);
                if (!lbl.empty()) {
                    if (!first) out += ',';
                    out += "dc=" + lbl;
                    first = false;
                }
                if (dot == std::string::npos) break;
                p = dot + 1;
            }
        } else {
            out += "ou=" + parts[i];
        }
    }
    return out;
}

static CDECL ULONG tt_ldap_ufn2dnA(char *ufn, char **dn)
{
    if (!dn) return LDAP_PARAM_ERROR;
    *dn = nullptr;
    if (!ufn) return LDAP_SUCCESS;
    *dn = utf8_to_acp_alloc(ufn_to_dn_utf8(acp_to_utf8(ufn)));
    return *dn ? LDAP_SUCCESS : LDAP_NO_MEMORY;
}

static CDECL ULONG tt_ldap_ufn2dnW(WCHAR *ufn, WCHAR **dn)
{
    if (!dn) return LDAP_PARAM_ERROR;
    *dn = nullptr;
    if (!ufn) return LDAP_SUCCESS;
    *dn = utf8_to_wide_alloc(ufn_to_dn_utf8(wide_to_utf8(ufn)));
    return *dn ? LDAP_SUCCESS : LDAP_NO_MEMORY;
}

static CDECL ULONG tt_ldap_escape_filter_elementA(char *src, ULONG srclen, char *dst, ULONG dstlen)
{
    std::string esc = escape_filter_bytes(src, srclen);
    ULONG need = (ULONG)esc.size() + 1;
    if (!dst) return need;
    if (!src || dstlen < need) return LDAP_PARAM_ERROR;
    memcpy(dst, esc.data(), esc.size());
    dst[esc.size()] = '\0';
    return LDAP_SUCCESS;
}

static CDECL ULONG tt_ldap_escape_filter_elementW(char *src, ULONG srclen, WCHAR *dst, ULONG dstlen)
{
    std::string esc = escape_filter_bytes(src, srclen);
    ULONG need_bytes = (ULONG)((esc.size() + 1) * sizeof(WCHAR));
    if (!dst) return need_bytes;
    if (!src || dstlen < need_bytes) return LDAP_PARAM_ERROR;
    for (size_t i = 0; i < esc.size(); i++) dst[i] = (WCHAR)(unsigned char)esc[i];
    dst[esc.size()] = 0;
    return LDAP_SUCCESS;
}

static CDECL ULONG tt_ldap_check_filterA(LDAP_ *ld, char *filter)
{
    std::vector<uint8_t> tmp;
    ULONG rc = (filter && encode_ldap_filter(acp_to_utf8(filter), tmp)) ? LDAP_SUCCESS : LDAP_FILTER_ERROR;
    set_ldap_err(ld, rc);
    return rc;
}

static CDECL ULONG tt_ldap_check_filterW(LDAP_ *ld, WCHAR *filter)
{
    std::vector<uint8_t> tmp;
    ULONG rc = (filter && encode_ldap_filter(wide_to_utf8(filter), tmp)) ? LDAP_SUCCESS : LDAP_FILTER_ERROR;
    set_ldap_err(ld, rc);
    return rc;
}

/* ---- Paged Results, Sort, and VLV Controls ---- */

static std::vector<uint8_t> encode_page_control_val(ULONG page_size, const BERVAL_ *cookie)
{
    std::vector<uint8_t> inner, seq;
    ber_write_int(inner, 0x02, (int64_t)page_size);
    if (cookie && cookie->bv_val && cookie->bv_len) ber_write_tlv(inner, 0x04, cookie->bv_val, cookie->bv_len);
    else ber_write_tlv(inner, 0x04, nullptr, 0);
    ber_wrap_constructed(seq, 0x30, inner);
    return seq;
}

static CDECL ULONG tt_ldap_create_page_controlA(LDAP_ *ld, ULONG page_size, BERVAL_ *cookie, UCHAR is_crit, LDAPControlA_ **ctrl)
{
    if (!ctrl) { set_ldap_err(ld, LDAP_PARAM_ERROR); return LDAP_PARAM_ERROR; }
    auto val = encode_page_control_val(page_size, cookie);
    *ctrl = make_control_a(OID_PAGED_RESULT, val, is_crit);
    return *ctrl ? LDAP_SUCCESS : LDAP_NO_MEMORY;
}

static CDECL ULONG tt_ldap_create_page_controlW(LDAP_ *ld, ULONG page_size, BERVAL_ *cookie, UCHAR is_crit, LDAPControlW_ **ctrl)
{
    if (!ctrl) { set_ldap_err(ld, LDAP_PARAM_ERROR); return LDAP_PARAM_ERROR; }
    auto val = encode_page_control_val(page_size, cookie);
    *ctrl = make_control_w(OID_PAGED_RESULT, val, is_crit);
    return *ctrl ? LDAP_SUCCESS : LDAP_NO_MEMORY;
}

static ULONG parse_page_control_val(const uint8_t *data, size_t len, ULONG *total_count, BERVAL_ **cookie)
{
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
    if (cookie) *cookie = alloc_berval(data + v2, l2);
    return LDAP_SUCCESS;
}

static CDECL ULONG tt_ldap_parse_page_controlA(LDAP_ *ld, LDAPControlA_ **sctrls, ULONG *total_count, BERVAL_ **cookie)
{
    if (cookie) *cookie = nullptr;
    if (!sctrls) { set_ldap_err(ld, LDAP_CONTROL_NOT_FOUND); return LDAP_CONTROL_NOT_FOUND; }
    for (size_t i = 0; sctrls[i]; i++) {
        if (sctrls[i]->ldctl_oid && !strcmp(sctrls[i]->ldctl_oid, OID_PAGED_RESULT))
            return parse_page_control_val((const uint8_t *)sctrls[i]->ldctl_value.bv_val, sctrls[i]->ldctl_value.bv_len, total_count, cookie);
    }
    set_ldap_err(ld, LDAP_CONTROL_NOT_FOUND);
    return LDAP_CONTROL_NOT_FOUND;
}

static CDECL ULONG tt_ldap_parse_page_controlW(LDAP_ *ld, LDAPControlW_ **sctrls, ULONG *total_count, BERVAL_ **cookie)
{
    if (cookie) *cookie = nullptr;
    if (!sctrls) { set_ldap_err(ld, LDAP_CONTROL_NOT_FOUND); return LDAP_CONTROL_NOT_FOUND; }
    for (size_t i = 0; sctrls[i]; i++) {
        if (sctrls[i]->ldctl_oid && wide_to_utf8(sctrls[i]->ldctl_oid) == OID_PAGED_RESULT)
            return parse_page_control_val((const uint8_t *)sctrls[i]->ldctl_value.bv_val, sctrls[i]->ldctl_value.bv_len, total_count, cookie);
    }
    set_ldap_err(ld, LDAP_CONTROL_NOT_FOUND);
    return LDAP_CONTROL_NOT_FOUND;
}

static std::vector<uint8_t> encode_sort_keys_a(LDAPSortKeyA_ **keys)
{
    std::vector<uint8_t> all, seq;
    for (size_t i = 0; keys && keys[i]; i++) {
        std::vector<uint8_t> item;
        ber_write_octets(item, 0x04, acp_to_utf8(keys[i]->sk_attrtype));
        if (keys[i]->sk_matchruleoid) ber_write_octets(item, 0x80, acp_to_utf8(keys[i]->sk_matchruleoid));
        if (keys[i]->sk_reverseorder) ber_write_bool(item, 0x81, true);
        ber_wrap_constructed(all, 0x30, item);
    }
    ber_wrap_constructed(seq, 0x30, all);
    return seq;
}

static std::vector<uint8_t> encode_sort_keys_w(LDAPSortKeyW_ **keys)
{
    std::vector<uint8_t> all, seq;
    for (size_t i = 0; keys && keys[i]; i++) {
        std::vector<uint8_t> item;
        ber_write_octets(item, 0x04, wide_to_utf8(keys[i]->sk_attrtype));
        if (keys[i]->sk_matchruleoid) ber_write_octets(item, 0x80, wide_to_utf8(keys[i]->sk_matchruleoid));
        if (keys[i]->sk_reverseorder) ber_write_bool(item, 0x81, true);
        ber_wrap_constructed(all, 0x30, item);
    }
    ber_wrap_constructed(seq, 0x30, all);
    return seq;
}

static CDECL ULONG tt_ldap_create_sort_controlA(LDAP_ *ld, LDAPSortKeyA_ **keys, UCHAR is_crit, LDAPControlA_ **ctrl)
{
    if (!keys || !ctrl) { set_ldap_err(ld, LDAP_PARAM_ERROR); return LDAP_PARAM_ERROR; }
    *ctrl = make_control_a(OID_SORT_REQ, encode_sort_keys_a(keys), is_crit);
    return *ctrl ? LDAP_SUCCESS : LDAP_NO_MEMORY;
}

static CDECL ULONG tt_ldap_create_sort_controlW(LDAP_ *ld, LDAPSortKeyW_ **keys, UCHAR is_crit, LDAPControlW_ **ctrl)
{
    if (!keys || !ctrl) { set_ldap_err(ld, LDAP_PARAM_ERROR); return LDAP_PARAM_ERROR; }
    *ctrl = make_control_w(OID_SORT_REQ, encode_sort_keys_w(keys), is_crit);
    return *ctrl ? LDAP_SUCCESS : LDAP_NO_MEMORY;
}

static CDECL ULONG tt_ldap_encode_sort_controlA(LDAP_ *ld, LDAPSortKeyA_ **keys, LDAPControlA_ *ctrl, BOOLEAN is_crit)
{
    if (!keys || !ctrl) { set_ldap_err(ld, LDAP_PARAM_ERROR); return LDAP_PARAM_ERROR; }
    auto val = encode_sort_keys_a(keys);
    ctrl->ldctl_oid = utf8_to_acp_alloc(OID_SORT_REQ);
    ctrl->ldctl_iscritical = is_crit;
    ctrl->ldctl_value.bv_len = (ULONG)val.size();
    ctrl->ldctl_value.bv_val = (char *)malloc(val.size() + 1);
    if (!ctrl->ldctl_oid || !ctrl->ldctl_value.bv_val) return LDAP_NO_MEMORY;
    memcpy(ctrl->ldctl_value.bv_val, val.data(), val.size());
    ctrl->ldctl_value.bv_val[val.size()] = '\0';
    return LDAP_SUCCESS;
}

static CDECL ULONG tt_ldap_encode_sort_controlW(LDAP_ *ld, LDAPSortKeyW_ **keys, LDAPControlW_ *ctrl, BOOLEAN is_crit)
{
    if (!keys || !ctrl) { set_ldap_err(ld, LDAP_PARAM_ERROR); return LDAP_PARAM_ERROR; }
    auto val = encode_sort_keys_w(keys);
    ctrl->ldctl_oid = utf8_to_wide_alloc(OID_SORT_REQ);
    ctrl->ldctl_iscritical = is_crit;
    ctrl->ldctl_value.bv_len = (ULONG)val.size();
    ctrl->ldctl_value.bv_val = (char *)malloc(val.size() + 1);
    if (!ctrl->ldctl_oid || !ctrl->ldctl_value.bv_val) return LDAP_NO_MEMORY;
    memcpy(ctrl->ldctl_value.bv_val, val.data(), val.size());
    ctrl->ldctl_value.bv_val[val.size()] = '\0';
    return LDAP_SUCCESS;
}

static ULONG parse_sort_control_val(const uint8_t *data, size_t len, ULONG *result, std::string &attr_out)
{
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
    if (attr) *attr = nullptr;
    if (!ctrls) { set_ldap_err(ld, LDAP_CONTROL_NOT_FOUND); return LDAP_CONTROL_NOT_FOUND; }
    for (size_t i = 0; ctrls[i]; i++) {
        if (ctrls[i]->ldctl_oid && !strcmp(ctrls[i]->ldctl_oid, OID_SORT_RESP)) {
            std::string a;
            ULONG rc = parse_sort_control_val((const uint8_t *)ctrls[i]->ldctl_value.bv_val, ctrls[i]->ldctl_value.bv_len, result, a);
            if (rc == LDAP_SUCCESS && attr && !a.empty()) *attr = utf8_to_acp_alloc(a);
            return rc;
        }
    }
    set_ldap_err(ld, LDAP_CONTROL_NOT_FOUND);
    return LDAP_CONTROL_NOT_FOUND;
}

static CDECL ULONG tt_ldap_parse_sort_controlW(LDAP_ *ld, LDAPControlW_ **ctrls, ULONG *result, WCHAR **attr)
{
    if (attr) *attr = nullptr;
    if (!ctrls) { set_ldap_err(ld, LDAP_CONTROL_NOT_FOUND); return LDAP_CONTROL_NOT_FOUND; }
    for (size_t i = 0; ctrls[i]; i++) {
        if (ctrls[i]->ldctl_oid && wide_to_utf8(ctrls[i]->ldctl_oid) == OID_SORT_RESP) {
            std::string a;
            ULONG rc = parse_sort_control_val((const uint8_t *)ctrls[i]->ldctl_value.bv_val, ctrls[i]->ldctl_value.bv_len, result, a);
            if (rc == LDAP_SUCCESS && attr && !a.empty()) *attr = utf8_to_wide_alloc(a);
            return rc;
        }
    }
    set_ldap_err(ld, LDAP_CONTROL_NOT_FOUND);
    return LDAP_CONTROL_NOT_FOUND;
}

static std::vector<uint8_t> encode_vlv_val(const LDAPVLVInfo_ *info)
{
    std::vector<uint8_t> inner, seq;
    ber_write_int(inner, 0x02, (int64_t)info->ldvlv_before_count);
    ber_write_int(inner, 0x02, (int64_t)info->ldvlv_after_count);
    if (info->ldvlv_attrvalue) {
        ber_write_tlv(inner, 0x81, info->ldvlv_attrvalue->bv_val, info->ldvlv_attrvalue->bv_len);
    } else {
        std::vector<uint8_t> byoff;
        ber_write_int(byoff, 0x02, (int64_t)info->ldvlv_offset);
        ber_write_int(byoff, 0x02, (int64_t)info->ldvlv_count);
        ber_wrap_constructed(inner, 0xA0, byoff);
    }
    if (info->ldvlv_context) ber_write_tlv(inner, 0x04, info->ldvlv_context->bv_val, info->ldvlv_context->bv_len);
    ber_wrap_constructed(seq, 0x30, inner);
    return seq;
}

static CDECL INT tt_ldap_create_vlv_controlA(LDAP_ *ld, LDAPVLVInfo_ *info, UCHAR is_crit, LDAPControlA_ **ctrl)
{
    if (!info || !ctrl) { set_ldap_err(ld, LDAP_PARAM_ERROR); return (INT)LDAP_PARAM_ERROR; }
    *ctrl = make_control_a(OID_VLV_REQ, encode_vlv_val(info), is_crit);
    return *ctrl ? (INT)LDAP_SUCCESS : (INT)LDAP_NO_MEMORY;
}

static CDECL INT tt_ldap_create_vlv_controlW(LDAP_ *ld, LDAPVLVInfo_ *info, UCHAR is_crit, LDAPControlW_ **ctrl)
{
    if (!info || !ctrl) { set_ldap_err(ld, LDAP_PARAM_ERROR); return (INT)LDAP_PARAM_ERROR; }
    *ctrl = make_control_w(OID_VLV_REQ, encode_vlv_val(info), is_crit);
    return *ctrl ? (INT)LDAP_SUCCESS : (INT)LDAP_NO_MEMORY;
}

static INT parse_vlv_val(const uint8_t *data, size_t len, ULONG *target_pos, ULONG *list_count, BERVAL_ **context, INT *errcode)
{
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
            *context = alloc_berval(data + v, l);
    }
    return (INT)LDAP_SUCCESS;
}

static CDECL INT tt_ldap_parse_vlv_controlA(LDAP_ *ld, LDAPControlA_ **ctrls, ULONG *target_pos, ULONG *list_count, BERVAL_ **context, INT *errcode)
{
    if (!ctrls) { set_ldap_err(ld, LDAP_CONTROL_NOT_FOUND); return (INT)LDAP_CONTROL_NOT_FOUND; }
    for (size_t i = 0; ctrls[i]; i++) {
        if (ctrls[i]->ldctl_oid && !strcmp(ctrls[i]->ldctl_oid, OID_VLV_RESP))
            return parse_vlv_val((const uint8_t *)ctrls[i]->ldctl_value.bv_val, ctrls[i]->ldctl_value.bv_len, target_pos, list_count, context, errcode);
    }
    set_ldap_err(ld, LDAP_CONTROL_NOT_FOUND);
    return (INT)LDAP_CONTROL_NOT_FOUND;
}

static CDECL INT tt_ldap_parse_vlv_controlW(LDAP_ *ld, LDAPControlW_ **ctrls, ULONG *target_pos, ULONG *list_count, BERVAL_ **context, INT *errcode)
{
    if (!ctrls) { set_ldap_err(ld, LDAP_CONTROL_NOT_FOUND); return (INT)LDAP_CONTROL_NOT_FOUND; }
    for (size_t i = 0; ctrls[i]; i++) {
        if (ctrls[i]->ldctl_oid && wide_to_utf8(ctrls[i]->ldctl_oid) == OID_VLV_RESP)
            return parse_vlv_val((const uint8_t *)ctrls[i]->ldctl_value.bv_val, ctrls[i]->ldctl_value.bv_len, target_pos, list_count, context, errcode);
    }
    set_ldap_err(ld, LDAP_CONTROL_NOT_FOUND);
    return (INT)LDAP_CONTROL_NOT_FOUND;
}

/* ---- Paged Search Helpers ---- */

static CDECL void *tt_ldap_search_init_pageA(LDAP_ *ld, char *base, ULONG scope, char *filter, char *attrs[], ULONG attrsonly,
                                             LDAPControlA_ **sctrls, LDAPControlA_ **cctrls, ULONG timelimit, ULONG sizelimit, LDAPSortKeyA_ **sortkeys)
{
    (void)cctrls;
    if (!session_of(ld)) { set_ldap_err(nullptr, LDAP_PARAM_ERROR); return nullptr; }
    auto *st = new (std::nothrow) LdapSearchState();
    if (!st) { set_ldap_err(ld, LDAP_NO_MEMORY); return nullptr; }
    st->ld = ld;
    st->base = acp_to_utf8(base);
    st->scope = scope;
    st->filter = acp_to_utf8(filter);
    st->attrs = extract_attrs_a(attrs);
    st->attrs_only = attrsonly;
    st->server_ctrls = extract_controls_a(sctrls);
    if (sortkeys) st->server_ctrls.push_back({ OID_SORT_REQ, false, encode_sort_keys_a(sortkeys) });
    st->time_limit = timelimit;
    st->size_limit = sizelimit;
    { tt::ScopedLock l(g_searches_lock); g_searches.insert(st); }
    return st;
}

static CDECL void *tt_ldap_search_init_pageW(LDAP_ *ld, WCHAR *base, ULONG scope, WCHAR *filter, WCHAR *attrs[], ULONG attrsonly,
                                             LDAPControlW_ **sctrls, LDAPControlW_ **cctrls, ULONG timelimit, ULONG sizelimit, LDAPSortKeyW_ **sortkeys)
{
    (void)cctrls;
    if (!session_of(ld)) { set_ldap_err(nullptr, LDAP_PARAM_ERROR); return nullptr; }
    auto *st = new (std::nothrow) LdapSearchState();
    if (!st) { set_ldap_err(ld, LDAP_NO_MEMORY); return nullptr; }
    st->ld = ld;
    st->base = wide_to_utf8(base);
    st->scope = scope;
    st->filter = wide_to_utf8(filter);
    st->attrs = extract_attrs_w(attrs);
    st->attrs_only = attrsonly;
    st->server_ctrls = extract_controls_w(sctrls);
    if (sortkeys) st->server_ctrls.push_back({ OID_SORT_REQ, false, encode_sort_keys_w(sortkeys) });
    st->time_limit = timelimit;
    st->size_limit = sizelimit;
    { tt::ScopedLock l(g_searches_lock); g_searches.insert(st); }
    return st;
}

static CDECL ULONG tt_ldap_get_next_page(LDAP_ *ld, void *search_block, ULONG page_size, ULONG *msgid)
{
    LdapSearchState *st = search_of(search_block);
    if (!st || !session_of(ld)) { set_ldap_err(ld, LDAP_PARAM_ERROR); return LDAP_PARAM_ERROR; }
    if (st->done) return LDAP_NO_RESULTS_RETURNED;
    auto ctrls = st->server_ctrls;
    BERVAL_ ck = { (ULONG)st->cookie.size(), st->cookie.empty() ? nullptr : (char *)st->cookie.data() };
    ctrls.push_back({ OID_PAGED_RESULT, true, encode_page_control_val(page_size, &ck) });
    LDAP_TIMEVAL_ tv = { (LONG)st->time_limit, 0 };
    return do_search(ld, st->base, st->scope, st->filter, st->attrs, st->attrs_only, ctrls,
                     st->time_limit ? &tv : nullptr, st->size_limit, false, msgid, nullptr);
}

static CDECL ULONG tt_ldap_get_paged_count(LDAP_ *ld, void *search_block, ULONG *total_count, LDAPMessage_ *results)
{
    LdapSearchState *st = search_of(search_block);
    if (!st || !results) { set_ldap_err(ld, LDAP_PARAM_ERROR); return LDAP_PARAM_ERROR; }
    LDAPMessage_ *cur = results;
    while (cur->lm_chain && (cur->lm_msgtype == LDAP_RES_SEARCH_ENTRY_ || cur->lm_msgtype == LDAP_RES_REFERRAL_))
        cur = cur->lm_chain;
    auto *md = (MsgData *)cur->lm_ber;
    if (md) {
        for (const auto &c : md->controls) {
            if (c.oid == OID_PAGED_RESULT) {
                BERVAL_ *ck = nullptr;
                ULONG cnt = 0;
                if (parse_page_control_val(c.value.data(), c.value.size(), &cnt, &ck) == LDAP_SUCCESS) {
                    st->total_count = cnt;
                    if (ck && ck->bv_len) st->cookie.assign((const uint8_t *)ck->bv_val, (const uint8_t *)ck->bv_val + ck->bv_len);
                    else { st->cookie.clear(); st->done = true; }
                    tt_ber_bvfree(ck);
                    if (total_count) *total_count = cnt;
                    return LDAP_SUCCESS;
                }
            }
        }
    }
    st->done = true;
    if (total_count) *total_count = st->total_count;
    return LDAP_SUCCESS;
}

static CDECL ULONG tt_ldap_get_next_page_s(LDAP_ *ld, void *search_block, LDAP_TIMEVAL_ *tv, ULONG page_size, ULONG *total_count, LDAPMessage_ **results)
{
    if (results) *results = nullptr;
    LdapSearchState *st = search_of(search_block);
    if (!st || !session_of(ld)) { set_ldap_err(ld, LDAP_PARAM_ERROR); return LDAP_PARAM_ERROR; }
    if (st->done) return LDAP_NO_RESULTS_RETURNED;
    auto ctrls = st->server_ctrls;
    BERVAL_ ck = { (ULONG)st->cookie.size(), st->cookie.empty() ? nullptr : (char *)st->cookie.data() };
    ctrls.push_back({ OID_PAGED_RESULT, true, encode_page_control_val(page_size, &ck) });
    LDAPMessage_ *res = nullptr;
    ULONG rc = do_search(ld, st->base, st->scope, st->filter, st->attrs, st->attrs_only, ctrls, tv, st->size_limit, true, nullptr, &res);
    if (rc == LDAP_SUCCESS && res) tt_ldap_get_paged_count(ld, search_block, total_count, res);
    if (results) *results = res;
    else free_ldap_msg_chain(res);
    return rc;
}

static CDECL ULONG tt_ldap_search_abandon_page(LDAP_ *ld, void *search_block)
{
    (void)ld;
    LdapSearchState *st = search_of(search_block);
    if (!st) return LDAP_PARAM_ERROR;
    { tt::ScopedLock l(g_searches_lock); g_searches.erase(st); }
    delete st;
    return LDAP_SUCCESS;
}

/* ============================================================================
 * Export table: ALL 245 wldap32 exports (exact match to src/ordinals.inc)
 * ============================================================================ */

#define WL_ALIAS(name, target) { #name, (void *)tt_##target }

TT_EXPORTS("wldap32", wldap32_core,
    /* Error & UTF-8 helpers */
    TT_X(LdapGetLastError),
    TT_X(LdapMapErrorToWin32),
    TT_X(LdapUTF8ToUnicode),
    TT_X(LdapUnicodeToUTF8),
    WL_ALIAS(ldap_err2string, ldap_err2stringA),
    TT_X(ldap_err2stringA),
    TT_X(ldap_err2stringW),
    TT_X(ldap_perror),
    /* BER encoder/decoder */
    TT_X(ber_init),
    TT_X(ber_free),
    TT_X(ber_bvfree),
    TT_X(ber_bvecfree),
    TT_X(ber_bvdup),
    TT_X(ber_alloc_t),
    TT_X(ber_skip_tag),
    TT_X(ber_peek_tag),
    TT_X(ber_first_element),
    TT_X(ber_next_element),
    TT_X(ber_flatten),
    TT_X(ber_printf),
    TT_X(ber_scanf),
    /* Session lifecycle & options */
    WL_ALIAS(ldap_init, ldap_initA),
    TT_X(ldap_initA),
    TT_X(ldap_initW),
    WL_ALIAS(ldap_open, ldap_openA),
    TT_X(ldap_openA),
    TT_X(ldap_openW),
    WL_ALIAS(ldap_sslinit, ldap_sslinitA),
    TT_X(ldap_sslinitA),
    TT_X(ldap_sslinitW),
    WL_ALIAS(cldap_open, cldap_openA),
    TT_X(cldap_openA),
    TT_X(cldap_openW),
    TT_X(ldap_connect),
    TT_X(ldap_unbind),
    TT_X(ldap_unbind_s),
    TT_X(ldap_startup),
    TT_X(ldap_cleanup),
    TT_X(ldap_set_dbg_flags),
    TT_X(ldap_set_dbg_routine),
    WL_ALIAS(ldap_get_option, ldap_get_optionA),
    TT_X(ldap_get_optionA),
    TT_X(ldap_get_optionW),
    WL_ALIAS(ldap_set_option, ldap_set_optionA),
    TT_X(ldap_set_optionA),
    TT_X(ldap_set_optionW),
    /* Bind */
    WL_ALIAS(ldap_bind, ldap_bindA),
    TT_X(ldap_bindA),
    TT_X(ldap_bindW),
    WL_ALIAS(ldap_bind_s, ldap_bind_sA),
    TT_X(ldap_bind_sA),
    TT_X(ldap_bind_sW),
    WL_ALIAS(ldap_simple_bind, ldap_simple_bindA),
    TT_X(ldap_simple_bindA),
    TT_X(ldap_simple_bindW),
    WL_ALIAS(ldap_simple_bind_s, ldap_simple_bind_sA),
    TT_X(ldap_simple_bind_sA),
    TT_X(ldap_simple_bind_sW),
    TT_X(ldap_sasl_bindA),
    TT_X(ldap_sasl_bindW),
    TT_X(ldap_sasl_bind_sA),
    TT_X(ldap_sasl_bind_sW),
    /* Search */
    WL_ALIAS(ldap_search, ldap_searchA),
    TT_X(ldap_searchA),
    TT_X(ldap_searchW),
    WL_ALIAS(ldap_search_s, ldap_search_sA),
    TT_X(ldap_search_sA),
    TT_X(ldap_search_sW),
    WL_ALIAS(ldap_search_st, ldap_search_stA),
    TT_X(ldap_search_stA),
    TT_X(ldap_search_stW),
    WL_ALIAS(ldap_search_ext, ldap_search_extA),
    TT_X(ldap_search_extA),
    TT_X(ldap_search_extW),
    WL_ALIAS(ldap_search_ext_s, ldap_search_ext_sA),
    TT_X(ldap_search_ext_sA),
    TT_X(ldap_search_ext_sW),
    /* Add */
    WL_ALIAS(ldap_add, ldap_addA),
    TT_X(ldap_addA),
    TT_X(ldap_addW),
    WL_ALIAS(ldap_add_s, ldap_add_sA),
    TT_X(ldap_add_sA),
    TT_X(ldap_add_sW),
    WL_ALIAS(ldap_add_ext, ldap_add_extA),
    TT_X(ldap_add_extA),
    TT_X(ldap_add_extW),
    WL_ALIAS(ldap_add_ext_s, ldap_add_ext_sA),
    TT_X(ldap_add_ext_sA),
    TT_X(ldap_add_ext_sW),
    /* Modify */
    WL_ALIAS(ldap_modify, ldap_modifyA),
    TT_X(ldap_modifyA),
    TT_X(ldap_modifyW),
    WL_ALIAS(ldap_modify_s, ldap_modify_sA),
    TT_X(ldap_modify_sA),
    TT_X(ldap_modify_sW),
    WL_ALIAS(ldap_modify_ext, ldap_modify_extA),
    TT_X(ldap_modify_extA),
    TT_X(ldap_modify_extW),
    WL_ALIAS(ldap_modify_ext_s, ldap_modify_ext_sA),
    TT_X(ldap_modify_ext_sA),
    TT_X(ldap_modify_ext_sW),
    /* Delete */
    WL_ALIAS(ldap_delete, ldap_deleteA),
    TT_X(ldap_deleteA),
    TT_X(ldap_deleteW),
    WL_ALIAS(ldap_delete_s, ldap_delete_sA),
    TT_X(ldap_delete_sA),
    TT_X(ldap_delete_sW),
    WL_ALIAS(ldap_delete_ext, ldap_delete_extA),
    TT_X(ldap_delete_extA),
    TT_X(ldap_delete_extW),
    WL_ALIAS(ldap_delete_ext_s, ldap_delete_ext_sA),
    TT_X(ldap_delete_ext_sA),
    TT_X(ldap_delete_ext_sW),
    /* ModifyDN / Rename */
    WL_ALIAS(ldap_modrdn, ldap_modrdnA),
    TT_X(ldap_modrdnA),
    TT_X(ldap_modrdnW),
    WL_ALIAS(ldap_modrdn_s, ldap_modrdn_sA),
    TT_X(ldap_modrdn_sA),
    TT_X(ldap_modrdn_sW),
    WL_ALIAS(ldap_modrdn2, ldap_modrdn2A),
    TT_X(ldap_modrdn2A),
    TT_X(ldap_modrdn2W),
    WL_ALIAS(ldap_modrdn2_s, ldap_modrdn2_sA),
    TT_X(ldap_modrdn2_sA),
    TT_X(ldap_modrdn2_sW),
    WL_ALIAS(ldap_rename_ext, ldap_rename_extA),
    TT_X(ldap_rename_extA),
    TT_X(ldap_rename_extW),
    WL_ALIAS(ldap_rename_ext_s, ldap_rename_ext_sA),
    TT_X(ldap_rename_ext_sA),
    TT_X(ldap_rename_ext_sW),
    /* Compare */
    WL_ALIAS(ldap_compare, ldap_compareA),
    TT_X(ldap_compareA),
    TT_X(ldap_compareW),
    WL_ALIAS(ldap_compare_s, ldap_compare_sA),
    TT_X(ldap_compare_sA),
    TT_X(ldap_compare_sW),
    WL_ALIAS(ldap_compare_ext, ldap_compare_extA),
    TT_X(ldap_compare_extA),
    TT_X(ldap_compare_extW),
    WL_ALIAS(ldap_compare_ext_s, ldap_compare_ext_sA),
    TT_X(ldap_compare_ext_sA),
    TT_X(ldap_compare_ext_sW),
    /* Abandon / Extended / StartTLS */
    TT_X(ldap_abandon),
    TT_X(ldap_close_extended_op),
    WL_ALIAS(ldap_extended_operation, ldap_extended_operationA),
    TT_X(ldap_extended_operationA),
    TT_X(ldap_extended_operationW),
    TT_X(ldap_extended_operation_sA),
    TT_X(ldap_extended_operation_sW),
    TT_X(ldap_start_tls_sA),
    TT_X(ldap_start_tls_sW),
    TT_X(ldap_stop_tls_s),
    /* Results & Entries */
    TT_X(ldap_result),
    TT_X(ldap_msgfree),
    TT_X(ldap_result2error),
    TT_X(ldap_conn_from_msg),
    TT_X(ldap_count_entries),
    TT_X(ldap_first_entry),
    TT_X(ldap_next_entry),
    TT_X(ldap_count_references),
    TT_X(ldap_first_reference),
    TT_X(ldap_next_reference),
    WL_ALIAS(ldap_get_dn, ldap_get_dnA),
    TT_X(ldap_get_dnA),
    TT_X(ldap_get_dnW),
    WL_ALIAS(ldap_first_attribute, ldap_first_attributeA),
    TT_X(ldap_first_attributeA),
    TT_X(ldap_first_attributeW),
    WL_ALIAS(ldap_next_attribute, ldap_next_attributeA),
    TT_X(ldap_next_attributeA),
    TT_X(ldap_next_attributeW),
    WL_ALIAS(ldap_get_values, ldap_get_valuesA),
    TT_X(ldap_get_valuesA),
    TT_X(ldap_get_valuesW),
    WL_ALIAS(ldap_get_values_len, ldap_get_values_lenA),
    TT_X(ldap_get_values_lenA),
    TT_X(ldap_get_values_lenW),
    WL_ALIAS(ldap_count_values, ldap_count_valuesA),
    TT_X(ldap_count_valuesA),
    TT_X(ldap_count_valuesW),
    TT_X(ldap_count_values_len),
    WL_ALIAS(ldap_value_free, ldap_value_freeA),
    TT_X(ldap_value_freeA),
    TT_X(ldap_value_freeW),
    TT_X(ldap_value_free_len),
    WL_ALIAS(ldap_memfree, ldap_memfreeA),
    TT_X(ldap_memfreeA),
    TT_X(ldap_memfreeW),
    WL_ALIAS(ldap_parse_result, ldap_parse_resultA),
    TT_X(ldap_parse_resultA),
    TT_X(ldap_parse_resultW),
    WL_ALIAS(ldap_parse_reference, ldap_parse_referenceA),
    TT_X(ldap_parse_referenceA),
    TT_X(ldap_parse_referenceW),
    TT_X(ldap_parse_extended_resultA),
    TT_X(ldap_parse_extended_resultW),
    /* DN / UFN / Filter */
    WL_ALIAS(ldap_explode_dn, ldap_explode_dnA),
    TT_X(ldap_explode_dnA),
    TT_X(ldap_explode_dnW),
    WL_ALIAS(ldap_dn2ufn, ldap_dn2ufnA),
    TT_X(ldap_dn2ufnA),
    TT_X(ldap_dn2ufnW),
    WL_ALIAS(ldap_ufn2dn, ldap_ufn2dnA),
    TT_X(ldap_ufn2dnA),
    TT_X(ldap_ufn2dnW),
    WL_ALIAS(ldap_escape_filter_element, ldap_escape_filter_elementA),
    TT_X(ldap_escape_filter_elementA),
    TT_X(ldap_escape_filter_elementW),
    TT_X(ldap_check_filterA),
    TT_X(ldap_check_filterW),
    /* Controls & Paging */
    WL_ALIAS(ldap_control_free, ldap_control_freeA),
    TT_X(ldap_control_freeA),
    TT_X(ldap_control_freeW),
    WL_ALIAS(ldap_controls_free, ldap_controls_freeA),
    TT_X(ldap_controls_freeA),
    TT_X(ldap_controls_freeW),
    WL_ALIAS(ldap_free_controls, ldap_free_controlsA),
    TT_X(ldap_free_controlsA),
    TT_X(ldap_free_controlsW),
    WL_ALIAS(ldap_create_page_control, ldap_create_page_controlA),
    TT_X(ldap_create_page_controlA),
    TT_X(ldap_create_page_controlW),
    WL_ALIAS(ldap_parse_page_control, ldap_parse_page_controlA),
    TT_X(ldap_parse_page_controlA),
    TT_X(ldap_parse_page_controlW),
    WL_ALIAS(ldap_create_sort_control, ldap_create_sort_controlA),
    TT_X(ldap_create_sort_controlA),
    TT_X(ldap_create_sort_controlW),
    TT_X(ldap_encode_sort_controlA),
    TT_X(ldap_encode_sort_controlW),
    WL_ALIAS(ldap_parse_sort_control, ldap_parse_sort_controlA),
    TT_X(ldap_parse_sort_controlA),
    TT_X(ldap_parse_sort_controlW),
    TT_X(ldap_create_vlv_controlA),
    TT_X(ldap_create_vlv_controlW),
    TT_X(ldap_parse_vlv_controlA),
    TT_X(ldap_parse_vlv_controlW),
    WL_ALIAS(ldap_search_init_page, ldap_search_init_pageA),
    TT_X(ldap_search_init_pageA),
    TT_X(ldap_search_init_pageW),
    TT_X(ldap_get_next_page),
    TT_X(ldap_get_next_page_s),
    TT_X(ldap_get_paged_count),
    TT_X(ldap_search_abandon_page))
