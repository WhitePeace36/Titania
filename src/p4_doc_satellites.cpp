/*
 * P4 isolated satellite DLLs:
 *   - msdrm.dll         (Windows Rights Management Client: full AD RMS handle/session/license/crypto/query API)
 *   - rasdlg.dll        (Remote Access Common Dialog API: RasDialDlg/RasEntryDlg/RasPhonebookDlg + helpers)
 *   - msctfmonitor.dll  (TSF Text Services Framework monitor: InitLocalMsCtfMonitor)
 */
#include "titania.h"
#include "com.h"
#include "rasapi32_pbk.h"
#include "util/ascii.h"
#include "util/base64.h"
#include "util/fnv1a.h"
#include "util/guest_copy.h"
#include "util/code_ptr.h"
#include "util/guest_probe.h"
#include "util/peek_len.h"
#include "util/str_conv.h"
#include "util/try_alloc.h"
#include "util/try_shared.h"
#include <stdint.h>
#include <string.h>
#include <algorithm>
#include <atomic>
#include <memory>
#include <new>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace tt_p4_sat {

/* ============================================================================
 * Shared constants & helpers
 * ============================================================================ */

struct UnboundedStr {};
constexpr UnboundedStr kUnboundedStr{};

using ::tt_read_guest_wstr;
using ::tt_read_guest_astr;

static bool tt_read_guest_wstr(const WCHAR *ws, std::u16string &out, UnboundedStr, bool allow_null = true)
{
    if (!tt_peek_guest_wstr(ws, out, allow_null)) return false;
    size_t nul = out.find(u'\0');
    if (nul != std::u16string::npos) out.resize(nul);
    return true;
}

static bool tt_read_guest_astr(const char *s, std::string &out, UnboundedStr, bool allow_null = true)
{
    if (!tt_peek_guest_astr(s, out, allow_null)) return false;
    size_t nul = out.find('\0');
    if (nul != std::string::npos) out.resize(nul);
    return true;
}

/* AD RMS HRESULTs (msdrmerror.h) */
constexpr HRESULT E_DRM_INVALID_LICENSE_                = (HRESULT)0x8004CF00u;
constexpr HRESULT E_DRM_INFO_NOT_IN_LICENSE_            = (HRESULT)0x8004CF01u;
constexpr HRESULT E_DRM_RIGHT_NOT_GRANTED_              = (HRESULT)0x8004CF05u;
constexpr HRESULT E_DRM_INVALID_VERSION_                = (HRESULT)0x8004CF06u;
constexpr HRESULT E_DRM_INVALID_ENCODING_TYPE_          = (HRESULT)0x8004CF07u;
constexpr HRESULT E_DRM_INVALID_ALGORITHM_TYPE_         = (HRESULT)0x8004CF09u;
constexpr HRESULT E_DRM_INFO_NOT_PRESENT_               = (HRESULT)0x8004CF11u;
constexpr HRESULT E_DRM_BAD_GET_INFO_QUERY_             = (HRESULT)0x8004CF12u;
constexpr HRESULT E_DRM_QUERY_REPORTS_NO_RESULTS_       = (HRESULT)0x8004CF16u;
constexpr HRESULT E_DRM_INVALID_HANDLE_                 = (HRESULT)0x8004CF2Cu;
constexpr HRESULT E_DRM_NO_MORE_DATA_                   = (HRESULT)0x8004CF33u;
constexpr HRESULT E_DRM_NEEDS_MACHINE_ACTIVATION_       = (HRESULT)0x8004CF3Du;
constexpr HRESULT E_DRM_NEEDS_GROUPIDENTITY_ACTIVATION_ = (HRESULT)0x8004CF3Eu;
constexpr HRESULT E_DRM_SERVICE_NOT_FOUND_              = (HRESULT)0x8004CF48u;
constexpr HRESULT E_DRM_INVALID_TIMEINFO_               = (HRESULT)0x8004CF51u;
constexpr HRESULT E_DRM_RECORD_NOT_FOUND_               = (HRESULT)0x8004CF5Bu;
constexpr HRESULT E_DRM_INSUFFICIENT_BUFFER_            = (HRESULT)0x8007007Au;
constexpr HRESULT CLASS_E_CLASSNOTAVAILABLE_            = (HRESULT)0x80040111u;

/* AD RMS handles (32-bit ULONG per msdrmdefs.h) */
using DRMHANDLE_      = ULONG;
using DRMPUBHANDLE_   = ULONG;
using DRMHSESSION_    = ULONG;
using DRMENVHANDLE_   = ULONG;
using DRMQUERYHANDLE_ = ULONG;
using DRMCALLBACK_    = HRESULT (WINAPI *)(UINT msg, HRESULT hr, void *pvParam, void *pvContext);

struct SYSTEMTIME_ {
    WORD wYear;
    WORD wMonth;
    WORD wDayOfWeek;
    WORD wDay;
    WORD wHour;
    WORD wMinute;
    WORD wSecond;
    WORD wMilliseconds;
};
static_assert(sizeof(SYSTEMTIME_) == 16u, "SYSTEMTIME layout mismatch");

struct DRM_CLIENT_VERSION_INFO_ {
    UINT  uStructVersion;
    DWORD dwVersion[4];
    WCHAR wszHierarchy[256];
    WCHAR wszProductId[256];
    WCHAR wszProductDescription[256];
};
static_assert(sizeof(DRM_CLIENT_VERSION_INFO_) == 1556u, "DRM_CLIENT_VERSION_INFO layout mismatch");

struct DRM_ACTSERV_INFO_ {
    UINT   uVersion;
    WCHAR *wszPubKey;
    WCHAR *wszURL;
};
static_assert(sizeof(DRM_ACTSERV_INFO_) == (TT_64 ? 24u : 12u), "DRM_ACTSERV_INFO layout mismatch");

struct DRMID_ {
    UINT   uVersion;
    WCHAR *wszIDType;
    WCHAR *wszID;
};
static_assert(sizeof(DRMID_) == (TT_64 ? 24u : 12u), "DRMID layout mismatch");

struct DRMBOUNDLICENSEPARAMS_ {
    UINT       uVersion;
    DRMHANDLE_ hEnablingPrincipal;
    DRMHANDLE_ hSecureStore;
    WCHAR     *wszRightsRequested;
    WCHAR     *wszRightsGroup;
    DRMID_     idResource;
    UINT       cAuthenticatorCount;
    DRMHANDLE_ *rghAuthenticators;
    WCHAR     *wszDefaultEnablingPrincipalCredentials;
    DWORD      dwFlags;
};
static_assert(sizeof(DRMBOUNDLICENSEPARAMS_) == (TT_64 ? 88u : 48u), "DRMBOUNDLICENSEPARAMS layout mismatch");

/* Copy a UTF-16 string (including NUL terminator) using standard AD RMS 2-call sizing (in WCHARs). */
static HRESULT drm_write_wstr(const std::u16string &src, UINT *pcch, WCHAR *buf)
{
    if (!pcch || !tt_mem_writable(pcch, sizeof(UINT))) return E_INVALIDARG;
    if (src.size() >= (size_t)UINT32_MAX) return E_INVALIDARG;
    const UINT need = (UINT)(src.size() + 1u);
    UINT cap = 0;
    if (!tt_peek_copy(&cap, pcch, sizeof(cap))) return E_INVALIDARG;
    if (!buf) {
        return tt_poke_copy(pcch, &need, sizeof(need)) ? S_OK : E_INVALIDARG;
    }
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)cap, sizeof(WCHAR), &bytes) || (cap > 0 && !tt_mem_writable(buf, bytes)))
        return E_INVALIDARG;
    if (cap < need) {
        return tt_poke_copy(pcch, &need, sizeof(need)) ? E_DRM_INSUFFICIENT_BUFFER_ : E_INVALIDARG;
    }
    if (!tt_poke_copy(buf, src.c_str(), (size_t)need * sizeof(WCHAR))) return E_INVALIDARG;
    return tt_poke_copy(pcch, &need, sizeof(need)) ? S_OK : E_INVALIDARG;
}

/* Copy raw bytes using standard AD RMS 2-call sizing (in bytes). */
static HRESULT drm_write_bytes(const void *src, size_t len, UINT *pcb, BYTE *buf)
{
    if (!pcb || !tt_mem_writable(pcb, sizeof(UINT))) return E_INVALIDARG;
    if (len > (size_t)UINT32_MAX) return E_INVALIDARG;
    const UINT need = (UINT)len;
    UINT cap = 0;
    if (!tt_peek_copy(&cap, pcb, sizeof(cap))) return E_INVALIDARG;
    if (!buf) {
        return tt_poke_copy(pcb, &need, sizeof(need)) ? S_OK : E_INVALIDARG;
    }
    if (cap > 0 && !tt_mem_writable(buf, cap)) return E_INVALIDARG;
    if (cap < need) {
        return tt_poke_copy(pcb, &need, sizeof(need)) ? E_DRM_INSUFFICIENT_BUFFER_ : E_INVALIDARG;
    }
    if (len > 0 && src && !tt_poke_copy(buf, src, len)) return E_INVALIDARG;
    return tt_poke_copy(pcb, &need, sizeof(need)) ? S_OK : E_INVALIDARG;
}

/* Copy optional UTF-16 string: returns S_OK if pcch == nullptr (caller didn't request this field). */
static HRESULT drm_write_opt_wstr(const std::u16string &src, UINT *pcch, WCHAR *buf)
{
    if (!pcch) return S_OK;
    return drm_write_wstr(src, pcch, buf);
}

static bool drm_valid_systime(const SYSTEMTIME_ &st)
{
    if (st.wYear == 0 && st.wMonth == 0 && st.wDay == 0 &&
        st.wHour == 0 && st.wMinute == 0 && st.wSecond == 0 && st.wMilliseconds == 0)
        return true;
    return st.wYear >= 1601 && st.wMonth >= 1 && st.wMonth <= 12 &&
           st.wDay >= 1 && st.wDay <= 31 && st.wHour <= 23 &&
           st.wMinute <= 59 && st.wSecond <= 59 && st.wMilliseconds <= 999;
}

static bool drm_read_opt_systime(const SYSTEMTIME_ *p, SYSTEMTIME_ *out, bool *has_val)
{
    *has_val = false;
    memset(out, 0, sizeof(*out));
    if (!p) return true;
    if (!tt_peek_copy(out, p, sizeof(SYSTEMTIME_))) { memset(out, 0, sizeof(*out)); return false; }
    if (!drm_valid_systime(*out)) { memset(out, 0, sizeof(*out)); return false; }
    *has_val = true;
    return true;
}

static bool drm_read_opt_duration(const SYSTEMTIME_ *p, SYSTEMTIME_ *out, bool *has_val)
{
    *has_val = false;
    memset(out, 0, sizeof(*out));
    if (!p) return true;
    if (!tt_peek_copy(out, p, sizeof(SYSTEMTIME_))) { memset(out, 0, sizeof(*out)); return false; }
    if (out->wMonth > 12 || out->wDay > 31 || out->wHour > 23 ||
        out->wMinute > 59 || out->wSecond > 59 || out->wMilliseconds > 999) {
        memset(out, 0, sizeof(*out));
        return false;
    }
    *has_val = true;
    return true;
}

static std::u16string drm_xml_unescape(const std::u16string &s)
{
    std::u16string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == u'&') {
            if (s.compare(i, 5, u"&amp;") == 0) { out.push_back(u'&'); i += 4; continue; }
            if (s.compare(i, 4, u"&lt;") == 0)  { out.push_back(u'<'); i += 3; continue; }
            if (s.compare(i, 4, u"&gt;") == 0)  { out.push_back(u'>'); i += 3; continue; }
            if (s.compare(i, 6, u"&quot;") == 0){ out.push_back(u'"'); i += 5; continue; }
            if (s.compare(i, 6, u"&apos;") == 0){ out.push_back(u'\''); i += 5; continue; }
        }
        out.push_back(s[i]);
    }
    return out;
}

static void drm_invoke_callback(DRMCALLBACK_ cb, UINT msg, HRESULT hr, void *param, void *ctx)
{
    if (!cb || !tt_code_callable((const void *)cb)) return;
    tt::AppCall app;
    (void)cb(msg, hr, param, ctx);
}

static std::u16string drm_xml_escape(const std::u16string &s)
{
    std::u16string out;
    out.reserve(s.size());
    for (char16_t c : s) {
        if (c == u'&') out += u"&amp;";
        else if (c == u'<') out += u"&lt;";
        else if (c == u'>') out += u"&gt;";
        else if (c == u'"') out += u"&quot;";
        else out.push_back(c);
    }
    return out;
}

/* ============================================================================
 * msdrm.dll internal object model
 * ============================================================================ */

struct DrmXmlNode {
    std::u16string tag;
    std::u16string text;
    std::vector<std::pair<std::u16string, std::u16string>> attrs;
    std::vector<std::shared_ptr<DrmXmlNode>> children;
};

/* Minimal well-formed XML parser for XrML / AD RMS licenses & certificates. */
static std::shared_ptr<DrmXmlNode> drm_parse_xml(const std::u16string &xml)
{
    size_t pos = 0, n = xml.size();
    auto skip_ws = [&]() {
        while (pos < n && (xml[pos] == u' ' || xml[pos] == u'\t' || xml[pos] == u'\r' || xml[pos] == u'\n'))
            ++pos;
    };
    std::shared_ptr<DrmXmlNode> root;
    std::vector<std::shared_ptr<DrmXmlNode>> stack;

    while (pos < n) {
        size_t lt = xml.find(u'<', pos);
        if (lt == std::u16string::npos) {
            if (!stack.empty()) stack.back()->text += drm_xml_unescape(xml.substr(pos, n - pos));
            break;
        }
        if (lt > pos && !stack.empty())
            stack.back()->text += drm_xml_unescape(xml.substr(pos, lt - pos));
        pos = lt + 1;
        if (pos >= n) return nullptr;
        /* Processing instruction or XML declaration <?...?> */
        if (xml[pos] == u'?') {
            size_t end = xml.find(u"?>", pos + 1);
            if (end == std::u16string::npos) return nullptr;
            pos = end + 2;
            continue;
        }
        /* Comment <!--...--> or CDATA/DOCTYPE */
        if (xml[pos] == u'!') {
            if (pos + 2 < n && xml[pos + 1] == u'-' && xml[pos + 2] == u'-') {
                size_t end = xml.find(u"-->", pos + 3);
                if (end == std::u16string::npos) return nullptr;
                pos = end + 3;
            } else {
                size_t end = xml.find(u'>', pos + 1);
                if (end == std::u16string::npos) return nullptr;
                pos = end + 1;
            }
            continue;
        }
        /* Closing tag </name> */
        if (xml[pos] == u'/') {
            ++pos;
            size_t end = xml.find(u'>', pos);
            if (end == std::u16string::npos || stack.empty()) return nullptr;
            std::u16string cname = xml.substr(pos, end - pos);
            while (!cname.empty() && (cname.back() == u' ' || cname.back() == u'\t')) cname.pop_back();
            if (stack.back()->tag != cname) return nullptr;
            stack.pop_back();
            pos = end + 1;
            continue;
        }
        /* Opening tag <name attr="val" ...> or <name .../> */
        size_t name_start = pos;
        while (pos < n && xml[pos] != u' ' && xml[pos] != u'\t' && xml[pos] != u'\r' &&
               xml[pos] != u'\n' && xml[pos] != u'/' && xml[pos] != u'>')
            ++pos;
        if (pos == name_start) return nullptr;
        auto node = tt::try_make_shared<DrmXmlNode>();
        if (!node) return nullptr;
        node->tag = xml.substr(name_start, pos - name_start);
        bool self_close = false;
        while (pos < n) {
            skip_ws();
            if (pos >= n) return nullptr;
            if (xml[pos] == u'>') { ++pos; break; }
            if (xml[pos] == u'/' && pos + 1 < n && xml[pos + 1] == u'>') {
                self_close = true;
                pos += 2;
                break;
            }
            size_t a_start = pos;
            while (pos < n && xml[pos] != u'=' && xml[pos] != u' ' && xml[pos] != u'\t' &&
                   xml[pos] != u'\r' && xml[pos] != u'\n' && xml[pos] != u'>' && xml[pos] != u'/')
                ++pos;
            if (pos == a_start) return nullptr;
            std::u16string aname = xml.substr(a_start, pos - a_start);
            skip_ws();
            std::u16string aval;
            if (pos < n && xml[pos] == u'=') {
                ++pos;
                skip_ws();
                if (pos < n && (xml[pos] == u'"' || xml[pos] == u'\'')) {
                    char16_t q = xml[pos++];
                    size_t v_start = pos;
                    while (pos < n && xml[pos] != q) ++pos;
                    if (pos >= n) return nullptr;
                    aval = drm_xml_unescape(xml.substr(v_start, pos - v_start));
                    ++pos;
                } else {
                    return nullptr;
                }
            }
            if (!aname.empty()) node->attrs.emplace_back(std::move(aname), std::move(aval));
        }
        if (stack.empty()) {
            if (!root) root = node;
        } else {
            stack.back()->children.push_back(node);
        }
        if (!self_close) {
            stack.push_back(node);
        }
    }
    if (!stack.empty()) return nullptr;
    return root;
}

struct DrmEnvObj {
    uint32_t handle_refs = 1u;
    UINT sec_provider_type = 0;
    UINT spec_type = 0;
    std::u16string sec_provider;
    std::u16string manifest;
    std::u16string machine_creds;
    std::u16string revocation_list;
    std::unordered_set<uintptr_t> protected_hwnds;
};

struct DrmLibObj {
    std::u16string provider;
    std::u16string creds;
    UINT spec_type = 0;
};

struct DrmPrincipalObj {
    std::u16string obj_type;
    std::u16string id_type;
    std::u16string id_val;
    std::u16string creds;
};

struct DrmUserObj {
    std::u16string name;
    std::u16string id;
    std::u16string id_type;
};

struct DrmRightObj {
    std::u16string name;
    bool has_from = false;
    bool has_until = false;
    SYSTEMTIME_ from{};
    SYSTEMTIME_ until{};
    std::vector<std::pair<std::u16string, std::u16string>> ext_info;
};

struct DrmNameDescEntry {
    UINT lcid = 0;
    std::u16string name;
    std::u16string desc;
};

struct DrmUsagePolicyEntry {
    UINT type = 0;
    BOOL exclusion = FALSE;
    std::u16string name;
    std::u16string min_ver;
    std::u16string max_ver;
    std::u16string pub_key;
    std::u16string digest_alg;
    std::vector<BYTE> digest;
};

struct DrmIssuanceObj {
    bool has_from = false;
    bool has_until = false;
    SYSTEMTIME_ from{};
    SYSTEMTIME_ until{};
    std::u16string referral_name;
    std::u16string referral_url;
    std::shared_ptr<DrmUserObj> owner;
    /* Metadata */
    std::u16string content_id;
    std::u16string content_id_type;
    std::u16string sku_id;
    std::u16string sku_id_type;
    std::u16string content_type;
    std::u16string content_name;
    /* Revocation point */
    bool has_revocation = false;
    std::u16string rev_id;
    std::u16string rev_id_type;
    std::u16string rev_url;
    SYSTEMTIME_ rev_freq{};
    std::u16string rev_name;
    std::u16string rev_pubkey;
    /* Interval time */
    UINT interval_days = 0;
    bool has_interval = false;
    /* Users + per-user rights */
    std::vector<std::shared_ptr<DrmUserObj>> users;
    std::vector<std::pair<std::shared_ptr<DrmUserObj>, std::shared_ptr<DrmRightObj>>> grants;
    /* App-specific data, names/descriptions, usage policies */
    std::vector<std::pair<std::u16string, std::u16string>> app_data;
    std::vector<DrmNameDescEntry> name_descs;
    std::vector<DrmUsagePolicyEntry> usage_policies;
    /* Signed owner license */
    std::u16string owner_license;
    bool official = false;
};

struct DrmBoundNode {
    std::u16string type;
    std::vector<std::pair<std::u16string, std::u16string>> attrs;
    std::vector<std::shared_ptr<DrmBoundNode>> children;
    uint64_t key_seed = 0;
};

struct DrmCryptoObj {
    bool encryptor = false;
    uint64_t key_seed = 0;
    std::u16string right_name;
    std::u16string content_id;
};

struct DrmStoredLicense {
    std::u16string id;
    std::u16string data;
    UINT flags = 0;
    bool shared = false;
};

struct DrmSessionObj {
    bool is_storage = false;
    DRMCALLBACK_ callback = nullptr;
    std::u16string group_provider;
    std::u16string group_id;
    std::u16string issuance_license;
    bool machine_activated = false;
    bool user_activated = false;
    std::vector<DrmStoredLicense> licenses;
};

enum class DrmHandleKind {
    Env,
    Library,
    EnablingPrincipal,
    BoundLicense,
    CryptoProvider,
    ErrorLog,
    ClientSession,
    StorageSession,
    IssuanceLicense,
    Right,
    User,
    QueryNode,
};

struct DrmHandleRec {
    DrmHandleKind kind;
    std::shared_ptr<DrmEnvObj>       env;
    std::shared_ptr<DrmLibObj>       lib;
    std::shared_ptr<DrmPrincipalObj> principal;
    std::shared_ptr<DrmBoundNode>    bound;
    std::shared_ptr<DrmCryptoObj>    crypto;
    std::shared_ptr<DrmSessionObj>   session;
    std::shared_ptr<DrmIssuanceObj>  issuance;
    std::shared_ptr<DrmRightObj>     right;
    std::shared_ptr<DrmUserObj>      user;
    std::shared_ptr<DrmXmlNode>      query;
};

static pthread_mutex_t g_msdrm_lock = PTHREAD_MUTEX_INITIALIZER;
static uint32_t g_msdrm_content_refs = 0;
static ULONG g_msdrm_next_handle = 0x1000u;
static std::unordered_map<ULONG, DrmHandleRec> g_msdrm_handles;
static std::unordered_map<uintptr_t, uint32_t> g_msdrm_protected_hwnds;
static bool g_msdrm_machine_activated = false;
static UINT g_msdrm_global_opt_winhttp = 1u;
static UINT g_msdrm_global_opt_ssp = 0u;
static std::vector<DrmStoredLicense> g_msdrm_machine_certs;

static bool drm_hash_insert_ok(size_t buckets, size_t val_sz)
{
    size_t b = buckets < 16u ? 16u : buckets;
    size_t rehash = 0, need = 0;
    return tt::checked_mul(b, 3u * sizeof(void *), &rehash) &&
           tt::checked_add(rehash, val_sz + 64u, &need) &&
           tt::try_alloc_probe(need);
}

static ULONG drm_alloc_handle_locked(DrmHandleRec rec)
{
    if (!drm_hash_insert_ok(g_msdrm_handles.bucket_count(), sizeof(std::pair<const ULONG, DrmHandleRec>)))
        return 0u;
    ULONG h = 0;
    do {
        h = g_msdrm_next_handle++;
        if (h == 0 || h == 0xFFFFFFFFu) { g_msdrm_next_handle = 0x1000u; h = g_msdrm_next_handle++; }
    } while (g_msdrm_handles.count(h));
    g_msdrm_handles.emplace(h, std::move(rec));
    return h;
}

static void drm_rollback_handle(ULONG h)
{
    if (!h) return;
    tt::ScopedLock g(g_msdrm_lock);
    g_msdrm_handles.erase(h);
}

static bool drm_is_generic_handle(DrmHandleKind k)
{
    return k == DrmHandleKind::Library || k == DrmHandleKind::EnablingPrincipal ||
           k == DrmHandleKind::BoundLicense || k == DrmHandleKind::CryptoProvider ||
           k == DrmHandleKind::ErrorLog;
}

static bool drm_is_pub_handle(DrmHandleKind k)
{
    return k == DrmHandleKind::IssuanceLicense || k == DrmHandleKind::Right || k == DrmHandleKind::User;
}

static bool drm_is_session_handle(DrmHandleKind k)
{
    return k == DrmHandleKind::ClientSession || k == DrmHandleKind::StorageSession;
}

/* Build deterministic XrML template XML for an issuance license. */
static std::u16string drm_serialize_issuance_xml(const DrmIssuanceObj &il, bool signed_ver)
{
    std::u16string x;
    x.reserve(512);
    x += u"<XrML version=\"1.2\">";
    x += signed_ver ? u"<BODY type=\"Microsoft Rights Label\" version=\"3.0\">"
                    : u"<BODY type=\"Microsoft Rights Label Template\" version=\"3.0\">";
    x += u"<ISSUEDTIME>2026-01-01T00:00:00Z</ISSUEDTIME>";
    x += u"<WORK>";
    if (!il.content_id.empty()) {
        x += u"<OBJECT type=\"Microsoft Office Document\"><ID type=\"";
        x += drm_xml_escape(il.content_id_type.empty() ? u"MS-GUID" : il.content_id_type);
        x += u"\">";
        x += drm_xml_escape(il.content_id);
        x += u"</ID>";
        if (!il.content_name.empty()) {
            x += u"<NAME>";
            x += drm_xml_escape(il.content_name);
            x += u"</NAME>";
        }
        x += u"</OBJECT>";
    }
    if (!il.content_type.empty() || !il.sku_id.empty()) {
        x += u"<METADATA>";
        if (!il.content_type.empty()) {
            x += u"<CONTENTTYPE>";
            x += drm_xml_escape(il.content_type);
            x += u"</CONTENTTYPE>";
        }
        if (!il.sku_id.empty()) {
            x += u"<SKUID type=\"";
            x += drm_xml_escape(il.sku_id_type);
            x += u"\">";
            x += drm_xml_escape(il.sku_id);
            x += u"</SKUID>";
        }
        x += u"</METADATA>";
    }
    if (!il.referral_url.empty() || !il.referral_name.empty()) {
        x += u"<DISTRIBUTIONPOINT><OBJECT type=\"License-Acquisition-URL\"><NAME>";
        x += drm_xml_escape(il.referral_name);
        x += u"</NAME><ADDRESS type=\"URL\">";
        x += drm_xml_escape(il.referral_url);
        x += u"</ADDRESS></OBJECT></DISTRIBUTIONPOINT>";
    }
    for (const auto &kv : il.app_data) {
        x += u"<APPLICATIONDATA name=\"";
        x += drm_xml_escape(kv.first);
        x += u"\">";
        x += drm_xml_escape(kv.second);
        x += u"</APPLICATIONDATA>";
    }
    x += u"<RIGHTSGROUP name=\"Main-Rights\">";
    for (const auto &g : il.grants) {
        x += u"<RIGHTSLIST><PRINCIPAL><NAME>";
        x += drm_xml_escape(g.first->name);
        x += u"</NAME><ID type=\"";
        x += drm_xml_escape(g.first->id_type);
        x += u"\">";
        x += drm_xml_escape(g.first->id);
        x += u"</ID></PRINCIPAL><RIGHT name=\"";
        x += drm_xml_escape(g.second->name);
        x += u"\"/></RIGHTSLIST>";
    }
    x += u"</RIGHTSGROUP>";
    x += u"</WORK></BODY>";
    if (signed_ver) x += u"<SIGNATURE><VALUE>TitaniaADRMS</VALUE></SIGNATURE>";
    x += u"</XrML>";
    return x;
}

/* Deterministic reversible XOR keystream (splitmix64 over key_seed + byte offset) for DRMEncrypt/DRMDecrypt. */
static void drm_xor_cipher(uint64_t key_seed, uint64_t pos, const BYTE *in, BYTE *out, UINT len)
{
    UINT i = 0;
    while (i < len) {
        uint64_t z = key_seed ^ ((pos + i / 8u) * 0x9E3779B97F4A7C15ull);
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
        z = z ^ (z >> 31);
        for (UINT b = 0; b < 8u && i < len; ++b, ++i) {
            out[i] = (BYTE)(in[i] ^ (BYTE)((z >> (b * 8u)) & 0xFFu));
        }
    }
}

/* Helper to read an attribute from DrmBoundNode or DrmXmlNode */
static HRESULT drm_query_attr_from_pairs(const std::vector<std::pair<std::u16string, std::u16string>> &attrs,
                                         const std::u16string &attr_name, UINT idx,
                                         UINT *peEncoding, UINT *pcBuffer, BYTE *pbBuffer)
{
    UINT seen = 0;
    for (const auto &kv : attrs) {
        if (tt_u16_ieq(kv.first, attr_name)) {
            if (seen == idx) {
                if (peEncoding) {
                    UINT enc = 1u /* DRMENCODINGTYPE_STRING */;
                    if (!tt_poke_copy(peEncoding, &enc, sizeof(enc))) return E_INVALIDARG;
                }
                size_t bytes = 0;
                if (kv.second.size() >= (size_t)UINT32_MAX ||
                    !tt::checked_mul(kv.second.size() + 1u, sizeof(WCHAR), &bytes))
                    return E_INVALIDARG;
                return drm_write_bytes(kv.second.c_str(), bytes, pcBuffer, pbBuffer);
            }
            ++seen;
        }
    }
    return seen == 0 ? E_DRM_QUERY_REPORTS_NO_RESULTS_ : E_DRM_NO_MORE_DATA_;
}

/* ============================================================================
 * rasdlg.dll structs & state
 * ============================================================================ */

constexpr DWORD RAS_MAX_ENTRY_NAME_ = 256u;
constexpr DWORD ERROR_INVALID_SIZE_ = 632u;
constexpr DWORD ERROR_CANNOT_OPEN_PHONEBOOK_ = 621u;
constexpr DWORD ERROR_CANNOT_FIND_PHONEBOOK_ENTRY_ = 623u;
constexpr DWORD ERROR_NO_CONNECTION_ = 668u;
constexpr DWORD ERROR_CANCELLED_ = 1223u;

/* Windows rasdlg.h uses #include <pshpack4.h> */
#pragma pack(push, 4)
struct RASENTRYDLGW_ {
    DWORD     dwSize;
    HWND      hwndOwner;
    DWORD     dwFlags;
    int32_t   xDlg;
    int32_t   yDlg;
    WCHAR     szEntry[RAS_MAX_ENTRY_NAME_ + 1];
    DWORD     dwError;
    ULONG_PTR reserved;
    ULONG_PTR reserved2;
};
struct RASENTRYDLGA_ {
    DWORD     dwSize;
    HWND      hwndOwner;
    DWORD     dwFlags;
    int32_t   xDlg;
    int32_t   yDlg;
    char      szEntry[RAS_MAX_ENTRY_NAME_ + 1];
    DWORD     dwError;
    ULONG_PTR reserved;
    ULONG_PTR reserved2;
};
struct RASPBDLGW_ {
    DWORD     dwSize;
    HWND      hwndOwner;
    DWORD     dwFlags;
    int32_t   xDlg;
    int32_t   yDlg;
    ULONG_PTR dwCallbackId;
    void     *pCallback;
    DWORD     dwError;
    ULONG_PTR reserved;
    ULONG_PTR reserved2;
};
struct RASPBDLGA_ {
    DWORD     dwSize;
    HWND      hwndOwner;
    DWORD     dwFlags;
    int32_t   xDlg;
    int32_t   yDlg;
    ULONG_PTR dwCallbackId;
    void     *pCallback;
    DWORD     dwError;
    ULONG_PTR reserved;
    ULONG_PTR reserved2;
};
struct RASDIALDLG_ {
    DWORD     dwSize;
    HWND      hwndOwner;
    DWORD     dwFlags;
    int32_t   xDlg;
    int32_t   yDlg;
    DWORD     dwSubEntry;
    DWORD     dwError;
    ULONG_PTR reserved;
    ULONG_PTR reserved2;
};
#pragma pack(pop)
static_assert(sizeof(RASENTRYDLGW_) == (TT_64 ? 560u : 548u), "RASENTRYDLGW layout mismatch");
static_assert(sizeof(RASENTRYDLGA_) == (TT_64 ? 304u : 292u), "RASENTRYDLGA layout mismatch");
static_assert(sizeof(RASPBDLGW_)    == (TT_64 ? 60u  : 40u),  "RASPBDLGW layout mismatch");
static_assert(sizeof(RASPBDLGA_)    == (TT_64 ? 60u  : 40u),  "RASPBDLGA layout mismatch");
static_assert(sizeof(RASDIALDLG_)   == (TT_64 ? 48u  : 36u),  "RASDIALDLG layout mismatch");

static pthread_mutex_t g_rasdlg_lock = PTHREAD_MUTEX_INITIALIZER;
static bool g_rasdlg_manual_dial = false;
static bool g_rassrv_initialized = false;
static bool g_rassrv_running = false;
static std::u16string g_raswiz_entry_name = u"New Connection";

/* ---- msctfmonitor.dll state ---- */
static pthread_mutex_t g_ctfmon_lock = PTHREAD_MUTEX_INITIALIZER;
static uint32_t g_ctfmon_refs = 0;
static DWORD g_ctfmon_flags = 0;

constexpr DWORD ILMCM_CHECKLAYOUTANDTIPENABLED_ = 0x00000001u;
constexpr DWORD ILMCM_LANGUAGEBAROFF_           = 0x00000002u;
constexpr DWORD ILMCM_VALID_FLAGS_ = ILMCM_CHECKLAYOUTANDTIPENABLED_ | ILMCM_LANGUAGEBAROFF_;

} // namespace tt_p4_sat

using namespace tt_p4_sat;

extern "C" {

/* ============================================================================
 * 1. msdrm.dll (89 exports: 85 functional + 4 COM plumbing)
 * ============================================================================ */

static WINAPI HRESULT tt_DRMGetClientVersion(DRM_CLIENT_VERSION_INFO_ *pDRMClientVersion)
{
    if (!pDRMClientVersion || !tt_mem_writable(pDRMClientVersion, sizeof(DRM_CLIENT_VERSION_INFO_)))
        return E_INVALIDARG;
    UINT ver = 0;
    if (!tt_peek_copy(&ver, pDRMClientVersion, sizeof(ver))) return E_INVALIDARG;
    if (ver != 1u) return E_INVALIDARG;
    DRM_CLIENT_VERSION_INFO_ info = {};
    info.uStructVersion = 1u;
    info.dwVersion[0] = 10u;
    info.dwVersion[1] = 0u;
    info.dwVersion[2] = 26100u;
    info.dwVersion[3] = 0u;
    static const char16_t hier[] = u"Production";
    static const char16_t desc[] = u"Windows Rights Management Services";
    memcpy(info.wszHierarchy, hier, sizeof(hier));
    memcpy(info.wszProductDescription, desc, sizeof(desc));
    return tt_poke_copy(pDRMClientVersion, &info, sizeof(info)) ? S_OK : E_INVALIDARG;
}

static WINAPI HRESULT tt_DRMRegisterContent(BOOL fRegister)
{
    tt::ScopedLock g(g_msdrm_lock);
    if (fRegister) {
        if (g_msdrm_content_refs < UINT32_MAX) g_msdrm_content_refs++;
    } else if (g_msdrm_content_refs > 0) {
        g_msdrm_content_refs--;
    }
    return S_OK;
}

static WINAPI HRESULT tt_DRMRepair(void)
{
    tt::ScopedLock g(g_msdrm_lock);
    g_msdrm_global_opt_winhttp = 1u;
    return S_OK;
}

static WINAPI HRESULT tt_DRMSetGlobalOptions(UINT eGlobalOptions, void *pvdata, DWORD dwlen)
{
    if (eGlobalOptions > 1u) return E_INVALIDARG;
    if (dwlen > 0 && (!pvdata || !tt_mem_readable(pvdata, dwlen))) return E_INVALIDARG;
    DWORD val = 1u;
    if (pvdata && dwlen >= sizeof(DWORD) && !tt_peek_copy(&val, pvdata, sizeof(val))) return E_INVALIDARG;
    tt::ScopedLock g(g_msdrm_lock);
    if (eGlobalOptions == 0u) g_msdrm_global_opt_winhttp = val;
    else g_msdrm_global_opt_ssp = val;
    return S_OK;
}

static WINAPI HRESULT tt_DRMGetSecurityProvider(UINT uFlags, UINT *puTypeLen, WCHAR *wszType,
                                                UINT *puPathLen, WCHAR *wszPath)
{
    if (uFlags != 0u) return E_INVALIDARG;
    if (!puTypeLen || !puPathLen) return E_INVALIDARG;
    HRESULT hr1 = drm_write_wstr(u"SoftwareSecRep", puTypeLen, wszType);
    HRESULT hr2 = drm_write_wstr(u"C:\\Windows\\System32\\msdrm.dll", puPathLen, wszPath);
    if (hr1 < 0) return hr1;
    return hr2;
}

static WINAPI HRESULT tt_DRMCloseEnvironmentHandle(DRMENVHANDLE_ hEnv);

static WINAPI HRESULT tt_DRMInitEnvironment(UINT eSecurityProviderType, UINT eSpecification,
                                            WCHAR *wszSecurityProvider, WCHAR *wszManifestCredentials,
                                            WCHAR *wszMachineCredentials, DRMENVHANDLE_ *phEnv,
                                            DRMHANDLE_ *phDefaultLibrary)
{
    if (!phEnv || !tt_mem_writable(phEnv, sizeof(DRMENVHANDLE_)) ||
        !phDefaultLibrary || !tt_mem_writable(phDefaultLibrary, sizeof(DRMHANDLE_)))
        return E_INVALIDARG;
    if (eSecurityProviderType != 0u || eSpecification > 1u) return E_INVALIDARG;
    std::u16string sp, mf, mc;
    if (!tt_read_guest_wstr(wszSecurityProvider, sp, kUnboundedStr, true) ||
        !tt_read_guest_wstr(wszManifestCredentials, mf, kUnboundedStr, true) ||
        !tt_read_guest_wstr(wszMachineCredentials, mc, kUnboundedStr, true))
        return E_INVALIDARG;

    auto env = tt::try_make_shared<DrmEnvObj>();
    if (!env) return E_OUTOFMEMORY;
    env->sec_provider_type = eSecurityProviderType;
    env->spec_type = eSpecification;
    env->sec_provider = sp.empty() ? u"SoftwareSecRep" : std::move(sp);
    env->manifest = std::move(mf);
    env->machine_creds = std::move(mc);

    auto lib = tt::try_make_shared<DrmLibObj>();
    if (!lib) return E_OUTOFMEMORY;
    lib->provider = env->sec_provider;
    lib->creds = env->manifest;
    lib->spec_type = eSpecification;

    DRMENVHANDLE_ hEnv = 0;
    DRMHANDLE_ hLib = 0;
    {
        tt::ScopedLock g(g_msdrm_lock);
        DrmHandleRec er{};
        er.kind = DrmHandleKind::Env;
        er.env = env;
        hEnv = drm_alloc_handle_locked(std::move(er));
        if (!hEnv) return E_OUTOFMEMORY;

        DrmHandleRec lr{};
        lr.kind = DrmHandleKind::Library;
        lr.lib = lib;
        hLib = drm_alloc_handle_locked(std::move(lr));
        if (!hLib) {
            g_msdrm_handles.erase(hEnv);
            return E_OUTOFMEMORY;
        }
    }
    if (!tt_poke_copy(phEnv, &hEnv, sizeof(hEnv)) ||
        !tt_poke_copy(phDefaultLibrary, &hLib, sizeof(hLib))) {
        (void)tt_DRMCloseEnvironmentHandle(hEnv);
        drm_rollback_handle(hLib);
        return E_INVALIDARG;
    }
    return S_OK;
}

static WINAPI HRESULT tt_DRMCloseEnvironmentHandle(DRMENVHANDLE_ hEnv)
{
    if (hEnv == 0u) return E_INVALIDARG;
    tt::ScopedLock g(g_msdrm_lock);
    auto it = g_msdrm_handles.find(hEnv);
    if (it == g_msdrm_handles.end() || it->second.kind != DrmHandleKind::Env)
        return E_DRM_INVALID_HANDLE_;
    auto env = it->second.env;
    g_msdrm_handles.erase(it);
    if (env->handle_refs > 0 && --env->handle_refs == 0u) {
        for (uintptr_t w : env->protected_hwnds) {
            auto pit = g_msdrm_protected_hwnds.find(w);
            if (pit != g_msdrm_protected_hwnds.end()) {
                if (pit->second <= 1u) g_msdrm_protected_hwnds.erase(pit);
                else pit->second--;
            }
        }
    }
    return S_OK;
}

static WINAPI HRESULT tt_DRMDuplicateEnvironmentHandle(DRMENVHANDLE_ hToCopy, DRMENVHANDLE_ *phCopy)
{
    if (!phCopy || !tt_mem_writable(phCopy, sizeof(DRMENVHANDLE_))) return E_INVALIDARG;
    DRMENVHANDLE_ out = 0;
    {
        tt::ScopedLock g(g_msdrm_lock);
        auto it = g_msdrm_handles.find(hToCopy);
        if (it == g_msdrm_handles.end() || it->second.kind != DrmHandleKind::Env)
            return E_DRM_INVALID_HANDLE_;
        DrmHandleRec copy = it->second;
        auto env = copy.env;
        out = drm_alloc_handle_locked(std::move(copy));
        if (!out) return E_OUTOFMEMORY;
        env->handle_refs++;
    }
    if (!tt_poke_copy(phCopy, &out, sizeof(out))) {
        (void)tt_DRMCloseEnvironmentHandle(out);
        return E_INVALIDARG;
    }
    return S_OK;
}

static WINAPI HRESULT tt_DRMCheckSecurity(DRMENVHANDLE_ hEnv, UINT cLevel)
{
    (void)cLevel;
    tt::ScopedLock g(g_msdrm_lock);
    auto it = g_msdrm_handles.find(hEnv);
    if (it == g_msdrm_handles.end() || it->second.kind != DrmHandleKind::Env)
        return E_DRM_INVALID_HANDLE_;
    return S_OK;
}

static WINAPI HRESULT tt_DRMRegisterRevocationList(DRMENVHANDLE_ hEnv, WCHAR *wszRevocationList)
{
    std::u16string rl;
    if (!tt_read_guest_wstr(wszRevocationList, rl, kUnboundedStr, true)) return E_INVALIDARG;
    tt::ScopedLock g(g_msdrm_lock);
    auto it = g_msdrm_handles.find(hEnv);
    if (it == g_msdrm_handles.end() || it->second.kind != DrmHandleKind::Env)
        return E_DRM_INVALID_HANDLE_;
    it->second.env->revocation_list = std::move(rl);
    return S_OK;
}

static WINAPI HRESULT tt_DRMGetEnvironmentInfo(DRMENVHANDLE_ handle, WCHAR *wszAttribute,
                                               UINT *peEncoding, UINT *pcBuffer, BYTE *pbBuffer)
{
    std::u16string attr;
    if (!tt_read_guest_wstr(wszAttribute, attr, kUnboundedStr, false) || attr.empty()) return E_INVALIDARG;
    if (!peEncoding || !tt_mem_writable(peEncoding, sizeof(UINT)) || !pcBuffer) return E_INVALIDARG;
    std::shared_ptr<DrmEnvObj> env;
    {
        tt::ScopedLock g(g_msdrm_lock);
        auto it = g_msdrm_handles.find(handle);
        if (it == g_msdrm_handles.end() || it->second.kind != DrmHandleKind::Env)
            return E_DRM_INVALID_HANDLE_;
        env = it->second.env;
    }
    std::u16string val;
    if (tt_u16_ieq(attr, u"machine-certificate")) val = env->machine_creds;
    else if (tt_u16_ieq(attr, u"manifest")) val = env->manifest;
    else if (tt_u16_ieq(attr, u"security-provider")) val = env->sec_provider;
    else if (tt_u16_ieq(attr, u"client-version")) val = u"10.0.26100.0";
    else return E_DRM_BAD_GET_INFO_QUERY_;

    UINT enc = 1u /* DRMENCODINGTYPE_STRING */;
    if (!tt_poke_copy(peEncoding, &enc, sizeof(enc))) return E_INVALIDARG;
    size_t bytes = 0;
    if (val.size() >= (size_t)UINT32_MAX || !tt::checked_mul(val.size() + 1u, sizeof(WCHAR), &bytes))
        return E_INVALIDARG;
    return drm_write_bytes(val.c_str(), bytes, pcBuffer, pbBuffer);
}

static WINAPI HRESULT tt_DRMGetTime(DRMENVHANDLE_ hEnv, UINT eTimerIdType, SYSTEMTIME_ *poTimeObject)
{
    if (!poTimeObject || !tt_mem_writable(poTimeObject, sizeof(SYSTEMTIME_))) return E_INVALIDARG;
    if (eTimerIdType > 1u) return E_INVALIDARG;
    {
        tt::ScopedLock g(g_msdrm_lock);
        auto it = g_msdrm_handles.find(hEnv);
        if (it == g_msdrm_handles.end() || it->second.kind != DrmHandleKind::Env)
            return E_DRM_INVALID_HANDLE_;
    }
    typedef void (WINAPI *get_time_t)(SYSTEMTIME_ *);
    static void *s_utc = nullptr, *s_loc = nullptr;
    auto fn = (get_time_t)tt_cached_builtin(eTimerIdType == 0u ? &s_utc : &s_loc,
                                            "kernel32", eTimerIdType == 0u ? "GetSystemTime" : "GetLocalTime");
    SYSTEMTIME_ st{};
    if (fn) fn(&st);
    return tt_poke_copy(poTimeObject, &st, sizeof(st)) ? S_OK : E_INVALIDARG;
}

static WINAPI HRESULT tt_DRMRegisterProtectedWindow(DRMENVHANDLE_ hEnv, HWND hwnd)
{
    if (!hwnd) return E_INVALIDARG;
    tt::ScopedLock g(g_msdrm_lock);
    auto it = g_msdrm_handles.find(hEnv);
    if (it == g_msdrm_handles.end() || it->second.kind != DrmHandleKind::Env)
        return E_DRM_INVALID_HANDLE_;
    uintptr_t w = (uintptr_t)hwnd;
    if (!it->second.env->protected_hwnds.count(w)) {
        if (!drm_hash_insert_ok(it->second.env->protected_hwnds.bucket_count(), sizeof(uintptr_t)) ||
            !drm_hash_insert_ok(g_msdrm_protected_hwnds.bucket_count(), sizeof(std::pair<const uintptr_t, uint32_t>)))
            return E_OUTOFMEMORY;
        it->second.env->protected_hwnds.insert(w);
        g_msdrm_protected_hwnds[w]++;
    }
    return S_OK;
}

static WINAPI HRESULT tt_DRMIsWindowProtected(HWND hwnd, BOOL *pfProtected)
{
    if (!hwnd || !pfProtected || !tt_mem_writable(pfProtected, sizeof(BOOL))) return E_INVALIDARG;
    BOOL prot = FALSE;
    {
        tt::ScopedLock g(g_msdrm_lock);
        auto it = g_msdrm_protected_hwnds.find((uintptr_t)hwnd);
        if (it != g_msdrm_protected_hwnds.end() && it->second > 0) prot = TRUE;
    }
    return tt_poke_copy(pfProtected, &prot, sizeof(prot)) ? S_OK : E_INVALIDARG;
}

static WINAPI HRESULT tt_DRMLoadLibrary(DRMENVHANDLE_ hEnv, UINT eSpecification, WCHAR *wszLibraryProvider,
                                        WCHAR *wszCredentials, DRMHANDLE_ *phLibrary)
{
    if (!phLibrary || !tt_mem_writable(phLibrary, sizeof(DRMHANDLE_)) || eSpecification > 1u)
        return E_INVALIDARG;
    std::u16string prov, creds;
    if (!tt_read_guest_wstr(wszLibraryProvider, prov, kUnboundedStr, false) || prov.empty() ||
        !tt_read_guest_wstr(wszCredentials, creds, kUnboundedStr, true))
        return E_INVALIDARG;
    DRMHANDLE_ out = 0;
    {
        tt::ScopedLock g(g_msdrm_lock);
        auto it = g_msdrm_handles.find(hEnv);
        if (it == g_msdrm_handles.end() || it->second.kind != DrmHandleKind::Env)
            return E_DRM_INVALID_HANDLE_;
        auto lib = tt::try_make_shared<DrmLibObj>();
        if (!lib) return E_OUTOFMEMORY;
        lib->provider = std::move(prov);
        lib->creds = std::move(creds);
        lib->spec_type = eSpecification;
        DrmHandleRec rec{};
        rec.kind = DrmHandleKind::Library;
        rec.lib = std::move(lib);
        out = drm_alloc_handle_locked(std::move(rec));
        if (!out) return E_OUTOFMEMORY;
    }
    if (!tt_poke_copy(phLibrary, &out, sizeof(out))) { drm_rollback_handle(out); return E_INVALIDARG; }
    return S_OK;
}

static WINAPI HRESULT tt_DRMGetProcAddress(DRMHANDLE_ hLibrary, WCHAR *wszProcName, void **ppfnProcAddress)
{
    if (!ppfnProcAddress || !tt_mem_writable(ppfnProcAddress, sizeof(void *))) return E_INVALIDARG;
    void *nullp = nullptr;
    if (!tt_poke_copy(ppfnProcAddress, &nullp, sizeof(nullp))) return E_INVALIDARG;
    std::u16string proc;
    if (!tt_read_guest_wstr(wszProcName, proc, kUnboundedStr, false) || proc.empty()) return E_INVALIDARG;
    {
        tt::ScopedLock g(g_msdrm_lock);
        auto it = g_msdrm_handles.find(hLibrary);
        if (it == g_msdrm_handles.end() || it->second.kind != DrmHandleKind::Library)
            return E_DRM_INVALID_HANDLE_;
    }
    std::string aname = tt_u16_to_utf8(proc);
    void *fn = tt_builtin_lookup("msdrm", aname.c_str());
    if (!fn) return E_DRM_INFO_NOT_PRESENT_;
    return tt_poke_copy(ppfnProcAddress, &fn, sizeof(fn)) ? S_OK : E_INVALIDARG;
}

static WINAPI HRESULT tt_DRMCloseHandle(DRMHANDLE_ handle)
{
    if (handle == 0u) return E_INVALIDARG;
    tt::ScopedLock g(g_msdrm_lock);
    auto it = g_msdrm_handles.find(handle);
    if (it == g_msdrm_handles.end() || !drm_is_generic_handle(it->second.kind))
        return E_DRM_INVALID_HANDLE_;
    g_msdrm_handles.erase(it);
    return S_OK;
}

static WINAPI HRESULT tt_DRMDuplicateHandle(DRMHANDLE_ hToCopy, DRMHANDLE_ *phCopy)
{
    if (!phCopy || !tt_mem_writable(phCopy, sizeof(DRMHANDLE_))) return E_INVALIDARG;
    DRMHANDLE_ out = 0;
    {
        tt::ScopedLock g(g_msdrm_lock);
        auto it = g_msdrm_handles.find(hToCopy);
        if (it == g_msdrm_handles.end() || !drm_is_generic_handle(it->second.kind))
            return E_DRM_INVALID_HANDLE_;
        DrmHandleRec copy = it->second;
        out = drm_alloc_handle_locked(std::move(copy));
        if (!out) return E_OUTOFMEMORY;
    }
    if (!tt_poke_copy(phCopy, &out, sizeof(out))) { drm_rollback_handle(out); return E_INVALIDARG; }
    return S_OK;
}

static WINAPI HRESULT tt_DRMCreateEnablingPrincipal(DRMENVHANDLE_ hEnv, DRMHANDLE_ hLibrary, WCHAR *wszObject,
                                                    DRMID_ *pidPrincipal, WCHAR *wszCredentials,
                                                    DRMHANDLE_ *pHEnablingPrincipal)
{
    if (!pHEnablingPrincipal || !tt_mem_writable(pHEnablingPrincipal, sizeof(DRMHANDLE_))) return E_INVALIDARG;
    std::u16string obj, creds, id_type, id_val;
    if (!tt_read_guest_wstr(wszObject, obj, kUnboundedStr, false) || obj.empty() ||
        !tt_read_guest_wstr(wszCredentials, creds, kUnboundedStr, false) || creds.empty())
        return E_INVALIDARG;
    if (!pidPrincipal) return E_INVALIDARG;
    DRMID_ pid{};
    if (!tt_peek_copy(&pid, pidPrincipal, sizeof(pid))) return E_INVALIDARG;
    if (pid.uVersion != 0u) return E_DRM_INVALID_VERSION_;
    if (!tt_read_guest_wstr(pid.wszIDType, id_type, kUnboundedStr, true) ||
        !tt_read_guest_wstr(pid.wszID, id_val, kUnboundedStr, true))
        return E_INVALIDARG;

    DRMHANDLE_ out = 0;
    {
        tt::ScopedLock g(g_msdrm_lock);
        auto eit = g_msdrm_handles.find(hEnv);
        auto lit = g_msdrm_handles.find(hLibrary);
        if (eit == g_msdrm_handles.end() || eit->second.kind != DrmHandleKind::Env ||
            lit == g_msdrm_handles.end() || lit->second.kind != DrmHandleKind::Library)
            return E_DRM_INVALID_HANDLE_;
        auto pr = tt::try_make_shared<DrmPrincipalObj>();
        if (!pr) return E_OUTOFMEMORY;
        pr->obj_type = std::move(obj);
        pr->id_type = std::move(id_type);
        pr->id_val = std::move(id_val);
        pr->creds = std::move(creds);
        DrmHandleRec rec{};
        rec.kind = DrmHandleKind::EnablingPrincipal;
        rec.principal = std::move(pr);
        out = drm_alloc_handle_locked(std::move(rec));
        if (!out) return E_OUTOFMEMORY;
    }
    if (!tt_poke_copy(pHEnablingPrincipal, &out, sizeof(out))) { drm_rollback_handle(out); return E_INVALIDARG; }
    return S_OK;
}

static WINAPI HRESULT tt_DRMAttest(DRMHANDLE_ hEnablingPrincipal, WCHAR *wszData, UINT eType,
                                   UINT *pcStrLen, WCHAR *wszAttestedBlob)
{
    std::u16string data;
    if (!tt_read_guest_wstr(wszData, data, kUnboundedStr, false) || data.empty()) return E_INVALIDARG;
    if (eType > 1u || !pcStrLen) return E_INVALIDARG;
    std::shared_ptr<DrmPrincipalObj> pr;
    {
        tt::ScopedLock g(g_msdrm_lock);
        auto it = g_msdrm_handles.find(hEnablingPrincipal);
        if (it == g_msdrm_handles.end() || it->second.kind != DrmHandleKind::EnablingPrincipal)
            return E_DRM_INVALID_HANDLE_;
        pr = it->second.principal;
    }
    std::u16string blob = u"<ATTESTATION type=\"";
    blob += (eType == 0u ? u"FULL" : u"HASH");
    blob += u"\"><DATA>";
    blob += drm_xml_escape(data);
    blob += u"</DATA><PRINCIPAL>";
    blob += drm_xml_escape(pr->creds);
    blob += u"</PRINCIPAL><MANIFEST>TitaniaManifest</MANIFEST></ATTESTATION>";
    return drm_write_wstr(blob, pcStrLen, wszAttestedBlob);
}

static WINAPI HRESULT tt_DRMVerify(WCHAR *wszData, UINT *pcStrLenAttestedData, WCHAR *wszAttestedData,
                                   UINT *peType, UINT *pcPrincipalChain, WCHAR *wszPrincipalChain,
                                   UINT *pcManifestChain, WCHAR *wszManifestChain)
{
    std::u16string blob;
    if (!tt_read_guest_wstr(wszData, blob, kUnboundedStr, false) || blob.empty()) return E_INVALIDARG;
    auto root = drm_parse_xml(blob);
    if (!root || !tt_u16_ieq(root->tag, u"ATTESTATION")) return E_DRM_INVALID_LICENSE_;

    UINT type_val = 0u;
    for (const auto &a : root->attrs) {
        if (tt_u16_ieq(a.first, u"type") && tt_u16_ieq(a.second, u"HASH"))
            type_val = 1u;
    }
    std::u16string attested, principal, manifest;
    for (const auto &ch : root->children) {
        if (tt_u16_ieq(ch->tag, u"DATA")) attested = ch->text;
        else if (tt_u16_ieq(ch->tag, u"PRINCIPAL")) principal = ch->text;
        else if (tt_u16_ieq(ch->tag, u"MANIFEST")) manifest = ch->text;
    }
    if (peType) {
        if (!tt_poke_copy(peType, &type_val, sizeof(type_val))) return E_INVALIDARG;
    }
    HRESULT hr1 = drm_write_opt_wstr(attested, pcStrLenAttestedData, wszAttestedData);
    HRESULT hr2 = drm_write_opt_wstr(principal, pcPrincipalChain, wszPrincipalChain);
    HRESULT hr3 = drm_write_opt_wstr(manifest, pcManifestChain, wszManifestChain);
    if (hr1 < 0) return hr1;
    if (hr2 < 0) return hr2;
    return hr3;
}

static WINAPI HRESULT tt_DRMCreateBoundLicense(DRMENVHANDLE_ hEnv, DRMBOUNDLICENSEPARAMS_ *pParams,
                                               WCHAR *wszLicenseChain, DRMHANDLE_ *phBoundLicense,
                                               DRMHANDLE_ *phErrorLog)
{
    if (!pParams || !tt_mem_readable(pParams, sizeof(DRMBOUNDLICENSEPARAMS_)) ||
        !phBoundLicense || !tt_mem_writable(phBoundLicense, sizeof(DRMHANDLE_)))
        return E_INVALIDARG;
    if (phErrorLog && !tt_mem_writable(phErrorLog, sizeof(DRMHANDLE_))) return E_INVALIDARG;

    DRMBOUNDLICENSEPARAMS_ params{};
    if (!tt_peek_copy(&params, pParams, sizeof(params))) return E_INVALIDARG;
    if (params.uVersion > 1u) return E_DRM_INVALID_VERSION_;

    std::u16string chain, req_rights, req_group, res_type, res_id, def_creds;
    if (!tt_read_guest_wstr(wszLicenseChain, chain, kUnboundedStr, false) || chain.empty() ||
        !tt_read_guest_wstr(params.wszRightsRequested, req_rights, kUnboundedStr, true) ||
        !tt_read_guest_wstr(params.wszRightsGroup, req_group, kUnboundedStr, true) ||
        !tt_read_guest_wstr(params.idResource.wszIDType, res_type, kUnboundedStr, true) ||
        !tt_read_guest_wstr(params.idResource.wszID, res_id, kUnboundedStr, true) ||
        !tt_read_guest_wstr(params.wszDefaultEnablingPrincipalCredentials, def_creds, kUnboundedStr, true))
        return E_INVALIDARG;

    auto parsed = drm_parse_xml(chain);
    if (!parsed) return E_DRM_INVALID_LICENSE_;

    /* Build bound license tree with queryable right/principal/license objects & attributes */
    auto root = tt::try_make_shared<DrmBoundNode>();
    if (!root) return E_OUTOFMEMORY;
    root->type = u"license";
    std::string chain_u8 = tt_u16_to_utf8(chain);
    root->key_seed = tt_fnv1a_64(chain_u8.data(), chain_u8.size());
    root->attrs.emplace_back(u"content-id", res_id.empty() ? u"{00000000-0000-0000-0000-000000000001}" : res_id);
    root->attrs.emplace_back(u"content-id-type", res_type.empty() ? u"MS-GUID" : res_type);
    root->attrs.emplace_back(u"rights-group", req_group.empty() ? u"Main-Rights" : req_group);

    /* Extract <RIGHT name="..."/> nodes from XML, or grant requested right if non-empty */
    std::vector<std::u16string> rights;
    std::vector<std::shared_ptr<DrmXmlNode>> work{parsed};
    while (!work.empty()) {
        auto cur = work.back();
        work.pop_back();
        if (tt_u16_ieq(cur->tag, u"RIGHT")) {
            for (const auto &a : cur->attrs) {
                if (tt_u16_ieq(a.first, u"name") && !a.second.empty())
                    rights.push_back(a.second);
            }
        }
        for (const auto &ch : cur->children) work.push_back(ch);
    }
    if (!req_rights.empty()) {
        bool found = rights.empty();
        for (const auto &r : rights) {
            if (tt_u16_ieq(r, req_rights) || tt_u16_ieq(r, u"OWNER")) { found = true; break; }
        }
        if (!found) return E_DRM_RIGHT_NOT_GRANTED_;
        if (rights.empty()) rights.push_back(req_rights);
    }
    if (rights.empty()) rights.push_back(u"VIEW");

    for (const auto &rname : rights) {
        auto rn = tt::try_make_shared<DrmBoundNode>();
        if (!rn) return E_OUTOFMEMORY;
        rn->type = u"right";
        rn->key_seed = root->key_seed;
        rn->attrs.emplace_back(u"name", rname);
        root->children.push_back(std::move(rn));
    }
    auto pn = tt::try_make_shared<DrmBoundNode>();
    if (!pn) return E_OUTOFMEMORY;
    pn->type = u"principal";
    pn->key_seed = root->key_seed;
    pn->attrs.emplace_back(u"id-type", u"Windows");
    pn->attrs.emplace_back(u"id-value", u"LocalUser");
    root->children.push_back(std::move(pn));

    DRMHANDLE_ out = 0, err_h = 0;
    {
        tt::ScopedLock g(g_msdrm_lock);
        auto eit = g_msdrm_handles.find(hEnv);
        if (eit == g_msdrm_handles.end() || eit->second.kind != DrmHandleKind::Env)
            return E_DRM_INVALID_HANDLE_;
        if (params.hEnablingPrincipal != 0) {
            auto pit = g_msdrm_handles.find(params.hEnablingPrincipal);
            if (pit == g_msdrm_handles.end() || pit->second.kind != DrmHandleKind::EnablingPrincipal)
                return E_DRM_INVALID_HANDLE_;
        }
        DrmHandleRec rec{};
        rec.kind = DrmHandleKind::BoundLicense;
        rec.bound = std::move(root);
        out = drm_alloc_handle_locked(std::move(rec));
        if (!out) return E_OUTOFMEMORY;
        if (phErrorLog) {
            DrmHandleRec erec{};
            erec.kind = DrmHandleKind::ErrorLog;
            err_h = drm_alloc_handle_locked(std::move(erec));
            if (!err_h) {
                g_msdrm_handles.erase(out);
                return E_OUTOFMEMORY;
            }
        }
    }
    if (!tt_poke_copy(phBoundLicense, &out, sizeof(out)) ||
        (phErrorLog && !tt_poke_copy(phErrorLog, &err_h, sizeof(err_h)))) {
        tt::ScopedLock g(g_msdrm_lock);
        g_msdrm_handles.erase(out);
        if (err_h) g_msdrm_handles.erase(err_h);
        return E_INVALIDARG;
    }
    return S_OK;
}

static WINAPI HRESULT tt_DRMGetBoundLicenseAttributeCount(DRMHANDLE_ hQueryRoot, WCHAR *wszAttribute,
                                                          UINT *pcAttributes)
{
    std::u16string attr;
    if (!tt_read_guest_wstr(wszAttribute, attr, kUnboundedStr, false) || attr.empty() ||
        !pcAttributes || !tt_mem_writable(pcAttributes, sizeof(UINT)))
        return E_INVALIDARG;
    std::shared_ptr<DrmBoundNode> node;
    {
        tt::ScopedLock g(g_msdrm_lock);
        auto it = g_msdrm_handles.find(hQueryRoot);
        if (it == g_msdrm_handles.end() || it->second.kind != DrmHandleKind::BoundLicense)
            return E_DRM_INVALID_HANDLE_;
        node = it->second.bound;
    }
    UINT cnt = 0;
    for (const auto &kv : node->attrs) {
        if (tt_u16_ieq(kv.first, attr)) ++cnt;
    }
    return tt_poke_copy(pcAttributes, &cnt, sizeof(cnt)) ? S_OK : E_INVALIDARG;
}

static WINAPI HRESULT tt_DRMGetBoundLicenseAttribute(DRMHANDLE_ hQueryRoot, WCHAR *wszAttribute,
                                                     UINT iWhich, UINT *peEncoding, UINT *pcBuffer,
                                                     BYTE *pbBuffer)
{
    std::u16string attr;
    if (!tt_read_guest_wstr(wszAttribute, attr, kUnboundedStr, false) || attr.empty() ||
        !peEncoding || !tt_mem_writable(peEncoding, sizeof(UINT)) || !pcBuffer)
        return E_INVALIDARG;
    std::shared_ptr<DrmBoundNode> node;
    {
        tt::ScopedLock g(g_msdrm_lock);
        auto it = g_msdrm_handles.find(hQueryRoot);
        if (it == g_msdrm_handles.end() || it->second.kind != DrmHandleKind::BoundLicense)
            return E_DRM_INVALID_HANDLE_;
        node = it->second.bound;
    }
    return drm_query_attr_from_pairs(node->attrs, attr, iWhich, peEncoding, pcBuffer, pbBuffer);
}

static WINAPI HRESULT tt_DRMGetBoundLicenseObjectCount(DRMHANDLE_ hQueryRoot, WCHAR *wszSubObjectType,
                                                       UINT *pcSubObject)
{
    std::u16string sub;
    if (!tt_read_guest_wstr(wszSubObjectType, sub, kUnboundedStr, false) || sub.empty() ||
        !pcSubObject || !tt_mem_writable(pcSubObject, sizeof(UINT)))
        return E_INVALIDARG;
    std::shared_ptr<DrmBoundNode> node;
    {
        tt::ScopedLock g(g_msdrm_lock);
        auto it = g_msdrm_handles.find(hQueryRoot);
        if (it == g_msdrm_handles.end() || it->second.kind != DrmHandleKind::BoundLicense)
            return E_DRM_INVALID_HANDLE_;
        node = it->second.bound;
    }
    UINT cnt = 0;
    for (const auto &ch : node->children) {
        if (tt_u16_ieq(ch->type, sub)) ++cnt;
    }
    return tt_poke_copy(pcSubObject, &cnt, sizeof(cnt)) ? S_OK : E_INVALIDARG;
}

static WINAPI HRESULT tt_DRMGetBoundLicenseObject(DRMHANDLE_ hQueryRoot, WCHAR *wszSubObjectType,
                                                  UINT iWhich, DRMHANDLE_ *phSubObject)
{
    std::u16string sub;
    if (!tt_read_guest_wstr(wszSubObjectType, sub, kUnboundedStr, false) || sub.empty() ||
        !phSubObject || !tt_mem_writable(phSubObject, sizeof(DRMHANDLE_)))
        return E_INVALIDARG;
    DRMHANDLE_ out = 0;
    {
        tt::ScopedLock g(g_msdrm_lock);
        auto it = g_msdrm_handles.find(hQueryRoot);
        if (it == g_msdrm_handles.end() || it->second.kind != DrmHandleKind::BoundLicense)
            return E_DRM_INVALID_HANDLE_;
        UINT seen = 0;
        std::shared_ptr<DrmBoundNode> found;
        for (const auto &ch : it->second.bound->children) {
            if (tt_u16_ieq(ch->type, sub)) {
                if (seen == iWhich) { found = ch; break; }
                ++seen;
            }
        }
        if (!found) return seen == 0 ? E_DRM_QUERY_REPORTS_NO_RESULTS_ : E_DRM_NO_MORE_DATA_;
        DrmHandleRec rec{};
        rec.kind = DrmHandleKind::BoundLicense;
        rec.bound = std::move(found);
        out = drm_alloc_handle_locked(std::move(rec));
        if (!out) return E_OUTOFMEMORY;
    }
    if (!tt_poke_copy(phSubObject, &out, sizeof(out))) { drm_rollback_handle(out); return E_INVALIDARG; }
    return S_OK;
}

static HRESULT drm_create_crypto(DRMHANDLE_ hBoundLicense, WCHAR *wszRight, DRMHANDLE_ hAuxLib,
                                 WCHAR *wszAuxPlug, DRMHANDLE_ *phCrypto, bool encryptor)
{
    if (!phCrypto || !tt_mem_writable(phCrypto, sizeof(DRMHANDLE_))) return E_INVALIDARG;
    std::u16string right, plug;
    if (!tt_read_guest_wstr(wszRight, right, kUnboundedStr, false) || right.empty() ||
        !tt_read_guest_wstr(wszAuxPlug, plug, kUnboundedStr, true))
        return E_INVALIDARG;
    DRMHANDLE_ out = 0;
    {
        tt::ScopedLock g(g_msdrm_lock);
        auto bit = g_msdrm_handles.find(hBoundLicense);
        if (bit == g_msdrm_handles.end() || bit->second.kind != DrmHandleKind::BoundLicense)
            return E_DRM_INVALID_HANDLE_;
        if (hAuxLib != 0) {
            auto ait = g_msdrm_handles.find(hAuxLib);
            if (ait == g_msdrm_handles.end() || ait->second.kind != DrmHandleKind::Library)
                return E_DRM_INVALID_HANDLE_;
        }
        auto cr = tt::try_make_shared<DrmCryptoObj>();
        if (!cr) return E_OUTOFMEMORY;
        cr->encryptor = encryptor;
        cr->key_seed = bit->second.bound->key_seed;
        cr->right_name = std::move(right);
        for (const auto &a : bit->second.bound->attrs) {
            if (tt_u16_ieq(a.first, u"content-id")) { cr->content_id = a.second; break; }
        }
        DrmHandleRec rec{};
        rec.kind = DrmHandleKind::CryptoProvider;
        rec.crypto = std::move(cr);
        out = drm_alloc_handle_locked(std::move(rec));
        if (!out) return E_OUTOFMEMORY;
    }
    if (!tt_poke_copy(phCrypto, &out, sizeof(out))) { drm_rollback_handle(out); return E_INVALIDARG; }
    return S_OK;
}

static WINAPI HRESULT tt_DRMCreateEnablingBitsEncryptor(DRMHANDLE_ hBoundLicense, WCHAR *wszRight,
                                                        DRMHANDLE_ hAuxLib, WCHAR *wszAuxPlug,
                                                        DRMHANDLE_ *phEncryptor)
{
    return drm_create_crypto(hBoundLicense, wszRight, hAuxLib, wszAuxPlug, phEncryptor, true);
}

static WINAPI HRESULT tt_DRMCreateEnablingBitsDecryptor(DRMHANDLE_ hBoundLicense, WCHAR *wszRight,
                                                        DRMHANDLE_ hAuxLib, WCHAR *wszAuxPlug,
                                                        DRMHANDLE_ *phDecryptor)
{
    return drm_create_crypto(hBoundLicense, wszRight, hAuxLib, wszAuxPlug, phDecryptor, false);
}

static HRESULT drm_run_crypto(DRMHANDLE_ hCryptoProvider, UINT iPosition, UINT cNumInBytes,
                              BYTE *pbInData, UINT *pcNumOutBytes, BYTE *pbOutData, bool expect_enc)
{
    if (!pcNumOutBytes || !tt_mem_writable(pcNumOutBytes, sizeof(UINT))) return E_INVALIDARG;
    if (cNumInBytes > 0 && (!pbInData || !tt_mem_readable(pbInData, cNumInBytes))) return E_INVALIDARG;
    std::shared_ptr<DrmCryptoObj> cr;
    {
        tt::ScopedLock g(g_msdrm_lock);
        auto it = g_msdrm_handles.find(hCryptoProvider);
        if (it == g_msdrm_handles.end() || it->second.kind != DrmHandleKind::CryptoProvider)
            return E_DRM_INVALID_HANDLE_;
        cr = it->second.crypto;
    }
    if (cr->encryptor != expect_enc) return E_DRM_INVALID_HANDLE_;
    UINT cap = 0;
    if (!tt_peek_copy(&cap, pcNumOutBytes, sizeof(cap))) return E_INVALIDARG;
    if (!pbOutData) {
        return tt_poke(pcNumOutBytes, cNumInBytes) ? S_OK : E_INVALIDARG;
    }
    if (cap < cNumInBytes) {
        if (!tt_poke(pcNumOutBytes, cNumInBytes)) return E_INVALIDARG;
        return E_DRM_INSUFFICIENT_BUFFER_;
    }
    if (cNumInBytes > 0 && !tt_mem_writable(pbOutData, cNumInBytes)) return E_INVALIDARG;
    if (cNumInBytes > 0) {
        constexpr UINT kChunk = 1024u; /* multiple of 8, <= 2 KiB stack so i386 guard pages are never jumped */
        BYTE in_chunk[kChunk];
        BYTE out_chunk[kChunk];
        uintptr_t in_a = (uintptr_t)pbInData, out_a = (uintptr_t)pbOutData;
        bool rev = out_a > in_a && (out_a - in_a) < cNumInBytes;
        if (!rev) {
            for (UINT off = 0; off < cNumInBytes; ) {
                UINT n = std::min<UINT>(kChunk, cNumInBytes - off);
                if (!tt_peek_copy(in_chunk, pbInData + off, n)) return E_INVALIDARG;
                drm_xor_cipher(cr->key_seed, (uint64_t)iPosition + (uint64_t)(off / 8u), in_chunk, out_chunk, n);
                if (!tt_poke_copy(pbOutData + off, out_chunk, n)) return E_INVALIDARG;
                off += n;
            }
        } else {
            UINT off = (cNumInBytes / kChunk) * kChunk;
            if (off == cNumInBytes) off -= kChunk;
            for (;;) {
                UINT n = std::min<UINT>(kChunk, cNumInBytes - off);
                if (!tt_peek_copy(in_chunk, pbInData + off, n)) return E_INVALIDARG;
                drm_xor_cipher(cr->key_seed, (uint64_t)iPosition + (uint64_t)(off / 8u), in_chunk, out_chunk, n);
                if (!tt_poke_copy(pbOutData + off, out_chunk, n)) return E_INVALIDARG;
                if (off == 0) break;
                off -= kChunk;
            }
        }
    }
    return tt_poke(pcNumOutBytes, cNumInBytes) ? S_OK : E_INVALIDARG;
}

static WINAPI HRESULT tt_DRMEncrypt(DRMHANDLE_ hCryptoProvider, UINT iPosition, UINT cNumInBytes,
                                    BYTE *pbInData, UINT *pcNumOutBytes, BYTE *pbOutData)
{
    return drm_run_crypto(hCryptoProvider, iPosition, cNumInBytes, pbInData, pcNumOutBytes, pbOutData, true);
}

static WINAPI HRESULT tt_DRMDecrypt(DRMHANDLE_ hCryptoProvider, UINT iPosition, UINT cNumInBytes,
                                    BYTE *pbInData, UINT *pcNumOutBytes, BYTE *pbOutData)
{
    return drm_run_crypto(hCryptoProvider, iPosition, cNumInBytes, pbInData, pcNumOutBytes, pbOutData, false);
}

static WINAPI HRESULT tt_DRMGetInfo(DRMHANDLE_ handle, WCHAR *wszAttribute, UINT *peEncoding,
                                    UINT *pcBuffer, BYTE *pbBuffer)
{
    std::u16string attr;
    if (!tt_read_guest_wstr(wszAttribute, attr, kUnboundedStr, false) || attr.empty() ||
        !peEncoding || !tt_mem_writable(peEncoding, sizeof(UINT)) || !pcBuffer)
        return E_INVALIDARG;
    DrmHandleRec rec{};
    {
        tt::ScopedLock g(g_msdrm_lock);
        auto it = g_msdrm_handles.find(handle);
        if (it == g_msdrm_handles.end() || !drm_is_generic_handle(it->second.kind))
            return E_DRM_INVALID_HANDLE_;
        rec = it->second;
    }
    if (tt_u16_ieq(attr, u"block-size")) {
        UINT enc = 4u /* DRMENCODINGTYPE_UINT */;
        if (!tt_poke_copy(peEncoding, &enc, sizeof(enc))) return E_INVALIDARG;
        UINT bs = 16u;
        return drm_write_bytes(&bs, sizeof(bs), pcBuffer, pbBuffer);
    }
    std::u16string val;
    if (tt_u16_ieq(attr, u"cipher-mode")) val = u"CBC4K";
    else if (tt_u16_ieq(attr, u"symmetric-key-type")) val = u"AES";
    else if (tt_u16_ieq(attr, u"content-id") && rec.crypto) val = rec.crypto->content_id;
    else if (tt_u16_ieq(attr, u"name") && rec.crypto) val = rec.crypto->right_name;
    else return E_DRM_BAD_GET_INFO_QUERY_;

    UINT enc = 1u /* DRMENCODINGTYPE_STRING */;
    if (!tt_poke_copy(peEncoding, &enc, sizeof(enc))) return E_INVALIDARG;
    size_t bytes = 0;
    if (val.size() >= (size_t)UINT32_MAX || !tt::checked_mul(val.size() + 1u, sizeof(WCHAR), &bytes))
        return E_INVALIDARG;
    return drm_write_bytes(val.c_str(), bytes, pcBuffer, pbBuffer);
}

/* ---- Sessions & License Storage ---- */

static WINAPI HRESULT tt_DRMCreateClientSession(DRMCALLBACK_ pfnCallback, UINT uCallbackVersion,
                                                WCHAR *wszGroupIDProviderType, WCHAR *wszGroupID,
                                                DRMHSESSION_ *phClient)
{
    if (!phClient || !tt_mem_writable(phClient, sizeof(DRMHSESSION_))) return E_INVALIDARG;
    if (uCallbackVersion != 0u) return E_DRM_INVALID_VERSION_;
    if (pfnCallback && !tt_code_callable((const void *)pfnCallback)) return E_INVALIDARG;
    std::u16string gpt, gid;
    if (!tt_read_guest_wstr(wszGroupIDProviderType, gpt, kUnboundedStr, false) || gpt.empty() ||
        !tt_read_guest_wstr(wszGroupID, gid, kUnboundedStr, true))
        return E_INVALIDARG;

    auto sess = tt::try_make_shared<DrmSessionObj>();
    if (!sess) return E_OUTOFMEMORY;
    sess->is_storage = false;
    sess->callback = pfnCallback;
    sess->group_provider = std::move(gpt);
    sess->group_id = std::move(gid);

    DRMHSESSION_ out = 0;
    {
        tt::ScopedLock g(g_msdrm_lock);
        sess->machine_activated = g_msdrm_machine_activated;
        DrmHandleRec rec{};
        rec.kind = DrmHandleKind::ClientSession;
        rec.session = std::move(sess);
        out = drm_alloc_handle_locked(std::move(rec));
        if (!out) return E_OUTOFMEMORY;
    }
    if (!tt_poke_copy(phClient, &out, sizeof(out))) { drm_rollback_handle(out); return E_INVALIDARG; }
    return S_OK;
}

static WINAPI HRESULT tt_DRMCreateLicenseStorageSession(DRMENVHANDLE_ hEnv, DRMHANDLE_ hDefaultLibrary,
                                                        DRMHSESSION_ hClient, UINT uFlags,
                                                        WCHAR *wszIssuanceLicense,
                                                        DRMHSESSION_ *phLicenseStorage)
{
    if (!phLicenseStorage || !tt_mem_writable(phLicenseStorage, sizeof(DRMHSESSION_))) return E_INVALIDARG;
    if (uFlags != 0u) return E_INVALIDARG;
    std::u16string il;
    if (!tt_read_guest_wstr(wszIssuanceLicense, il, kUnboundedStr, false) || il.empty()) return E_INVALIDARG;

    DRMHSESSION_ out = 0;
    {
        tt::ScopedLock g(g_msdrm_lock);
        auto eit = g_msdrm_handles.find(hEnv);
        auto lit = g_msdrm_handles.find(hDefaultLibrary);
        auto cit = g_msdrm_handles.find(hClient);
        if (eit == g_msdrm_handles.end() || eit->second.kind != DrmHandleKind::Env ||
            lit == g_msdrm_handles.end() || lit->second.kind != DrmHandleKind::Library ||
            cit == g_msdrm_handles.end() || cit->second.kind != DrmHandleKind::ClientSession)
            return E_DRM_INVALID_HANDLE_;
        auto st = tt::try_make_shared<DrmSessionObj>();
        if (!st) return E_OUTOFMEMORY;
        st->is_storage = true;
        st->callback = cit->second.session->callback;
        st->group_provider = cit->second.session->group_provider;
        st->group_id = cit->second.session->group_id;
        st->issuance_license = std::move(il);
        st->machine_activated = cit->second.session->machine_activated;
        st->user_activated = cit->second.session->user_activated;
        DrmHandleRec rec{};
        rec.kind = DrmHandleKind::StorageSession;
        rec.session = std::move(st);
        out = drm_alloc_handle_locked(std::move(rec));
        if (!out) return E_OUTOFMEMORY;
    }
    if (!tt_poke_copy(phLicenseStorage, &out, sizeof(out))) { drm_rollback_handle(out); return E_INVALIDARG; }
    return S_OK;
}

static WINAPI HRESULT tt_DRMCloseSession(DRMHSESSION_ hSession)
{
    if (hSession == 0u) return E_INVALIDARG;
    tt::ScopedLock g(g_msdrm_lock);
    auto it = g_msdrm_handles.find(hSession);
    if (it == g_msdrm_handles.end() || !drm_is_session_handle(it->second.kind))
        return E_DRM_INVALID_HANDLE_;
    g_msdrm_handles.erase(it);
    return S_OK;
}

static WINAPI HRESULT tt_DRMDuplicateSession(DRMHSESSION_ hSessionIn, DRMHSESSION_ *phSessionOut)
{
    if (!phSessionOut || !tt_mem_writable(phSessionOut, sizeof(DRMHSESSION_))) return E_INVALIDARG;
    DRMHSESSION_ out = 0;
    {
        tt::ScopedLock g(g_msdrm_lock);
        auto it = g_msdrm_handles.find(hSessionIn);
        if (it == g_msdrm_handles.end() || !drm_is_session_handle(it->second.kind))
            return E_DRM_INVALID_HANDLE_;
        DrmHandleRec copy = it->second;
        out = drm_alloc_handle_locked(std::move(copy));
        if (!out) return E_OUTOFMEMORY;
    }
    if (!tt_poke_copy(phSessionOut, &out, sizeof(out))) { drm_rollback_handle(out); return E_INVALIDARG; }
    return S_OK;
}

static WINAPI HRESULT tt_DRMActivate(DRMHSESSION_ hClient, UINT uFlags, UINT uLangID,
                                     DRM_ACTSERV_INFO_ *pActServInfo, void *pvContext, HWND hParentWnd)
{
    (void)uLangID; (void)hParentWnd;
    if (uFlags == 0u || (uFlags & ~0x7Fu) != 0u) return E_INVALIDARG;
    if (pActServInfo) {
        DRM_ACTSERV_INFO_ asi{};
        if (!tt_peek_copy(&asi, pActServInfo, sizeof(asi))) return E_INVALIDARG;
        if (asi.uVersion != 0u) return E_DRM_INVALID_VERSION_;
        std::u16string pk, url;
        if (!tt_read_guest_wstr(asi.wszPubKey, pk, kUnboundedStr, true) ||
            !tt_read_guest_wstr(asi.wszURL, url, kUnboundedStr, true))
            return E_INVALIDARG;
    }
    DRMCALLBACK_ cb = nullptr;
    UINT msg = 0u /* DRM_MSG_ACTIVATE_MACHINE */;
    {
        tt::ScopedLock g(g_msdrm_lock);
        auto it = g_msdrm_handles.find(hClient);
        if (it == g_msdrm_handles.end() || it->second.kind != DrmHandleKind::ClientSession)
            return E_DRM_INVALID_HANDLE_;
        cb = it->second.session->callback;
        if (uFlags & 0x01u /* DRM_ACTIVATE_MACHINE */) {
            it->second.session->machine_activated = true;
            g_msdrm_machine_activated = true;
            msg = 0u;
        }
        if (uFlags & 0x02u /* DRM_ACTIVATE_GROUPIDENTITY */) {
            it->second.session->user_activated = true;
            msg = 1u /* DRM_MSG_ACTIVATE_GROUPIDENTITY */;
        }
    }
    drm_invoke_callback(cb, msg, S_OK, nullptr, pvContext);
    return S_OK;
}

static WINAPI HRESULT tt_DRMIsActivated(DRMHSESSION_ hClient, UINT uFlags, DRM_ACTSERV_INFO_ *pActServInfo)
{
    if (hClient == 0u || uFlags == 0u || (uFlags & ~0x03u) != 0u) return E_INVALIDARG;
    if (pActServInfo && !tt_mem_readable(pActServInfo, sizeof(DRM_ACTSERV_INFO_))) return E_INVALIDARG;
    tt::ScopedLock g(g_msdrm_lock);
    auto it = g_msdrm_handles.find(hClient);
    if (it == g_msdrm_handles.end() || it->second.kind != DrmHandleKind::ClientSession)
        return E_DRM_INVALID_HANDLE_;
    if ((uFlags & 0x01u) && !it->second.session->machine_activated && !g_msdrm_machine_activated)
        return E_DRM_NEEDS_MACHINE_ACTIVATION_;
    if ((uFlags & 0x02u) && !it->second.session->user_activated)
        return E_DRM_NEEDS_GROUPIDENTITY_ACTIVATION_;
    return S_OK;
}

static WINAPI HRESULT tt_DRMGetServiceLocation(DRMHSESSION_ hClient, UINT uServiceType, UINT uServiceLocation,
                                               WCHAR *wszIssuanceLicense, UINT *puServiceURLLength,
                                               WCHAR *wszServiceURL)
{
    if (!puServiceURLLength || uServiceType > 4u || uServiceLocation > 2u) return E_INVALIDARG;
    std::u16string il;
    if (!tt_read_guest_wstr(wszIssuanceLicense, il, kUnboundedStr, true)) return E_INVALIDARG;
    {
        tt::ScopedLock g(g_msdrm_lock);
        auto it = g_msdrm_handles.find(hClient);
        if (it == g_msdrm_handles.end() || it->second.kind != DrmHandleKind::ClientSession)
            return E_DRM_INVALID_HANDLE_;
    }
    /* If an issuance license carries a <ADDRESS type="URL">...</ADDRESS>, return it. */
    if (!il.empty()) {
        auto root = drm_parse_xml(il);
        if (root) {
            std::vector<std::shared_ptr<DrmXmlNode>> stk{root};
            while (!stk.empty()) {
                auto cur = stk.back();
                stk.pop_back();
                if (tt_u16_ieq(cur->tag, u"ADDRESS") && !cur->text.empty())
                    return drm_write_wstr(cur->text, puServiceURLLength, wszServiceURL);
                for (const auto &ch : cur->children) stk.push_back(ch);
            }
        }
    }
    return E_DRM_SERVICE_NOT_FOUND_;
}

static WINAPI HRESULT tt_DRMAddLicense(DRMHSESSION_ hLicenseStorage, UINT uFlags, WCHAR *wszLicense)
{
    if (uFlags > 1u) return E_INVALIDARG;
    std::u16string lic;
    if (!tt_read_guest_wstr(wszLicense, lic, kUnboundedStr, false) || lic.empty()) return E_INVALIDARG;
    tt::ScopedLock g(g_msdrm_lock);
    auto it = g_msdrm_handles.find(hLicenseStorage);
    if (it == g_msdrm_handles.end() || !drm_is_session_handle(it->second.kind))
        return E_DRM_INVALID_HANDLE_;
    DrmStoredLicense rec{};
    std::string u8 = tt_u16_to_utf8(lic);
    char idbuf[32];
    snprintf(idbuf, sizeof(idbuf), "LIC-%016llx", (unsigned long long)tt_fnv1a_64(u8.data(), u8.size()));
    rec.id = tt_ascii_to_u16(idbuf);
    rec.data = std::move(lic);
    rec.flags = uFlags;
    rec.shared = (uFlags == 1u);
    auto &slics = it->second.session->licenses;
    if (!tt::try_vec_grow(slics, slics.size() + 1u)) return E_OUTOFMEMORY;
    slics.push_back(std::move(rec));
    return S_OK;
}

static WINAPI HRESULT tt_DRMDeleteLicense(DRMHSESSION_ hSession, WCHAR *wszLicenseId)
{
    std::u16string lid;
    if (!tt_read_guest_wstr(wszLicenseId, lid, kUnboundedStr, false) || lid.empty()) return E_INVALIDARG;
    tt::ScopedLock g(g_msdrm_lock);
    auto it = g_msdrm_handles.find(hSession);
    if (it == g_msdrm_handles.end() || !drm_is_session_handle(it->second.kind))
        return E_DRM_INVALID_HANDLE_;
    auto &vec = it->second.session->licenses;
    for (auto vit = vec.begin(); vit != vec.end(); ++vit) {
        if (vit->id == lid || vit->data == lid) {
            vec.erase(vit);
            return S_OK;
        }
    }
    for (auto mit = g_msdrm_machine_certs.begin(); mit != g_msdrm_machine_certs.end(); ++mit) {
        if (mit->id == lid || mit->data == lid) {
            g_msdrm_machine_certs.erase(mit);
            if (g_msdrm_machine_certs.empty())
                std::vector<DrmStoredLicense>().swap(g_msdrm_machine_certs);
            return S_OK;
        }
    }
    return E_DRM_RECORD_NOT_FOUND_;
}

static WINAPI HRESULT tt_DRMEnumerateLicense(DRMHSESSION_ hSession, UINT uFlags, UINT uIndex,
                                             BOOL *pfSharedFlag, UINT *puCertificateDataLen,
                                             WCHAR *wszCertificateData)
{
    if (!puCertificateDataLen) return E_INVALIDARG;
    if (pfSharedFlag && !tt_mem_writable(pfSharedFlag, sizeof(BOOL))) return E_INVALIDARG;
    std::u16string out_data;
    BOOL shared = FALSE;
    {
        tt::ScopedLock g(g_msdrm_lock);
        auto it = g_msdrm_handles.find(hSession);
        if (it == g_msdrm_handles.end() || !drm_is_session_handle(it->second.kind))
            return E_DRM_INVALID_HANDLE_;
        const auto &src = (uFlags & 1u /* DRM_EL_MACHINE */)
                              ? g_msdrm_machine_certs
                              : it->second.session->licenses;
        if (uIndex >= src.size()) return E_DRM_NO_MORE_DATA_;
        out_data = src[uIndex].data;
        shared = src[uIndex].shared ? TRUE : FALSE;
    }
    if (pfSharedFlag && !tt_poke_copy(pfSharedFlag, &shared, sizeof(shared))) return E_INVALIDARG;
    return drm_write_wstr(out_data, puCertificateDataLen, wszCertificateData);
}

static WINAPI HRESULT tt_DRMAcquireLicense(DRMHSESSION_ hSession, UINT uFlags, WCHAR *wszGroupIdentityCredential,
                                           WCHAR *wszRequestedRights, WCHAR *wszCustomData,
                                           WCHAR *wszURL, void *pvContext)
{
    (void)uFlags;
    std::u16string gic, rr, cd, url;
    if (!tt_read_guest_wstr(wszGroupIdentityCredential, gic, kUnboundedStr, true) ||
        !tt_read_guest_wstr(wszRequestedRights, rr, kUnboundedStr, true) ||
        !tt_read_guest_wstr(wszCustomData, cd, kUnboundedStr, true) ||
        !tt_read_guest_wstr(wszURL, url, kUnboundedStr, true))
        return E_INVALIDARG;
    DRMCALLBACK_ cb = nullptr;
    {
        tt::ScopedLock g(g_msdrm_lock);
        auto it = g_msdrm_handles.find(hSession);
        if (it == g_msdrm_handles.end() || !drm_is_session_handle(it->second.kind))
            return E_DRM_INVALID_HANDLE_;
        cb = it->second.session->callback;
    }
    drm_invoke_callback(cb, 2u /* DRM_MSG_ACQUIRE_LICENSE */, E_DRM_SERVICE_NOT_FOUND_, nullptr, pvContext);
    return S_OK;
}

static WINAPI HRESULT tt_DRMAcquireAdvisories(DRMHSESSION_ hLicenseStorage, WCHAR *wszLicense,
                                              WCHAR *wszURL, void *pvContext)
{
    std::u16string lic, url;
    if (!tt_read_guest_wstr(wszLicense, lic, kUnboundedStr, false) || lic.empty() ||
        !tt_read_guest_wstr(wszURL, url, kUnboundedStr, true))
        return E_INVALIDARG;
    DRMCALLBACK_ cb = nullptr;
    {
        tt::ScopedLock g(g_msdrm_lock);
        auto it = g_msdrm_handles.find(hLicenseStorage);
        if (it == g_msdrm_handles.end() || !drm_is_session_handle(it->second.kind))
            return E_DRM_INVALID_HANDLE_;
        cb = it->second.session->callback;
    }
    drm_invoke_callback(cb, 4u /* DRM_MSG_ACQUIRE_ADVISORY */, S_OK, nullptr, pvContext);
    return S_OK;
}

static WINAPI HRESULT tt_DRMAcquireIssuanceLicenseTemplate(DRMHSESSION_ hClient, UINT uFlags, void *pvReserved,
                                                           UINT cReserved, WCHAR **pwszReserved,
                                                           WCHAR *wszURL, void *pvContext)
{
    if (pvReserved != nullptr || cReserved != 0u || pwszReserved != nullptr) return E_INVALIDARG;
    (void)uFlags;
    std::u16string url;
    if (!tt_read_guest_wstr(wszURL, url, kUnboundedStr, true)) return E_INVALIDARG;
    DRMCALLBACK_ cb = nullptr;
    {
        tt::ScopedLock g(g_msdrm_lock);
        auto it = g_msdrm_handles.find(hClient);
        if (it == g_msdrm_handles.end() || it->second.kind != DrmHandleKind::ClientSession)
            return E_DRM_INVALID_HANDLE_;
        cb = it->second.session->callback;
    }
    drm_invoke_callback(cb, 3u /* DRM_MSG_ACQUIRE_ISSUANCE_LICENSE_TEMPLATE */, E_DRM_SERVICE_NOT_FOUND_, nullptr, pvContext);
    return S_OK;
}

static WINAPI HRESULT tt___AddMachineCertToLicenseStore(DRMHSESSION_ hSession, WCHAR *wszCert, UINT uFlags)
{
    std::u16string cert;
    if (!tt_read_guest_wstr(wszCert, cert, kUnboundedStr, false) || cert.empty()) return E_INVALIDARG;
    tt::ScopedLock g(g_msdrm_lock);
    if (hSession != 0) {
        auto it = g_msdrm_handles.find(hSession);
        if (it == g_msdrm_handles.end() || !drm_is_session_handle(it->second.kind))
            return E_DRM_INVALID_HANDLE_;
    }
    DrmStoredLicense rec{};
    rec.id = u"MACHINE-CERT";
    rec.data = std::move(cert);
    rec.flags = uFlags;
    rec.shared = true;
    /* Replace the active machine certificate in place so repeated activations cannot leak unboundedly. */
    if (!g_msdrm_machine_certs.empty()) {
        g_msdrm_machine_certs[0] = std::move(rec);
    } else {
        if (!tt::try_vec_grow(g_msdrm_machine_certs, g_msdrm_machine_certs.size() + 1u)) return E_OUTOFMEMORY;
        g_msdrm_machine_certs.push_back(std::move(rec));
    }
    g_msdrm_machine_activated = true;
    return S_OK;
}

/* ---- Publishing APIs (DRMPUBHANDLE: Users, Rights, Issuance Licenses) ---- */

static WINAPI HRESULT tt_DRMClosePubHandle(DRMPUBHANDLE_ hPub)
{
    if (hPub == 0u) return E_INVALIDARG;
    tt::ScopedLock g(g_msdrm_lock);
    auto it = g_msdrm_handles.find(hPub);
    if (it == g_msdrm_handles.end() || !drm_is_pub_handle(it->second.kind))
        return E_DRM_INVALID_HANDLE_;
    g_msdrm_handles.erase(it);
    return S_OK;
}

static WINAPI HRESULT tt_DRMDuplicatePubHandle(DRMPUBHANDLE_ hPubIn, DRMPUBHANDLE_ *phPubOut)
{
    if (!phPubOut || !tt_mem_writable(phPubOut, sizeof(DRMPUBHANDLE_))) return E_INVALIDARG;
    DRMPUBHANDLE_ out = 0;
    {
        tt::ScopedLock g(g_msdrm_lock);
        auto it = g_msdrm_handles.find(hPubIn);
        if (it == g_msdrm_handles.end() || !drm_is_pub_handle(it->second.kind))
            return E_DRM_INVALID_HANDLE_;
        DrmHandleRec copy = it->second;
        out = drm_alloc_handle_locked(std::move(copy));
        if (!out) return E_OUTOFMEMORY;
    }
    if (!tt_poke_copy(phPubOut, &out, sizeof(out))) { drm_rollback_handle(out); return E_INVALIDARG; }
    return S_OK;
}

static WINAPI HRESULT tt_DRMCreateUser(WCHAR *wszUserName, WCHAR *wszUserId, WCHAR *wszUserIdType,
                                       DRMPUBHANDLE_ *phUser)
{
    if (!phUser || !tt_mem_writable(phUser, sizeof(DRMPUBHANDLE_))) return E_INVALIDARG;
    std::u16string name, id, idt;
    if (!tt_read_guest_wstr(wszUserName, name, kUnboundedStr, false) || name.empty() ||
        !tt_read_guest_wstr(wszUserId, id, kUnboundedStr, true) ||
        !tt_read_guest_wstr(wszUserIdType, idt, kUnboundedStr, true))
        return E_INVALIDARG;
    auto u = tt::try_make_shared<DrmUserObj>();
    if (!u) return E_OUTOFMEMORY;
    u->name = std::move(name);
    u->id = id.empty() ? u->name : std::move(id);
    u->id_type = idt.empty() ? u"Windows" : std::move(idt);

    DRMPUBHANDLE_ out = 0;
    {
        tt::ScopedLock g(g_msdrm_lock);
        DrmHandleRec rec{};
        rec.kind = DrmHandleKind::User;
        rec.user = std::move(u);
        out = drm_alloc_handle_locked(std::move(rec));
        if (!out) return E_OUTOFMEMORY;
    }
    if (!tt_poke_copy(phUser, &out, sizeof(out))) { drm_rollback_handle(out); return E_INVALIDARG; }
    return S_OK;
}

static WINAPI HRESULT tt_DRMGetUserInfo(DRMPUBHANDLE_ hUser, UINT *puUserNameLength, WCHAR *wszUserName,
                                        UINT *puUserIdLength, WCHAR *wszUserId,
                                        UINT *puUserIdTypeLength, WCHAR *wszUserIdType)
{
    std::shared_ptr<DrmUserObj> u;
    {
        tt::ScopedLock g(g_msdrm_lock);
        auto it = g_msdrm_handles.find(hUser);
        if (it == g_msdrm_handles.end() || it->second.kind != DrmHandleKind::User)
            return E_DRM_INVALID_HANDLE_;
        u = it->second.user;
    }
    HRESULT hr1 = drm_write_opt_wstr(u->name, puUserNameLength, wszUserName);
    HRESULT hr2 = drm_write_opt_wstr(u->id, puUserIdLength, wszUserId);
    HRESULT hr3 = drm_write_opt_wstr(u->id_type, puUserIdTypeLength, wszUserIdType);
    if (hr1 < 0) return hr1;
    if (hr2 < 0) return hr2;
    return hr3;
}

static WINAPI HRESULT tt_DRMCreateRight(WCHAR *wszRightName, SYSTEMTIME_ *pstFrom, SYSTEMTIME_ *pstUntil,
                                        UINT cExtendedInfo, WCHAR **pwszExtendedInfoName,
                                        WCHAR **pwszExtendedInfoValue, DRMPUBHANDLE_ *phRight)
{
    if (!phRight || !tt_mem_writable(phRight, sizeof(DRMPUBHANDLE_))) return E_INVALIDARG;
    std::u16string name;
    if (!tt_read_guest_wstr(wszRightName, name, kUnboundedStr, false) || name.empty()) return E_INVALIDARG;

    auto r = tt::try_make_shared<DrmRightObj>();
    if (!r) return E_OUTOFMEMORY;
    r->name = std::move(name);
    if (!drm_read_opt_systime(pstFrom, &r->from, &r->has_from) ||
        !drm_read_opt_systime(pstUntil, &r->until, &r->has_until))
        return E_DRM_INVALID_TIMEINFO_;

    if (cExtendedInfo > 0) {
        size_t ptr_bytes = 0;
        if (!pwszExtendedInfoName || !pwszExtendedInfoValue ||
            !tt::checked_mul((size_t)cExtendedInfo, sizeof(WCHAR *), &ptr_bytes) ||
            !tt_mem_readable(pwszExtendedInfoName, ptr_bytes) ||
            !tt_mem_readable(pwszExtendedInfoValue, ptr_bytes))
            return E_INVALIDARG;
        for (UINT i = 0; i < cExtendedInfo; ++i) {
            WCHAR *kn = nullptr, *kv = nullptr;
            if (!tt_peek_copy(&kn, pwszExtendedInfoName + i, sizeof(kn)) ||
                !tt_peek_copy(&kv, pwszExtendedInfoValue + i, sizeof(kv)))
                return E_INVALIDARG;
            std::u16string sk, sv;
            if (!tt_read_guest_wstr(kn, sk, kUnboundedStr, false) || sk.empty() ||
                !tt_read_guest_wstr(kv, sv, kUnboundedStr, true))
                return E_INVALIDARG;
            if (!tt::try_vec_grow(r->ext_info, r->ext_info.size() + 1u)) return E_OUTOFMEMORY;
            r->ext_info.emplace_back(std::move(sk), std::move(sv));
        }
    }

    DRMPUBHANDLE_ out = 0;
    {
        tt::ScopedLock g(g_msdrm_lock);
        DrmHandleRec rec{};
        rec.kind = DrmHandleKind::Right;
        rec.right = std::move(r);
        out = drm_alloc_handle_locked(std::move(rec));
        if (!out) return E_OUTOFMEMORY;
    }
    if (!tt_poke_copy(phRight, &out, sizeof(out))) { drm_rollback_handle(out); return E_INVALIDARG; }
    return S_OK;
}

static WINAPI HRESULT tt_DRMGetRightInfo(DRMPUBHANDLE_ hRight, UINT *puRightNameLength, WCHAR *wszRightName,
                                         SYSTEMTIME_ *pstFrom, SYSTEMTIME_ *pstUntil)
{
    std::shared_ptr<DrmRightObj> r;
    {
        tt::ScopedLock g(g_msdrm_lock);
        auto it = g_msdrm_handles.find(hRight);
        if (it == g_msdrm_handles.end() || it->second.kind != DrmHandleKind::Right)
            return E_DRM_INVALID_HANDLE_;
        r = it->second.right;
    }
    if (pstFrom) {
        if (!tt_poke_copy(pstFrom, &r->from, sizeof(SYSTEMTIME_))) return E_INVALIDARG;
    }
    if (pstUntil) {
        if (!tt_poke_copy(pstUntil, &r->until, sizeof(SYSTEMTIME_))) return E_INVALIDARG;
    }
    return drm_write_opt_wstr(r->name, puRightNameLength, wszRightName);
}

static WINAPI HRESULT tt_DRMGetRightExtendedInfo(DRMPUBHANDLE_ hRight, UINT uIndex,
                                                 UINT *puExtendedInfoNameLength, WCHAR *wszExtendedInfoName,
                                                 UINT *puExtendedInfoValueLength, WCHAR *wszExtendedInfoValue)
{
    std::pair<std::u16string, std::u16string> kv;
    {
        tt::ScopedLock g(g_msdrm_lock);
        auto it = g_msdrm_handles.find(hRight);
        if (it == g_msdrm_handles.end() || it->second.kind != DrmHandleKind::Right)
            return E_DRM_INVALID_HANDLE_;
        if (uIndex >= it->second.right->ext_info.size()) return E_DRM_NO_MORE_DATA_;
        kv = it->second.right->ext_info[uIndex];
    }
    HRESULT hr1 = drm_write_opt_wstr(kv.first, puExtendedInfoNameLength, wszExtendedInfoName);
    HRESULT hr2 = drm_write_opt_wstr(kv.second, puExtendedInfoValueLength, wszExtendedInfoValue);
    return (hr1 < 0) ? hr1 : hr2;
}

static WINAPI HRESULT tt_DRMCreateIssuanceLicense(SYSTEMTIME_ *pstTimeFrom, SYSTEMTIME_ *pstTimeUntil,
                                                   WCHAR *wszReferralInfoName, WCHAR *wszReferralInfoURL,
                                                   DRMPUBHANDLE_ hOwner, WCHAR *wszIssuanceLicense,
                                                   DRMHANDLE_ hBoundLicense, DRMPUBHANDLE_ *phIssuanceLicense)
{
    if (!phIssuanceLicense || !tt_mem_writable(phIssuanceLicense, sizeof(DRMPUBHANDLE_))) return E_INVALIDARG;
    auto il = tt::try_make_shared<DrmIssuanceObj>();
    if (!il) return E_OUTOFMEMORY;
    if (!drm_read_opt_systime(pstTimeFrom, &il->from, &il->has_from) ||
        !drm_read_opt_systime(pstTimeUntil, &il->until, &il->has_until))
        return E_DRM_INVALID_TIMEINFO_;
    std::u16string tmpl;
    if (!tt_read_guest_wstr(wszReferralInfoName, il->referral_name, kUnboundedStr, true) ||
        !tt_read_guest_wstr(wszReferralInfoURL, il->referral_url, kUnboundedStr, true) ||
        !tt_read_guest_wstr(wszIssuanceLicense, tmpl, kUnboundedStr, true))
        return E_INVALIDARG;

    DRMPUBHANDLE_ out = 0;
    {
        tt::ScopedLock g(g_msdrm_lock);
        if (hOwner != 0) {
            auto oit = g_msdrm_handles.find(hOwner);
            if (oit == g_msdrm_handles.end() || oit->second.kind != DrmHandleKind::User)
                return E_DRM_INVALID_HANDLE_;
            il->owner = oit->second.user;
        }
        if (hBoundLicense != 0) {
            auto bit = g_msdrm_handles.find(hBoundLicense);
            if (bit == g_msdrm_handles.end() || bit->second.kind != DrmHandleKind::BoundLicense)
                return E_DRM_INVALID_HANDLE_;
        }
        DrmHandleRec rec{};
        rec.kind = DrmHandleKind::IssuanceLicense;
        rec.issuance = std::move(il);
        out = drm_alloc_handle_locked(std::move(rec));
        if (!out) return E_OUTOFMEMORY;
    }
    if (!tt_poke_copy(phIssuanceLicense, &out, sizeof(out))) { drm_rollback_handle(out); return E_INVALIDARG; }
    return S_OK;
}

static WINAPI HRESULT tt_DRMAddRightWithUser(DRMPUBHANDLE_ hIssuanceLicense, DRMPUBHANDLE_ hRight,
                                             DRMPUBHANDLE_ hUser)
{
    tt::ScopedLock g(g_msdrm_lock);
    auto iit = g_msdrm_handles.find(hIssuanceLicense);
    auto rit = g_msdrm_handles.find(hRight);
    auto uit = g_msdrm_handles.find(hUser);
    if (iit == g_msdrm_handles.end() || iit->second.kind != DrmHandleKind::IssuanceLicense ||
        rit == g_msdrm_handles.end() || rit->second.kind != DrmHandleKind::Right ||
        uit == g_msdrm_handles.end() || uit->second.kind != DrmHandleKind::User)
        return E_DRM_INVALID_HANDLE_;
    auto &il = *iit->second.issuance;
    auto user = uit->second.user;
    bool need_user = (std::find(il.users.begin(), il.users.end(), user) == il.users.end());
    if (need_user && !tt::try_vec_grow(il.users, il.users.size() + 1u)) return E_OUTOFMEMORY;
    if (!tt::try_vec_grow(il.grants, il.grants.size() + 1u)) return E_OUTOFMEMORY;
    if (need_user) il.users.push_back(user);
    il.grants.emplace_back(std::move(user), rit->second.right);
    return S_OK;
}

static WINAPI HRESULT tt_DRMClearAllRights(DRMPUBHANDLE_ hIssuanceLicense)
{
    tt::ScopedLock g(g_msdrm_lock);
    auto it = g_msdrm_handles.find(hIssuanceLicense);
    if (it == g_msdrm_handles.end() || it->second.kind != DrmHandleKind::IssuanceLicense)
        return E_DRM_INVALID_HANDLE_;
    it->second.issuance->users.clear();
    it->second.issuance->grants.clear();
    return S_OK;
}

static WINAPI HRESULT tt_DRMGetUsers(DRMPUBHANDLE_ hIssuanceLicense, UINT uIndex, DRMPUBHANDLE_ *phUser)
{
    if (!phUser || !tt_mem_writable(phUser, sizeof(DRMPUBHANDLE_))) return E_INVALIDARG;
    DRMPUBHANDLE_ out = 0;
    {
        tt::ScopedLock g(g_msdrm_lock);
        auto it = g_msdrm_handles.find(hIssuanceLicense);
        if (it == g_msdrm_handles.end() || it->second.kind != DrmHandleKind::IssuanceLicense)
            return E_DRM_INVALID_HANDLE_;
        const auto &users = it->second.issuance->users;
        if (uIndex >= users.size()) return E_DRM_NO_MORE_DATA_;
        DrmHandleRec rec{};
        rec.kind = DrmHandleKind::User;
        rec.user = users[uIndex];
        out = drm_alloc_handle_locked(std::move(rec));
        if (!out) return E_OUTOFMEMORY;
    }
    if (!tt_poke_copy(phUser, &out, sizeof(out))) { drm_rollback_handle(out); return E_INVALIDARG; }
    return S_OK;
}

static WINAPI HRESULT tt_DRMGetUserRights(DRMPUBHANDLE_ hIssuanceLicense, DRMPUBHANDLE_ hUser,
                                          UINT uIndex, DRMPUBHANDLE_ *phRight)
{
    if (!phRight || !tt_mem_writable(phRight, sizeof(DRMPUBHANDLE_))) return E_INVALIDARG;
    DRMPUBHANDLE_ out = 0;
    {
        tt::ScopedLock g(g_msdrm_lock);
        auto iit = g_msdrm_handles.find(hIssuanceLicense);
        auto uit = g_msdrm_handles.find(hUser);
        if (iit == g_msdrm_handles.end() || iit->second.kind != DrmHandleKind::IssuanceLicense ||
            uit == g_msdrm_handles.end() || uit->second.kind != DrmHandleKind::User)
            return E_DRM_INVALID_HANDLE_;
        auto target = uit->second.user;
        UINT seen = 0;
        std::shared_ptr<DrmRightObj> found;
        for (const auto &gr : iit->second.issuance->grants) {
            if (gr.first == target || (gr.first->name == target->name && gr.first->id == target->id)) {
                if (seen == uIndex) { found = gr.second; break; }
                ++seen;
            }
        }
        if (!found) return E_DRM_NO_MORE_DATA_;
        DrmHandleRec rec{};
        rec.kind = DrmHandleKind::Right;
        rec.right = std::move(found);
        out = drm_alloc_handle_locked(std::move(rec));
        if (!out) return E_OUTOFMEMORY;
    }
    if (!tt_poke_copy(phRight, &out, sizeof(out))) { drm_rollback_handle(out); return E_INVALIDARG; }
    return S_OK;
}

static WINAPI HRESULT tt_DRMSetMetaData(DRMPUBHANDLE_ hIssuanceLicense, WCHAR *wszContentId,
                                        WCHAR *wszContentIdType, WCHAR *wszSKUId, WCHAR *wszSKUIdType,
                                        WCHAR *wszContentType, WCHAR *wszContentName)
{
    std::u16string cid, cidt, sku, skut, ct, cn;
    if (!tt_read_guest_wstr(wszContentId, cid, kUnboundedStr, false) || cid.empty() ||
        !tt_read_guest_wstr(wszContentIdType, cidt, kUnboundedStr, false) || cidt.empty() ||
        !tt_read_guest_wstr(wszSKUId, sku, kUnboundedStr, true) ||
        !tt_read_guest_wstr(wszSKUIdType, skut, kUnboundedStr, true) ||
        !tt_read_guest_wstr(wszContentType, ct, kUnboundedStr, true) ||
        !tt_read_guest_wstr(wszContentName, cn, kUnboundedStr, true))
        return E_INVALIDARG;
    tt::ScopedLock g(g_msdrm_lock);
    auto it = g_msdrm_handles.find(hIssuanceLicense);
    if (it == g_msdrm_handles.end() || it->second.kind != DrmHandleKind::IssuanceLicense)
        return E_DRM_INVALID_HANDLE_;
    auto &il = *it->second.issuance;
    il.content_id = std::move(cid);
    il.content_id_type = std::move(cidt);
    il.sku_id = std::move(sku);
    il.sku_id_type = std::move(skut);
    il.content_type = std::move(ct);
    il.content_name = std::move(cn);
    return S_OK;
}

static WINAPI HRESULT tt_DRMGetMetaData(DRMPUBHANDLE_ hIssuanceLicense,
                                        UINT *puContentIdLength, WCHAR *wszContentId,
                                        UINT *puContentIdTypeLength, WCHAR *wszContentIdType,
                                        UINT *puSKUIdLength, WCHAR *wszSKUId,
                                        UINT *puSKUIdTypeLength, WCHAR *wszSKUIdType,
                                        UINT *puContentTypeLength, WCHAR *wszContentType,
                                        UINT *puContentNameLength, WCHAR *wszContentName)
{
    std::u16string cid, cidt, sku, skut, ct, cn;
    {
        tt::ScopedLock g(g_msdrm_lock);
        auto it = g_msdrm_handles.find(hIssuanceLicense);
        if (it == g_msdrm_handles.end() || it->second.kind != DrmHandleKind::IssuanceLicense)
            return E_DRM_INVALID_HANDLE_;
        const auto &il = *it->second.issuance;
        cid = il.content_id; cidt = il.content_id_type;
        sku = il.sku_id; skut = il.sku_id_type;
        ct = il.content_type; cn = il.content_name;
    }
    HRESULT hr = S_OK;
    auto check = [&](HRESULT h) { if (hr >= 0 && h < 0) hr = h; };
    check(drm_write_opt_wstr(cid, puContentIdLength, wszContentId));
    check(drm_write_opt_wstr(cidt, puContentIdTypeLength, wszContentIdType));
    check(drm_write_opt_wstr(sku, puSKUIdLength, wszSKUId));
    check(drm_write_opt_wstr(skut, puSKUIdTypeLength, wszSKUIdType));
    check(drm_write_opt_wstr(ct, puContentTypeLength, wszContentType));
    check(drm_write_opt_wstr(cn, puContentNameLength, wszContentName));
    return hr;
}

static WINAPI HRESULT tt_DRMSetApplicationSpecificData(DRMPUBHANDLE_ hIssuanceLicense, BOOL fDelete,
                                                       WCHAR *wszName, WCHAR *wszValue)
{
    std::u16string name, val;
    if (!tt_read_guest_wstr(wszName, name, kUnboundedStr, false) || name.empty() ||
        (!fDelete && (!tt_read_guest_wstr(wszValue, val, kUnboundedStr, true))))
        return E_INVALIDARG;
    tt::ScopedLock g(g_msdrm_lock);
    auto it = g_msdrm_handles.find(hIssuanceLicense);
    if (it == g_msdrm_handles.end() || it->second.kind != DrmHandleKind::IssuanceLicense)
        return E_DRM_INVALID_HANDLE_;
    auto &vec = it->second.issuance->app_data;
    for (auto vit = vec.begin(); vit != vec.end(); ++vit) {
        if (vit->first == name) {
            if (fDelete) vec.erase(vit);
            else vit->second = std::move(val);
            return S_OK;
        }
    }
    if (fDelete) return E_DRM_RECORD_NOT_FOUND_;
    if (!tt::try_vec_grow(vec, vec.size() + 1u)) return E_OUTOFMEMORY;
    vec.emplace_back(std::move(name), std::move(val));
    return S_OK;
}

static WINAPI HRESULT tt_DRMGetApplicationSpecificData(DRMPUBHANDLE_ hIssuanceLicense, UINT uIndex,
                                                       UINT *puNameLength, WCHAR *wszName,
                                                       UINT *puValueLength, WCHAR *wszValue)
{
    std::pair<std::u16string, std::u16string> kv;
    {
        tt::ScopedLock g(g_msdrm_lock);
        auto it = g_msdrm_handles.find(hIssuanceLicense);
        if (it == g_msdrm_handles.end() || it->second.kind != DrmHandleKind::IssuanceLicense)
            return E_DRM_INVALID_HANDLE_;
        if (uIndex >= it->second.issuance->app_data.size()) return E_DRM_NO_MORE_DATA_;
        kv = it->second.issuance->app_data[uIndex];
    }
    HRESULT hr1 = drm_write_opt_wstr(kv.first, puNameLength, wszName);
    HRESULT hr2 = drm_write_opt_wstr(kv.second, puValueLength, wszValue);
    return (hr1 < 0) ? hr1 : hr2;
}

static WINAPI HRESULT tt_DRMSetNameAndDescription(DRMPUBHANDLE_ hIssuanceLicense, BOOL fDelete, UINT lcid,
                                                  WCHAR *wszName, WCHAR *wszDescription)
{
    std::u16string name, desc;
    if (!fDelete && (!tt_read_guest_wstr(wszName, name, kUnboundedStr, false) || name.empty() ||
                     !tt_read_guest_wstr(wszDescription, desc, kUnboundedStr, false)))
        return E_INVALIDARG;
    tt::ScopedLock g(g_msdrm_lock);
    auto it = g_msdrm_handles.find(hIssuanceLicense);
    if (it == g_msdrm_handles.end() || it->second.kind != DrmHandleKind::IssuanceLicense)
        return E_DRM_INVALID_HANDLE_;
    auto &vec = it->second.issuance->name_descs;
    for (auto vit = vec.begin(); vit != vec.end(); ++vit) {
        if (vit->lcid == lcid) {
            if (fDelete) vec.erase(vit);
            else { vit->name = std::move(name); vit->desc = std::move(desc); }
            return S_OK;
        }
    }
    if (fDelete) return E_DRM_RECORD_NOT_FOUND_;
    if (!tt::try_vec_grow(vec, vec.size() + 1u)) return E_OUTOFMEMORY;
    vec.push_back(DrmNameDescEntry{lcid, std::move(name), std::move(desc)});
    return S_OK;
}

static WINAPI HRESULT tt_DRMGetNameAndDescription(DRMPUBHANDLE_ hIssuanceLicense, UINT uIndex, UINT *pulcid,
                                                  UINT *puNameLength, WCHAR *wszName,
                                                  UINT *puDescriptionLength, WCHAR *wszDescription)
{
    DrmNameDescEntry entry{};
    {
        tt::ScopedLock g(g_msdrm_lock);
        auto it = g_msdrm_handles.find(hIssuanceLicense);
        if (it == g_msdrm_handles.end() || it->second.kind != DrmHandleKind::IssuanceLicense)
            return E_DRM_INVALID_HANDLE_;
        if (uIndex >= it->second.issuance->name_descs.size()) return E_DRM_NO_MORE_DATA_;
        entry = it->second.issuance->name_descs[uIndex];
    }
    if (pulcid) {
        if (!tt_poke_copy(pulcid, &entry.lcid, sizeof(entry.lcid))) return E_INVALIDARG;
    }
    HRESULT hr1 = drm_write_opt_wstr(entry.name, puNameLength, wszName);
    HRESULT hr2 = drm_write_opt_wstr(entry.desc, puDescriptionLength, wszDescription);
    return (hr1 < 0) ? hr1 : hr2;
}

static WINAPI HRESULT tt_DRMSetRevocationPoint(DRMPUBHANDLE_ hIssuanceLicense, BOOL fDelete,
                                               WCHAR *wszId, WCHAR *wszIdType, WCHAR *wszURL,
                                               SYSTEMTIME_ *pstFrequency, WCHAR *wszName, WCHAR *wszPublicKey)
{
    std::u16string id, idt, url, name, pk;
    SYSTEMTIME_ freq{};
    bool has_freq = false;
    if (!fDelete) {
        if (!tt_read_guest_wstr(wszId, id, kUnboundedStr, false) || id.empty() ||
            !tt_read_guest_wstr(wszIdType, idt, kUnboundedStr, false) || idt.empty() ||
            !tt_read_guest_wstr(wszURL, url, kUnboundedStr, false) || url.empty() ||
            !tt_read_guest_wstr(wszName, name, kUnboundedStr, true) ||
            !tt_read_guest_wstr(wszPublicKey, pk, kUnboundedStr, false) || pk.empty())
            return E_INVALIDARG;
        if (!drm_read_opt_duration(pstFrequency, &freq, &has_freq)) return E_DRM_INVALID_TIMEINFO_;
    }
    tt::ScopedLock g(g_msdrm_lock);
    auto it = g_msdrm_handles.find(hIssuanceLicense);
    if (it == g_msdrm_handles.end() || it->second.kind != DrmHandleKind::IssuanceLicense)
        return E_DRM_INVALID_HANDLE_;
    auto &il = *it->second.issuance;
    if (fDelete) {
        il.has_revocation = false;
        il.rev_id.clear(); il.rev_id_type.clear(); il.rev_url.clear();
        il.rev_name.clear(); il.rev_pubkey.clear();
        memset(&il.rev_freq, 0, sizeof(il.rev_freq));
        return S_OK;
    }
    il.has_revocation = true;
    il.rev_id = std::move(id); il.rev_id_type = std::move(idt); il.rev_url = std::move(url);
    il.rev_freq = freq; il.rev_name = std::move(name); il.rev_pubkey = std::move(pk);
    return S_OK;
}

static WINAPI HRESULT tt_DRMGetRevocationPoint(DRMPUBHANDLE_ hIssuanceLicense,
                                               UINT *puIdLength, WCHAR *wszId,
                                               UINT *puIdTypeLength, WCHAR *wszIdType,
                                               UINT *puURLLength, WCHAR *wszURL,
                                               SYSTEMTIME_ *pstFrequency,
                                               UINT *puNameLength, WCHAR *wszName,
                                               UINT *puPublicKeyLength, WCHAR *wszPublicKey)
{
    std::u16string id, idt, url, name, pk;
    SYSTEMTIME_ freq{};
    {
        tt::ScopedLock g(g_msdrm_lock);
        auto it = g_msdrm_handles.find(hIssuanceLicense);
        if (it == g_msdrm_handles.end() || it->second.kind != DrmHandleKind::IssuanceLicense)
            return E_DRM_INVALID_HANDLE_;
        const auto &il = *it->second.issuance;
        if (!il.has_revocation) return E_DRM_INFO_NOT_IN_LICENSE_;
        id = il.rev_id; idt = il.rev_id_type; url = il.rev_url;
        freq = il.rev_freq; name = il.rev_name; pk = il.rev_pubkey;
    }
    if (pstFrequency) {
        if (!tt_poke_copy(pstFrequency, &freq, sizeof(freq))) return E_INVALIDARG;
    }
    HRESULT hr = S_OK;
    auto check = [&](HRESULT h) { if (hr >= 0 && h < 0) hr = h; };
    check(drm_write_opt_wstr(id, puIdLength, wszId));
    check(drm_write_opt_wstr(idt, puIdTypeLength, wszIdType));
    check(drm_write_opt_wstr(url, puURLLength, wszURL));
    check(drm_write_opt_wstr(name, puNameLength, wszName));
    check(drm_write_opt_wstr(pk, puPublicKeyLength, wszPublicKey));
    return hr;
}

static WINAPI HRESULT tt_DRMSetUsagePolicy(DRMPUBHANDLE_ hIssuanceLicense, UINT eUsagePolicyType,
                                           BOOL fDelete, BOOL fExclusion, WCHAR *wszName,
                                           WCHAR *wszMinVersion, WCHAR *wszMaxVersion, WCHAR *wszPublicKey,
                                           WCHAR *wszDigestAlgorithm, BYTE *pbDigest, UINT cbDigest)
{
    if (eUsagePolicyType > 3u) return E_INVALIDARG;
    DrmUsagePolicyEntry e{};
    e.type = eUsagePolicyType;
    e.exclusion = fExclusion ? TRUE : FALSE;
    if (!tt_read_guest_wstr(wszName, e.name, kUnboundedStr, true) ||
        !tt_read_guest_wstr(wszMinVersion, e.min_ver, kUnboundedStr, true) ||
        !tt_read_guest_wstr(wszMaxVersion, e.max_ver, kUnboundedStr, true) ||
        !tt_read_guest_wstr(wszPublicKey, e.pub_key, kUnboundedStr, true) ||
        !tt_read_guest_wstr(wszDigestAlgorithm, e.digest_alg, kUnboundedStr, true))
        return E_INVALIDARG;
    if (cbDigest > 0) {
        if (!pbDigest) return E_INVALIDARG;
        size_t probe = 0;
        if ((size_t)cbDigest > e.digest.max_size() ||
            !tt::checked_add((size_t)cbDigest, (size_t)64u, &probe) || !tt::try_alloc_probe(probe))
            return E_OUTOFMEMORY;
        e.digest.resize(cbDigest);
        if (!tt_peek_copy(e.digest.data(), pbDigest, cbDigest)) return E_INVALIDARG;
    }
    tt::ScopedLock g(g_msdrm_lock);
    auto it = g_msdrm_handles.find(hIssuanceLicense);
    if (it == g_msdrm_handles.end() || it->second.kind != DrmHandleKind::IssuanceLicense)
        return E_DRM_INVALID_HANDLE_;
    auto &vec = it->second.issuance->usage_policies;
    if (fDelete) {
        for (auto vit = vec.begin(); vit != vec.end(); ++vit) {
            if (vit->type == e.type && vit->name == e.name) { vec.erase(vit); return S_OK; }
        }
        return E_DRM_RECORD_NOT_FOUND_;
    }
    if (!tt::try_vec_grow(vec, vec.size() + 1u)) return E_OUTOFMEMORY;
    vec.push_back(std::move(e));
    return S_OK;
}

static WINAPI HRESULT tt_DRMGetUsagePolicy(DRMPUBHANDLE_ hIssuanceLicense, UINT uIndex,
                                           UINT *peUsagePolicyType, BOOL *pfExclusion,
                                           UINT *puNameLength, WCHAR *wszName,
                                           UINT *puMinVersionLength, WCHAR *wszMinVersion,
                                           UINT *puMaxVersionLength, WCHAR *wszMaxVersion,
                                           UINT *puPublicKeyLength, WCHAR *wszPublicKey,
                                           UINT *puDigestAlgorithmLength, WCHAR *wszDigestAlgorithm,
                                           UINT *pcbDigest, BYTE *pbDigest)
{
    DrmUsagePolicyEntry e{};
    {
        tt::ScopedLock g(g_msdrm_lock);
        auto it = g_msdrm_handles.find(hIssuanceLicense);
        if (it == g_msdrm_handles.end() || it->second.kind != DrmHandleKind::IssuanceLicense)
            return E_DRM_INVALID_HANDLE_;
        if (uIndex >= it->second.issuance->usage_policies.size()) return E_DRM_NO_MORE_DATA_;
        e = it->second.issuance->usage_policies[uIndex];
    }
    if (peUsagePolicyType) {
        if (!tt_poke_copy(peUsagePolicyType, &e.type, sizeof(e.type))) return E_INVALIDARG;
    }
    if (pfExclusion) {
        if (!tt_poke_copy(pfExclusion, &e.exclusion, sizeof(e.exclusion))) return E_INVALIDARG;
    }
    HRESULT hr = S_OK;
    auto check = [&](HRESULT h) { if (hr >= 0 && h < 0) hr = h; };
    check(drm_write_opt_wstr(e.name, puNameLength, wszName));
    check(drm_write_opt_wstr(e.min_ver, puMinVersionLength, wszMinVersion));
    check(drm_write_opt_wstr(e.max_ver, puMaxVersionLength, wszMaxVersion));
    check(drm_write_opt_wstr(e.pub_key, puPublicKeyLength, wszPublicKey));
    check(drm_write_opt_wstr(e.digest_alg, puDigestAlgorithmLength, wszDigestAlgorithm));
    if (pcbDigest) check(drm_write_bytes(e.digest.data(), e.digest.size(), pcbDigest, pbDigest));
    return hr;
}

static WINAPI HRESULT tt_DRMSetIntervalTime(DRMPUBHANDLE_ hIssuanceLicense, UINT cDays)
{
    tt::ScopedLock g(g_msdrm_lock);
    auto it = g_msdrm_handles.find(hIssuanceLicense);
    if (it == g_msdrm_handles.end() || it->second.kind != DrmHandleKind::IssuanceLicense)
        return E_DRM_INVALID_HANDLE_;
    it->second.issuance->interval_days = cDays;
    it->second.issuance->has_interval = true;
    return S_OK;
}

static WINAPI HRESULT tt_DRMGetIntervalTime(DRMPUBHANDLE_ hIssuanceLicense, UINT *pcDays)
{
    if (!pcDays || !tt_mem_writable(pcDays, sizeof(UINT))) return E_INVALIDARG;
    UINT days = 0;
    {
        tt::ScopedLock g(g_msdrm_lock);
        auto it = g_msdrm_handles.find(hIssuanceLicense);
        if (it == g_msdrm_handles.end() || it->second.kind != DrmHandleKind::IssuanceLicense)
            return E_DRM_INVALID_HANDLE_;
        if (!it->second.issuance->has_interval) return E_DRM_INFO_NOT_IN_LICENSE_;
        days = it->second.issuance->interval_days;
    }
    return tt_poke_copy(pcDays, &days, sizeof(days)) ? S_OK : E_INVALIDARG;
}

static WINAPI HRESULT tt_DRMGetIssuanceLicenseInfo(DRMPUBHANDLE_ hIssuanceLicense, SYSTEMTIME_ *pstTimeFrom,
                                                    SYSTEMTIME_ *pstTimeUntil, UINT uFlags,
                                                    UINT *puDistributionPointNameLength, WCHAR *wszDistributionPointName,
                                                    UINT *puDistributionPointURLLength, WCHAR *wszDistributionPointURL,
                                                    DRMPUBHANDLE_ *phOwner, BOOL *pfOfficial)
{
    if (uFlags > 2u) return E_INVALIDARG;
    if (pstTimeFrom && !tt_mem_writable(pstTimeFrom, sizeof(SYSTEMTIME_))) return E_INVALIDARG;
    if (pstTimeUntil && !tt_mem_writable(pstTimeUntil, sizeof(SYSTEMTIME_))) return E_INVALIDARG;
    if (phOwner && !tt_mem_writable(phOwner, sizeof(DRMPUBHANDLE_))) return E_INVALIDARG;
    if (pfOfficial && !tt_mem_writable(pfOfficial, sizeof(BOOL))) return E_INVALIDARG;

    SYSTEMTIME_ from{}, until{};
    std::u16string dname, durl;
    BOOL official = FALSE;
    std::shared_ptr<DrmUserObj> owner;
    {
        tt::ScopedLock g(g_msdrm_lock);
        auto it = g_msdrm_handles.find(hIssuanceLicense);
        if (it == g_msdrm_handles.end() || it->second.kind != DrmHandleKind::IssuanceLicense)
            return E_DRM_INVALID_HANDLE_;
        const auto &il = *it->second.issuance;
        from = il.from; until = il.until;
        dname = il.referral_name; durl = il.referral_url;
        official = il.official ? TRUE : FALSE;
        owner = il.owner;
    }
    HRESULT hr1 = drm_write_opt_wstr(dname, puDistributionPointNameLength, wszDistributionPointName);
    HRESULT hr2 = drm_write_opt_wstr(durl, puDistributionPointURLLength, wszDistributionPointURL);
    if (hr1 < 0) return hr1;
    if (hr2 < 0) return hr2;

    if (pstTimeFrom && !tt_poke_copy(pstTimeFrom, &from, sizeof(from))) return E_INVALIDARG;
    if (pstTimeUntil && !tt_poke_copy(pstTimeUntil, &until, sizeof(until))) return E_INVALIDARG;
    if (pfOfficial && !tt_poke_copy(pfOfficial, &official, sizeof(official))) return E_INVALIDARG;
    if (phOwner) {
        DRMPUBHANDLE_ owner_h = 0;
        if (owner) {
            tt::ScopedLock g(g_msdrm_lock);
            DrmHandleRec orec{};
            orec.kind = DrmHandleKind::User;
            orec.user = std::move(owner);
            owner_h = drm_alloc_handle_locked(std::move(orec));
            if (!owner_h) return E_OUTOFMEMORY;
        }
        if (!tt_poke_copy(phOwner, &owner_h, sizeof(owner_h))) {
            if (owner_h) drm_rollback_handle(owner_h);
            return E_INVALIDARG;
        }
    }
    return S_OK;
}

static WINAPI HRESULT tt_DRMGetIssuanceLicenseTemplate(DRMPUBHANDLE_ hIssuanceLicense,
                                                        UINT *puIssuanceLicenseTemplateLength,
                                                        WCHAR *wszIssuanceLicenseTemplate)
{
    if (!puIssuanceLicenseTemplateLength) return E_INVALIDARG;
    std::u16string xml;
    {
        tt::ScopedLock g(g_msdrm_lock);
        auto it = g_msdrm_handles.find(hIssuanceLicense);
        if (it == g_msdrm_handles.end() || it->second.kind != DrmHandleKind::IssuanceLicense)
            return E_DRM_INVALID_HANDLE_;
        xml = drm_serialize_issuance_xml(*it->second.issuance, false);
    }
    return drm_write_wstr(xml, puIssuanceLicenseTemplateLength, wszIssuanceLicenseTemplate);
}

static WINAPI HRESULT tt_DRMGetOwnerLicense(DRMPUBHANDLE_ hIssuanceLicense, UINT *puLength, WCHAR *wszOwnerLicense)
{
    if (!puLength) return E_INVALIDARG;
    std::u16string ol;
    {
        tt::ScopedLock g(g_msdrm_lock);
        auto it = g_msdrm_handles.find(hIssuanceLicense);
        if (it == g_msdrm_handles.end() || it->second.kind != DrmHandleKind::IssuanceLicense)
            return E_DRM_INVALID_HANDLE_;
        if (it->second.issuance->owner_license.empty()) return E_DRM_INFO_NOT_IN_LICENSE_;
        ol = it->second.issuance->owner_license;
    }
    return drm_write_wstr(ol, puLength, wszOwnerLicense);
}

static WINAPI HRESULT tt_DRMGetSignedIssuanceLicense(DRMENVHANDLE_ hEnv, DRMPUBHANDLE_ hIssuanceLicense,
                                                     UINT uFlags, BYTE *pbSymKey, UINT cbSymKey,
                                                     WCHAR *wszSymKeyType, WCHAR *wszClientLicensorCertificate,
                                                     DRMCALLBACK_ pfnCallback, WCHAR *wszURL, void *pvContext)
{
    if (!pfnCallback || !tt_code_callable((const void *)pfnCallback)) return E_INVALIDARG;
    if (cbSymKey > 0 && (!pbSymKey || !tt_mem_readable(pbSymKey, cbSymKey))) return E_INVALIDARG;
    std::u16string skt, clc, url;
    if (!tt_read_guest_wstr(wszSymKeyType, skt, kUnboundedStr, true) ||
        !tt_read_guest_wstr(wszClientLicensorCertificate, clc, kUnboundedStr, true) ||
        !tt_read_guest_wstr(wszURL, url, kUnboundedStr, true))
        return E_INVALIDARG;
    (void)uFlags;

    std::u16string signed_xml;
    {
        tt::ScopedLock g(g_msdrm_lock);
        auto eit = g_msdrm_handles.find(hEnv);
        auto iit = g_msdrm_handles.find(hIssuanceLicense);
        if (eit == g_msdrm_handles.end() || eit->second.kind != DrmHandleKind::Env ||
            iit == g_msdrm_handles.end() || iit->second.kind != DrmHandleKind::IssuanceLicense)
            return E_DRM_INVALID_HANDLE_;
        signed_xml = drm_serialize_issuance_xml(*iit->second.issuance, true);
        iit->second.issuance->owner_license = signed_xml;
        iit->second.issuance->official = true;
    }
    std::vector<WCHAR> wbuf;
    if (!tt::try_vec_grow(wbuf, signed_xml.size() + 1u)) return E_OUTOFMEMORY;
    wbuf.resize(signed_xml.size() + 1u, 0);
    if (!signed_xml.empty()) memcpy(wbuf.data(), signed_xml.data(), signed_xml.size() * sizeof(WCHAR));
    drm_invoke_callback(pfnCallback, 5u /* DRM_MSG_SIGN_ISSUANCE_LICENSE */, S_OK, wbuf.data(), pvContext);
    return S_OK;
}

static WINAPI HRESULT tt_DRMGetSignedIssuanceLicenseEx(DRMENVHANDLE_ hEnv, DRMPUBHANDLE_ hIssuanceLicense,
                                                       UINT uFlags, BYTE *pbSymKey, UINT cbSymKey,
                                                       WCHAR *wszSymKeyType, void *pvReserved,
                                                       DRMHANDLE_ hEnablingPrincipal, DRMHANDLE_ hBoundLicense,
                                                       DRMCALLBACK_ pfnCallback, void *pvContext)
{
    if (pvReserved != nullptr) return E_INVALIDARG;
    {
        tt::ScopedLock g(g_msdrm_lock);
        if (hEnablingPrincipal != 0) {
            auto pit = g_msdrm_handles.find(hEnablingPrincipal);
            if (pit == g_msdrm_handles.end() || pit->second.kind != DrmHandleKind::EnablingPrincipal)
                return E_DRM_INVALID_HANDLE_;
        }
        if (hBoundLicense != 0) {
            auto bit = g_msdrm_handles.find(hBoundLicense);
            if (bit == g_msdrm_handles.end() || bit->second.kind != DrmHandleKind::BoundLicense)
                return E_DRM_INVALID_HANDLE_;
        }
    }
    return tt_DRMGetSignedIssuanceLicense(hEnv, hIssuanceLicense, uFlags, pbSymKey, cbSymKey,
                                          wszSymKeyType, nullptr, pfnCallback, nullptr, pvContext);
}

/* ---- Unbound License Query APIs (DRMQUERYHANDLE) ---- */

static WINAPI HRESULT tt_DRMParseUnboundLicense(WCHAR *wszCertificate, DRMQUERYHANDLE_ *phQueryRoot)
{
    if (!phQueryRoot || !tt_mem_writable(phQueryRoot, sizeof(DRMQUERYHANDLE_))) return E_INVALIDARG;
    std::u16string cert;
    if (!tt_read_guest_wstr(wszCertificate, cert, kUnboundedStr, false) || cert.empty()) return E_INVALIDARG;
    auto root = drm_parse_xml(cert);
    if (!root) return E_DRM_INVALID_LICENSE_;

    DRMQUERYHANDLE_ out = 0;
    {
        tt::ScopedLock g(g_msdrm_lock);
        DrmHandleRec rec{};
        rec.kind = DrmHandleKind::QueryNode;
        rec.query = std::move(root);
        out = drm_alloc_handle_locked(std::move(rec));
        if (!out) return E_OUTOFMEMORY;
    }
    if (!tt_poke_copy(phQueryRoot, &out, sizeof(out))) { drm_rollback_handle(out); return E_INVALIDARG; }
    return S_OK;
}

static WINAPI HRESULT tt_DRMCloseQueryHandle(DRMQUERYHANDLE_ hQuery)
{
    if (hQuery == 0u) return E_INVALIDARG;
    tt::ScopedLock g(g_msdrm_lock);
    auto it = g_msdrm_handles.find(hQuery);
    if (it == g_msdrm_handles.end() || it->second.kind != DrmHandleKind::QueryNode)
        return E_DRM_INVALID_HANDLE_;
    g_msdrm_handles.erase(it);
    return S_OK;
}

static WINAPI HRESULT tt_DRMGetUnboundLicenseObjectCount(DRMQUERYHANDLE_ hQueryRoot, WCHAR *wszSubObjectType,
                                                         UINT *pcSubObjects)
{
    std::u16string sub;
    if (!tt_read_guest_wstr(wszSubObjectType, sub, kUnboundedStr, false) || sub.empty() ||
        !pcSubObjects || !tt_mem_writable(pcSubObjects, sizeof(UINT)))
        return E_INVALIDARG;
    std::shared_ptr<DrmXmlNode> node;
    {
        tt::ScopedLock g(g_msdrm_lock);
        auto it = g_msdrm_handles.find(hQueryRoot);
        if (it == g_msdrm_handles.end() || it->second.kind != DrmHandleKind::QueryNode)
            return E_DRM_INVALID_HANDLE_;
        node = it->second.query;
    }
    UINT cnt = 0;
    for (const auto &ch : node->children) {
        if (tt_u16_ieq(ch->tag, sub)) ++cnt;
    }
    return tt_poke_copy(pcSubObjects, &cnt, sizeof(cnt)) ? S_OK : E_INVALIDARG;
}

static WINAPI HRESULT tt_DRMGetUnboundLicenseObject(DRMQUERYHANDLE_ hQueryRoot, WCHAR *wszSubObjectType,
                                                    UINT iIndex, DRMQUERYHANDLE_ *phSubQuery)
{
    std::u16string sub;
    if (!tt_read_guest_wstr(wszSubObjectType, sub, kUnboundedStr, false) || sub.empty() ||
        !phSubQuery || !tt_mem_writable(phSubQuery, sizeof(DRMQUERYHANDLE_)))
        return E_INVALIDARG;
    DRMQUERYHANDLE_ out = 0;
    {
        tt::ScopedLock g(g_msdrm_lock);
        auto it = g_msdrm_handles.find(hQueryRoot);
        if (it == g_msdrm_handles.end() || it->second.kind != DrmHandleKind::QueryNode)
            return E_DRM_INVALID_HANDLE_;
        UINT seen = 0;
        std::shared_ptr<DrmXmlNode> found;
        for (const auto &ch : it->second.query->children) {
            if (tt_u16_ieq(ch->tag, sub)) {
                if (seen == iIndex) { found = ch; break; }
                ++seen;
            }
        }
        if (!found) return seen == 0 ? E_DRM_QUERY_REPORTS_NO_RESULTS_ : E_DRM_NO_MORE_DATA_;
        DrmHandleRec rec{};
        rec.kind = DrmHandleKind::QueryNode;
        rec.query = std::move(found);
        out = drm_alloc_handle_locked(std::move(rec));
        if (!out) return E_OUTOFMEMORY;
    }
    if (!tt_poke_copy(phSubQuery, &out, sizeof(out))) { drm_rollback_handle(out); return E_INVALIDARG; }
    return S_OK;
}

static WINAPI HRESULT tt_DRMGetUnboundLicenseAttributeCount(DRMQUERYHANDLE_ hQueryRoot, WCHAR *wszAttributeType,
                                                            UINT *pcAttributes)
{
    std::u16string attr;
    if (!tt_read_guest_wstr(wszAttributeType, attr, kUnboundedStr, false) || attr.empty() ||
        !pcAttributes || !tt_mem_writable(pcAttributes, sizeof(UINT)))
        return E_INVALIDARG;
    std::shared_ptr<DrmXmlNode> node;
    {
        tt::ScopedLock g(g_msdrm_lock);
        auto it = g_msdrm_handles.find(hQueryRoot);
        if (it == g_msdrm_handles.end() || it->second.kind != DrmHandleKind::QueryNode)
            return E_DRM_INVALID_HANDLE_;
        node = it->second.query;
    }
    UINT cnt = 0;
    for (const auto &a : node->attrs) {
        if (tt_u16_ieq(a.first, attr)) ++cnt;
    }
    for (const auto &ch : node->children) {
        if (tt_u16_ieq(ch->tag, attr)) ++cnt;
    }
    return tt_poke_copy(pcAttributes, &cnt, sizeof(cnt)) ? S_OK : E_INVALIDARG;
}

static WINAPI HRESULT tt_DRMGetUnboundLicenseAttribute(DRMQUERYHANDLE_ hQueryRoot, WCHAR *wszAttributeType,
                                                       UINT iWhich, UINT *peEncoding, UINT *pcBuffer,
                                                       BYTE *pbBuffer)
{
    std::u16string attr;
    if (!tt_read_guest_wstr(wszAttributeType, attr, kUnboundedStr, false) || attr.empty() ||
        !peEncoding || !tt_mem_writable(peEncoding, sizeof(UINT)) || !pcBuffer)
        return E_INVALIDARG;
    std::shared_ptr<DrmXmlNode> node;
    {
        tt::ScopedLock g(g_msdrm_lock);
        auto it = g_msdrm_handles.find(hQueryRoot);
        if (it == g_msdrm_handles.end() || it->second.kind != DrmHandleKind::QueryNode)
            return E_DRM_INVALID_HANDLE_;
        node = it->second.query;
    }
    std::vector<std::pair<std::u16string, std::u16string>> merged = node->attrs;
    for (const auto &ch : node->children) {
        merged.emplace_back(ch->tag, ch->text);
    }
    return drm_query_attr_from_pairs(merged, attr, iWhich, peEncoding, pcBuffer, pbBuffer);
}

/* ---- Certificate Chain & Encode/Decode ---- */

static WINAPI HRESULT tt_DRMConstructCertificateChain(UINT cCertificates, WCHAR **rgwszCertificates,
                                                      UINT *pcChain, WCHAR *wszChain)
{
    if (cCertificates == 0u || !rgwszCertificates || !pcChain) return E_INVALIDARG;
    size_t ptr_bytes = 0;
    if (!tt::checked_mul((size_t)cCertificates, sizeof(WCHAR *), &ptr_bytes) ||
        !tt_mem_readable(rgwszCertificates, ptr_bytes))
        return E_INVALIDARG;
    std::u16string chain = u"<CERTIFICATECHAIN>";
    for (UINT i = 0; i < cCertificates; ++i) {
        WCHAR *p = nullptr;
        if (!tt_peek_copy(&p, rgwszCertificates + i, sizeof(p))) return E_INVALIDARG;
        std::u16string cert;
        if (!tt_read_guest_wstr(p, cert, kUnboundedStr, false) || cert.empty()) return E_INVALIDARG;
        std::string u8 = tt_u16_to_utf8(cert);
        chain += u"<CERTIFICATE>";
        chain += tt_base64_encode_u16((const uint8_t *)u8.data(), u8.size());
        chain += u"</CERTIFICATE>";
    }
    chain += u"</CERTIFICATECHAIN>";
    return drm_write_wstr(chain, pcChain, wszChain);
}

static WINAPI HRESULT tt_DRMGetCertificateChainCount(WCHAR *wszChain, UINT *pcCertCount)
{
    if (!pcCertCount || !tt_mem_writable(pcCertCount, sizeof(UINT))) return E_INVALIDARG;
    std::u16string chain;
    if (!tt_read_guest_wstr(wszChain, chain, kUnboundedStr, false) || chain.empty()) return E_INVALIDARG;
    auto root = drm_parse_xml(chain);
    if (!root || !tt_u16_ieq(root->tag, u"CERTIFICATECHAIN")) return E_DRM_INVALID_LICENSE_;
    UINT cnt = 0;
    for (const auto &ch : root->children) {
        if (tt_u16_ieq(ch->tag, u"CERTIFICATE")) ++cnt;
    }
    return tt_poke_copy(pcCertCount, &cnt, sizeof(cnt)) ? S_OK : E_INVALIDARG;
}

static WINAPI HRESULT tt_DRMDeconstructCertificateChain(WCHAR *wszChain, UINT iWhich, UINT *pcCert, WCHAR *wszCert)
{
    if (!pcCert) return E_INVALIDARG;
    std::u16string chain;
    if (!tt_read_guest_wstr(wszChain, chain, kUnboundedStr, false) || chain.empty()) return E_INVALIDARG;
    auto root = drm_parse_xml(chain);
    if (!root || !tt_u16_ieq(root->tag, u"CERTIFICATECHAIN")) return E_DRM_INVALID_LICENSE_;
    UINT seen = 0;
    for (const auto &ch : root->children) {
        if (tt_u16_ieq(ch->tag, u"CERTIFICATE")) {
            if (seen == iWhich) {
                std::vector<uint8_t> dec;
                if (!tt_base64_decode_u16(ch->text.data(), ch->text.size(), dec, TT_B64_SKIP_WS))
                    return drm_write_wstr(ch->text, pcCert, wszCert);
                std::string u8((const char *)dec.data(), dec.size());
                return drm_write_wstr(tt_utf8_to_u16(u8), pcCert, wszCert);
            }
            ++seen;
        }
    }
    return E_DRM_NO_MORE_DATA_;
}

static WINAPI HRESULT tt_DRMEncode(WCHAR *wszAlgID, UINT uDataLen, BYTE *pbDecodedData,
                                   UINT *puEncodedStringLen, WCHAR *wszEncodedString)
{
    std::u16string alg;
    if (!tt_read_guest_wstr(wszAlgID, alg, kUnboundedStr, false) || alg.empty() ||
        !puEncodedStringLen || !tt_mem_writable(puEncodedStringLen, sizeof(UINT)))
        return E_INVALIDARG;
    if (!tt_u16_ieq(alg, u"base64")) return E_DRM_INVALID_ALGORITHM_TYPE_;
    if (uDataLen > ((UINT32_MAX - 1u) / 4u) * 3u) return E_INVALIDARG;
    if (uDataLen > 0 && (!pbDecodedData || !tt_mem_readable(pbDecodedData, uDataLen)))
        return E_INVALIDARG;
    const UINT enc_chars = uDataLen ? (((uDataLen + 2u) / 3u) * 4u) : 0u;
    const UINT need = enc_chars + 1u;
    UINT cap = 0;
    if (!tt_peek_copy(&cap, puEncodedStringLen, sizeof(cap))) return E_INVALIDARG;
    if (!wszEncodedString) {
        return tt_poke_copy(puEncodedStringLen, &need, sizeof(need)) ? S_OK : E_INVALIDARG;
    }
    size_t out_bytes = 0;
    if (!tt::checked_mul((size_t)cap, sizeof(WCHAR), &out_bytes) ||
        (cap > 0 && !tt_mem_writable(wszEncodedString, out_bytes)))
        return E_INVALIDARG;
    if (cap < need) {
        return tt_poke_copy(puEncodedStringLen, &need, sizeof(need)) ? E_DRM_INSUFFICIENT_BUFFER_ : E_INVALIDARG;
    }
    /* Stream base64 in 3 KiB chunks (multiple of 3 -> 4 KiB WCHARs); only snapshot if in/out overlap. */
    tt::TryBuf overlap_snap;
    const BYTE *src_ptr = pbDecodedData;
    bool from_guest = true;
    if (uDataLen > 0) {
        uintptr_t in_s = (uintptr_t)pbDecodedData, in_e = in_s + uDataLen;
        uintptr_t out_s = (uintptr_t)wszEncodedString, out_e = out_s + (size_t)need * sizeof(WCHAR);
        if (in_s < out_e && out_s < in_e) {
            BYTE tmp[1024];
            for (UINT off = 0; off < uDataLen; ) {
                UINT n = std::min<UINT>((UINT)sizeof(tmp), uDataLen - off);
                if (!tt_peek_copy(tmp, pbDecodedData + off, n)) return E_INVALIDARG;
                if (!overlap_snap.append(tmp, n)) return E_OUTOFMEMORY;
                off += n;
            }
            src_ptr = reinterpret_cast<const BYTE *>(overlap_snap.data());
            from_guest = false;
        }
    }
    constexpr UINT kInChunk = 768u; /* 256 * 3 bytes -> 1024 WCHARs (~2.75 KiB total stack) */
    BYTE in_chunk[kInChunk];
    WCHAR out_chunk[1024];
    UINT out_pos = 0;
    for (UINT off = 0; off < uDataLen; ) {
        UINT n = std::min<UINT>(kInChunk, uDataLen - off);
        const BYTE *p = src_ptr + off;
        if (from_guest) {
            if (!tt_peek_copy(in_chunk, p, n)) return E_INVALIDARG;
            p = in_chunk;
        }
        UINT o = 0, i = 0;
        while (i + 3u <= n) {
            uint32_t v = ((uint32_t)p[i] << 16) | ((uint32_t)p[i + 1] << 8) | (uint32_t)p[i + 2];
            out_chunk[o++] = (WCHAR)TT_BASE64_TABLE[(v >> 18) & 63u];
            out_chunk[o++] = (WCHAR)TT_BASE64_TABLE[(v >> 12) & 63u];
            out_chunk[o++] = (WCHAR)TT_BASE64_TABLE[(v >> 6) & 63u];
            out_chunk[o++] = (WCHAR)TT_BASE64_TABLE[v & 63u];
            i += 3u;
        }
        if (i < n) {
            uint32_t v = (uint32_t)p[i] << 16;
            if (i + 1u < n) v |= (uint32_t)p[i + 1] << 8;
            out_chunk[o++] = (WCHAR)TT_BASE64_TABLE[(v >> 18) & 63u];
            out_chunk[o++] = (WCHAR)TT_BASE64_TABLE[(v >> 12) & 63u];
            out_chunk[o++] = (WCHAR)(i + 1u < n ? TT_BASE64_TABLE[(v >> 6) & 63u] : '=');
            out_chunk[o++] = (WCHAR)'=';
        }
        if (!tt_poke_copy(wszEncodedString + out_pos, out_chunk, (size_t)o * sizeof(WCHAR)))
            return E_INVALIDARG;
        out_pos += o;
        off += n;
    }
    WCHAR nul = 0;
    if (!tt_poke_copy(wszEncodedString + out_pos, &nul, sizeof(nul))) return E_INVALIDARG;
    if (!tt_poke_copy(puEncodedStringLen, &need, sizeof(need))) return E_INVALIDARG;
    return S_OK;
}

static WINAPI HRESULT tt_DRMDecode(WCHAR *wszAlgID, WCHAR *wszEncodedString,
                                   UINT *puDecodedDataLen, BYTE *pbDecodedData)
{
    std::u16string alg, enc;
    if (!tt_read_guest_wstr(wszAlgID, alg, kUnboundedStr, false) || alg.empty() ||
        !tt_read_guest_wstr(wszEncodedString, enc, kUnboundedStr, false) || !puDecodedDataLen)
        return E_INVALIDARG;
    if (!tt_u16_ieq(alg, u"base64")) return E_DRM_INVALID_ALGORITHM_TYPE_;
    std::vector<uint8_t> dec;
    if (!tt_base64_decode_u16(enc.data(), enc.size(), dec, TT_B64_SKIP_WS))
        return E_DRM_INVALID_ENCODING_TYPE_;
    return drm_write_bytes(dec.data(), dec.size(), puDecodedDataLen, pbDecodedData);
}

static WINAPI HRESULT tt_msdrm_DllCanUnloadNow(void)
{
    tt::ScopedLock g(g_msdrm_lock);
    return (g_msdrm_content_refs == 0 && g_msdrm_handles.empty()) ? S_OK : S_FALSE;
}

static WINAPI HRESULT tt_msdrm_DllGetClassObject(const GUID *rclsid, const GUID *riid, void **ppv)
{
    void *nullp = nullptr;
    if (!ppv || !tt_poke_copy(ppv, &nullp, sizeof(nullp))) return E_POINTER;
    if (!rclsid || !tt_mem_readable(rclsid, sizeof(GUID)) ||
        !riid || !tt_mem_readable(riid, sizeof(GUID)))
        return E_INVALIDARG;
    return CLASS_E_CLASSNOTAVAILABLE_;
}

static WINAPI HRESULT tt_msdrm_DllRegisterServer(void)   { return S_OK; }
static WINAPI HRESULT tt_msdrm_DllUnregisterServer(void) { return S_OK; }

/* ============================================================================
 * 2. rasdlg.dll (36 exports: 6 documented + 30 internal/wizard/server helpers)
 * ============================================================================ */

static DWORD rasdlg_check_phonebook_entry(const std::u16string &pbk_path, bool has_pbk,
                                          const std::u16string &entry, bool has_phone)
{
    std::vector<pbk::file> books;
    const WCHAR *parg = (has_pbk && !pbk_path.empty()) ? (const WCHAR *)pbk_path.c_str() : nullptr;
    if (DWORD r = pbk::books(parg, &books)) return r;
    bool found = false;
    for (auto &f : books) {
        DWORD lr = pbk::load(f);
        if (lr) return lr;
        if (!entry.empty() && f.find((const WCHAR *)entry.c_str()) >= 0) found = true;
    }
    if (!entry.empty() && !found && !has_phone) return ERROR_CANNOT_FIND_PHONEBOOK_ENTRY_;
    return 0u;
}

static WINAPI BOOL tt_RasEntryDlgW(WCHAR *lpszPhonebook, WCHAR *lpszEntry, RASENTRYDLGW_ *lpInfo)
{
    if (!lpInfo || !tt_mem_writable(lpInfo, sizeof(DWORD))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    DWORD cb = 0;
    if (!tt_peek_copy(&cb, lpInfo, sizeof(cb))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (cb != sizeof(RASENTRYDLGW_) || !tt_mem_writable(lpInfo, sizeof(RASENTRYDLGW_))) {
        if (cb >= offsetof(RASENTRYDLGW_, dwError) + sizeof(DWORD) &&
            tt_mem_writable(lpInfo, offsetof(RASENTRYDLGW_, dwError) + sizeof(DWORD))) {
            DWORD err = ERROR_INVALID_SIZE_;
            (void)tt_poke_copy((BYTE *)lpInfo + offsetof(RASENTRYDLGW_, dwError), &err, sizeof(err));
        }
        tt_set_last_error(ERROR_INVALID_SIZE_);
        return FALSE;
    }
    RASENTRYDLGW_ info = {};
    if (!tt_peek_copy(&info, lpInfo, sizeof(info))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (lpszPhonebook) {
        size_t pblen = 0;
        if (!tt_peek_len(lpszPhonebook, &pblen)) {
            info.dwError = ERROR_INVALID_PARAMETER;
            (void)tt_poke_copy(lpInfo, &info, sizeof(info));
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
    }
    if (lpszEntry) {
        size_t elen = 0;
        if (!tt_safe_cwcsnlen(lpszEntry, RAS_MAX_ENTRY_NAME_ + 1, &elen) ||
            (elen && !tt_probe_peek_copy(info.szEntry, lpszEntry, elen * sizeof(WCHAR)))) {
            info.dwError = ERROR_INVALID_PARAMETER;
            (void)tt_poke_copy(lpInfo, &info, sizeof(info));
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        size_t actual = 0;
        while (actual < elen && info.szEntry[actual] != 0) actual++;
        info.szEntry[actual] = 0;
    }
    info.dwError = 0;
    if (!tt_poke_copy(lpInfo, &info, sizeof(info)))
        tt_set_last_error(ERROR_INVALID_PARAMETER);
    return FALSE;
}

static WINAPI BOOL tt_RasEntryDlgA(char *lpszPhonebook, char *lpszEntry, RASENTRYDLGA_ *lpInfo)
{
    if (!lpInfo || !tt_mem_writable(lpInfo, sizeof(DWORD))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    DWORD cb = 0;
    if (!tt_peek_copy(&cb, lpInfo, sizeof(cb))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (cb != sizeof(RASENTRYDLGA_) || !tt_mem_writable(lpInfo, sizeof(RASENTRYDLGA_))) {
        if (cb >= offsetof(RASENTRYDLGA_, dwError) + sizeof(DWORD) &&
            tt_mem_writable(lpInfo, offsetof(RASENTRYDLGA_, dwError) + sizeof(DWORD))) {
            DWORD err = ERROR_INVALID_SIZE_;
            (void)tt_poke_copy((BYTE *)lpInfo + offsetof(RASENTRYDLGA_, dwError), &err, sizeof(err));
        }
        tt_set_last_error(ERROR_INVALID_SIZE_);
        return FALSE;
    }
    RASENTRYDLGA_ info = {};
    if (!tt_peek_copy(&info, lpInfo, sizeof(info))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (lpszPhonebook) {
        size_t pblen = 0;
        if (!tt_peek_len(lpszPhonebook, &pblen)) {
            info.dwError = ERROR_INVALID_PARAMETER;
            (void)tt_poke_copy(lpInfo, &info, sizeof(info));
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
    }
    if (lpszEntry) {
        size_t elen = 0;
        if (!tt_safe_cstrnlen(lpszEntry, RAS_MAX_ENTRY_NAME_ + 1, &elen) ||
            (elen && !tt_probe_peek_copy(info.szEntry, lpszEntry, elen))) {
            info.dwError = ERROR_INVALID_PARAMETER;
            (void)tt_poke_copy(lpInfo, &info, sizeof(info));
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        size_t actual = 0;
        while (actual < elen && info.szEntry[actual] != '\0') actual++;
        info.szEntry[actual] = '\0';
    }
    info.dwError = 0;
    if (!tt_poke_copy(lpInfo, &info, sizeof(info)))
        tt_set_last_error(ERROR_INVALID_PARAMETER);
    return FALSE;
}

static WINAPI BOOL tt_RasDialDlgW(WCHAR *lpszPhonebook, WCHAR *lpszEntry, WCHAR *lpszPhoneNumber,
                                  RASDIALDLG_ *lpInfo)
{
    if (!lpInfo || !tt_mem_writable(lpInfo, sizeof(DWORD))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    DWORD cb = 0;
    if (!tt_peek_copy(&cb, lpInfo, sizeof(cb))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (cb != sizeof(RASDIALDLG_) || !tt_mem_writable(lpInfo, sizeof(RASDIALDLG_))) {
        if (cb >= offsetof(RASDIALDLG_, dwError) + sizeof(DWORD) &&
            tt_mem_writable(lpInfo, offsetof(RASDIALDLG_, dwError) + sizeof(DWORD))) {
            DWORD err = ERROR_INVALID_SIZE_;
            (void)tt_poke_copy((BYTE *)lpInfo + offsetof(RASDIALDLG_, dwError), &err, sizeof(err));
        }
        tt_set_last_error(ERROR_INVALID_SIZE_);
        return FALSE;
    }
    RASDIALDLG_ info = {};
    if (!tt_peek_copy(&info, lpInfo, sizeof(info))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::u16string pbk_s, ent_s, ph_s;
    if (!tt_read_guest_wstr(lpszPhonebook, pbk_s, kUnboundedStr, true) ||
        !tt_read_guest_wstr(lpszEntry, ent_s, RAS_MAX_ENTRY_NAME_ + 1, true) ||
        !tt_read_guest_wstr(lpszPhoneNumber, ph_s, kUnboundedStr, true)) {
        info.dwError = ERROR_INVALID_PARAMETER;
        (void)tt_poke_copy(lpInfo, &info, sizeof(info));
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    DWORD err = rasdlg_check_phonebook_entry(pbk_s, lpszPhonebook != nullptr, ent_s, !ph_s.empty());
    info.dwError = err;
    if (!tt_poke_copy(lpInfo, &info, sizeof(info))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (err) tt_set_last_error(err);
    return FALSE;
}

static WINAPI BOOL tt_RasDialDlgA(char *lpszPhonebook, char *lpszEntry, char *lpszPhoneNumber,
                                  RASDIALDLG_ *lpInfo)
{
    if (!lpInfo || !tt_mem_writable(lpInfo, sizeof(DWORD))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    DWORD cb = 0;
    if (!tt_peek_copy(&cb, lpInfo, sizeof(cb))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (cb != sizeof(RASDIALDLG_) || !tt_mem_writable(lpInfo, sizeof(RASDIALDLG_))) {
        if (cb >= offsetof(RASDIALDLG_, dwError) + sizeof(DWORD) &&
            tt_mem_writable(lpInfo, offsetof(RASDIALDLG_, dwError) + sizeof(DWORD))) {
            DWORD err = ERROR_INVALID_SIZE_;
            (void)tt_poke_copy((BYTE *)lpInfo + offsetof(RASDIALDLG_, dwError), &err, sizeof(err));
        }
        tt_set_last_error(ERROR_INVALID_SIZE_);
        return FALSE;
    }
    RASDIALDLG_ info = {};
    if (!tt_peek_copy(&info, lpInfo, sizeof(info))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::string pbk_a, ent_a, ph_a;
    if (!tt_read_guest_astr(lpszPhonebook, pbk_a, kUnboundedStr, true) ||
        !tt_read_guest_astr(lpszEntry, ent_a, RAS_MAX_ENTRY_NAME_ + 1, true) ||
        !tt_read_guest_astr(lpszPhoneNumber, ph_a, kUnboundedStr, true)) {
        info.dwError = ERROR_INVALID_PARAMETER;
        (void)tt_poke_copy(lpInfo, &info, sizeof(info));
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    DWORD err = rasdlg_check_phonebook_entry(tt_acp_to_u16(pbk_a), lpszPhonebook != nullptr,
                                             tt_acp_to_u16(ent_a), !ph_a.empty());
    info.dwError = err;
    if (!tt_poke_copy(lpInfo, &info, sizeof(info))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (err) tt_set_last_error(err);
    return FALSE;
}

static WINAPI BOOL tt_RasPhonebookDlgW(WCHAR *lpszPhonebook, WCHAR *lpszEntry, RASPBDLGW_ *lpInfo)
{
    if (!lpInfo || !tt_mem_writable(lpInfo, sizeof(DWORD))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    DWORD cb = 0;
    if (!tt_peek_copy(&cb, lpInfo, sizeof(cb))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (cb != sizeof(RASPBDLGW_) || !tt_mem_writable(lpInfo, sizeof(RASPBDLGW_))) {
        if (cb >= offsetof(RASPBDLGW_, dwError) + sizeof(DWORD) &&
            tt_mem_writable(lpInfo, offsetof(RASPBDLGW_, dwError) + sizeof(DWORD))) {
            DWORD err = ERROR_INVALID_SIZE_;
            (void)tt_poke_copy((BYTE *)lpInfo + offsetof(RASPBDLGW_, dwError), &err, sizeof(err));
        }
        tt_set_last_error(ERROR_INVALID_SIZE_);
        return FALSE;
    }
    RASPBDLGW_ info = {};
    if (!tt_peek_copy(&info, lpInfo, sizeof(info))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::u16string pbk_s, ent_s;
    if (!tt_read_guest_wstr(lpszPhonebook, pbk_s, kUnboundedStr, true) ||
        !tt_read_guest_wstr(lpszEntry, ent_s, RAS_MAX_ENTRY_NAME_ + 1, true)) {
        info.dwError = ERROR_INVALID_PARAMETER;
        (void)tt_poke_copy(lpInfo, &info, sizeof(info));
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    info.dwError = 0;
    if (!tt_poke_copy(lpInfo, &info, sizeof(info)))
        tt_set_last_error(ERROR_INVALID_PARAMETER);
    return FALSE;
}

static WINAPI BOOL tt_RasPhonebookDlgA(char *lpszPhonebook, char *lpszEntry, RASPBDLGA_ *lpInfo)
{
    if (!lpInfo || !tt_mem_writable(lpInfo, sizeof(DWORD))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    DWORD cb = 0;
    if (!tt_peek_copy(&cb, lpInfo, sizeof(cb))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (cb != sizeof(RASPBDLGA_) || !tt_mem_writable(lpInfo, sizeof(RASPBDLGA_))) {
        if (cb >= offsetof(RASPBDLGA_, dwError) + sizeof(DWORD) &&
            tt_mem_writable(lpInfo, offsetof(RASPBDLGA_, dwError) + sizeof(DWORD))) {
            DWORD err = ERROR_INVALID_SIZE_;
            (void)tt_poke_copy((BYTE *)lpInfo + offsetof(RASPBDLGA_, dwError), &err, sizeof(err));
        }
        tt_set_last_error(ERROR_INVALID_SIZE_);
        return FALSE;
    }
    RASPBDLGA_ info = {};
    if (!tt_peek_copy(&info, lpInfo, sizeof(info))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::string pbk_a, ent_a;
    if (!tt_read_guest_astr(lpszPhonebook, pbk_a, kUnboundedStr, true) ||
        !tt_read_guest_astr(lpszEntry, ent_a, RAS_MAX_ENTRY_NAME_ + 1, true)) {
        info.dwError = ERROR_INVALID_PARAMETER;
        (void)tt_poke_copy(lpInfo, &info, sizeof(info));
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    info.dwError = 0;
    if (!tt_poke_copy(lpInfo, &info, sizeof(info)))
        tt_set_last_error(ERROR_INVALID_PARAMETER);
    return FALSE;
}

static WINAPI BOOL tt_RasMonitorDlgW(WCHAR *lpszDeviceName, void *lpInfo)
{
    std::u16string dev;
    if (!tt_read_guest_wstr(lpszDeviceName, dev, kUnboundedStr, true)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!lpInfo || !tt_mem_writable(lpInfo, sizeof(DWORD))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    DWORD cb = 0;
    if (!tt_peek_copy(&cb, lpInfo, sizeof(cb))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (cb < (TT_64 ? 40u : 28u) || !tt_mem_writable(lpInfo, cb)) {
        tt_set_last_error(ERROR_INVALID_SIZE_);
        return FALSE;
    }
    return FALSE;
}

static WINAPI BOOL tt_RasMonitorDlgA(char *lpszDeviceName, void *lpInfo)
{
    std::string dev;
    if (!tt_read_guest_astr(lpszDeviceName, dev, kUnboundedStr, true)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!lpInfo || !tt_mem_writable(lpInfo, sizeof(DWORD))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    DWORD cb = 0;
    if (!tt_peek_copy(&cb, lpInfo, sizeof(cb))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (cb < (TT_64 ? 40u : 28u) || !tt_mem_writable(lpInfo, cb)) {
        tt_set_last_error(ERROR_INVALID_SIZE_);
        return FALSE;
    }
    return FALSE;
}

static WINAPI BOOL tt_RouterEntryDlgW(WCHAR *lpszRouter, WCHAR *lpszPhonebook, WCHAR *lpszEntry,
                                      RASENTRYDLGW_ *lpInfo)
{
    std::u16string r;
    if (!tt_read_guest_wstr(lpszRouter, r, kUnboundedStr, true)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return tt_RasEntryDlgW(lpszPhonebook, lpszEntry, lpInfo);
}

static WINAPI BOOL tt_RouterEntryDlgA(char *lpszRouter, char *lpszPhonebook, char *lpszEntry,
                                      RASENTRYDLGA_ *lpInfo)
{
    std::string r;
    if (!tt_read_guest_astr(lpszRouter, r, kUnboundedStr, true)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return tt_RasEntryDlgA(lpszPhonebook, lpszEntry, lpInfo);
}

static WINAPI BOOL tt_RasAutodialQueryDlgW(HWND hwndParent, const WCHAR *lpszAddress,
                                           WCHAR *lpszEntry, DWORD cchEntry, DWORD *pdwResult)
{
    (void)hwndParent;
    std::u16string addr;
    if (!tt_read_guest_wstr(lpszAddress, addr, kUnboundedStr, true)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (lpszEntry && cchEntry > 0) {
        size_t bytes = 0;
        WCHAR nul = 0;
        if (!tt::checked_mul((size_t)cchEntry, sizeof(WCHAR), &bytes) ||
            !tt_mem_writable(lpszEntry, bytes) ||
            !tt_poke_copy(lpszEntry, &nul, sizeof(nul))) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
    }
    if (pdwResult && tt_mem_writable(pdwResult, sizeof(DWORD))) {
        DWORD zero = 0;
        (void)tt_poke_copy(pdwResult, &zero, sizeof(zero));
    }
    return FALSE;
}

static WINAPI BOOL tt_RasAutodialQueryDlgA(HWND hwndParent, const char *lpszAddress,
                                           char *lpszEntry, DWORD cchEntry, DWORD *pdwResult)
{
    (void)hwndParent;
    std::string addr;
    if (!tt_read_guest_astr(lpszAddress, addr, kUnboundedStr, true)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (lpszEntry && cchEntry > 0) {
        char nul = '\0';
        if (!tt_mem_writable(lpszEntry, cchEntry) ||
            !tt_poke_copy(lpszEntry, &nul, sizeof(nul))) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
    }
    if (pdwResult && tt_mem_writable(pdwResult, sizeof(DWORD))) {
        DWORD zero = 0;
        (void)tt_poke_copy(pdwResult, &zero, sizeof(zero));
    }
    return FALSE;
}

static WINAPI BOOL tt_RasAutodialDisableDlgW(HWND hwndParent, const WCHAR *lpszLocation)
{
    (void)hwndParent;
    std::u16string loc;
    if (!tt_read_guest_wstr(lpszLocation, loc, kUnboundedStr, true)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return FALSE;
}

static WINAPI BOOL tt_RasAutodialDisableDlgA(HWND hwndParent, const char *lpszLocation)
{
    (void)hwndParent;
    std::string loc;
    if (!tt_read_guest_astr(lpszLocation, loc, kUnboundedStr, true)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return FALSE;
}

static WINAPI DWORD tt_DwTerminalDlg(HWND hwndParent, HANDLE hPort, WCHAR *lpszEntryName, DWORD dwFlags)
{
    (void)hwndParent; (void)hPort; (void)dwFlags;
    std::u16string ent;
    if (!tt_read_guest_wstr(lpszEntryName, ent, RAS_MAX_ENTRY_NAME_ + 1, true))
        return ERROR_INVALID_PARAMETER;
    return ERROR_CANCELLED_;
}

static WINAPI DWORD tt_GetRasDialOutProtocols(void)
{
    return 0x05u; /* NP_Ip (0x01) | NP_Ipv6 (0x04) */
}

static WINAPI DWORD tt_RasUserEnableManualDial(HWND hwndParent, BOOL bLogon, BOOL bEnable)
{
    (void)hwndParent; (void)bLogon;
    tt::ScopedLock g(g_rasdlg_lock);
    g_rasdlg_manual_dial = (bEnable != FALSE);
    return 0u;
}

static WINAPI DWORD tt_RasUserGetManualDial(HWND hwndParent, BOOL bLogon, BOOL *pbEnabled)
{
    (void)hwndParent; (void)bLogon;
    if (!pbEnabled || !tt_mem_writable(pbEnabled, sizeof(BOOL))) return ERROR_INVALID_PARAMETER;
    BOOL en = FALSE;
    {
        tt::ScopedLock g(g_rasdlg_lock);
        en = g_rasdlg_manual_dial ? TRUE : FALSE;
    }
    return tt_poke_copy(pbEnabled, &en, sizeof(en)) ? 0u : ERROR_INVALID_PARAMETER;
}

static WINAPI BOOL tt_RasUserPrefsDlg(HWND hwndParent)
{
    if (hwndParent) {
        typedef BOOL (WINAPI *is_win_t)(HWND);
        static void *s_iswin = nullptr;
        auto is_win = (is_win_t)tt_cached_builtin(&s_iswin, "user32", "IsWindow");
        if (is_win && !is_win(hwndParent)) {
            tt_set_last_error(1400u /* ERROR_INVALID_WINDOW_HANDLE */);
            return FALSE;
        }
    }
    tt_set_last_error(0u);
    return FALSE;
}

static WINAPI DWORD tt_RasSrvInitializeService(void)
{
    tt::ScopedLock g(g_rasdlg_lock);
    g_rassrv_initialized = true;
    return 0u;
}

static WINAPI DWORD tt_RasSrvCleanupService(void)
{
    tt::ScopedLock g(g_rasdlg_lock);
    g_rassrv_initialized = false;
    g_rassrv_running = false;
    return 0u;
}

static WINAPI DWORD tt_RasSrvIsServiceRunning(BOOL *pfRunning)
{
    if (!pfRunning || !tt_mem_writable(pfRunning, sizeof(BOOL))) return ERROR_INVALID_PARAMETER;
    BOOL running = FALSE;
    {
        tt::ScopedLock g(g_rasdlg_lock);
        running = (g_rassrv_initialized && g_rassrv_running) ? TRUE : FALSE;
    }
    return tt_poke_copy(pfRunning, &running, sizeof(running)) ? 0u : ERROR_INVALID_PARAMETER;
}

static WINAPI DWORD tt_RasSrvAllowConnectionsConfig(BOOL *pfAllow)
{
    if (!pfAllow || !tt_mem_writable(pfAllow, sizeof(BOOL))) return ERROR_INVALID_PARAMETER;
    BOOL allow = TRUE;
    return tt_poke_copy(pfAllow, &allow, sizeof(allow)) ? 0u : ERROR_INVALID_PARAMETER;
}

static WINAPI DWORD tt_RasSrvQueryShowIcon(BOOL *pfShowIcon)
{
    if (!pfShowIcon || !tt_mem_writable(pfShowIcon, sizeof(BOOL))) return ERROR_INVALID_PARAMETER;
    BOOL show = FALSE;
    return tt_poke_copy(pfShowIcon, &show, sizeof(show)) ? 0u : ERROR_INVALID_PARAMETER;
}

static WINAPI DWORD tt_RasSrvEnumConnections(void *pConnections, DWORD *pcb, DWORD *pcConnections)
{
    (void)pConnections;
    if (!pcb || !tt_mem_writable(pcb, sizeof(DWORD)) ||
        !pcConnections || !tt_mem_writable(pcConnections, sizeof(DWORD)))
        return ERROR_INVALID_PARAMETER;
    DWORD zero = 0;
    if (!tt_poke_copy(pcb, &zero, sizeof(zero)) ||
        !tt_poke_copy(pcConnections, &zero, sizeof(zero)))
        return ERROR_INVALID_PARAMETER;
    return 0u;
}

static WINAPI DWORD tt_RasSrvIsConnectionConnected(HANDLE hConn, BOOL *pfConnected)
{
    (void)hConn;
    if (!pfConnected || !tt_mem_writable(pfConnected, sizeof(BOOL))) return ERROR_INVALID_PARAMETER;
    BOOL conn = FALSE;
    return tt_poke_copy(pfConnected, &conn, sizeof(conn)) ? 0u : ERROR_INVALID_PARAMETER;
}

static WINAPI DWORD tt_RasSrvHangupConnection(HANDLE hConn)
{
    if (!hConn) return ERROR_INVALID_HANDLE;
    return ERROR_NO_CONNECTION_;
}

static WINAPI DWORD tt_RasSrvAddPropPages(void *hRasSrv, void *pfnAddPage, LPARAM lParam, void *pvContext)
{
    (void)hRasSrv; (void)lParam; (void)pvContext;
    if (!pfnAddPage || !tt_mem_readable(pfnAddPage, 1)) return ERROR_INVALID_PARAMETER;
    return 0u;
}

static WINAPI DWORD tt_RasSrvAddWizPages(void *pfnAddPage, LPARAM lParam, DWORD dwFlags)
{
    (void)lParam; (void)dwFlags;
    if (!pfnAddPage || !tt_mem_readable(pfnAddPage, 1)) return ERROR_INVALID_PARAMETER;
    return 0u;
}

static WINAPI DWORD tt_RasWizCreateNewEntry(DWORD dwFlags, void *pvData, WCHAR *pszPbk,
                                            WCHAR *pszEntry, DWORD *pdwFlags)
{
    (void)dwFlags; (void)pvData;
    std::u16string pbk_s, ent_s;
    if (!tt_read_guest_wstr(pszPbk, pbk_s, kUnboundedStr, true) ||
        !tt_read_guest_wstr(pszEntry, ent_s, RAS_MAX_ENTRY_NAME_ + 1, true))
        return ERROR_INVALID_PARAMETER;
    if (pdwFlags) {
        DWORD zero = 0;
        if (!tt_poke_copy(pdwFlags, &zero, sizeof(zero))) return ERROR_INVALID_PARAMETER;
    }
    return ERROR_CANCELLED_;
}

static WINAPI DWORD tt_RasWizGetSuggestedEntryName(DWORD dwFlags, void *pvData, WCHAR *pszName)
{
    (void)pvData;
    if (!pszName || !tt_mem_writable(pszName, (RAS_MAX_ENTRY_NAME_ + 1u) * sizeof(WCHAR)))
        return ERROR_INVALID_PARAMETER;
    std::u16string base = (dwFlags & 0x02u) ? u"VPN Connection" : u"Dial-up Connection";
    std::u16string pick = base;
    std::vector<pbk::file> books;
    if (pbk::books(nullptr, &books) == 0) {
        for (auto &f : books) (void)pbk::load(f);
        for (UINT n = 1; n <= 99; ++n) {
            bool exists = false;
            for (const auto &f : books) {
                if (f.find((const WCHAR *)pick.c_str()) >= 0) { exists = true; break; }
            }
            if (!exists) break;
            char suffix[16];
            snprintf(suffix, sizeof(suffix), " %u", n + 1u);
            pick = base + tt_ascii_to_u16(suffix);
        }
    }
    if (pick.size() > RAS_MAX_ENTRY_NAME_) pick.resize(RAS_MAX_ENTRY_NAME_);
    return tt_poke_copy(pszName, pick.c_str(), (pick.size() + 1u) * sizeof(WCHAR)) ? 0u : ERROR_INVALID_PARAMETER;
}

static WINAPI DWORD tt_RasWizGetUserInputConnectionName(void *pvData, WCHAR *pszName)
{
    (void)pvData;
    if (!pszName || !tt_mem_writable(pszName, (RAS_MAX_ENTRY_NAME_ + 1u) * sizeof(WCHAR)))
        return ERROR_INVALID_PARAMETER;
    std::u16string name;
    {
        tt::ScopedLock g(g_rasdlg_lock);
        name = g_raswiz_entry_name;
    }
    if (name.size() > RAS_MAX_ENTRY_NAME_) name.resize(RAS_MAX_ENTRY_NAME_);
    return tt_poke_copy(pszName, name.c_str(), (name.size() + 1u) * sizeof(WCHAR)) ? 0u : ERROR_INVALID_PARAMETER;
}

static WINAPI DWORD tt_RasWizSetEntryName(DWORD dwFlags, void *pvData, const WCHAR *pszName)
{
    (void)dwFlags; (void)pvData;
    std::u16string name;
    if (!tt_read_guest_wstr(pszName, name, RAS_MAX_ENTRY_NAME_ + 1, false) ||
        name.empty() || name.size() > RAS_MAX_ENTRY_NAME_)
        return ERROR_INVALID_PARAMETER;
    tt::ScopedLock g(g_rasdlg_lock);
    g_raswiz_entry_name = std::move(name);
    return 0u;
}

static WINAPI DWORD tt_RasWizIsEntryRenamable(DWORD dwFlags, void *pvData, BOOL *pfRenamable)
{
    (void)dwFlags; (void)pvData;
    if (!pfRenamable || !tt_mem_writable(pfRenamable, sizeof(BOOL))) return ERROR_INVALID_PARAMETER;
    BOOL yes = TRUE;
    return tt_poke_copy(pfRenamable, &yes, sizeof(yes)) ? 0u : ERROR_INVALID_PARAMETER;
}

static WINAPI DWORD tt_RasWizGetNCCFlags(DWORD dwFlags, void *pvData, DWORD *pdwNCCFlags)
{
    (void)dwFlags; (void)pvData;
    if (!pdwNCCFlags || !tt_mem_writable(pdwNCCFlags, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    DWORD zero = 0;
    return tt_poke_copy(pdwNCCFlags, &zero, sizeof(zero)) ? 0u : ERROR_INVALID_PARAMETER;
}

static WINAPI DWORD tt_RasWizQueryMaxPageCount(DWORD dwFlags)
{
    return (dwFlags & 0xFFFF0000u) ? 0u : 8u;
}

/* ============================================================================
 * 3. msctfmonitor.dll
 * ============================================================================ */

static WINAPI HRESULT tt_InitLocalMsCtfMonitor(DWORD dwFlags)
{
    if (dwFlags & ~ILMCM_VALID_FLAGS_) return E_INVALIDARG;
    tt::ScopedLock g(g_ctfmon_lock);
    if (g_ctfmon_refs < UINT32_MAX) g_ctfmon_refs++;
    g_ctfmon_flags = dwFlags;
    return S_OK;
}

static WINAPI HRESULT tt_UnInitLocalMsCtfMonitor(void)
{
    tt::ScopedLock g(g_ctfmon_lock);
    if (g_ctfmon_refs > 0) g_ctfmon_refs--;
    if (g_ctfmon_refs == 0) g_ctfmon_flags = 0;
    return S_OK;
}

static WINAPI BOOL tt_DoMsCtfMonitor(DWORD dwFlags, HANDLE hEventForServiceStop)
{
    if (dwFlags & 0xFFFF0000u) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (hEventForServiceStop) {
        typedef DWORD (WINAPI *wfso_t)(HANDLE, DWORD);
        auto wfso = (wfso_t)tt_builtin_lookup("kernel32", "WaitForSingleObject");
        if (wfso && wfso(hEventForServiceStop, 0) == 0xFFFFFFFFu /* WAIT_FAILED */) {
            return FALSE;
        }
    }
    tt::ScopedLock g(g_ctfmon_lock);
    g_ctfmon_flags = dwFlags;
    return TRUE;
}

static WINAPI HRESULT tt_msctfmonitor_DllCanUnloadNow(void)
{
    tt::ScopedLock g(g_ctfmon_lock);
    return g_ctfmon_refs == 0 ? S_OK : S_FALSE;
}

static WINAPI HRESULT tt_msctfmonitor_DllRegisterServer(void)
{
    return S_OK;
}

static WINAPI HRESULT tt_msctfmonitor_DllUnregisterServer(void)
{
    return S_OK;
}

} // extern "C"

TT_EXPORTS("msdrm", msdrm_api,
    TT_X(DRMAcquireAdvisories),
    TT_X(DRMAcquireIssuanceLicenseTemplate),
    TT_X(DRMAcquireLicense),
    TT_X(DRMActivate),
    TT_X(DRMAddLicense),
    TT_X(DRMAddRightWithUser),
    TT_X(DRMAttest),
    TT_X(DRMCheckSecurity),
    TT_X(DRMClearAllRights),
    TT_X(DRMCloseEnvironmentHandle),
    TT_X(DRMCloseHandle),
    TT_X(DRMClosePubHandle),
    TT_X(DRMCloseQueryHandle),
    TT_X(DRMCloseSession),
    TT_X(DRMConstructCertificateChain),
    TT_X(DRMCreateBoundLicense),
    TT_X(DRMCreateClientSession),
    TT_X(DRMCreateEnablingBitsDecryptor),
    TT_X(DRMCreateEnablingBitsEncryptor),
    TT_X(DRMCreateEnablingPrincipal),
    TT_X(DRMCreateIssuanceLicense),
    TT_X(DRMCreateLicenseStorageSession),
    TT_X(DRMCreateRight),
    TT_X(DRMCreateUser),
    TT_X(DRMDecode),
    TT_X(DRMDeconstructCertificateChain),
    TT_X(DRMDecrypt),
    TT_X(DRMDeleteLicense),
    TT_X(DRMDuplicateEnvironmentHandle),
    TT_X(DRMDuplicateHandle),
    TT_X(DRMDuplicatePubHandle),
    TT_X(DRMDuplicateSession),
    TT_X(DRMEncode),
    TT_X(DRMEncrypt),
    TT_X(DRMEnumerateLicense),
    TT_X(DRMGetApplicationSpecificData),
    TT_X(DRMGetBoundLicenseAttribute),
    TT_X(DRMGetBoundLicenseAttributeCount),
    TT_X(DRMGetBoundLicenseObject),
    TT_X(DRMGetBoundLicenseObjectCount),
    TT_X(DRMGetCertificateChainCount),
    TT_X(DRMGetClientVersion),
    TT_X(DRMGetEnvironmentInfo),
    TT_X(DRMGetInfo),
    TT_X(DRMGetIntervalTime),
    TT_X(DRMGetIssuanceLicenseInfo),
    TT_X(DRMGetIssuanceLicenseTemplate),
    TT_X(DRMGetMetaData),
    TT_X(DRMGetNameAndDescription),
    TT_X(DRMGetOwnerLicense),
    TT_X(DRMGetProcAddress),
    TT_X(DRMGetRevocationPoint),
    TT_X(DRMGetRightExtendedInfo),
    TT_X(DRMGetRightInfo),
    TT_X(DRMGetSecurityProvider),
    TT_X(DRMGetServiceLocation),
    TT_X(DRMGetSignedIssuanceLicense),
    TT_X(DRMGetSignedIssuanceLicenseEx),
    TT_X(DRMGetTime),
    TT_X(DRMGetUnboundLicenseAttribute),
    TT_X(DRMGetUnboundLicenseAttributeCount),
    TT_X(DRMGetUnboundLicenseObject),
    TT_X(DRMGetUnboundLicenseObjectCount),
    TT_X(DRMGetUsagePolicy),
    TT_X(DRMGetUserInfo),
    TT_X(DRMGetUserRights),
    TT_X(DRMGetUsers),
    TT_X(DRMInitEnvironment),
    TT_X(DRMIsActivated),
    TT_X(DRMIsWindowProtected),
    TT_X(DRMLoadLibrary),
    TT_X(DRMParseUnboundLicense),
    TT_X(DRMRegisterContent),
    TT_X(DRMRegisterProtectedWindow),
    TT_X(DRMRegisterRevocationList),
    TT_X(DRMRepair),
    TT_X(DRMSetApplicationSpecificData),
    TT_X(DRMSetGlobalOptions),
    TT_X(DRMSetIntervalTime),
    TT_X(DRMSetMetaData),
    TT_X(DRMSetNameAndDescription),
    TT_X(DRMSetRevocationPoint),
    TT_X(DRMSetUsagePolicy),
    TT_X(DRMVerify),
    TT_X(__AddMachineCertToLicenseStore),
    { "DllCanUnloadNow",     (void *)tt_msdrm_DllCanUnloadNow },
    { "DllGetClassObject",   (void *)tt_msdrm_DllGetClassObject },
    { "DllRegisterServer",   (void *)tt_msdrm_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_msdrm_DllUnregisterServer })

TT_EXPORTS("rasdlg", rasdlg_api,
    TT_X(DwTerminalDlg),
    TT_X(GetRasDialOutProtocols),
    TT_X(RasAutodialDisableDlgA),
    TT_X(RasAutodialDisableDlgW),
    TT_X(RasAutodialQueryDlgA),
    TT_X(RasAutodialQueryDlgW),
    TT_X(RasDialDlgA),
    TT_X(RasDialDlgW),
    TT_X(RasEntryDlgA),
    TT_X(RasEntryDlgW),
    TT_X(RasMonitorDlgA),
    TT_X(RasMonitorDlgW),
    TT_X(RasPhonebookDlgA),
    TT_X(RasPhonebookDlgW),
    TT_X(RasSrvAddPropPages),
    TT_X(RasSrvAddWizPages),
    TT_X(RasSrvAllowConnectionsConfig),
    TT_X(RasSrvCleanupService),
    TT_X(RasSrvEnumConnections),
    TT_X(RasSrvHangupConnection),
    TT_X(RasSrvInitializeService),
    TT_X(RasSrvIsConnectionConnected),
    TT_X(RasSrvIsServiceRunning),
    TT_X(RasSrvQueryShowIcon),
    TT_X(RasUserEnableManualDial),
    TT_X(RasUserGetManualDial),
    TT_X(RasUserPrefsDlg),
    TT_X(RasWizCreateNewEntry),
    TT_X(RasWizGetNCCFlags),
    TT_X(RasWizGetSuggestedEntryName),
    TT_X(RasWizGetUserInputConnectionName),
    TT_X(RasWizIsEntryRenamable),
    TT_X(RasWizQueryMaxPageCount),
    TT_X(RasWizSetEntryName),
    TT_X(RouterEntryDlgA),
    TT_X(RouterEntryDlgW))

TT_EXPORTS("msctfmonitor", msctfmonitor_api,
    TT_X(DoMsCtfMonitor),
    TT_X(InitLocalMsCtfMonitor),
    TT_X(UnInitLocalMsCtfMonitor),
    { "DllCanUnloadNow",     (void *)tt_msctfmonitor_DllCanUnloadNow },
    { "DllRegisterServer",   (void *)tt_msctfmonitor_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_msctfmonitor_DllUnregisterServer })
