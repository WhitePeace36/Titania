/*
 * cryptnet.dll: certificate/CRL/CTL URL extraction (CryptGetObjectUrl), URL retrieval with
 * prefix disk cache over file:// and http(s):// via Titania's HTTP engine (CryptRetrieveObjectByUrlA/W),
 * retrieval cancellation (CryptInstallCancelRetrieval / CryptUninstallCancelRetrieval /
 * CryptCancelAsyncRetrieval), time-valid object retrieval/flushing (CryptGetTimeValidObject /
 * CryptFlushTimeValidObject), and CRL revocation checking (CertDllVerifyRevocation).
 */
#include "crypt_int.h"
#include "http.h"
#include "util/code_ptr.h"
#include "util/fd_io.h"
#include "util/file_url.h"
#include "util/filetime.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/peek_len.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include "util/url_pct.h"
#include "util/k32_alloc.h"
#include <limits.h>
#include <cstring>
#include <new>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <openssl/err.h>
#include <openssl/ocsp.h>
#include <openssl/pem.h>
#include <openssl/pkcs7.h>
#include <openssl/rand.h>
#include <openssl/x509v3.h>
#include <sys/stat.h>
#include <unistd.h>

using namespace cr;

namespace {

constexpr DWORD ERROR_FILE_NOT_FOUND_ = 2;
constexpr DWORD ERROR_ALREADY_EXISTS_ = 183;
constexpr DWORD ERROR_CANCELLED_ = 1223;
constexpr DWORD ERROR_INTERNET_TIMEOUT_ = 12002;
constexpr DWORD ERROR_INTERNET_CANNOT_CONNECT_ = 12029;
constexpr DWORD DEFAULT_TIMEOUT_MS = 15000;

/* CryptGetObjectUrl flags */
constexpr DWORD CRYPT_GET_URL_FROM_PROPERTY_        = 0x1;
constexpr DWORD CRYPT_GET_URL_FROM_EXTENSION_       = 0x2;

/* CryptRetrieveObjectByUrl flags */
constexpr DWORD CRYPT_RETRIEVE_MULTIPLE_OBJECTS_    = 0x00000001;
constexpr DWORD CRYPT_CACHE_ONLY_RETRIEVAL_         = 0x00000002;
constexpr DWORD CRYPT_WIRE_ONLY_RETRIEVAL_          = 0x00000004;
constexpr DWORD CRYPT_DONT_CACHE_RESULT_            = 0x00000008;
constexpr DWORD CRYPT_DONT_CHECK_TIME_VALIDITY_     = 0x00000200;

/* CertVerifyRevocation flags (wincrypt.h) */
constexpr DWORD CERT_VERIFY_REV_CHAIN_FLAG_                 = 0x00000001;
constexpr DWORD CERT_VERIFY_CACHE_ONLY_BASED_REVOCATION_    = 0x00000002;
constexpr DWORD CERT_VERIFY_REV_ACCUMULATIVE_TIMEOUT_FLAG_  = 0x00000004;

struct CRYPT_URL_ARRAY_ {
    DWORD cUrl;
    WCHAR **rgwszUrl;
};

struct CRYPT_URL_INFO_ {
    DWORD cbSize;
    DWORD dwSyncDeltaTime;
    DWORD cGroup;
    DWORD *rgcGroupEntry;
};

struct CRYPT_BLOB_ARRAY_ {
    DWORD cBlob;
    BLOB *rgBlob;
};

struct CRYPT_RETRIEVE_AUX_INFO_ {
    DWORD cbSize;
    FT *pLastSyncTime;
    DWORD dwMaxUrlRetrievalByteCount;
    void *pPreFetchInfo;
    void *pFlushInfo;
    void **ppResponseInfo;
    WCHAR *pwszCacheFileNamePrefix;
    FT *pftCacheResync;
    BOOL fProxyCacheRetrieval;
    DWORD dwHttpStatusCode;
};

struct CERT_REVOCATION_PARA_ {
    DWORD cbSize;
    const CERT_CONTEXT *pIssuerCert;
    DWORD cCertStore;
    void **rgCertStore;
    void *hCrlStore;
    FT *pftTimeToUse;
    DWORD dwUrlRetrievalTimeout;
    BOOL fCheckFreshnessTime;
    DWORD dwFreshnessTime;
    FT *pftCurrentTime;
};

struct CERT_REVOCATION_STATUS_ {
    DWORD cbSize;
    DWORD dwIndex;
    DWORD dwError;
    DWORD dwReason;
    BOOL fHasFreshnessTime;
    DWORD dwFreshnessTime;
};

typedef BOOL (WINAPI *PFN_CRYPT_CANCEL_RETRIEVAL_)(DWORD dwFlags, void *pvArg);

struct ThreadCancelState {
    bool installed = false;
    PFN_CRYPT_CANCEL_RETRIEVAL_ pfn = nullptr;
    const void *arg = nullptr;
};
__thread ThreadCancelState tls_cancel;

bool is_cancelled()
{
    if (tls_cancel.installed && tls_cancel.pfn && tt_code_callable((const void *)tls_cancel.pfn)) {
        tt::AppCall app;
        return tls_cancel.pfn(0, (void *)tls_cancel.arg) != FALSE;
    }
    return false;
}

int asn1_len(const ASN1_STRING *a)
{
#if OPENSSL_VERSION_NUMBER >= 0x40100000L
    return (int)ASN1_STRING_get_length(a);
#else
    return ASN1_STRING_length(a);
#endif
}

struct UrlCollection {
    std::vector<std::vector<WCHAR>> urls;
    std::vector<DWORD> groups;
};

void collect_cdp_urls(STACK_OF(DIST_POINT) *dps, UrlCollection &out)
{
    if (!dps) return;
    int n = sk_DIST_POINT_num(dps);
    for (int i = 0; i < n; i++) {
        DIST_POINT *dp = sk_DIST_POINT_value(dps, i);
        if (!dp || !dp->distpoint || dp->distpoint->type != 0 || !dp->distpoint->name.fullname) continue;
        GENERAL_NAMES *gns = dp->distpoint->name.fullname;
        DWORD added = 0;
        for (int j = 0; j < sk_GENERAL_NAME_num(gns); j++) {
            GENERAL_NAME *gn = sk_GENERAL_NAME_value(gns, j);
            if (!gn || gn->type != GEN_URI || !gn->d.uniformResourceIdentifier) continue;
            const unsigned char *s = ASN1_STRING_get0_data(gn->d.uniformResourceIdentifier);
            int l = asn1_len(gn->d.uniformResourceIdentifier);
            if (s && l > 0) {
                out.urls.push_back(u2w(std::string((const char *)s, (size_t)l)));
                added++;
            }
        }
        if (added) out.groups.push_back(added);
    }
}

void collect_aia_urls(AUTHORITY_INFO_ACCESS *aia, int want_nid, UrlCollection &out)
{
    if (!aia) return;
    DWORD added = 0;
    for (int i = 0; i < sk_ACCESS_DESCRIPTION_num(aia); i++) {
        ACCESS_DESCRIPTION *ad = sk_ACCESS_DESCRIPTION_value(aia, i);
        if (!ad || !ad->method || !ad->location) continue;
        if (OBJ_obj2nid(ad->method) != want_nid) continue;
        if (ad->location->type != GEN_URI || !ad->location->d.uniformResourceIdentifier) continue;
        const unsigned char *s = ASN1_STRING_get0_data(ad->location->d.uniformResourceIdentifier);
        int l = asn1_len(ad->location->d.uniformResourceIdentifier);
        if (s && l > 0) {
            out.urls.push_back(u2w(std::string((const char *)s, (size_t)l)));
            added++;
        }
    }
    if (added) out.groups.push_back(added);
}

bool ext_oid_eq(const EXT &ex, const char *want_oid)
{
    size_t wlen = strlen(want_oid);
    size_t olen = 0;
    if (!ex.pszObjId || !tt_safe_cstrnlen(ex.pszObjId, 128, &olen) || olen != wlen) return false;
    char buf[129];
    if (!tt_peek_copy(buf, ex.pszObjId, olen + 1)) return false;
    return memcmp(buf, want_oid, olen) == 0 && buf[olen] == 0;
}

bool fits_long_len(size_t n)
{
    if constexpr (sizeof(long) >= 8) return true;
    else return n <= (size_t)LONG_MAX;
}

bool peek_guest_der(const BYTE *src, DWORD len, tt::TryBuf &out)
{
    out.clear();
    if (!src || !len || !fits_long_len(len) || !tt_mem_readable(src, len)) return false;
    if (!out.resize(len)) return false;
    if (!tt_peek_copy(out.data(), src, len)) { out.clear(); return false; }
    return true;
}

bool peek_guest_blob(const BLOB &src, tt::TryBuf &buf, BLOB &dst)
{
    buf.clear();
    if (!src.cbData) { dst = { 0, nullptr }; return true; }
    if (!src.pbData || !tt_mem_readable(src.pbData, src.cbData) || !buf.resize(src.cbData) ||
        !tt_peek_copy(buf.data(), src.pbData, src.cbData)) {
        buf.clear();
        return false;
    }
    dst = { src.cbData, buf.bytes() };
    return true;
}

void collect_cert_cdp(const CERT_CONTEXT *c, int nid, UrlCollection &out)
{
    CERT_CONTEXT cs{};
    CERT_INFO ci{};
    if (!c || !tt_peek_copy(&cs, c, sizeof cs) || !cs.pCertInfo || !tt_peek_copy(&ci, cs.pCertInfo, sizeof ci)) return;
    const char *want_oid = (nid == NID_freshest_crl) ? "2.5.29.46" : "2.5.29.31";
    DWORD cext = ci.cExtension;
    const EXT *rg = ci.rgExtension;
    size_t ext_bytes = 0;
    if (!cext || !rg || !tt::checked_mul((size_t)cext, sizeof(EXT), &ext_bytes) || !tt_mem_readable(rg, ext_bytes))
        return;
    tt::TryBuf der;
    for (DWORD i = 0; i < cext; i++) {
        EXT ex{};
        if (!tt_peek_copy(&ex, rg + i, sizeof ex)) break;
        if (!ext_oid_eq(ex, want_oid) || !peek_guest_der(ex.Value.pbData, ex.Value.cbData, der)) continue;
        const unsigned char *p = der.bytes();
        STACK_OF(DIST_POINT) *dps = d2i_CRL_DIST_POINTS(nullptr, &p, (long)der.size());
        if (dps) {
            collect_cdp_urls(dps, out);
            CRL_DIST_POINTS_free(dps);
        } else {
            ERR_clear_error();
        }
    }
}

void collect_cert_aia(const CERT_CONTEXT *c, int want_nid, UrlCollection &out)
{
    CERT_CONTEXT cs{};
    CERT_INFO ci{};
    if (!c || !tt_peek_copy(&cs, c, sizeof cs) || !cs.pCertInfo || !tt_peek_copy(&ci, cs.pCertInfo, sizeof ci)) return;
    DWORD cext = ci.cExtension;
    const EXT *rg = ci.rgExtension;
    size_t ext_bytes = 0;
    if (!cext || !rg || !tt::checked_mul((size_t)cext, sizeof(EXT), &ext_bytes) || !tt_mem_readable(rg, ext_bytes))
        return;
    tt::TryBuf der;
    for (DWORD i = 0; i < cext; i++) {
        EXT ex{};
        if (!tt_peek_copy(&ex, rg + i, sizeof ex)) break;
        if (!ext_oid_eq(ex, "1.3.6.1.5.5.7.1.1") || !peek_guest_der(ex.Value.pbData, ex.Value.cbData, der)) continue;
        const unsigned char *p = der.bytes();
        AUTHORITY_INFO_ACCESS *aia = d2i_AUTHORITY_INFO_ACCESS(nullptr, &p, (long)der.size());
        if (aia) {
            collect_aia_urls(aia, want_nid, out);
            AUTHORITY_INFO_ACCESS_free(aia);
        } else {
            ERR_clear_error();
        }
    }
}

void collect_crl_ext(const CRL_CONTEXT *crl, int ext_nid, bool is_aia, UrlCollection &out)
{
    CRL_CONTEXT cs{};
    CRL_INFO ci{};
    if (!crl || !tt_peek_copy(&cs, crl, sizeof cs) || !cs.pCrlInfo || !tt_peek_copy(&ci, cs.pCrlInfo, sizeof ci)) return;
    const char *want_oid = is_aia ? "1.3.6.1.5.5.7.1.1"
                         : (ext_nid == NID_freshest_crl ? "2.5.29.46" : "2.5.29.31");
    DWORD cext = ci.cExtension;
    const EXT *rg = ci.rgExtension;
    size_t ext_bytes = 0;
    if (!cext || !rg || !tt::checked_mul((size_t)cext, sizeof(EXT), &ext_bytes) || !tt_mem_readable(rg, ext_bytes))
        return;
    tt::TryBuf der;
    for (DWORD i = 0; i < cext; i++) {
        EXT ex{};
        if (!tt_peek_copy(&ex, rg + i, sizeof ex)) break;
        if (!ext_oid_eq(ex, want_oid) || !peek_guest_der(ex.Value.pbData, ex.Value.cbData, der)) continue;
        const unsigned char *p = der.bytes();
        if (is_aia) {
            AUTHORITY_INFO_ACCESS *aia = d2i_AUTHORITY_INFO_ACCESS(nullptr, &p, (long)der.size());
            if (aia) {
                collect_aia_urls(aia, NID_ad_ca_issuers, out);
                AUTHORITY_INFO_ACCESS_free(aia);
            } else {
                ERR_clear_error();
            }
        } else {
            STACK_OF(DIST_POINT) *dps = d2i_CRL_DIST_POINTS(nullptr, &p, (long)der.size());
            if (dps) {
                collect_cdp_urls(dps, out);
                CRL_DIST_POINTS_free(dps);
            } else {
                ERR_clear_error();
            }
        }
    }
}

void collect_ctl_urls(const CTL_CONTEXT *ctl, bool next_update, UrlCollection &out)
{
    CTL_CONTEXT cs{};
    CTL_INFO ci{};
    if (!ctl || !tt_peek_copy(&cs, ctl, sizeof cs) || !cs.pCtlInfo || !tt_peek_copy(&ci, cs.pCtlInfo, sizeof ci)) return;
    const char *want_oid = next_update ? "1.3.6.1.4.1.311.10.2" : "1.3.6.1.5.5.7.1.1";
    DWORD cext = ci.cExtension;
    const EXT *rg = ci.rgExtension;
    size_t ext_bytes = 0;
    if (!cext || !rg || !tt::checked_mul((size_t)cext, sizeof(EXT), &ext_bytes) || !tt_mem_readable(rg, ext_bytes))
        return;
    tt::TryBuf der;
    for (DWORD i = 0; i < cext; i++) {
        EXT ex{};
        if (!tt_peek_copy(&ex, rg + i, sizeof ex)) break;
        if (!ext_oid_eq(ex, want_oid) || !peek_guest_der(ex.Value.pbData, ex.Value.cbData, der)) continue;
        DWORD err = 0;
        if (next_update) {
            ALT_INFO *ai = (ALT_INFO *)decode_alloc(x509_type(X509_ALTERNATE_NAME_ID), der.bytes(), (DWORD)der.size(), &err);
            if (ai) {
                DWORD added = 0;
                for (DWORD j = 0; j < ai->cAltEntry; j++) {
                    if (ai->rgAltEntry[j].dwAltNameChoice == 7 /* CERT_ALT_NAME_URL */ && ai->rgAltEntry[j].pwsz) {
                        size_t l = 0; while (ai->rgAltEntry[j].pwsz[l]) l++;
                        out.urls.emplace_back(ai->rgAltEntry[j].pwsz, ai->rgAltEntry[j].pwsz + l + 1);
                        added++;
                    }
                }
                if (added) out.groups.push_back(added);
                tt_heap_free(ai);
            }
        } else {
            AIA *aia = (AIA *)decode_alloc(x509_type(X509_AUTHORITY_INFO_ACCESS_ID), der.bytes(), (DWORD)der.size(), &err);
            if (aia) {
                DWORD added = 0;
                for (DWORD j = 0; j < aia->cAccDescr; j++) {
                    if (aia->rgAccDescr[j].pszAccessMethod &&
                        !strcmp(aia->rgAccDescr[j].pszAccessMethod, "1.3.6.1.5.5.7.48.2") &&
                        aia->rgAccDescr[j].AccessLocation.dwAltNameChoice == 7 &&
                        aia->rgAccDescr[j].AccessLocation.pwsz) {
                        const WCHAR *w = aia->rgAccDescr[j].AccessLocation.pwsz;
                        size_t l = 0; while (w[l]) l++;
                        out.urls.emplace_back(w, w + l + 1);
                        added++;
                    }
                }
                if (added) out.groups.push_back(added);
                tt_heap_free(aia);
            }
        }
    }
}

/* ---- URL cache under $PREFIX/crypto/CryptnetUrlCache ---- */
std::string cache_path_for_url(const std::string &url)
{
    unsigned char h[32] = {}; unsigned hl = 0;
    EVP_Digest(url.data(), url.size(), h, &hl, EVP_sha256(), nullptr);
    static const char hx[] = "0123456789abcdef";
    std::string hex; hex.reserve(64);
    for (unsigned i = 0; i < 32; i++) { hex += hx[h[i] >> 4]; hex += hx[h[i] & 0xF]; }
    std::string dir = key_dir("CryptnetUrlCache", false);
    if (dir.empty()) return "";
    return dir + "/" + hex;
}

bool read_fd_try(int fd, tt::TryBuf &out, size_t max_bytes, DWORD *err_out = nullptr)
{
    out = {};
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0 || (uint64_t)st.st_size > (uint64_t)max_bytes) {
        if (err_out) *err_out = ERROR_INVALID_DATA;
        return false;
    }
    BYTE buf[1024];
    for (;;) {
        ssize_t r = tt_read_some_fd(fd, buf, sizeof buf);
        if (r < 0) { if (err_out) *err_out = ERROR_INVALID_DATA; out = {}; return false; }
        if (r == 0) break;
        size_t next = 0;
        if (!tt::checked_add(out.size(), (size_t)r, &next) || next > max_bytes) {
            if (err_out) *err_out = ERROR_INVALID_DATA;
            out = {};
            return false;
        }
        if (!out.append(buf, (size_t)r)) {
            if (err_out) *err_out = ERROR_NOT_ENOUGH_MEMORY;
            out = {};
            return false;
        }
    }
    return true;
}

bool cache_read(const std::string &url, const FT *resync, size_t max_bytes, tt::TryBuf &out)
{
    std::string p = cache_path_for_url(url);
    if (p.empty()) return false;
    struct stat st;
    int fd = tt_open_regular_ro(p.c_str(), &st, true);
    if (fd < 0) return false;
    if (st.st_size < 0 || (uint64_t)st.st_size > (uint64_t)max_bytes) {
        close(fd);
        return false;
    }
    if (resync && (resync->lo || resync->hi)) {
        /* Windows FILETIME of mtime with 100ns precision */
        uint64_t mft = tt_unix_timespec_to_ft100(st.st_mtim);
        if (mft < ft64(*resync)) {
            close(fd);
            return false;
        }
    }
    bool ok = read_fd_try(fd, out, max_bytes);
    close(fd);
    return ok;
}

void cache_write(const std::string &url, const tt::TryBuf &data)
{
    std::string p = cache_path_for_url(url);
    if (p.empty()) return;
    size_t slash = p.find_last_of('/');
    if (slash == std::string::npos || !ensure_dir_unix_nofollow(p.substr(0, slash), 0700)) return;
    write_file_atomic(p, data.data(), data.size(), 0600);
}

/* ---- Bounded negative cache for unreachable CRL/OCSP URLs (CLR-55b) ---- */
constexpr uint64_t NEG_CACHE_TTL_MS = 300000; /* 5 minutes */
constexpr size_t NEG_CACHE_MAX = 256;
struct NegEntry {
    uint64_t until_ms = 0;
    DWORD err = ERROR_INTERNET_TIMEOUT_;
};
pthread_mutex_t g_neg_cache_mu = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<std::string, NegEntry> g_neg_cache;

uint64_t mono_ms()
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

bool neg_cache_hit(const std::string &key, DWORD *err_out)
{
    const uint64_t now = mono_ms();
    tt::ScopedLock lk(g_neg_cache_mu);
    auto it = g_neg_cache.find(key);
    if (it == g_neg_cache.end()) return false;
    if (now >= it->second.until_ms) {
        g_neg_cache.erase(it);
        return false;
    }
    if (err_out) *err_out = it->second.err;
    return true;
}

void neg_cache_put(const std::string &key, DWORD err)
{
    const uint64_t now = mono_ms();
    const NegEntry val = { now + NEG_CACHE_TTL_MS, err ? err : ERROR_INTERNET_TIMEOUT_ };
    tt::ScopedLock lk(g_neg_cache_mu);
    auto existing = g_neg_cache.find(key);
    if (existing != g_neg_cache.end()) {
        existing->second = val;
        return;
    }
    std::string key_copy;
    if (!tt::try_str_reserve(key_copy, key.size())) return;
    key_copy.assign(key);
    decltype(g_neg_cache)::node_type nh;
    if (g_neg_cache.size() >= NEG_CACHE_MAX) {
        for (auto it = g_neg_cache.begin(); it != g_neg_cache.end();) {
            if (now >= it->second.until_ms) {
                auto cur = it++;
                if (!nh) nh = g_neg_cache.extract(cur);
                else g_neg_cache.erase(cur);
            } else {
                ++it;
            }
        }
        if (!nh && g_neg_cache.size() >= NEG_CACHE_MAX) {
            auto oldest = g_neg_cache.begin();
            for (auto it = g_neg_cache.begin(); it != g_neg_cache.end(); ++it)
                if (it->second.until_ms < oldest->second.until_ms) oldest = it;
            nh = g_neg_cache.extract(oldest);
        }
    }
    if (nh) {
        nh.key() = std::move(key_copy);
        nh.mapped() = val;
        auto ins = g_neg_cache.insert(std::move(nh));
        if (!ins.inserted) ins.position->second = val;
        return;
    }
    size_t bc = g_neg_cache.bucket_count();
    size_t next_b = (g_neg_cache.size() + 1u >= bc) ? (bc > 16u ? bc : 16u) : 0u;
    size_t rehash_b = 0, need = 0;
    if (!tt::checked_mul(next_b, 3u * sizeof(void *), &rehash_b) ||
        !tt::checked_add(rehash_b, sizeof(decltype(g_neg_cache)::value_type) + 64u, &need) ||
        !tt::try_alloc_probe(need))
        return;
    g_neg_cache.emplace(std::move(key_copy), val);
}

void neg_cache_erase(const std::string &key)
{
    tt::ScopedLock lk(g_neg_cache_mu);
    g_neg_cache.erase(key);
}

void cache_delete(const std::string &url)
{
    std::string p = cache_path_for_url(url);
    if (!p.empty()) unlink(p.c_str());
    neg_cache_erase(url);
    neg_cache_erase("ocsp:" + url);
}

bool fetch_file_url(const std::string &url, size_t max_bytes, tt::TryBuf &out, DWORD &err_out)
{
    /* Reject raw or percent-encoded NUL/control bytes (< 0x20) before conversion */
    size_t qf = url.find_first_of("?#");
    size_t scan_end = qf != std::string::npos ? qf : url.size();
    for (size_t i = 0; i < scan_end; i++) {
        unsigned char ch = (unsigned char)url[i];
        if (ch < 0x20) { err_out = ERROR_INVALID_PARAMETER; return false; }
        uint8_t dec_b = 0;
        if (tt_pct_decode_byte(url.data(), scan_end, i, &dec_b)) {
            if (dec_b < 0x20) { err_out = ERROR_INVALID_PARAMETER; return false; }
            i += 2;
        }
    }
    std::string dec;
    bool is_file = false;
    if (!tt_file_url_to_win_path_u8(url, &dec, nullptr, &is_file) || !is_file) {
        err_out = ERROR_FILE_NOT_FOUND_;
        return false;
    }
    /* Strictly require a Windows drive path ([A-Za-z]:\...) — never pass bare Unix paths (/etc/passwd) to host */
    if (dec.size() < 3 || !isalpha((unsigned char)dec[0]) || dec[1] != ':' || dec[2] != '\\') {
        err_out = ERROR_FILE_NOT_FOUND_;
        return false;
    }
    char *u = tt_win_to_unix(dec.c_str());
    if (!u) { err_out = ERROR_FILE_NOT_FOUND_; return false; }
    int fd;
    do { fd = open(u, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
    free(u);
    if (fd < 0) { err_out = ERROR_FILE_NOT_FOUND_; return false; }
    DWORD rerr = ERROR_INVALID_DATA;
    bool ok = read_fd_try(fd, out, max_bytes, &rerr);
    close(fd);
    if (!ok) { err_out = rerr; return false; }
    return true;
}

bool fetch_http_url(const std::string &url, DWORD timeout_ms, size_t max_bytes, tt::TryBuf &out, DWORD *http_status, DWORD &err_out)
{
    if (!tt_http_available()) { err_out = ERROR_INTERNET_CANNOT_CONNECT_; return false; }
    tt_http_req *r = new (std::nothrow) tt_http_req();
    if (!r) { err_out = ERROR_NOT_ENOUGH_MEMORY; return false; }
    tt::UnwindUndo r_undo(r, [](void *p) { auto *q = (tt_http_req *)p; tt_http_stop(q); delete q; });
    auto finish = [&]() { r_undo.end(); tt_http_stop(r); delete r; };
    r->url = url;
    r->cookies = false;
    r->follow = true;
    long t = timeout_ms ? (long)timeout_ms : (long)DEFAULT_TIMEOUT_MS;
    r->connect_ms = t;
    r->recv_ms = t;
    r->total_ms = t;
    if (!tt_http_start(r)) { finish(); err_out = ERROR_INTERNET_CANNOT_CONNECT_; return false; }
    if (!tt_http_wait_headers(r)) {
        tt_http_err e = tt_http_get_err(r);
        finish();
        err_out = (e == TT_HTTP_TIMEOUT) ? ERROR_INTERNET_TIMEOUT_ : ERROR_INTERNET_CANNOT_CONNECT_;
        return false;
    }
    long st = tt_http_status(r);
    if (http_status) tt_poke(http_status, (DWORD)st);
    if (st != 200) {
        finish();
        err_out = ERROR_FILE_NOT_FOUND_;
        return false;
    }
    out = {};
    char buf[2048];
    long got = 0;
    bool ok = true;
    while ((got = tt_http_read(r, buf, sizeof buf, false)) > 0) {
        if (is_cancelled()) { ok = false; err_out = ERROR_CANCELLED_; break; }
        size_t next = 0;
        if (!tt::checked_add(out.size(), (size_t)got, &next) || next > max_bytes) { ok = false; err_out = ERROR_INVALID_DATA; break; }
        if (!out.append(buf, (size_t)got)) { ok = false; err_out = ERROR_NOT_ENOUGH_MEMORY; break; }
    }
    if (ok && got < 0) {
        ok = false;
        err_out = (tt_http_get_err(r) == TT_HTTP_TIMEOUT) ? ERROR_INTERNET_TIMEOUT_ : ERROR_INTERNET_CANNOT_CONNECT_;
    }
    finish();
    return ok;
}

/* Strip PEM armor if present, returning DER bytes (or borrowing `in` without copying when already DER) */
bool maybe_pem_to_der(const tt::TryBuf &in, tt::TryBuf &pem_out, const BYTE **ptr_out, size_t *len_out, DWORD &err_out)
{
    pem_out = {};
    if (in.size() > 15 && in.size() <= (size_t)INT_MAX && !memcmp(in.data(), "-----BEGIN ", 11)) {
        BIO *b = BIO_new_mem_buf(in.data(), (int)in.size());
        if (!b) { err_out = ERROR_NOT_ENOUGH_MEMORY; return false; }
        char *name = nullptr, *header = nullptr;
        unsigned char *data = nullptr;
        long len = 0;
        bool ok = PEM_read_bio(b, &name, &header, &data, &len) == 1 && data && len > 0;
        if (ok) {
            if (!pem_out.append(data, (size_t)len)) { ok = false; err_out = ERROR_NOT_ENOUGH_MEMORY; }
            else { *ptr_out = (const BYTE *)pem_out.data(); *len_out = pem_out.size(); }
        } else {
            err_out = E_NO_MATCH;
        }
        OPENSSL_free(name);
        OPENSSL_free(header);
        OPENSSL_free(data);
        BIO_free(b);
        return ok;
    }
    *ptr_out = (const BYTE *)in.data();
    *len_out = in.size();
    return true;
}

void *alloc_blob_array(const tt::TryBuf &data)
{
    if (data.size() > UINT32_MAX) return nullptr;
    size_t len = data.size();
    packer sz{ nullptr, 0 };
    (void)sz.alloc<CRYPT_BLOB_ARRAY_>();
    (void)sz.alloc<BLOB>();
    if (sz.overflow) return nullptr;
    size_t hdr_sz = sz.pos, need = 0;
    if (!tt::checked_add(hdr_sz, len, &need)) return nullptr;
    void *mem = heap_alloc(need);
    if (!mem) return nullptr;
    memset(mem, 0, hdr_sz);
    packer pk{ (BYTE *)mem, need };
    CRYPT_BLOB_ARRAY_ *arr = pk.alloc<CRYPT_BLOB_ARRAY_>();
    BLOB *bl = pk.alloc<BLOB>();
    if (pk.overflow || !arr || !bl) { tt_LocalFree(mem); return nullptr; }
    BYTE *d = len ? ((BYTE *)mem + hdr_sz) : nullptr;
    if (len) memcpy(d, data.data(), len);
    arr->cBlob = 1;
    arr->rgBlob = bl;
    bl->cbData = (DWORD)len;
    bl->pbData = d;
    return mem;
}

bool decode_retrieved_object(const char *oid, DWORD flags, const tt::TryBuf &raw, void **ppvObject, DWORD &err_out)
{
    if (!oid) {
        void *ba = alloc_blob_array(raw);
        if (!ba) { err_out = ERROR_NOT_ENOUGH_MEMORY; return false; }
        *ppvObject = ba;
        return true;
    }

    bool multi = (flags & CRYPT_RETRIEVE_MULTIPLE_OBJECTS_) != 0;
    uintptr_t id = (uintptr_t)oid;

    if (id == 6 /* CONTEXT_OID_OCSP_RESP */) {
        void *ba = alloc_blob_array(raw);
        if (!ba) { err_out = ERROR_NOT_ENOUGH_MEMORY; return false; }
        *ppvObject = ba;
        return true;
    }

    tt::TryBuf pem_der;
    const BYTE *der_ptr = nullptr;
    size_t der_len = 0;
    if (!maybe_pem_to_der(raw, pem_der, &der_ptr, &der_len, err_out) || !der_len || der_len > UINT32_MAX) {
        if (!err_out) err_out = E_NO_MATCH;
        return false;
    }

    typedef const CERT_CONTEXT *(WINAPI *mk_cert_t)(DWORD, const BYTE *, DWORD);
    typedef const CRL_CONTEXT  *(WINAPI *mk_crl_t)(DWORD, const BYTE *, DWORD);
    typedef const CTL_CONTEXT  *(WINAPI *mk_ctl_t)(DWORD, const BYTE *, DWORD);
    typedef BOOL (WINAPI *add_cert_t)(void *, DWORD, const BYTE *, DWORD, DWORD, const CERT_CONTEXT **);
    typedef BOOL (WINAPI *add_crl_t)(void *, DWORD, const BYTE *, DWORD, DWORD, const CRL_CONTEXT **);
    typedef BOOL (WINAPI *add_ctl_t)(void *, DWORD, const BYTE *, DWORD, DWORD, const CTL_CONTEXT **);
    typedef void *(WINAPI *open_st_t)(const char *, DWORD, ULONG_PTR, DWORD, const void *);

    if (id == 1 /* CONTEXT_OID_CERTIFICATE */) {
        if (multi) {
            void *st = store_new_memory();
            if (!st) { err_out = ERROR_NOT_ENOUGH_MEMORY; return false; }
            auto padd = (add_cert_t)tt_builtin_lookup("crypt32", "CertAddEncodedCertificateToStore");
            if (padd(st, 1, der_ptr, (DWORD)der_len, 4 /* REPLACE */, nullptr)) {
                *ppvObject = st;
                return true;
            }
            store_close(st);
            /* Try PKCS#7 certificate bag */
            BLOB b = { (DWORD)der_len, (BYTE *)der_ptr };
            void *p7st = ((open_st_t)tt_builtin_lookup("crypt32", "CertOpenStore"))((const char *)5 /* PKCS7 */, 0x10001, 0, 0, &b);
            if (p7st) { *ppvObject = p7st; return true; }
            err_out = E_NO_MATCH;
            return false;
        }
        auto pmk = (mk_cert_t)tt_builtin_lookup("crypt32", "CertCreateCertificateContext");
        const CERT_CONTEXT *cc = pmk(1, der_ptr, (DWORD)der_len);
        if (cc) { *ppvObject = (void *)cc; return true; }
        /* Fallback: PKCS#7 cert bag -> return first cert */
        BLOB b = { (DWORD)der_len, (BYTE *)der_ptr };
        void *p7st = ((open_st_t)tt_builtin_lookup("crypt32", "CertOpenStore"))((const char *)5, 0x10001, 0, 0, &b);
        if (p7st) {
            auto certs = store_certs(p7st);
            store_close(p7st);
            if (!certs.empty()) {
                *ppvObject = (void *)certs[0];
                for (size_t i = 1; i < certs.size(); i++) cert_free(certs[i]);
                return true;
            }
        }
        err_out = E_NO_MATCH;
        return false;
    }

    if (id == 2 /* CONTEXT_OID_CRL */) {
        if (multi) {
            void *st = store_new_memory();
            if (!st) { err_out = ERROR_NOT_ENOUGH_MEMORY; return false; }
            auto padd = (add_crl_t)tt_builtin_lookup("crypt32", "CertAddEncodedCRLToStore");
            if (padd(st, 1, der_ptr, (DWORD)der_len, 4, nullptr)) { *ppvObject = st; return true; }
            store_close(st);
            err_out = E_NO_MATCH;
            return false;
        }
        auto pmk = (mk_crl_t)tt_builtin_lookup("crypt32", "CertCreateCRLContext");
        const CRL_CONTEXT *crl = pmk(1, der_ptr, (DWORD)der_len);
        if (!crl) { err_out = E_NO_MATCH; return false; }
        *ppvObject = (void *)crl;
        return true;
    }

    if (id == 3 /* CONTEXT_OID_CTL */) {
        if (multi) {
            void *st = store_new_memory();
            if (!st) { err_out = ERROR_NOT_ENOUGH_MEMORY; return false; }
            auto padd = (add_ctl_t)tt_builtin_lookup("crypt32", "CertAddEncodedCTLToStore");
            if (padd(st, 0x10001, der_ptr, (DWORD)der_len, 4, nullptr)) { *ppvObject = st; return true; }
            store_close(st);
            err_out = E_NO_MATCH;
            return false;
        }
        auto pmk = (mk_ctl_t)tt_builtin_lookup("crypt32", "CertCreateCTLContext");
        const CTL_CONTEXT *ctl = pmk(0x10001, der_ptr, (DWORD)der_len);
        if (!ctl) { err_out = E_NO_MATCH; return false; }
        *ppvObject = (void *)ctl;
        return true;
    }

    if (id == 4 /* CONTEXT_OID_PKCS7 */) {
        BLOB b = { (DWORD)der_len, (BYTE *)der_ptr };
        void *p7st = ((open_st_t)tt_builtin_lookup("crypt32", "CertOpenStore"))((const char *)5 /* CERT_STORE_PROV_PKCS7 */, 0x10001, 0, 0, &b);
        if (!p7st) { err_out = E_NO_MATCH; return false; }
        *ppvObject = p7st;
        return true;
    }

    if (id == 5 /* CONTEXT_OID_CAPI2_ANY */) {
        void *st = store_new_memory();
        if (!st) { err_out = ERROR_NOT_ENOUGH_MEMORY; return false; }
        auto padd_c = (add_cert_t)tt_builtin_lookup("crypt32", "CertAddEncodedCertificateToStore");
        auto padd_r = (add_crl_t)tt_builtin_lookup("crypt32", "CertAddEncodedCRLToStore");
        auto padd_t = (add_ctl_t)tt_builtin_lookup("crypt32", "CertAddEncodedCTLToStore");
        if (padd_c(st, 1, der_ptr, (DWORD)der_len, 4, nullptr) ||
            padd_r(st, 1, der_ptr, (DWORD)der_len, 4, nullptr) ||
            padd_t(st, 0x10001, der_ptr, (DWORD)der_len, 4, nullptr)) {
            *ppvObject = st;
            return true;
        }
        store_close(st);
        BLOB b = { (DWORD)der_len, (BYTE *)der_ptr };
        void *p7st = ((open_st_t)tt_builtin_lookup("crypt32", "CertOpenStore"))((const char *)5, 0x10001, 0, 0, &b);
        if (p7st) { *ppvObject = p7st; return true; }
        err_out = E_NO_MATCH;
        return false;
    }

    err_out = E_NO_MATCH;
    return false;
}

bool crl_valid_at(const CRL_CONTEXT *crl, uint64_t when)
{
    CRL_CONTEXT cs{};
    CRL_INFO ci{};
    if (!crl || !tt_peek_copy(&cs, crl, sizeof cs) || !cs.pCrlInfo || !tt_peek_copy(&ci, cs.pCrlInfo, sizeof ci)) return false;
    uint64_t tu = ft64(ci.ThisUpdate);
    uint64_t nu = ft64(ci.NextUpdate);
    if (tu && when < tu) return false;
    if (nu && when > nu) return false;
    return true;
}

/* Verify CRL's Authority Key Identifier (2.5.29.35), if present, is valid ASN.1 and matches issuer's SKI (2.5.29.14). */
bool crl_aki_matches_issuer(const CRL_CONTEXT *crl, const CERT_CONTEXT *issuer)
{
    if (!crl) return true;
    CRL_CONTEXT cs{};
    if (!tt_peek_copy(&cs, crl, sizeof cs)) return false;
    if (!cs.pCrlInfo) return true;
    CRL_INFO ci{};
    if (!tt_peek_copy(&ci, cs.pCrlInfo, sizeof ci)) return false;
    if (!ci.cExtension || !ci.rgExtension) return true;
    size_t ext_bytes = 0;
    if (!tt::checked_mul((size_t)ci.cExtension, sizeof(EXT), &ext_bytes) ||
        !tt_mem_readable(ci.rgExtension, ext_bytes))
        return false;
    EXT aki_ext{};
    bool found_aki = false;
    for (DWORD i = 0; i < ci.cExtension; i++) {
        EXT ex{};
        if (!tt_peek_copy(&ex, ci.rgExtension + i, sizeof ex)) return false;
        if (ext_oid_eq(ex, "2.5.29.35")) {
            aki_ext = ex;
            found_aki = true;
            break;
        }
    }
    if (!found_aki) return true;
    tt::TryBuf aki_der;
    if (!peek_guest_der(aki_ext.Value.pbData, aki_ext.Value.cbData, aki_der)) return false;
    const unsigned char *p = aki_der.bytes();
    AUTHORITY_KEYID *aki = d2i_AUTHORITY_KEYID(nullptr, &p, (long)aki_der.size());
    if (!aki) { ERR_clear_error(); return false; }
    bool ok = true;
    if (aki->keyid && issuer) {
        CERT_CONTEXT is{};
        CERT_INFO ii{};
        size_t iext_bytes = 0;
        if (tt_peek_copy(&is, issuer, sizeof is) && is.pCertInfo && tt_peek_copy(&ii, is.pCertInfo, sizeof ii) &&
            ii.cExtension && ii.rgExtension &&
            tt::checked_mul((size_t)ii.cExtension, sizeof(EXT), &iext_bytes) &&
            tt_mem_readable(ii.rgExtension, iext_bytes)) {
            tt::TryBuf ski_der;
            for (DWORD i = 0; i < ii.cExtension; i++) {
                EXT se{};
                if (!tt_peek_copy(&se, ii.rgExtension + i, sizeof se)) { ok = false; break; }
                if (!ext_oid_eq(se, "2.5.29.14") || !peek_guest_der(se.Value.pbData, se.Value.cbData, ski_der)) continue;
                const unsigned char *sp = ski_der.bytes();
                ASN1_OCTET_STRING *ski = d2i_ASN1_OCTET_STRING(nullptr, &sp, (long)ski_der.size());
                if (!ski) { ERR_clear_error(); ok = false; break; }
                ok = ASN1_OCTET_STRING_cmp(aki->keyid, ski) == 0;
                ASN1_OCTET_STRING_free(ski);
                break;
            }
        }
    }
    AUTHORITY_KEYID_free(aki);
    return ok;
}

/* Check if cert is revoked by crl:
 *   1 = revoked (cert in CRL with RevocationDate <= when, honored even if CRL is expired)
 *   0 = not revoked (valid signed, AKI-matching, time-valid CRL at crl_now)
 *  -2 = matching signed CRL found, cert not revoked at `when`, but CRL is expired/not time-valid at `crl_now`
 *  -1 = CRL not applicable (wrong issuer, bad signature, or bad/mismatched AKI) */
int check_cert_against_crl(const CERT_CONTEXT *cert, const CRL_CONTEXT *crl, const CERT_CONTEXT *issuer,
                           uint64_t when, uint64_t crl_now, DWORD *reason_out)
{
    CERT_CONTEXT cs{}, is{};
    CERT_INFO ci{}, ii{};
    CRL_CONTEXT crls{};
    CRL_INFO crli{};
    if (!cert || !tt_peek_copy(&cs, cert, sizeof cs) || !cs.pCertInfo || !tt_peek_copy(&ci, cs.pCertInfo, sizeof ci) ||
        !crl || !tt_peek_copy(&crls, crl, sizeof crls) || !crls.pCrlInfo || !tt_peek_copy(&crli, crls.pCrlInfo, sizeof crli) ||
        !issuer || !tt_peek_copy(&is, issuer, sizeof is) || !is.pCertInfo || !tt_peek_copy(&ii, is.pCertInfo, sizeof ii))
        return -1;
    typedef BOOL (WINAPI *cmp_t)(DWORD, const BLOB *, const BLOB *);
    auto pcmp = (cmp_t)tt_builtin_lookup("crypt32", "CertCompareCertificateName");
    if (!pcmp || !pcmp(1, &ci.Issuer, &crli.Issuer)) return -1;
    DWORD verr = 0;
    if (!verify_signed_blob(crls.pbCrlEncoded, crls.cbCrlEncoded, &ii.SubjectPublicKeyInfo, &verr))
        return -1;
    if (!crl_aki_matches_issuer(crl, issuer)) return -1;
    size_t ent_bytes = 0;
    if (crli.cCRLEntry && (!crli.rgCRLEntry || !tt::checked_mul((size_t)crli.cCRLEntry, sizeof(CRL_ENTRY), &ent_bytes) ||
                           !tt_mem_readable(crli.rgCRLEntry, ent_bytes)))
        return -1;
    tt::TryBuf cert_sn_buf, ent_sn_buf;
    BLOB cert_sn{};
    if (crli.cCRLEntry && !peek_guest_blob(ci.SerialNumber, cert_sn_buf, cert_sn)) return -1;
    for (DWORD i = 0; i < crli.cCRLEntry; i++) {
        CRL_ENTRY e{};
        BLOB ent_sn{};
        if (!tt_peek_copy(&e, crli.rgCRLEntry + i, sizeof e) || !peek_guest_blob(e.SerialNumber, ent_sn_buf, ent_sn))
            return -1;
        if (int_eq_blob(ent_sn, cert_sn)) {
            if (ft64(e.RevocationDate) <= when) {
                DWORD reason = 0;
                size_t eext_bytes = 0;
                if (e.cExtension && e.rgExtension &&
                    tt::checked_mul((size_t)e.cExtension, sizeof(EXT), &eext_bytes) &&
                    tt_mem_readable(e.rgExtension, eext_bytes)) {
                    tt::TryBuf rder;
                    for (DWORD k = 0; k < e.cExtension; k++) {
                        EXT ex{};
                        if (!tt_peek_copy(&ex, e.rgExtension + k, sizeof ex)) break;
                        if (ext_oid_eq(ex, "2.5.29.21") && peek_guest_der(ex.Value.pbData, ex.Value.cbData, rder)) {
                            DWORD derr = 0;
                            int *v = (int *)decode_alloc(x509_type(29), rder.bytes(), (DWORD)rder.size(), &derr);
                            if (v) { reason = (DWORD)*v; tt_heap_free(v); }
                            break;
                        }
                    }
                }
                if (reason_out) *reason_out = reason;
                return 1;
            }
            break;
        }
    }
    if (!crl_valid_at(crl, crl_now)) return -2;
    return 0;
}

bool cert_has_cdp_urls(const CERT_CONTEXT *cert)
{
    UrlCollection col;
    collect_cert_cdp(cert, NID_crl_distribution_points, col);
    if (!col.urls.empty()) return true;
    collect_cert_cdp(cert, NID_freshest_crl, col);
    return !col.urls.empty();
}

bool cert_has_rev_urls(const CERT_CONTEXT *cert)
{
    if (cert_has_cdp_urls(cert)) return true;
    UrlCollection col;
    collect_cert_aia(cert, NID_ad_OCSP, col);
    return !col.urls.empty();
}

bool cert_is_self_signed_verified(const CERT_CONTEXT *cert)
{
    if (!cert || !cert->pCertInfo || !cert->pbCertEncoded || !cert->cbCertEncoded) return false;
    typedef BOOL (WINAPI *cmp_t)(DWORD, const BLOB *, const BLOB *);
    auto pcmp = (cmp_t)tt_builtin_lookup("crypt32", "CertCompareCertificateName");
    if (!pcmp || !pcmp(1, &cert->pCertInfo->Issuer, &cert->pCertInfo->Subject)) return false;
    DWORD verr = 0;
    return verify_signed_blob(cert->pbCertEncoded, cert->cbCertEncoded, &cert->pCertInfo->SubjectPublicKeyInfo, &verr);
}

const CERT_CONTEXT *find_issuer_in_store(const CERT_CONTEXT *cert, void *store)
{
    if (!cert || !cert->pCertInfo || !safe_store_is(store)) return nullptr;
    typedef BOOL (WINAPI *cmp_t)(DWORD, const BLOB *, const BLOB *);
    auto pcmp = (cmp_t)tt_builtin_lookup("crypt32", "CertCompareCertificateName");
    if (!pcmp) return nullptr;
    const CERT_CONTEXT *found = nullptr;
    int sig_budget = 16;   /* signature checks: a store may hold thousands of certificates of one subject name */
    for (const CERT_CONTEXT *cand : store_certs(store)) {
        if (!found && sig_budget > 0 && cand && cand->pCertInfo && pcmp(1, &cert->pCertInfo->Issuer, &cand->pCertInfo->Subject) && sig_budget--) {
            DWORD verr = 0;
            if (verify_signed_blob(cert->pbCertEncoded, cert->cbCertEncoded, &cand->pCertInfo->SubjectPublicKeyInfo, &verr))
                found = cand;
        }
        if (cand != found) cert_free(cand);
    }
    return found;
}

const CERT_CONTEXT *resolve_issuer_cert(const CERT_CONTEXT *cert, DWORD idx, DWORD cContext, void **rgpvContext,
                                        DWORD dwFlags, const CERT_CONTEXT *explicit_issuer,
                                        DWORD cCertStore, void **rgCertStore, void *crl_store)
{
    typedef const CERT_CONTEXT *(WINAPI *dup_t)(const CERT_CONTEXT *);
    auto pdup = (dup_t)tt_builtin_lookup("crypt32", "CertDuplicateCertificateContext");
    if (explicit_issuer && tt_mem_readable(explicit_issuer, sizeof *explicit_issuer) && explicit_issuer->pCertInfo)
        return pdup(explicit_issuer);
    if ((dwFlags & CERT_VERIFY_REV_CHAIN_FLAG_) && idx + 1 < cContext) {
        const CERT_CONTEXT *next = (const CERT_CONTEXT *)rgpvContext[idx + 1];
        if (next && tt_mem_readable(next, sizeof *next) && next->pCertInfo) return pdup(next);
    }
    for (DWORD s = 0; s < cCertStore; s++) {
        if (const CERT_CONTEXT *iss = find_issuer_in_store(cert, rgCertStore[s])) return iss;
    }
    if (crl_store) {
        if (const CERT_CONTEXT *iss = find_issuer_in_store(cert, crl_store)) return iss;
    }
    static const char *const sys_stores[] = { "CA", "ROOT" };
    for (const char *sn : sys_stores) {
        if (void *st = system_store_open(sn)) {
            const CERT_CONTEXT *iss = find_issuer_in_store(cert, st);
            store_close(st);
            if (iss) return iss;
        }
    }
    if (cert_is_self_signed_verified(cert)) return pdup(cert);
    return nullptr;
}

uint64_t asn1_time_to_ft(const ASN1_TIME *t)
{
    if (!t) return 0;
    struct tm tm{};
    if (ASN1_TIME_to_tm(t, &tm) != 1) return 0;
    int64_t days = tt_days_from_civil((int64_t)tm.tm_year + 1900LL, tm.tm_mon + 1, tm.tm_mday);
    int64_t sec = days * 86400LL + (int64_t)tm.tm_hour * 3600LL + (int64_t)tm.tm_min * 60LL + (int64_t)tm.tm_sec;
    return tt_unix_sec_to_ft100(sec);
}

bool post_http_ocsp(const std::string &url, const std::vector<BYTE> &req_der, DWORD timeout_ms, tt::TryBuf &out)
{
    if (!tt_http_available() || req_der.empty()) return false;
    tt_http_req *r = new (std::nothrow) tt_http_req();
    if (!r) return false;
    tt::UnwindUndo r_undo(r, [](void *p) { auto *q = (tt_http_req *)p; tt_http_stop(q); delete q; });
    auto finish = [&]() { r_undo.end(); tt_http_stop(r); delete r; };
    r->method = "POST";
    r->url = url;
    r->cookies = false;
    r->follow = true;
    r->headers.push_back({ "Content-Type", "application/ocsp-request" });
    r->headers.push_back({ "Accept", "application/ocsp-response" });
    r->upload_total = req_der.size();
    DWORD eff = timeout_ms ? timeout_ms : DEFAULT_TIMEOUT_MS;
    long t = eff > (DWORD)INT_MAX ? (long)INT_MAX : (long)eff;
    r->connect_ms = r->recv_ms = r->total_ms = t;
    if (!tt_http_start(r)) { finish(); return false; }
    if (!tt_http_write(r, req_der.data(), req_der.size()) || !tt_http_wait_headers(r)) {
        finish();
        return false;
    }
    if (tt_http_status(r) != 200) {
        finish();
        return false;
    }
    out = {};
    char buf[2048];
    long got = 0;
    bool ok = true;
    while ((got = tt_http_read(r, buf, sizeof buf, false)) > 0) {
        if (is_cancelled() || !out.append(buf, (size_t)got)) { ok = false; break; }
    }
    if (got < 0) ok = false;
    finish();
    return ok && out.size() > 0;
}

/* Verify DER OCSPResponse for cid under issuer (allows CA-signed and delegated OCSPSigning responders):
 *   1 = revoked (at or before `when`), 0 = good & fresh at `crl_now`, -2 = verified but stale, -1 = invalid/unknown */
int verify_ocsp_resp(const tt::TryBuf &resp_der, OCSP_CERTID *cid, X509 *x_issuer,
                     uint64_t when, uint64_t crl_now, DWORD *reason_out, bool *cacheable_out = nullptr)
{
    if (cacheable_out) *cacheable_out = false;
    if (!resp_der.size() || !fits_long_len(resp_der.size()) || !cid || !x_issuer) return -1;
    const unsigned char *p = (const unsigned char *)resp_der.data();
    OCSP_RESPONSE *resp = d2i_OCSP_RESPONSE(nullptr, &p, (long)resp_der.size());
    if (!resp) { ERR_clear_error(); return -1; }
    int ret = -1;
    if (OCSP_response_status(resp) == OCSP_RESPONSE_STATUS_SUCCESSFUL) {
        OCSP_BASICRESP *bs = OCSP_response_get1_basic(resp);
        if (bs) {
            X509_STORE *st = X509_STORE_new();
            STACK_OF(X509) *untrusted = sk_X509_new_null();
            if (st && untrusted) {
                X509_STORE_add_cert(st, x_issuer);
                /* PARTIAL_CHAIN lets an intermediate issuer anchor verification; responder & response times checked below */
                X509_STORE_set_flags(st, X509_V_FLAG_PARTIAL_CHAIN | X509_V_FLAG_NO_CHECK_TIME);
                sk_X509_push(untrusted, x_issuer);
                if (OCSP_basic_verify(bs, untrusted, st, 0) > 0) {
                    X509 *signer = nullptr;
                    bool signer_ok = true;
                    if (OCSP_resp_get0_signer(bs, &signer, untrusted) == 1 && signer && X509_cmp(signer, x_issuer) != 0) {
                        uint64_t nb = asn1_time_to_ft(X509_get0_notBefore(signer));
                        uint64_t na = asn1_time_to_ft(X509_get0_notAfter(signer));
                        if (!nb || !na || crl_now < nb || crl_now > na) signer_ok = false;
                    }
                    int status = V_OCSP_CERTSTATUS_UNKNOWN, reason = -1;
                    ASN1_GENERALIZEDTIME *revtime = nullptr, *thisupd = nullptr, *nextupd = nullptr;
                    if (signer_ok && OCSP_resp_find_status(bs, cid, &status, &reason, &revtime, &thisupd, &nextupd) == 1) {
                        uint64_t rev_ft = asn1_time_to_ft(revtime);
                        uint64_t this_ft = asn1_time_to_ft(thisupd);
                        uint64_t next_ft = asn1_time_to_ft(nextupd);
                        constexpr uint64_t SKEW = 3000000000ull; /* 5 minutes */
                        if (this_ft && (!nextupd || next_ft) &&
                            (status != V_OCSP_CERTSTATUS_REVOKED || !revtime || rev_ft)) {
                            if (status == V_OCSP_CERTSTATUS_REVOKED && (!rev_ft || rev_ft <= when)) {
                                if (reason_out) *reason_out = reason >= 0 ? (DWORD)reason : 0;
                                if (cacheable_out) *cacheable_out = (nextupd != nullptr);
                                ret = 1;
                            } else if (crl_now + SKEW < this_ft ||
                                       (nextupd ? (crl_now > next_ft) : (crl_now > this_ft + SKEW))) {
                                ret = -2;
                            } else if (status == V_OCSP_CERTSTATUS_GOOD || status == V_OCSP_CERTSTATUS_REVOKED) {
                                if (cacheable_out) *cacheable_out = (nextupd != nullptr);
                                ret = 0;
                            }
                        }
                    }
                } else {
                    ERR_clear_error();
                }
            }
            sk_X509_free(untrusted);
            X509_STORE_free(st);
            OCSP_BASICRESP_free(bs);
        }
    }
    OCSP_RESPONSE_free(resp);
    return ret;
}

int check_cert_via_ocsp(const CERT_CONTEXT *cert, const CERT_CONTEXT *issuer,
                        uint64_t when, uint64_t crl_now, bool cache_only, uint64_t deadline, DWORD *reason_out)
{
    CERT_CONTEXT cs{}, is{};
    if (!cert || !issuer || !tt_peek_copy(&cs, cert, sizeof cs) || !tt_peek_copy(&is, issuer, sizeof is) ||
        !cs.pbCertEncoded || !cs.cbCertEncoded || !fits_long_len(cs.cbCertEncoded) ||
        !tt_mem_readable(cs.pbCertEncoded, cs.cbCertEncoded) ||
        !is.pbCertEncoded || !is.cbCertEncoded || !fits_long_len(is.cbCertEncoded) ||
        !tt_mem_readable(is.pbCertEncoded, is.cbCertEncoded))
        return -1;
    struct OcspBufs { UrlCollection col; tt::TryBuf cert_der, iss_der; std::vector<BYTE> req_der; tt::TryBuf resp_der; std::string req_hex, url, ckey, nkey; };
    auto *ob = new (std::nothrow) OcspBufs();
    if (!ob) return -1;
    tt::UnwindUndo ob_undo(ob, [](void *p) { delete (OcspBufs *)p; });
    collect_cert_aia(&cs, NID_ad_OCSP, ob->col);
    if (ob->col.urls.empty()) { ob_undo.end(); delete ob; return -1; }

    if (!peek_guest_der(cs.pbCertEncoded, cs.cbCertEncoded, ob->cert_der) ||
        !peek_guest_der(is.pbCertEncoded, is.cbCertEncoded, ob->iss_der)) {
        ob_undo.end(); delete ob; return -1;
    }
    const unsigned char *pc = ob->cert_der.bytes();
    X509 *xc = d2i_X509(nullptr, &pc, (long)ob->cert_der.size());
    if (!xc) ERR_clear_error();
    const unsigned char *pi = ob->iss_der.bytes();
    X509 *xi = d2i_X509(nullptr, &pi, (long)ob->iss_der.size());
    if (!xi) ERR_clear_error();
    if (!xc || !xi) { X509_free(xc); X509_free(xi); ob_undo.end(); delete ob; return -1; }

    OCSP_CERTID *cid = OCSP_cert_to_id(EVP_sha1(), xc, xi);
    OCSP_REQUEST *req = cid ? OCSP_REQUEST_new() : nullptr;
    OCSP_CERTID *cid_dup = req ? OCSP_CERTID_dup(cid) : nullptr;
    if (req && cid_dup && OCSP_request_add0_id(req, cid_dup)) {
        cid_dup = nullptr;
        int len = i2d_OCSP_REQUEST(req, nullptr);
        if (len > 0 && tt::try_vec_grow(ob->req_der, (size_t)len)) {
            ob->req_der.resize((size_t)len);
            unsigned char *outp = ob->req_der.data();
            i2d_OCSP_REQUEST(req, &outp);
        }
    }
    OCSP_CERTID_free(cid_dup);
    OCSP_REQUEST_free(req);
    X509_free(xc);
    if (ob->req_der.empty()) { OCSP_CERTID_free(cid); X509_free(xi); ob_undo.end(); delete ob; return -1; }

    tt::UnwindUndo xi_undo(xi, [](void *p) { X509_free((X509 *)p); });
    tt::UnwindUndo cid_undo(cid, [](void *p) { OCSP_CERTID_free((OCSP_CERTID *)p); });

    unsigned char rh[32] = {}; unsigned rhl = 0;
    EVP_Digest(ob->req_der.data(), ob->req_der.size(), rh, &rhl, EVP_sha256(), nullptr);
    static const char hx[] = "0123456789abcdef";
    ob->req_hex.reserve(64);
    for (unsigned i = 0; i < 32; i++) { ob->req_hex += hx[rh[i] >> 4]; ob->req_hex += hx[rh[i] & 0xF]; }

    bool saw_stale = false;
    int verdict = -1;
    for (const auto &wu : ob->col.urls) {
        ob->url = w2u(wu.data());
        if (strncasecmp(ob->url.c_str(), "http://", 7) != 0 && strncasecmp(ob->url.c_str(), "https://", 8) != 0)
            continue;
        ob->ckey = "ocsp:" + ob->url + ":" + ob->req_hex;
        ob->resp_der = {};
        if (cache_read(ob->ckey, nullptr, SIZE_MAX, ob->resp_der)) {
            int r = verify_ocsp_resp(ob->resp_der, cid, xi, when, crl_now, reason_out);
            if (r >= 0) { verdict = r; break; }
            if (r == -2) saw_stale = true;
        }
        if (cache_only || is_cancelled()) continue;
        ob->nkey = "ocsp:" + ob->url;
        if (neg_cache_hit(ob->nkey, nullptr)) continue;
        uint64_t now = mono_ms();
        if (now >= deadline) break;
        uint64_t rem = deadline - now;
        DWORD rem_ms = rem > (uint64_t)INT_MAX ? (DWORD)INT_MAX : (DWORD)rem;
        ob->resp_der = {};
        if (post_http_ocsp(ob->url, ob->req_der, rem_ms, ob->resp_der)) {
            neg_cache_erase(ob->nkey);
            bool cacheable = false;
            int r = verify_ocsp_resp(ob->resp_der, cid, xi, when, crl_now, reason_out, &cacheable);
            if (r >= 0) {
                if (cacheable) cache_write(ob->ckey, ob->resp_der);
                verdict = r;
                break;
            }
            if (r == -2) saw_stale = true;
        } else if (!is_cancelled()) {
            neg_cache_put(ob->nkey, ERROR_INTERNET_TIMEOUT_);
        }
    }
    cid_undo.end();
    OCSP_CERTID_free(cid);
    xi_undo.end();
    X509_free(xi);
    ob_undo.end();
    delete ob;
    return verdict >= 0 ? verdict : (saw_stale ? -2 : -1);
}

BOOL retrieve_object_by_url_impl(const WCHAR *pszUrl, const char *pszObjectOid, DWORD dwRetrievalFlags,
                                 DWORD dwTimeout, void **ppvObject, CRYPT_RETRIEVE_AUX_INFO_ *pAuxInfo,
                                 bool allow_file_scheme, bool *from_cache_out = nullptr)
{
    if (from_cache_out) *from_cache_out = false;
    if (ppvObject && tt_mem_writable(ppvObject, sizeof *ppvObject)) *ppvObject = nullptr;
    size_t url_len = 0;
    if (!pszUrl || !tt_peek_len(pszUrl, &url_len) || !url_len || !ppvObject || !tt_mem_writable(ppvObject, sizeof *ppvObject))
        return fail(ERROR_INVALID_PARAMETER);

    if (is_cancelled()) return fail(ERROR_CANCELLED_);

    struct RetrieveBufs { std::string url; tt::TryBuf raw; };
    auto *rb = new (std::nothrow) RetrieveBufs();
    if (!rb) return fail(ERROR_NOT_ENOUGH_MEMORY);
    tt::UnwindUndo raw_undo(rb, [](void *p) { delete (RetrieveBufs *)p; });
    auto free_raw = [&]() { raw_undo.end(); delete rb; };
    {
        tt::TryBuf url_w;
        WCHAR chunk[512];
        for (size_t off = 0; off < url_len;) {
            size_t take = std::min<size_t>(url_len - off, sizeof(chunk) / sizeof(WCHAR));
            if (!tt_peek_copy(chunk, pszUrl + off, take * sizeof(WCHAR))) { free_raw(); return fail(ERROR_INVALID_PARAMETER); }
            if (!url_w.append(chunk, take * sizeof(WCHAR))) { free_raw(); return fail(ERROR_NOT_ENOUGH_MEMORY); }
            off += take;
        }
        WCHAR z = 0;
        if (!url_w.append(&z, sizeof z)) { free_raw(); return fail(ERROR_NOT_ENOUGH_MEMORY); }
        rb->url = w2u((const WCHAR *)url_w.data());
    }
    size_t max_bytes = SIZE_MAX;
    FT resync_val{};
    const FT *resync = nullptr;
    FT *last_sync_ptr = nullptr;
    DWORD *http_status_ptr = nullptr;
    if (pAuxInfo && tt_mem_readable(pAuxInfo, sizeof(DWORD))) {
        DWORD aux_cb = pAuxInfo->cbSize;
        if (aux_cb >= offsetof(CRYPT_RETRIEVE_AUX_INFO_, pLastSyncTime) + sizeof(FT *) &&
            tt_mem_readable(pAuxInfo, offsetof(CRYPT_RETRIEVE_AUX_INFO_, pLastSyncTime) + sizeof(FT *)) &&
            pAuxInfo->pLastSyncTime && tt_mem_writable(pAuxInfo->pLastSyncTime, sizeof(FT)))
            last_sync_ptr = pAuxInfo->pLastSyncTime;
        if (aux_cb >= offsetof(CRYPT_RETRIEVE_AUX_INFO_, dwMaxUrlRetrievalByteCount) + sizeof(DWORD) &&
            tt_mem_readable(pAuxInfo, offsetof(CRYPT_RETRIEVE_AUX_INFO_, dwMaxUrlRetrievalByteCount) + sizeof(DWORD)) &&
            pAuxInfo->dwMaxUrlRetrievalByteCount)
            max_bytes = (size_t)pAuxInfo->dwMaxUrlRetrievalByteCount;
        if (aux_cb >= offsetof(CRYPT_RETRIEVE_AUX_INFO_, pftCacheResync) + sizeof(FT *) &&
            tt_mem_readable(pAuxInfo, offsetof(CRYPT_RETRIEVE_AUX_INFO_, pftCacheResync) + sizeof(FT *)) &&
            pAuxInfo->pftCacheResync && tt_peek_copy(&resync_val, pAuxInfo->pftCacheResync, sizeof(FT)))
            resync = &resync_val;
        if (aux_cb >= offsetof(CRYPT_RETRIEVE_AUX_INFO_, dwHttpStatusCode) + sizeof(DWORD) &&
            tt_mem_writable(&pAuxInfo->dwHttpStatusCode, sizeof(DWORD)))
            http_status_ptr = &pAuxInfo->dwHttpStatusCode;
    }

    DWORD err = 0;

    if (!strncasecmp(rb->url.c_str(), "file:", 5)) {
        if (!allow_file_scheme) { free_raw(); return fail(ERROR_FILE_NOT_FOUND_); }
        if (!fetch_file_url(rb->url, max_bytes, rb->raw, err)) { free_raw(); return fail(err); }
    } else if (!strncasecmp(rb->url.c_str(), "http://", 7) || !strncasecmp(rb->url.c_str(), "https://", 8)) {
        bool from_cache = false;
        if (!(dwRetrievalFlags & CRYPT_WIRE_ONLY_RETRIEVAL_)) {
            from_cache = cache_read(rb->url, resync, max_bytes, rb->raw);
        }
        if (!from_cache) {
            if (dwRetrievalFlags & CRYPT_CACHE_ONLY_RETRIEVAL_) { free_raw(); return fail(ERROR_FILE_NOT_FOUND_); }
            if (!(dwRetrievalFlags & CRYPT_WIRE_ONLY_RETRIEVAL_) && !resync && neg_cache_hit(rb->url, &err)) {
                free_raw();
                return fail(err);
            }
            if (!fetch_http_url(rb->url, dwTimeout, max_bytes, rb->raw, http_status_ptr, err)) {
                if (err != ERROR_CANCELLED_ && !(dwRetrievalFlags & CRYPT_DONT_CACHE_RESULT_))
                    neg_cache_put(rb->url, err);
                free_raw();
                return fail(err);
            }
            neg_cache_erase(rb->url);
            if (!(dwRetrievalFlags & CRYPT_DONT_CACHE_RESULT_)) cache_write(rb->url, rb->raw);
        }
        if (from_cache_out) *from_cache_out = from_cache;
    } else {
        free_raw();
        return fail(ERROR_FILE_NOT_FOUND_);
    }

    bool dec_ok = decode_retrieved_object(pszObjectOid, dwRetrievalFlags, rb->raw, ppvObject, err);
    if (!dec_ok) {
        free_raw();
        return fail(err);
    }
    if (last_sync_ptr) {
        FT ft = ft_of(now_ft());
        tt_poke_copy(last_sync_ptr, &ft, sizeof ft);
    }

    TT_TRACE("CryptRetrieveObjectByUrlW(%s, oid=%p, flags=%#x) -> OK (%zu bytes)\n", rb->url.c_str(), pszObjectOid, dwRetrievalFlags, rb->raw.size());
    free_raw();
    return TRUE;
}

} // namespace

static WINAPI BOOL tt_CryptGetObjectUrl(const char *pszUrlOid, void *pvPara, DWORD dwFlags,
                                        CRYPT_URL_ARRAY_ *pUrlArray, DWORD *pcbUrlArray,
                                        CRYPT_URL_INFO_ *pUrlInfo, DWORD *pcbUrlInfo, void *pvReserved)
{
    (void)pvReserved;
    uintptr_t oid_id = (uintptr_t)pszUrlOid;
    switch (oid_id) {
    case 1: case 2: case 3: case 4: case 5: case 6: case 7: case 9: case 10: case 11: case 13:
        break;
    default:
        return fail(ERROR_FILE_NOT_FOUND_);
    }
    if (!pvPara || !tt_mem_readable(pvPara, sizeof(void *))) {
        tt_raise_av(0, pvPara);
        return fail(ERROR_INVALID_PARAMETER);
    }
    if ((oid_id == 3 || oid_id == 4) && !tt_mem_readable(pvPara, sizeof(CTL_CONTEXT))) {
        tt_raise_av(0, pvPara);
        return fail(ERROR_INVALID_PARAMETER);
    }
    if (dwFlags && !(dwFlags & CRYPT_GET_URL_FROM_EXTENSION_)) {
        if (!(dwFlags & CRYPT_GET_URL_FROM_PROPERTY_)) return fail(E_NOT_FOUND);
        return fail(E_NOT_FOUND);
    }

    UrlCollection col;
    switch (oid_id) {
    case 1: /* URL_OID_CERTIFICATE_ISSUER */
        collect_cert_aia((const CERT_CONTEXT *)pvPara, NID_ad_ca_issuers, col);
        break;
    case 2: /* URL_OID_CERTIFICATE_CRL_DIST_POINT */
        collect_cert_cdp((const CERT_CONTEXT *)pvPara, NID_crl_distribution_points, col);
        break;
    case 3: /* URL_OID_CTL_ISSUER */
        collect_ctl_urls((const CTL_CONTEXT *)pvPara, false, col);
        break;
    case 4: /* URL_OID_CTL_NEXT_UPDATE */
        collect_ctl_urls((const CTL_CONTEXT *)pvPara, true, col);
        break;
    case 5: /* URL_OID_CRL_ISSUER */
        collect_crl_ext((const CRL_CONTEXT *)pvPara, NID_info_access, true, col);
        break;
    case 6: /* URL_OID_CERTIFICATE_FRESHEST_CRL */
        collect_cert_cdp((const CERT_CONTEXT *)pvPara, NID_freshest_crl, col);
        break;
    case 7: /* URL_OID_CRL_FRESHEST_CRL */
        collect_crl_ext((const CRL_CONTEXT *)pvPara, NID_freshest_crl, false, col);
        break;
    case 9:  /* URL_OID_CERTIFICATE_OCSP */
    case 13: /* URL_OID_CERTIFICATE_ONLY_OCSP */
        collect_cert_aia((const CERT_CONTEXT *)pvPara, NID_ad_OCSP, col);
        break;
    case 10: /* URL_OID_CERTIFICATE_OCSP_AND_CRL_DIST_POINT */
        collect_cert_aia((const CERT_CONTEXT *)pvPara, NID_ad_OCSP, col);
        collect_cert_cdp((const CERT_CONTEXT *)pvPara, NID_crl_distribution_points, col);
        break;
    case 11: /* URL_OID_CERTIFICATE_CRL_DIST_POINT_AND_OCSP */
        collect_cert_cdp((const CERT_CONTEXT *)pvPara, NID_crl_distribution_points, col);
        collect_cert_aia((const CERT_CONTEXT *)pvPara, NID_ad_OCSP, col);
        break;
    }

    if (col.urls.empty()) return fail(E_NOT_FOUND);
    if (!pcbUrlArray || !tt_mem_writable(pcbUrlArray, sizeof *pcbUrlArray) ||
        (pcbUrlInfo && !tt_mem_writable(pcbUrlInfo, sizeof *pcbUrlInfo)))
        return fail(E_INVALIDARG_);

    auto build_arr = [&](packer &pk) -> size_t {
        CRYPT_URL_ARRAY_ *arr = pk.alloc<CRYPT_URL_ARRAY_>();
        WCHAR **ptrs = pk.alloc<WCHAR *>(col.urls.size());
        if (arr) { arr->cUrl = (DWORD)col.urls.size(); arr->rgwszUrl = ptrs; }
        for (size_t i = 0; i < col.urls.size(); i++) {
            WCHAR *ws = pk.wstr(col.urls[i]);
            if (ptrs) ptrs[i] = ws;
        }
        return pk.pos;
    };
    auto build_info = [&](packer &pk) -> size_t {
        CRYPT_URL_INFO_ *ui = pk.alloc<CRYPT_URL_INFO_>();
        DWORD *grps = pk.alloc<DWORD>(col.groups.size());
        if (ui) {
            ui->cbSize = sizeof *ui;
            ui->dwSyncDeltaTime = 0;
            ui->cGroup = (DWORD)col.groups.size();
            ui->rgcGroupEntry = grps;
            if (grps) for (size_t i = 0; i < col.groups.size(); i++) grps[i] = col.groups[i];
        }
        return pk.pos;
    };

    packer sza{ nullptr, 0 }, szi{ nullptr, 0 };
    size_t need_arr_sz = build_arr(sza);
    size_t need_info_sz = pcbUrlInfo ? build_info(szi) : 0;
    if (sza.overflow || szi.overflow || need_arr_sz > UINT32_MAX || need_info_sz > UINT32_MAX)
        return fail(ERROR_NOT_ENOUGH_MEMORY);
    DWORD need_arr = (DWORD)need_arr_sz;
    DWORD need_info = (DWORD)need_info_sz;

    DWORD cap_arr = 0, cap_info = 0;
    if (!tt_peek_copy(&cap_arr, pcbUrlArray, sizeof cap_arr) ||
        (pcbUrlInfo && !tt_peek_copy(&cap_info, pcbUrlInfo, sizeof cap_info)))
        return fail(E_INVALIDARG_);

    bool too_small = false;
    if (pUrlArray && cap_arr < need_arr) too_small = true;
    if (pcbUrlInfo && pUrlInfo && cap_info < need_info) too_small = true;

    if (too_small) {
        if (!tt_poke(pcbUrlArray, need_arr) || (pcbUrlInfo && !tt_poke(pcbUrlInfo, need_info)))
            return fail(E_INVALIDARG_);
        return fail(ERROR_MORE_DATA);
    }

    if (pUrlArray && need_arr && !tt_mem_writable(pUrlArray, need_arr))
        return fail(E_INVALIDARG_);
    if (pcbUrlInfo && pUrlInfo && need_info && !tt_mem_writable(pUrlInfo, need_info))
        return fail(E_INVALIDARG_);

    if (pUrlArray) {
        memset(pUrlArray, 0, need_arr);
        packer pk{ (BYTE *)pUrlArray, cap_arr };
        build_arr(pk);
        if (pk.overflow) return fail(ERROR_NOT_ENOUGH_MEMORY);
    }
    if (!tt_poke(pcbUrlArray, need_arr)) return fail(E_INVALIDARG_);

    if (pcbUrlInfo) {
        if (pUrlInfo) {
            memset(pUrlInfo, 0, need_info);
            packer pk{ (BYTE *)pUrlInfo, cap_info };
            build_info(pk);
            if (pk.overflow) return fail(ERROR_NOT_ENOUGH_MEMORY);
        }
        if (!tt_poke(pcbUrlInfo, need_info)) return fail(E_INVALIDARG_);
    }
    return TRUE;
}

static WINAPI BOOL tt_CryptRetrieveObjectByUrlW(const WCHAR *pszUrl, const char *pszObjectOid, DWORD dwRetrievalFlags,
                                                DWORD dwTimeout, void **ppvObject, HANDLE hAsyncRetrieve,
                                                void *pCredentials, void *pvVerify, CRYPT_RETRIEVE_AUX_INFO_ *pAuxInfo)
{
    (void)hAsyncRetrieve; (void)pCredentials; (void)pvVerify;
    return retrieve_object_by_url_impl(pszUrl, pszObjectOid, dwRetrievalFlags, dwTimeout, ppvObject, pAuxInfo, true);
}

static WINAPI BOOL tt_CryptRetrieveObjectByUrlA(const char *pszUrl, const char *pszObjectOid, DWORD dwRetrievalFlags,
                                                DWORD dwTimeout, void **ppvObject, HANDLE hAsyncRetrieve,
                                                void *pCredentials, void *pvVerify, CRYPT_RETRIEVE_AUX_INFO_ *pAuxInfo)
{
    if (ppvObject && tt_mem_writable(ppvObject, sizeof *ppvObject)) *ppvObject = nullptr;
    size_t url_len = 0;
    if (!pszUrl || !tt_peek_len(pszUrl, &url_len) || !url_len) return fail(ERROR_INVALID_PARAMETER);
    if (url_len > (size_t)INT_MAX) return fail(ERROR_NOT_ENOUGH_MEMORY);
    tt::TryBuf url_a;
    char chunk[2048];
    for (size_t off = 0; off < url_len;) {
        size_t take = std::min<size_t>(url_len - off, sizeof chunk);
        if (!tt_peek_copy(chunk, pszUrl + off, take)) return fail(ERROR_INVALID_PARAMETER);
        if (!url_a.append(chunk, take)) return fail(ERROR_NOT_ENOUGH_MEMORY);
        off += take;
    }
    char z = 0;
    if (!url_a.append(&z, 1)) return fail(ERROR_NOT_ENOUGH_MEMORY);
    WCHAR *w = tt_acp2w(url_a.data(), -1);
    url_a = {};
    if (!w) return fail(ERROR_NOT_ENOUGH_MEMORY);
    tt::UnwindUndo w_undo(w, free);
    BOOL r = tt_CryptRetrieveObjectByUrlW(w, pszObjectOid, dwRetrievalFlags, dwTimeout, ppvObject, hAsyncRetrieve, pCredentials, pvVerify, pAuxInfo);
    w_undo.end();
    free(w);
    return r;
}

static WINAPI BOOL tt_CryptInstallCancelRetrieval(PFN_CRYPT_CANCEL_RETRIEVAL_ pfnCancel, const void *pvArg, DWORD dwFlags, void *pvReserved)
{
    if (!pfnCancel || !tt_code_callable((const void *)pfnCancel) || dwFlags || pvReserved) return fail(ERROR_INVALID_PARAMETER);
    if (tls_cancel.installed) return fail(ERROR_ALREADY_EXISTS_);
    tls_cancel.installed = true;
    tls_cancel.pfn = pfnCancel;
    tls_cancel.arg = pvArg;
    return TRUE;
}

static WINAPI BOOL tt_CryptUninstallCancelRetrieval(DWORD dwFlags, void *pvReserved)
{
    if (dwFlags || pvReserved) return fail(ERROR_INVALID_PARAMETER);
    tls_cancel.installed = false;
    tls_cancel.pfn = nullptr;
    tls_cancel.arg = nullptr;
    return TRUE;
}

static WINAPI BOOL tt_CryptCancelAsyncRetrieval(HANDLE hAsyncRetrieval)
{
    if (!hAsyncRetrieval) return fail(ERROR_INVALID_PARAMETER);
    return TRUE;
}

static WINAPI BOOL tt_CryptGetTimeValidObject(const char *pszTimeValidOid, void *pvPara, const CERT_CONTEXT *pIssuer,
                                              FT *pftValidFor, DWORD dwFlags, DWORD dwTimeout, void **ppvObject,
                                              void *pCredentials, void *pExtraInfo)
{
    (void)pIssuer; (void)pExtraInfo;
    if (ppvObject && tt_mem_writable(ppvObject, sizeof *ppvObject)) *ppvObject = nullptr;
    if (!pvPara || !ppvObject || !tt_mem_writable(ppvObject, sizeof *ppvObject))
        return fail(ERROR_INVALID_PARAMETER);

    uint64_t when = (pftValidFor && tt_mem_readable(pftValidFor, sizeof *pftValidFor)) ? ft64(*pftValidFor) : now_ft();
    const char *url_oid = nullptr;
    const char *ctx_oid = nullptr;

    switch ((uintptr_t)pszTimeValidOid) {
    case 1: /* TIME_VALID_OID_GET_CTL */
        url_oid = (const char *)4; /* URL_OID_CTL_NEXT_UPDATE */
        ctx_oid = (const char *)3; /* CONTEXT_OID_CTL */
        break;
    case 2: /* TIME_VALID_OID_GET_CRL */ {
        const CRL_CONTEXT *crl = (const CRL_CONTEXT *)pvPara;
        if (!tt_mem_readable(crl, sizeof *crl)) return fail(ERROR_INVALID_PARAMETER);
        if ((dwFlags & CRYPT_DONT_CHECK_TIME_VALIDITY_) || crl_valid_at(crl, when)) {
            typedef const CRL_CONTEXT *(WINAPI *dup_t)(const CRL_CONTEXT *);
            *ppvObject = (void *)((dup_t)tt_builtin_lookup("crypt32", "CertDuplicateCRLContext"))(crl);
            return *ppvObject != nullptr;
        }
        url_oid = (const char *)7; /* URL_OID_CRL_FRESHEST_CRL */
        ctx_oid = (const char *)2; /* CONTEXT_OID_CRL */
        break;
    }
    case 3: /* TIME_VALID_OID_GET_CRL_FROM_CERT */
        url_oid = (const char *)2; /* URL_OID_CERTIFICATE_CRL_DIST_POINT */
        ctx_oid = (const char *)2; /* CONTEXT_OID_CRL */
        break;
    case 4: /* TIME_VALID_OID_GET_FRESHEST_CRL_FROM_CERT */
        url_oid = (const char *)6; /* URL_OID_CERTIFICATE_FRESHEST_CRL */
        ctx_oid = (const char *)2; /* CONTEXT_OID_CRL */
        break;
    case 5: /* TIME_VALID_OID_GET_FRESHEST_CRL_FROM_CRL */
        url_oid = (const char *)7; /* URL_OID_CRL_FRESHEST_CRL */
        ctx_oid = (const char *)2; /* CONTEXT_OID_CRL */
        break;
    default:
        return fail(E_NOT_FOUND);
    }

    DWORD cb = 0;
    if (!tt_CryptGetObjectUrl(url_oid, pvPara, CRYPT_GET_URL_FROM_EXTENSION_, nullptr, &cb, nullptr, nullptr, nullptr) || !cb)
        return FALSE;
    BYTE *buf = (BYTE *)malloc(cb);
    if (!buf) return fail(ERROR_NOT_ENOUGH_MEMORY);
    tt::UnwindUndo buf_undo(buf, free);
    CRYPT_URL_ARRAY_ *arr = (CRYPT_URL_ARRAY_ *)buf;
    if (!tt_CryptGetObjectUrl(url_oid, pvPara, CRYPT_GET_URL_FROM_EXTENSION_, arr, &cb, nullptr, nullptr, nullptr)) {
        buf_undo.end();
        free(buf);
        return FALSE;
    }

    DWORD rflags = dwFlags & ~CRYPT_RETRIEVE_MULTIPLE_OBJECTS_;
    /* dwTimeout bounds the whole call, so unreachable distribution points do not add up */
    uint64_t deadline = mono_ms() + (dwTimeout ? dwTimeout : DEFAULT_TIMEOUT_MS);
    for (DWORD i = 0; i < arr->cUrl; i++) {
        void *obj = nullptr;
        bool cached = false;
        uint64_t now = mono_ms();
        /* out of time: the disk cache still answers for the remaining URLs (a 0 timeout would mean the default) */
        DWORD f = rflags | (now >= deadline ? CRYPT_CACHE_ONLY_RETRIEVAL_ : 0);
        DWORD left = now < deadline ? (DWORD)(deadline - now) : 1;
        /* Never follow file:// URLs extracted from untrusted cert/CRL/CTL extensions */
        if (retrieve_object_by_url_impl(arr->rgwszUrl[i], ctx_oid, f, left, &obj, nullptr, false, &cached) && obj) {
            if (ctx_oid == (const char *)2 && !(dwFlags & CRYPT_DONT_CHECK_TIME_VALIDITY_)) {
                if (!crl_valid_at((const CRL_CONTEXT *)obj, when)) {
                    crl_free((const CRL_CONTEXT *)obj);
                    obj = nullptr;
                    /* a stale cached copy: fetch it afresh (unless the caller keeps to the cache, the URL is
                     * negatively cached, or the stale copy just came off the wire) */
                    now = mono_ms();
                    if (!cached || (f & CRYPT_CACHE_ONLY_RETRIEVAL_) || now >= deadline ||
                        (!(f & CRYPT_WIRE_ONLY_RETRIEVAL_) && neg_cache_hit(w2u(arr->rgwszUrl[i]), nullptr)) ||
                        !retrieve_object_by_url_impl(arr->rgwszUrl[i], ctx_oid, f | CRYPT_WIRE_ONLY_RETRIEVAL_, (DWORD)(deadline - now), &obj, nullptr, false) ||
                        !obj || !crl_valid_at((const CRL_CONTEXT *)obj, when)) {
                        if (obj) crl_free((const CRL_CONTEXT *)obj);
                        continue;
                    }
                }
            }
            buf_undo.end();
            free(buf);
            *ppvObject = obj;
            return TRUE;
        }
    }
    buf_undo.end();
    free(buf);
    return fail(E_NOT_FOUND);
}

static WINAPI BOOL tt_CryptFlushTimeValidObject(const char *pszFlushTimeValidOid, void *pvPara,
                                                const CERT_CONTEXT *pIssuer, DWORD dwFlags, void *pvReserved)
{
    (void)pIssuer; (void)dwFlags;
    if (!pvPara || pvReserved) return fail(ERROR_INVALID_PARAMETER);
    const char *url_oid = nullptr;
    switch ((uintptr_t)pszFlushTimeValidOid) {
    case 1: url_oid = (const char *)4; break; /* CTL next update */
    case 2: case 5: url_oid = (const char *)7; break; /* CRL freshest */
    case 3: url_oid = (const char *)2; break; /* CERT CDP */
    case 4: url_oid = (const char *)6; break; /* CERT freshest */
    default: return fail(E_NOT_FOUND);
    }
    DWORD cb = 0;
    if (tt_CryptGetObjectUrl(url_oid, pvPara, CRYPT_GET_URL_FROM_EXTENSION_, nullptr, &cb, nullptr, nullptr, nullptr) && cb) {
        std::vector<BYTE> buf;
        if (!tt::try_vec_grow(buf, cb)) return fail(ERROR_NOT_ENOUGH_MEMORY);
        buf.resize(cb);
        CRYPT_URL_ARRAY_ *arr = (CRYPT_URL_ARRAY_ *)buf.data();
        if (tt_CryptGetObjectUrl(url_oid, pvPara, CRYPT_GET_URL_FROM_EXTENSION_, arr, &cb, nullptr, nullptr, nullptr)) {
            for (DWORD i = 0; i < arr->cUrl; i++) {
                if (arr->rgwszUrl[i]) cache_delete(w2u(arr->rgwszUrl[i]));
            }
        }
    }
    if ((uintptr_t)pszFlushTimeValidOid == 3 /* TIME_VALID_OID_GET_CRL_FROM_CERT */) {
        UrlCollection aia_ocsp;
        collect_cert_aia((const CERT_CONTEXT *)pvPara, NID_ad_OCSP, aia_ocsp);
        for (const auto &wu : aia_ocsp.urls) neg_cache_erase("ocsp:" + w2u(wu.data()));
    }
    return TRUE;
}

static WINAPI BOOL tt_CertDllVerifyRevocation(DWORD dwEncodingType, DWORD dwRevType, DWORD cContext, void **rgpvContext,
                                              DWORD dwFlags, CERT_REVOCATION_PARA_ *pRevPara, CERT_REVOCATION_STATUS_ *pRevStatus)
{
    DWORD status_cb = 0;
    if (!pRevStatus || !tt_mem_writable(pRevStatus, offsetof(CERT_REVOCATION_STATUS_, fHasFreshnessTime)) ||
        !tt_peek_copy(&status_cb, &pRevStatus->cbSize, sizeof status_cb)) {
        tt_raise_av(0, pRevStatus);
        return fail(ERROR_INVALID_PARAMETER);
    }
    if (status_cb < offsetof(CERT_REVOCATION_STATUS_, fHasFreshnessTime))
        return fail(ERROR_INVALID_PARAMETER);
    auto write_rev_status = [&](DWORD idx, DWORD err, DWORD reason) {
        DWORD vals[3] = { idx, err, reason };
        tt_poke_copy(&pRevStatus->dwIndex, vals, sizeof vals);
    };
    write_rev_status(0, 0, 0);
    if (cContext == 0) {
        write_rev_status(0, E_INVALIDARG_, 0);
        return fail(E_INVALIDARG_);
    }
    if ((dwEncodingType & 0xFFFFu) != 1 /* X509_ASN_ENCODING */ ||
        dwRevType != 1 /* CERT_CONTEXT_REVOCATION_TYPE */) {
        write_rev_status(0, E_NO_REVOCATION_CHECK, 0);
        return fail(E_NO_REVOCATION_CHECK);
    }
    size_t ctx_bytes = 0;
    if (!rgpvContext || !tt::checked_mul((size_t)cContext, sizeof(void *), &ctx_bytes) ||
        !tt_mem_readable(rgpvContext, ctx_bytes))
        return fail(ERROR_INVALID_PARAMETER);
    std::vector<void *> ctxs;
    if (!tt::try_vec_grow(ctxs, cContext)) return fail(ERROR_NOT_ENOUGH_MEMORY);
    ctxs.resize(cContext);
    if (!tt_peek_copy(ctxs.data(), rgpvContext, ctx_bytes)) return fail(ERROR_INVALID_PARAMETER);

    const CERT_CONTEXT *explicit_issuer = nullptr;
    std::vector<void *> stores;
    void *crl_store = nullptr;
    uint64_t crl_now = now_ft();
    uint64_t ft_use = 0, ft_cur = 0;
    DWORD timeout = DEFAULT_TIMEOUT_MS;
    if (pRevPara) {
        DWORD ps = 0;
        if (!tt_peek_copy(&ps, &pRevPara->cbSize, sizeof ps)) return fail(ERROR_INVALID_PARAMETER);
        CERT_REVOCATION_PARA_ para{};
        size_t copy_len = ps > sizeof(para) ? sizeof(para) : (size_t)ps;
        if (copy_len >= sizeof(DWORD) && !tt_peek_copy(&para, pRevPara, copy_len))
            return fail(ERROR_INVALID_PARAMETER);
        if (ps >= offsetof(CERT_REVOCATION_PARA_, cCertStore))
            explicit_issuer = para.pIssuerCert;
        size_t st_bytes = 0;
        if (ps >= offsetof(CERT_REVOCATION_PARA_, hCrlStore) &&
            para.cCertStore && para.rgCertStore &&
            tt::checked_mul((size_t)para.cCertStore, sizeof(void *), &st_bytes) &&
            tt_mem_readable(para.rgCertStore, st_bytes)) {
            if (!tt::try_vec_grow(stores, para.cCertStore)) return fail(ERROR_NOT_ENOUGH_MEMORY);
            stores.resize(para.cCertStore);
            if (!tt_peek_copy(stores.data(), para.rgCertStore, st_bytes)) stores.clear();
        }
        if (ps >= offsetof(CERT_REVOCATION_PARA_, pftTimeToUse))
            crl_store = para.hCrlStore;
        FT ft_tmp{};
        if (ps >= offsetof(CERT_REVOCATION_PARA_, dwUrlRetrievalTimeout) &&
            para.pftTimeToUse && tt_peek_copy(&ft_tmp, para.pftTimeToUse, sizeof ft_tmp))
            ft_use = ft64(ft_tmp);
        if (ps >= offsetof(CERT_REVOCATION_PARA_, fCheckFreshnessTime) &&
            para.dwUrlRetrievalTimeout)
            timeout = para.dwUrlRetrievalTimeout;
        if (ps >= offsetof(CERT_REVOCATION_PARA_, pftCurrentTime) + sizeof(FT *) &&
            para.pftCurrentTime && tt_peek_copy(&ft_tmp, para.pftCurrentTime, sizeof ft_tmp))
            ft_cur = ft64(ft_tmp);
    }
    if (ft_cur) crl_now = ft_cur;
    uint64_t when = ft_use ? ft_use : crl_now;

    for (DWORD i = 0; i < cContext; i++) {
        const CERT_CONTEXT *cert = (const CERT_CONTEXT *)ctxs[i];
        CERT_CONTEXT cs{};
        CERT_INFO ci{};
        if (!cert || !tt_peek_copy(&cs, cert, sizeof cs) || !cs.pCertInfo ||
            !tt_peek_copy(&ci, cs.pCertInfo, sizeof ci)) {
            write_rev_status(i, E_INVALIDARG_, 0);
            return fail(E_INVALIDARG_);
        }
        /* In chain mode, a self-signed root cert has no parent CA issuing CRLs for it */
        if ((dwFlags & CERT_VERIFY_REV_CHAIN_FLAG_) && i > 0 && cert_is_self_signed_verified(cert))
            continue;

        const CERT_CONTEXT *issuer = resolve_issuer_cert(cert, i, cContext, ctxs.data(), dwFlags,
                                                         explicit_issuer, (DWORD)stores.size(),
                                                         stores.empty() ? nullptr : stores.data(), crl_store);
        tt::UnwindUndo iss_undo((void *)issuer, [](void *p) { if (p) cert_free((const CERT_CONTEXT *)p); });
        int verdict = -1;
        bool saw_stale_crl = false;
        DWORD reason = 0;

        auto check_store = [&](void *st) {
            if (!safe_store_is(st)) return;
            for (const CRL_CONTEXT *crl : store_crls(st)) {
                if (verdict < 0) {
                    int r = check_cert_against_crl(cert, crl, issuer, when, crl_now, &reason);
                    if (r == -2) saw_stale_crl = true;
                    else if (r >= 0) verdict = r;
                }
                crl_free(crl);
            }
        };

        /* 1. Check supplied CRL store and rgCertStore[] */
        if (issuer) {
            check_store(crl_store);
            for (size_t s = 0; s < stores.size() && verdict < 0; s++) check_store(stores[s]);
        }
        /* 2 & 3. Share one retrieval deadline across OCSP and CDP CRL fallback;
         * cap OCSP to half the budget when CDP URLs exist so a hanging OCSP server never starves CRL fallback (CLR-55b). */
        uint64_t total_ms = (uint64_t)(timeout ? timeout : DEFAULT_TIMEOUT_MS);
        uint64_t start_ms = mono_ms();
        uint64_t rev_deadline = start_ms + total_ms;
        /* 2. Check OCSP via AIA OCSP URLs if not yet determined */
        if (verdict < 0 && issuer) {
            bool cache_only = (dwFlags & CERT_VERIFY_CACHE_ONLY_BASED_REVOCATION_) != 0;
            uint64_t ocsp_deadline = cert_has_cdp_urls(cert)
                                     ? (start_ms + std::max<uint64_t>(1, total_ms / 2))
                                     : rev_deadline;
            int r = check_cert_via_ocsp(cert, issuer, when, crl_now, cache_only, ocsp_deadline, &reason);
            if (r == -2) saw_stale_crl = true;
            else if (r >= 0) verdict = r;
        }
        /* 3. Check CRLs via CDP URLs if not yet determined */
        if (verdict < 0 && issuer) {
            uint64_t now = mono_ms();
            DWORD rflags = ((dwFlags & CERT_VERIFY_CACHE_ONLY_BASED_REVOCATION_) || now >= rev_deadline)
                           ? CRYPT_CACHE_ONLY_RETRIEVAL_ : 0;
            uint64_t rem = now < rev_deadline ? (rev_deadline - now) : 1;
            DWORD rem_ms = rem > (uint64_t)INT_MAX ? (DWORD)INT_MAX : (DWORD)rem;
            FT ft_when = ft_of(crl_now);
            void *fetched = nullptr;
            if (tt_CryptGetTimeValidObject((const char *)3 /* TIME_VALID_OID_GET_CRL_FROM_CERT */, (void *)cert, issuer,
                                           &ft_when, rflags, rem_ms, &fetched, nullptr, nullptr) && fetched) {
                int r = check_cert_against_crl(cert, (const CRL_CONTEXT *)fetched, issuer, when, crl_now, &reason);
                if (r == -2) saw_stale_crl = true;
                else if (r >= 0) verdict = r;
                crl_free((const CRL_CONTEXT *)fetched);
            }
        }
        iss_undo.end();
        if (issuer) cert_free(issuer);

        if (verdict == 1) {
            write_rev_status(i, E_REVOKED, reason);
            return fail(E_REVOKED);
        }
        if (verdict < 0) {
            DWORD err = (saw_stale_crl || cert_has_rev_urls(cert)) ? E_REVOCATION_OFFLINE : E_NO_REVOCATION_CHECK;
            write_rev_status(i, err, 0);
            return fail(err);
        }
    }
    return TRUE;
}

static WINAPI BOOL tt_CertDllVerifyCTLUsage(DWORD dwEncodingType, DWORD dwSubjectType, void *pvSubject,
                                            const void *pSubjectUsage, DWORD dwFlags,
                                            void *pVerifyUsagePara, void *pVerifyUsageStatus)
{
    typedef BOOL (WINAPI *verify_ctl_t)(DWORD, DWORD, void *, const void *, DWORD, void *, void *);
    auto fn = (verify_ctl_t)tt_builtin_lookup("crypt32", "CertVerifyCTLUsage");
    if (fn) return fn(dwEncodingType, dwSubjectType, pvSubject, pSubjectUsage, dwFlags, pVerifyUsagePara, pVerifyUsageStatus);
    if (!pvSubject || !pVerifyUsageStatus || !tt_mem_writable(pVerifyUsageStatus, sizeof(DWORD) * 4))
        return fail(E_INVALIDARG_);
    DWORD *st = (DWORD *)pVerifyUsageStatus;
    st[1] = 0x80092004u; /* CRYPT_E_NOT_FOUND */
    return fail(0x80092004u);
}

struct CERT_STORE_PROV_INFO_ {
    DWORD cbSize;
    DWORD cStoreProvFunc;
    void **rgpvStoreProvFunc;
    void *hStoreProv;
    DWORD dwStoreProvFlags;
    void *hStoreProvFuncAddr2;
};

static bool is_ldap_scheme_ascii(const char *s, size_t n)
{
    if (n >= 7 && !strncasecmp(s, "ldap://", 7)) return true;
    if (n >= 8 && !strncasecmp(s, "ldaps://", 8)) return true;
    return false;
}

static bool is_ldap_scheme_wide(const WCHAR *s, size_t n)
{
    if (n < 7) return false;
    char prefix[8] = {};
    size_t k = n < 8 ? n : 8;
    for (size_t i = 0; i < k; i++) {
        if (s[i] > 0x7Fu) return false;
        prefix[i] = (char)s[i];
    }
    return is_ldap_scheme_ascii(prefix, k);
}

static WINAPI BOOL tt_LdapProvOpenStore(const char *lpszStoreProvider, DWORD dwEncodingType,
                                        ULONG_PTR hCryptProv, DWORD dwFlags, const void *pvPara,
                                        void *hCertStore, void *pStoreProvInfo)
{
    (void)dwEncodingType; (void)hCryptProv; (void)hCertStore;
    if (!pvPara || !pStoreProvInfo || !tt_mem_writable(pStoreProvInfo, sizeof(DWORD)))
        return fail(ERROR_INVALID_PARAMETER);
    DWORD cb = 0;
    memcpy(&cb, pStoreProvInfo, sizeof(cb));
    if (cb < offsetof(CERT_STORE_PROV_INFO_, hStoreProvFuncAddr2) || !tt_mem_writable(pStoreProvInfo, cb))
        return fail(ERROR_INVALID_PARAMETER);
    /* Validate LDAP URL (CERT_STORE_PROV_LDAP_W = 16 / CERT_STORE_PROV_LDAP_A = 15 or string name) */
    uintptr_t prov_id = (uintptr_t)lpszStoreProvider;
    bool ok_url = false;
    if (prov_id == 15u) {
        size_t len = 0;
        ok_url = tt_peek_len((const char *)pvPara, &len) &&
                 is_ldap_scheme_ascii((const char *)pvPara, len);
    } else {
        size_t wlen = 0;
        if (tt_peek_len((const WCHAR *)pvPara, &wlen) &&
            is_ldap_scheme_wide((const WCHAR *)pvPara, wlen)) {
            ok_url = true;
        } else {
            size_t len = 0;
            ok_url = tt_peek_len((const char *)pvPara, &len) &&
                     is_ldap_scheme_ascii((const char *)pvPara, len);
        }
    }
    if (!ok_url) return fail(ERROR_INVALID_PARAMETER);
    if (dwFlags & 0x00000010u /* CERT_STORE_DELETE_FLAG */)
        return fail(5 /* ERROR_ACCESS_DENIED */);
    memset((BYTE *)pStoreProvInfo + sizeof(DWORD), 0, cb - sizeof(DWORD));
    return fail(ERROR_INTERNET_CANNOT_CONNECT_);
}

static WINAPI void tt_CryptnetWlxLogoffEvent(void *pInfo)
{
    if (pInfo && !tt_mem_readable(pInfo, sizeof(DWORD))) return;
    tls_cancel = {};
    std::string dir = key_dir("CryptnetUrlCache", false);
    if (dir.empty()) return;
    int dfd;
    do { dfd = open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC); } while (dfd < 0 && errno == EINTR);
    if (dfd < 0) return;
    DIR *dp = fdopendir(dfd);
    if (!dp) { close(dfd); return; }
    while (struct dirent *ent = readdir(dp)) {
        const char *name = ent->d_name;
        if (name[0] == '.') continue;
        size_t n = strlen(name);
        if (n != 64) continue;
        bool hex = true;
        for (size_t i = 0; i < n; i++) {
            char c = name[i];
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) { hex = false; break; }
        }
        if (hex) unlinkat(dfd, name, 0);
    }
    closedir(dp);
}

static WINAPI BOOL tt_I_CryptNetEnumUrlCacheEntry(DWORD dwFlags, const WCHAR *pwszScheme,
                                                   void *pfnEnumCallback, void *pvArg)
{
    (void)dwFlags; (void)pvArg;
    if (pwszScheme) {
        size_t n = 0;
        if (!tt_peek_len(pwszScheme, &n)) {
            tt_raise_av(0, pwszScheme);
            return fail(ERROR_INVALID_PARAMETER);
        }
    }
    if (!pfnEnumCallback || !tt_code_callable(pfnEnumCallback)) {
        tt_raise_av(0, pfnEnumCallback);
        return fail(ERROR_INVALID_PARAMETER);
    }
    return TRUE;
}

static WINAPI BOOL tt_I_CryptNetGetHostNameFromUrl(const WCHAR *pwszUrl, DWORD cchHostName, WCHAR *pwszHostName)
{
    if (!pwszUrl || !pwszHostName || !cchHostName) return fail(ERROR_INVALID_PARAMETER);
    size_t out_bytes = 0;
    if (!tt::checked_mul((size_t)cchHostName, sizeof(WCHAR), &out_bytes) || !tt_mem_writable(pwszHostName, out_bytes))
        return fail(ERROR_INVALID_PARAMETER);
    size_t ulen = 0;
    if (!tt_peek_len(pwszUrl, &ulen) || ulen == 0)
        return fail(ERROR_INVALID_PARAMETER);
    tt::TryBuf ubuf;
    WCHAR chunk[1024];
    for (size_t off = 0; off < ulen;) {
        size_t take = std::min<size_t>(ulen - off, sizeof(chunk) / sizeof(WCHAR));
        if (!tt_peek_copy(chunk, pwszUrl + off, take * sizeof(WCHAR))) return fail(ERROR_INVALID_PARAMETER);
        if (!ubuf.append(chunk, take * sizeof(WCHAR))) return fail(ERROR_NOT_ENOUGH_MEMORY);
        off += take;
    }
    std::u16string_view u((const char16_t *)ubuf.data(), ulen);
    size_t sep = u.find(u"://");
    size_t start = (sep == std::u16string::npos) ? 0 : sep + 3;
    if (start >= u.size()) return fail(ERROR_INVALID_PARAMETER);
    /* Authority terminates at '/', '?', or '#' (H6) */
    size_t delim = u.find_first_of(u"/?#", start);
    size_t auth_end = (delim == std::u16string::npos) ? u.size() : delim;
    size_t at = u.find(u'@', start);
    if (at != std::u16string::npos && at < auth_end) start = at + 1;
    size_t host_end = auth_end;
    if (start < auth_end && u[start] == u'[') {
        size_t rb = u.find(u']', start + 1);
        if (rb == std::u16string::npos || rb >= auth_end) return fail(ERROR_INVALID_PARAMETER);
        start++;
        host_end = rb;
    } else {
        size_t colon = u.find(u':', start);
        if (colon != std::u16string::npos && colon < auth_end) host_end = colon;
    }
    if (host_end <= start) return fail(ERROR_INVALID_PARAMETER);
    size_t hlen = host_end - start;
    if (hlen >= (size_t)cchHostName) return fail(ERROR_INSUFFICIENT_BUFFER);
    WCHAR nul = 0;
    if (!tt_poke_copy(pwszHostName, u.data() + start, hlen * sizeof(WCHAR)) ||
        !tt_poke_copy(pwszHostName + hlen, &nul, sizeof nul))
        return fail(ERROR_INVALID_PARAMETER);
    return TRUE;
}

static WINAPI BOOL tt_I_CryptNetGetUserDsStoreUrl(WCHAR *pwszUserAttribute, WCHAR **ppwszUrl)
{
    if (!pwszUserAttribute || !ppwszUrl || !tt_mem_writable(ppwszUrl, sizeof *ppwszUrl))
        return fail(ERROR_INVALID_PARAMETER);
    size_t n = 0;
    if (!tt_peek_len(pwszUserAttribute, &n) || n == 0)
        return fail(ERROR_INVALID_PARAMETER);
    *ppwszUrl = nullptr;
    return fail(1355u /* ERROR_NO_SUCH_DOMAIN */);
}

static WINAPI BOOL tt_I_CryptNetIsConnected(void)
{
    return TRUE;
}

static WINAPI LONG tt_DllRegisterServer(void) { return 0; }
static WINAPI LONG tt_DllUnregisterServer(void) { return 0; }

/* Validate an RFC 3492 Punycode "xn--..." label (pure ASCII, complete delta sequence, valid Unicode). */
static bool iri_valid_punycode_label(const char16_t *s, size_t len)
{
    if (len <= 4) return false;
    size_t pos = 4;
    size_t last_dash = std::u16string::npos;
    for (size_t i = pos; i < len; ++i) {
        if (s[i] >= 0x80u || s[i] < 0x20u || s[i] == 0x7Fu) return false;
        if (s[i] == u'-') last_dash = i;
    }
    size_t out_len = 0;
    size_t idx = pos;
    if (last_dash == pos) return false;
    if (last_dash != std::u16string::npos) {
        out_len = last_dash - pos;
        idx = last_dash + 1;
    }
    if (idx >= len) return false;
    uint32_t n = 128u, i_val = 0, bias = 72u;
    bool decoded_any = false;
    while (idx < len) {
        uint32_t oldi = i_val, w = 1u;
        for (uint32_t k = 36u; ; k += 36u) {
            if (idx >= len) return false;
            char16_t ch = s[idx++];
            uint32_t d;
            if (ch >= u'a' && ch <= u'z') d = (uint32_t)(ch - u'a');
            else if (ch >= u'A' && ch <= u'Z') d = (uint32_t)(ch - u'A');
            else if (ch >= u'0' && ch <= u'9') d = (uint32_t)(ch - u'0' + 26);
            else return false;
            if (d > (UINT32_MAX - i_val) / w) return false;
            i_val += d * w;
            uint32_t t = (k <= bias) ? 1u : (k >= bias + 26u ? 26u : k - bias);
            if (d < t) break;
            if (w > UINT32_MAX / (36u - t)) return false;
            w *= (36u - t);
        }
        if (out_len >= UINT32_MAX - 1u) return false;
        uint32_t out_plus = (uint32_t)out_len + 1u;
        uint32_t delta = (oldi == 0) ? (i_val / 700u) : ((i_val - oldi) / 2u);
        delta += delta / out_plus;
        uint32_t k_ad = 0;
        while (delta > 455u) { delta /= 35u; k_ad += 36u; }
        bias = k_ad + (36u * delta) / (delta + 38u);
        uint32_t inc = i_val / out_plus;
        if (inc > 0x10FFFFu - n) return false;
        n += inc;
        if (n >= 0xD800u && n <= 0xDFFFu) return false;
        i_val %= out_plus;
        out_len++;
        i_val++;
        decoded_any = true;
    }
    return decoded_any;
}

static bool iri_is_known_scheme(const char16_t *s, size_t len)
{
    static const char *const kSchemes[] = {
        "http", "https", "ftp", "ldap", "ldaps", "file",
        "gopher", "mailto", "news", "nntp", "telnet", "wais"
    };
    if (!len || len > 8) return false;
    char low[16];
    for (size_t i = 0; i < len; ++i) {
        char16_t ch = s[i];
        if (ch >= 0x80u) return false;
        low[i] = (ch >= u'A' && ch <= u'Z') ? (char)(ch + ('a' - 'A')) : (char)ch;
    }
    low[len] = 0;
    for (const char *sc : kSchemes)
        if (strcmp(low, sc) == 0) return true;
    return false;
}

/* Win11 26100 4-arg @16 ABI (verified by S141-RP-01 & S147-RP-01):
 *   I_CryptConvertIriToAsciiOrUnicodeWithFlags(DWORD dwFlags, LPCWSTR pwszIn, DWORD *pcchOut, LPWSTR pwszOut)
 *   I_CryptConvertIriToAsciiOrUnicode(BOOL fToUnicode, LPCWSTR pwszIn, DWORD *pcchOut, LPWSTR pwszOut)
 * where fToUnicode==0 -> dwFlags=0x02000000, fToUnicode!=0 -> dwFlags=0x00020000, dwFlags==0 -> verbatim copy.
 * Non-ASCII under 0x02000000 fails ERROR_INVALID_NAME (123) without modifying *pcchOut; bare xn-- under 0x00020000
 * passes through verbatim; empty input under 0x02000000 adjusts *pcchOut by -7; NULL input/pcchOut raises AV;
 * short/NULL output sets *pcchOut = len + 1 and fails NTE_BUFFER_TOO_SMALL (0x80090028). */
static WINAPI BOOL tt_I_CryptConvertIriToAsciiOrUnicodeWithFlags(DWORD dwFlags, const WCHAR *pwszInput,
                                                                 DWORD *pcchOutput, WCHAR *pwszOutput)
{
    constexpr DWORD NTE_BUFFER_TOO_SMALL_ = 0x80090028u;
    constexpr DWORD ERROR_INVALID_NAME_   = 123u;
    constexpr DWORD E_FAIL_               = 0x80004005u;
    constexpr DWORD FLAG_TO_ASCII_        = 0x02000000u;
    constexpr DWORD FLAG_TO_UNICODE_      = 0x00020000u;

    if (!pcchOutput || !tt_mem_writable(pcchOutput, sizeof *pcchOutput)) {
        tt_raise_av(1, pcchOutput);
        return fail(ERROR_INVALID_PARAMETER);
    }
    if (!pwszInput) {
        tt_raise_av(0, pwszInput);
        return fail(ERROR_INVALID_PARAMETER);
    }
    size_t len = 0;
    if (!tt_peek_len(pwszInput, &len)) {
        tt_raise_av(0, pwszInput);
        return fail(ERROR_INVALID_PARAMETER);
    }
    size_t in_bytes = 0;
    if (len && (!tt::checked_mul(len, sizeof(char16_t), &in_bytes) || !tt::try_alloc_probe(in_bytes)))
        return fail(ERROR_NOT_ENOUGH_MEMORY);
    std::u16string dst(len, 0);
    if (len && !tt_peek_copy(dst.data(), pwszInput, in_bytes)) {
        tt_raise_av(0, pwszInput);
        return fail(ERROR_INVALID_PARAMETER);
    }

    size_t sep = dst.find(u"://");
    if (sep != std::u16string::npos && dst.find_first_of(u"/?#", 0) < sep)
        sep = std::u16string::npos;
    if (dwFlags & (FLAG_TO_ASCII_ | FLAG_TO_UNICODE_)) {
        size_t host_start = 0;
        if (sep != std::u16string::npos) {
            if (!iri_is_known_scheme(dst.data(), sep)) return fail(E_FAIL_);
            host_start = sep + 3;
        }
        size_t host_end = host_start;
        while (host_end < dst.size() && dst[host_end] != u'/' && dst[host_end] != u'?' && dst[host_end] != u'#')
            ++host_end;
        for (size_t i = host_end; i > host_start; --i) {
            if (dst[i - 1] == u'@') { host_start = i; break; }
        }
        if (host_start < host_end && dst[host_start] != u'[') {
            for (size_t i = host_end; i > host_start; --i) {
                if (dst[i - 1] == u':') {
                    bool all_digits = true;
                    for (size_t j = i; j < host_end; ++j)
                        if (dst[j] < u'0' || dst[j] > u'9') { all_digits = false; break; }
                    if (all_digits) host_end = i - 1;
                    break;
                }
            }
        }
        for (size_t i = host_start; i < host_end; ++i) {
            char16_t ch = dst[i];
            if (ch < 0x20u || ch == 0x7Fu) return fail(ERROR_INVALID_NAME_);
            if ((dwFlags & FLAG_TO_ASCII_) && ch >= 0x80u) return fail(ERROR_INVALID_NAME_);
        }
        size_t lstart = host_start;
        while (lstart < host_end) {
            size_t lend = lstart;
            while (lend < host_end && dst[lend] != u'.' && dst[lend] != 0x3002u &&
                   dst[lend] != 0xFF0Eu && dst[lend] != 0xFF61u)
                ++lend;
            size_t llen = lend - lstart;
            if (llen >= 4 &&
                (dst[lstart] == u'x' || dst[lstart] == u'X') &&
                (dst[lstart + 1] == u'n' || dst[lstart + 1] == u'N') &&
                dst[lstart + 2] == u'-' && dst[lstart + 3] == u'-') {
                if (!iri_valid_punycode_label(dst.data() + lstart, llen))
                    return fail(ERROR_INVALID_NAME_);
            }
            lstart = (lend < host_end) ? lend + 1 : host_end;
        }
    }

    size_t need_sz = 0;
    if (!tt::checked_add(dst.size(), (size_t)1, &need_sz) || need_sz > (size_t)UINT32_MAX)
        return fail(ERROR_NOT_ENOUGH_MEMORY);
    DWORD need = (DWORD)need_sz;
    DWORD cap = 0;
    if (!tt_peek_copy(&cap, pcchOutput, sizeof cap)) {
        tt_raise_av(1, pcchOutput);
        return fail(ERROR_INVALID_PARAMETER);
    }
    if (!pwszOutput || cap < need) {
        if (!tt_poke(pcchOutput, need)) {
            tt_raise_av(1, pcchOutput);
            return fail(ERROR_INVALID_PARAMETER);
        }
        return fail(NTE_BUFFER_TOO_SMALL_);
    }
    size_t out_bytes = 0;
    if (!tt::checked_mul(need_sz, sizeof(WCHAR), &out_bytes))
        return fail(ERROR_NOT_ENOUGH_MEMORY);
    if (!tt_mem_writable(pwszOutput, out_bytes)) {
        tt_raise_av(1, pwszOutput);
        return fail(ERROR_INVALID_PARAMETER);
    }
    if (!tt_poke_copy(pwszOutput, dst.c_str(), out_bytes)) {
        tt_raise_av(1, pwszOutput);
        return fail(ERROR_INVALID_PARAMETER);
    }
    /* Win11 26100 prepends "http://" (7 chars) for schemeless inputs under TO_ASCII/TO_UNICODE and adjusts *pcchOutput by -7. */
    if ((dwFlags & (FLAG_TO_ASCII_ | FLAG_TO_UNICODE_)) && sep == std::u16string::npos) {
        DWORD adj = cap >= 7u ? cap - 7u : 0u;
        if (!tt_poke(pcchOutput, adj)) {
            tt_raise_av(1, pcchOutput);
            return fail(ERROR_INVALID_PARAMETER);
        }
    }
    return TRUE;
}

static WINAPI BOOL tt_I_CryptConvertIriToAsciiOrUnicode(BOOL fToUnicode, const WCHAR *pwszInput,
                                                        DWORD *pcchOutput, WCHAR *pwszOutput)
{
    return tt_I_CryptConvertIriToAsciiOrUnicodeWithFlags(fToUnicode ? 0x00020000u : 0x02000000u,
                                                         pwszInput, pcchOutput, pwszOutput);
}

static WINAPI BOOL tt_I_CryptNetAutoFlush(void)
{
    return TRUE;
}

static WINAPI BOOL tt_I_CryptNetFlushOfflineUrl(const WCHAR *pwszUrl, DWORD dwFlags)
{
    (void)dwFlags;
    if (pwszUrl) {
        size_t n = 0;
        if (!tt_peek_len(pwszUrl, &n)) return fail(ERROR_INVALID_PARAMETER);
    }
    return TRUE;
}

static WINAPI BOOL tt_I_CryptNetGetConnectivity(void *pConnectivityInfo)
{
    (void)pConnectivityInfo;
    return TRUE;
}

static WINAPI BOOL tt_I_CryptNetSetUrlCacheFlushInfo(const WCHAR *pwszUrl, DWORD dwFlags, const void *pFlushInfo,
                                                     DWORD dwReserved1, void *pvReserved2)
{
    (void)dwFlags; (void)pFlushInfo; (void)dwReserved1; (void)pvReserved2;
    if (!pwszUrl) return fail(ERROR_INVALID_PARAMETER);
    size_t n = 0;
    if (!tt_peek_len(pwszUrl, &n) || n == 0) return fail(ERROR_INVALID_PARAMETER);
    return TRUE;
}

static WINAPI BOOL tt_I_CryptNetSetUrlCachePreFetchInfo(const WCHAR *pwszUrl, DWORD dwFlags,
                                                        const void *pPreFetchInfo, DWORD dwReserved1,
                                                        void *pvReserved2)
{
    (void)dwFlags; (void)pPreFetchInfo; (void)dwReserved1; (void)pvReserved2;
    if (!pwszUrl) return fail(ERROR_INVALID_PARAMETER);
    size_t n = 0;
    if (!tt_peek_len(pwszUrl, &n) || n == 0) return fail(ERROR_INVALID_PARAMETER);
    return TRUE;
}

TT_EXPORTS("cryptnet", cryptnet,
    TT_X(CryptGetObjectUrl), TT_X(CryptRetrieveObjectByUrlA), TT_X(CryptRetrieveObjectByUrlW),
    TT_X(CryptInstallCancelRetrieval), TT_X(CryptUninstallCancelRetrieval), TT_X(CryptCancelAsyncRetrieval),
    TT_X(CryptGetTimeValidObject), TT_X(CryptFlushTimeValidObject), TT_X(CertDllVerifyRevocation),
    TT_X(CertDllVerifyCTLUsage), TT_X(LdapProvOpenStore), TT_X(CryptnetWlxLogoffEvent),
    TT_X(I_CryptNetEnumUrlCacheEntry), TT_X(I_CryptNetGetHostNameFromUrl),
    TT_X(I_CryptNetGetUserDsStoreUrl), TT_X(I_CryptNetIsConnected),
    TT_X(DllRegisterServer), TT_X(DllUnregisterServer),
    TT_X(I_CryptConvertIriToAsciiOrUnicode), TT_X(I_CryptConvertIriToAsciiOrUnicodeWithFlags),
    TT_X(I_CryptNetAutoFlush), TT_X(I_CryptNetFlushOfflineUrl),
    TT_X(I_CryptNetGetConnectivity), TT_X(I_CryptNetSetUrlCacheFlushInfo),
    TT_X(I_CryptNetSetUrlCachePreFetchInfo))
