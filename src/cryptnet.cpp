/*
 * cryptnet.dll: certificate/CRL/CTL URL extraction (CryptGetObjectUrl), URL retrieval with
 * prefix disk cache over file:// and http(s):// via Titania's HTTP engine (CryptRetrieveObjectByUrlA/W),
 * retrieval cancellation (CryptInstallCancelRetrieval / CryptUninstallCancelRetrieval /
 * CryptCancelAsyncRetrieval), time-valid object retrieval/flushing (CryptGetTimeValidObject /
 * CryptFlushTimeValidObject), and CRL revocation checking (CertDllVerifyRevocation).
 */
#include "crypt_int.h"
#include "http.h"
#include <cstring>
#include <errno.h>
#include <fcntl.h>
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
constexpr size_t DEFAULT_MAX_BYTES = 16 * 1024 * 1024;

/* CryptGetObjectUrl flags */
constexpr DWORD CRYPT_GET_URL_FROM_PROPERTY_        = 0x1;
constexpr DWORD CRYPT_GET_URL_FROM_EXTENSION_       = 0x2;

/* CryptRetrieveObjectByUrl flags */
constexpr DWORD CRYPT_RETRIEVE_MULTIPLE_OBJECTS_    = 0x00000001;
constexpr DWORD CRYPT_CACHE_ONLY_RETRIEVAL_         = 0x00000002;
constexpr DWORD CRYPT_WIRE_ONLY_RETRIEVAL_          = 0x00000004;
constexpr DWORD CRYPT_DONT_CACHE_RESULT_            = 0x00000008;
constexpr DWORD CRYPT_DONT_CHECK_TIME_VALIDITY_     = 0x00000200;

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
    if (tls_cancel.installed && tls_cancel.pfn)
        return tls_cancel.pfn(0, (void *)tls_cancel.arg) != FALSE;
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

void collect_cert_cdp(const CERT_CONTEXT *c, int nid, UrlCollection &out)
{
    X509 *x = cert_x509(c);
    if (!x) return;
    STACK_OF(DIST_POINT) *dps = (STACK_OF(DIST_POINT) *)X509_get_ext_d2i(x, nid, nullptr, nullptr);
    collect_cdp_urls(dps, out);
    CRL_DIST_POINTS_free(dps);
}

void collect_cert_aia(const CERT_CONTEXT *c, int want_nid, UrlCollection &out)
{
    X509 *x = cert_x509(c);
    if (!x) return;
    AUTHORITY_INFO_ACCESS *aia = (AUTHORITY_INFO_ACCESS *)X509_get_ext_d2i(x, NID_info_access, nullptr, nullptr);
    collect_aia_urls(aia, want_nid, out);
    AUTHORITY_INFO_ACCESS_free(aia);
}

void collect_crl_ext(const CRL_CONTEXT *crl, int ext_nid, bool is_aia, UrlCollection &out)
{
    X509_CRL *xc = crl_x509(crl);
    if (!xc) return;
    if (is_aia) {
        AUTHORITY_INFO_ACCESS *aia = (AUTHORITY_INFO_ACCESS *)X509_CRL_get_ext_d2i(xc, NID_info_access, nullptr, nullptr);
        collect_aia_urls(aia, NID_ad_ca_issuers, out);
        AUTHORITY_INFO_ACCESS_free(aia);
    } else {
        STACK_OF(DIST_POINT) *dps = (STACK_OF(DIST_POINT) *)X509_CRL_get_ext_d2i(xc, ext_nid, nullptr, nullptr);
        collect_cdp_urls(dps, out);
        CRL_DIST_POINTS_free(dps);
    }
}

void collect_ctl_urls(const CTL_CONTEXT *ctl, bool next_update, UrlCollection &out)
{
    if (!ctl || !ctl->pCtlInfo) return;
    const char *want_oid = next_update ? "1.3.6.1.4.1.311.10.2" : "1.3.6.1.5.5.7.1.1";
    for (DWORD i = 0; i < ctl->pCtlInfo->cExtension; i++) {
        const EXT &ex = ctl->pCtlInfo->rgExtension[i];
        if (!ex.pszObjId || strcmp(ex.pszObjId, want_oid) != 0) continue;
        DWORD err = 0;
        if (next_update) {
            ALT_INFO *ai = (ALT_INFO *)decode_alloc(x509_type(12 /* X509_ALTERNATE_NAME */), ex.Value.pbData, ex.Value.cbData, &err);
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
            AIA *aia = (AIA *)decode_alloc(x509_type(30 /* X509_AUTHORITY_INFO_ACCESS */), ex.Value.pbData, ex.Value.cbData, &err);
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
bool ensure_dir_unix(const std::string &path)
{
    struct stat st;
    if (stat(path.c_str(), &st) == 0) return S_ISDIR(st.st_mode);
    size_t slash = path.find_last_of('/');
    if (slash != std::string::npos && slash > 0 && !ensure_dir_unix(path.substr(0, slash))) return false;
    return (mkdir(path.c_str(), 0700) == 0 || errno == EEXIST) && stat(path.c_str(), &st) == 0 && S_ISDIR(st.st_mode);
}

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

bool cache_read(const std::string &url, const FT *resync, std::vector<BYTE> &out)
{
    std::string p = cache_path_for_url(url);
    if (p.empty()) return false;
    struct stat st;
    if (lstat(p.c_str(), &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0 || (size_t)st.st_size > DEFAULT_MAX_BYTES)
        return false;
    if (resync && (resync->lo || resync->hi)) {
        /* Windows FILETIME of mtime: (unix_sec + 11644473600) * 10000000 */
        uint64_t mft = ((uint64_t)st.st_mtime + 11644473600ull) * 10000000ull;
        if (mft < ft64(*resync)) return false;
    }
    int fd = open(p.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return false;
    out.resize((size_t)st.st_size);
    size_t got = 0;
    while (got < out.size()) { ssize_t r = read(fd, out.data() + got, out.size() - got); if (r <= 0) break; got += (size_t)r; }
    close(fd);
    out.resize(got);
    return got == (size_t)st.st_size;
}

void cache_write(const std::string &url, const std::vector<BYTE> &data)
{
    std::string p = cache_path_for_url(url);
    if (p.empty()) return;
    size_t slash = p.find_last_of('/');
    if (slash == std::string::npos || !ensure_dir_unix(p.substr(0, slash))) return;
    BYTE rnd[4] = {}; RAND_bytes(rnd, sizeof rnd);
    char sfx[24];
    snprintf(sfx, sizeof sfx, ".tmp.%02x%02x%02x%02x", rnd[0], rnd[1], rnd[2], rnd[3]);
    std::string tmp = p + sfx;
    int fd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return;
    size_t pos = 0;
    while (pos < data.size()) { ssize_t r = write(fd, data.data() + pos, data.size() - pos); if (r <= 0) break; pos += (size_t)r; }
    close(fd);
    if (pos != data.size() || rename(tmp.c_str(), p.c_str()) != 0) unlink(tmp.c_str());
}

void cache_delete(const std::string &url)
{
    std::string p = cache_path_for_url(url);
    if (!p.empty()) unlink(p.c_str());
}

std::string percent_decode(const std::string &s)
{
    auto hv = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    std::string o; o.reserve(s.size());
    for (size_t i = 0; i < s.size(); i++) {
        if (s[i] == '%' && i + 2 < s.size()) {
            int hi = hv(s[i + 1]), lo = hv(s[i + 2]);
            if (hi >= 0 && lo >= 0) { o += (char)((hi << 4) | lo); i += 2; continue; }
        }
        o += s[i];
    }
    return o;
}

bool fetch_file_url(const std::string &url, size_t max_bytes, std::vector<BYTE> &out, DWORD &err_out)
{
    std::string p = url;
    if (!strncasecmp(p.c_str(), "file://", 7)) {
        p = p.substr(7);
        if (!strncasecmp(p.c_str(), "localhost/", 10)) p = p.substr(9);
        /* Strip leading slash before Windows drive letter: /C:/... -> C:/... */
        if (p.size() >= 3 && p[0] == '/' && isalpha((unsigned char)p[1]) && p[2] == ':') p = p.substr(1);
    }
    p = percent_decode(p);
    for (char &c : p) if (c == '/') c = '\\';
    char *u = tt_win_to_unix(p.c_str());
    if (!u) { err_out = ERROR_FILE_NOT_FOUND_; return false; }
    int fd = open(u, O_RDONLY | O_CLOEXEC);
    free(u);
    if (fd < 0) { err_out = ERROR_FILE_NOT_FOUND_; return false; }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0 || (size_t)st.st_size > max_bytes) {
        close(fd);
        err_out = ERROR_INVALID_DATA;
        return false;
    }
    out.resize((size_t)st.st_size);
    size_t got = 0;
    while (got < out.size()) { ssize_t r = read(fd, out.data() + got, out.size() - got); if (r <= 0) break; got += (size_t)r; }
    close(fd);
    out.resize(got);
    return true;
}

bool fetch_http_url(const std::string &url, DWORD timeout_ms, size_t max_bytes, std::vector<BYTE> &out, DWORD *http_status, DWORD &err_out)
{
    if (!tt_http_available()) { err_out = ERROR_INTERNET_CANNOT_CONNECT_; return false; }
    tt_http_req r;
    r.url = url;
    r.cookies = false;
    r.follow = true;
    long t = timeout_ms ? (long)timeout_ms : (long)DEFAULT_TIMEOUT_MS;
    r.connect_ms = t;
    r.recv_ms = t;
    r.total_ms = t;
    if (!tt_http_start(&r)) { err_out = ERROR_INTERNET_CANNOT_CONNECT_; return false; }
    if (!tt_http_wait_headers(&r)) {
        tt_http_err e = r.err;
        tt_http_stop(&r);
        err_out = (e == TT_HTTP_TIMEOUT) ? ERROR_INTERNET_TIMEOUT_ : ERROR_INTERNET_CANNOT_CONNECT_;
        return false;
    }
    if (http_status) *http_status = (DWORD)r.status;
    if (r.status != 200) {
        tt_http_stop(&r);
        err_out = ERROR_FILE_NOT_FOUND_;
        return false;
    }
    out.clear();
    char buf[8192];
    long got = 0;
    bool ok = true;
    while ((got = tt_http_read(&r, buf, sizeof buf, false)) > 0) {
        if (is_cancelled()) { ok = false; err_out = ERROR_CANCELLED_; break; }
        if (out.size() + (size_t)got > max_bytes) { ok = false; err_out = ERROR_INVALID_DATA; break; }
        out.insert(out.end(), (const BYTE *)buf, (const BYTE *)buf + got);
    }
    if (ok && got < 0) {
        ok = false;
        err_out = (r.err == TT_HTTP_TIMEOUT) ? ERROR_INTERNET_TIMEOUT_ : ERROR_INTERNET_CANNOT_CONNECT_;
    }
    tt_http_stop(&r);
    return ok;
}

/* Strip PEM armor if present, returning DER bytes */
bool maybe_pem_to_der(const std::vector<BYTE> &in, std::vector<BYTE> &der)
{
    if (in.size() > 15 && !memcmp(in.data(), "-----BEGIN ", 11)) {
        BIO *b = BIO_new_mem_buf(in.data(), (int)in.size());
        if (!b) return false;
        char *name = nullptr, *header = nullptr;
        unsigned char *data = nullptr;
        long len = 0;
        bool ok = PEM_read_bio(b, &name, &header, &data, &len) == 1 && data && len > 0;
        if (ok) der.assign(data, data + len);
        OPENSSL_free(name);
        OPENSSL_free(header);
        OPENSSL_free(data);
        BIO_free(b);
        return ok;
    }
    der = in;
    return true;
}

void *alloc_blob_array(const std::vector<BYTE> &data)
{
    auto build = [&](packer &pk) -> size_t {
        CRYPT_BLOB_ARRAY_ *arr = pk.alloc<CRYPT_BLOB_ARRAY_>();
        BLOB *bl = pk.alloc<BLOB>();
        BYTE *d = pk.bytes(data.data(), data.size());
        if (arr && bl) {
            arr->cBlob = 1;
            arr->rgBlob = bl;
            bl->cbData = (DWORD)data.size();
            bl->pbData = d;
        }
        return pk.pos;
    };
    packer sz{ nullptr, 0 };
    size_t need = build(sz);
    void *mem = heap_alloc(need);
    if (!mem) return nullptr;
    memset(mem, 0, need);
    packer pk{ (BYTE *)mem, need };
    build(pk);
    return mem;
}

bool decode_retrieved_object(const char *oid, DWORD flags, const std::vector<BYTE> &raw, void **ppvObject, DWORD &err_out)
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

    std::vector<BYTE> der;
    if (!maybe_pem_to_der(raw, der) || der.empty()) {
        err_out = E_ASN1_BADTAG;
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
            if (padd(st, 1, der.data(), (DWORD)der.size(), 4 /* REPLACE */, nullptr)) {
                *ppvObject = st;
                return true;
            }
            store_close(st);
            /* Try PKCS#7 certificate bag */
            BLOB b = { (DWORD)der.size(), der.data() };
            void *p7st = ((open_st_t)tt_builtin_lookup("crypt32", "CertOpenStore"))((const char *)5 /* PKCS7 */, 0x10001, 0, 0, &b);
            if (p7st) { *ppvObject = p7st; return true; }
            err_out = E_ASN1_BADTAG;
            return false;
        }
        auto pmk = (mk_cert_t)tt_builtin_lookup("crypt32", "CertCreateCertificateContext");
        const CERT_CONTEXT *cc = pmk(1, der.data(), (DWORD)der.size());
        if (cc) { *ppvObject = (void *)cc; return true; }
        /* Fallback: PKCS#7 cert bag -> return first cert */
        BLOB b = { (DWORD)der.size(), der.data() };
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
        err_out = E_ASN1_BADTAG;
        return false;
    }

    if (id == 2 /* CONTEXT_OID_CRL */) {
        if (multi) {
            void *st = store_new_memory();
            if (!st) { err_out = ERROR_NOT_ENOUGH_MEMORY; return false; }
            auto padd = (add_crl_t)tt_builtin_lookup("crypt32", "CertAddEncodedCRLToStore");
            if (padd(st, 1, der.data(), (DWORD)der.size(), 4, nullptr)) { *ppvObject = st; return true; }
            store_close(st);
            err_out = E_ASN1_BADTAG;
            return false;
        }
        auto pmk = (mk_crl_t)tt_builtin_lookup("crypt32", "CertCreateCRLContext");
        const CRL_CONTEXT *crl = pmk(1, der.data(), (DWORD)der.size());
        if (!crl) { err_out = E_ASN1_BADTAG; return false; }
        *ppvObject = (void *)crl;
        return true;
    }

    if (id == 3 /* CONTEXT_OID_CTL */) {
        if (multi) {
            void *st = store_new_memory();
            if (!st) { err_out = ERROR_NOT_ENOUGH_MEMORY; return false; }
            auto padd = (add_ctl_t)tt_builtin_lookup("crypt32", "CertAddEncodedCTLToStore");
            if (padd(st, 0x10001, der.data(), (DWORD)der.size(), 4, nullptr)) { *ppvObject = st; return true; }
            store_close(st);
            err_out = E_ASN1_BADTAG;
            return false;
        }
        auto pmk = (mk_ctl_t)tt_builtin_lookup("crypt32", "CertCreateCTLContext");
        const CTL_CONTEXT *ctl = pmk(0x10001, der.data(), (DWORD)der.size());
        if (!ctl) { err_out = E_ASN1_BADTAG; return false; }
        *ppvObject = (void *)ctl;
        return true;
    }

    if (id == 4 /* CONTEXT_OID_PKCS7 */) {
        BLOB b = { (DWORD)der.size(), der.data() };
        void *p7st = ((open_st_t)tt_builtin_lookup("crypt32", "CertOpenStore"))((const char *)5 /* CERT_STORE_PROV_PKCS7 */, 0x10001, 0, 0, &b);
        if (!p7st) { err_out = E_ASN1_BADTAG; return false; }
        *ppvObject = p7st;
        return true;
    }

    if (id == 5 /* CONTEXT_OID_CAPI2_ANY */) {
        void *st = store_new_memory();
        if (!st) { err_out = ERROR_NOT_ENOUGH_MEMORY; return false; }
        auto padd_c = (add_cert_t)tt_builtin_lookup("crypt32", "CertAddEncodedCertificateToStore");
        auto padd_r = (add_crl_t)tt_builtin_lookup("crypt32", "CertAddEncodedCRLToStore");
        auto padd_t = (add_ctl_t)tt_builtin_lookup("crypt32", "CertAddEncodedCTLToStore");
        if (padd_c(st, 1, der.data(), (DWORD)der.size(), 4, nullptr) ||
            padd_r(st, 1, der.data(), (DWORD)der.size(), 4, nullptr) ||
            padd_t(st, 0x10001, der.data(), (DWORD)der.size(), 4, nullptr)) {
            *ppvObject = st;
            return true;
        }
        store_close(st);
        BLOB b = { (DWORD)der.size(), der.data() };
        void *p7st = ((open_st_t)tt_builtin_lookup("crypt32", "CertOpenStore"))((const char *)5, 0x10001, 0, 0, &b);
        if (p7st) { *ppvObject = p7st; return true; }
        err_out = E_ASN1_BADTAG;
        return false;
    }

    err_out = E_NO_MATCH;
    return false;
}

bool crl_valid_at(const CRL_CONTEXT *crl, uint64_t when)
{
    if (!crl || !crl->pCrlInfo) return false;
    uint64_t tu = ft64(crl->pCrlInfo->ThisUpdate);
    uint64_t nu = ft64(crl->pCrlInfo->NextUpdate);
    if (tu && when < tu) return false;
    if (nu && when > nu) return false;
    return true;
}

/* Check if cert is revoked by crl: 0 = not revoked (valid CRL matches issuer), 1 = revoked, -1 = CRL not applicable */
int check_cert_against_crl(const CERT_CONTEXT *cert, const CRL_CONTEXT *crl, const CERT_CONTEXT *issuer, uint64_t when, DWORD *reason_out)
{
    if (!cert || !cert->pCertInfo || !crl || !crl->pCrlInfo) return -1;
    typedef BOOL (WINAPI *cmp_t)(DWORD, const BLOB *, const BLOB *);
    auto pcmp = (cmp_t)tt_builtin_lookup("crypt32", "CertCompareCertificateName");
    if (!pcmp || !pcmp(1, &cert->pCertInfo->Issuer, &crl->pCrlInfo->Issuer)) return -1;
    if (issuer && issuer->pCertInfo) {
        DWORD verr = 0;
        if (!verify_signed_blob(crl->pbCrlEncoded, crl->cbCrlEncoded, &issuer->pCertInfo->SubjectPublicKeyInfo, &verr))
            return -1;
    }
    if (!crl_valid_at(crl, when)) return -1;
    for (DWORD i = 0; i < crl->pCrlInfo->cCRLEntry; i++) {
        const CRL_ENTRY &e = crl->pCrlInfo->rgCRLEntry[i];
        if (e.SerialNumber.cbData == cert->pCertInfo->SerialNumber.cbData &&
            memcmp(e.SerialNumber.pbData, cert->pCertInfo->SerialNumber.pbData, e.SerialNumber.cbData) == 0) {
            if (reason_out) *reason_out = 0;
            return 1;
        }
    }
    return 0;
}

} // namespace

static WINAPI BOOL tt_CryptGetObjectUrl(const char *pszUrlOid, void *pvPara, DWORD dwFlags,
                                        CRYPT_URL_ARRAY_ *pUrlArray, DWORD *pcbUrlArray,
                                        CRYPT_URL_INFO_ *pUrlInfo, DWORD *pcbUrlInfo, void *pvReserved)
{
    (void)pvReserved;
    if (!pvPara || !pcbUrlArray || !tt_mem_readable(pcbUrlArray, sizeof *pcbUrlArray))
        return fail(ERROR_INVALID_PARAMETER);
    if (dwFlags && !(dwFlags & CRYPT_GET_URL_FROM_EXTENSION_)) {
        if (!(dwFlags & CRYPT_GET_URL_FROM_PROPERTY_)) return fail(E_NOT_FOUND);
        return fail(E_NOT_FOUND);
    }

    UrlCollection col;
    uintptr_t oid_id = (uintptr_t)pszUrlOid;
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
    default:
        return fail(ERROR_FILE_NOT_FOUND_);
    }

    if (col.urls.empty()) return fail(E_NOT_FOUND);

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
    DWORD need_arr = (DWORD)build_arr(sza);
    DWORD need_info = pcbUrlInfo ? (DWORD)build_info(szi) : 0;

    bool too_small = false;
    if (pUrlArray && *pcbUrlArray < need_arr) too_small = true;
    if (pcbUrlInfo && pUrlInfo && *pcbUrlInfo < need_info) too_small = true;

    if (too_small) {
        *pcbUrlArray = need_arr;
        if (pcbUrlInfo) *pcbUrlInfo = need_info;
        return fail(ERROR_MORE_DATA);
    }

    if (pUrlArray) {
        memset(pUrlArray, 0, need_arr);
        packer pk{ (BYTE *)pUrlArray, *pcbUrlArray };
        build_arr(pk);
    }
    *pcbUrlArray = need_arr;

    if (pcbUrlInfo) {
        if (pUrlInfo) {
            memset(pUrlInfo, 0, need_info);
            packer pk{ (BYTE *)pUrlInfo, *pcbUrlInfo };
            build_info(pk);
        }
        *pcbUrlInfo = need_info;
    }
    return TRUE;
}

static WINAPI BOOL tt_CryptRetrieveObjectByUrlW(const WCHAR *pszUrl, const char *pszObjectOid, DWORD dwRetrievalFlags,
                                                DWORD dwTimeout, void **ppvObject, HANDLE hAsyncRetrieve,
                                                void *pCredentials, void *pvVerify, CRYPT_RETRIEVE_AUX_INFO_ *pAuxInfo)
{
    (void)hAsyncRetrieve; (void)pCredentials; (void)pvVerify;
    if (ppvObject && tt_mem_readable(ppvObject, sizeof *ppvObject)) *ppvObject = nullptr;
    if (!pszUrl || !*pszUrl || !ppvObject || !tt_mem_readable(ppvObject, sizeof *ppvObject))
        return fail(ERROR_INVALID_PARAMETER);

    if (is_cancelled()) return fail(ERROR_CANCELLED_);

    std::string url = w2u(pszUrl);
    size_t max_bytes = DEFAULT_MAX_BYTES;
    const FT *resync = nullptr;
    DWORD *http_status_ptr = nullptr;
    if (pAuxInfo && tt_mem_readable(pAuxInfo, sizeof(DWORD))) {
        if (pAuxInfo->cbSize >= offsetof(CRYPT_RETRIEVE_AUX_INFO_, dwMaxUrlRetrievalByteCount) + sizeof(DWORD) &&
            tt_mem_readable(pAuxInfo, offsetof(CRYPT_RETRIEVE_AUX_INFO_, dwMaxUrlRetrievalByteCount) + sizeof(DWORD)) &&
            pAuxInfo->dwMaxUrlRetrievalByteCount)
            max_bytes = pAuxInfo->dwMaxUrlRetrievalByteCount;
        if (pAuxInfo->cbSize >= offsetof(CRYPT_RETRIEVE_AUX_INFO_, pftCacheResync) + sizeof(FT *) &&
            tt_mem_readable(pAuxInfo, offsetof(CRYPT_RETRIEVE_AUX_INFO_, pftCacheResync) + sizeof(FT *)) &&
            pAuxInfo->pftCacheResync && tt_mem_readable(pAuxInfo->pftCacheResync, sizeof(FT)))
            resync = pAuxInfo->pftCacheResync;
        if (pAuxInfo->cbSize >= offsetof(CRYPT_RETRIEVE_AUX_INFO_, dwHttpStatusCode) + sizeof(DWORD) &&
            tt_mem_readable(pAuxInfo, offsetof(CRYPT_RETRIEVE_AUX_INFO_, dwHttpStatusCode) + sizeof(DWORD)))
            http_status_ptr = &pAuxInfo->dwHttpStatusCode;
    }

    std::vector<BYTE> raw;
    DWORD err = 0;

    if (!strncasecmp(url.c_str(), "file://", 7)) {
        if (!fetch_file_url(url, max_bytes, raw, err)) return fail(err);
    } else if (!strncasecmp(url.c_str(), "http://", 7) || !strncasecmp(url.c_str(), "https://", 8)) {
        bool from_cache = false;
        if (!(dwRetrievalFlags & CRYPT_WIRE_ONLY_RETRIEVAL_)) {
            from_cache = cache_read(url, resync, raw);
        }
        if (!from_cache) {
            if (dwRetrievalFlags & CRYPT_CACHE_ONLY_RETRIEVAL_) return fail(ERROR_FILE_NOT_FOUND_);
            if (!fetch_http_url(url, dwTimeout, max_bytes, raw, http_status_ptr, err)) return fail(err);
            if (!(dwRetrievalFlags & CRYPT_DONT_CACHE_RESULT_)) cache_write(url, raw);
        }
    } else {
        return fail(ERROR_FILE_NOT_FOUND_);
    }

    if (!decode_retrieved_object(pszObjectOid, dwRetrievalFlags, raw, ppvObject, err))
        return fail(err);

    TT_TRACE("CryptRetrieveObjectByUrlW(%s, oid=%p, flags=%#x) -> OK (%zu bytes)\n", url.c_str(), pszObjectOid, dwRetrievalFlags, raw.size());
    return TRUE;
}

static WINAPI BOOL tt_CryptRetrieveObjectByUrlA(const char *pszUrl, const char *pszObjectOid, DWORD dwRetrievalFlags,
                                                DWORD dwTimeout, void **ppvObject, HANDLE hAsyncRetrieve,
                                                void *pCredentials, void *pvVerify, CRYPT_RETRIEVE_AUX_INFO_ *pAuxInfo)
{
    if (!pszUrl || !*pszUrl) return fail(ERROR_INVALID_PARAMETER);
    WCHAR *w = tt_acp2w(pszUrl, -1);
    if (!w) return fail(ERROR_NOT_ENOUGH_MEMORY);
    BOOL r = tt_CryptRetrieveObjectByUrlW(w, pszObjectOid, dwRetrievalFlags, dwTimeout, ppvObject, hAsyncRetrieve, pCredentials, pvVerify, pAuxInfo);
    free(w);
    return r;
}

static WINAPI BOOL tt_CryptInstallCancelRetrieval(PFN_CRYPT_CANCEL_RETRIEVAL_ pfnCancel, const void *pvArg, DWORD dwFlags, void *pvReserved)
{
    if (!pfnCancel || dwFlags || pvReserved) return fail(ERROR_INVALID_PARAMETER);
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
    if (ppvObject && tt_mem_readable(ppvObject, sizeof *ppvObject)) *ppvObject = nullptr;
    if (!pvPara || !ppvObject || !tt_mem_readable(ppvObject, sizeof *ppvObject))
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
    std::vector<BYTE> buf(cb);
    CRYPT_URL_ARRAY_ *arr = (CRYPT_URL_ARRAY_ *)buf.data();
    if (!tt_CryptGetObjectUrl(url_oid, pvPara, CRYPT_GET_URL_FROM_EXTENSION_, arr, &cb, nullptr, nullptr, nullptr))
        return FALSE;

    for (DWORD i = 0; i < arr->cUrl; i++) {
        void *obj = nullptr;
        if (tt_CryptRetrieveObjectByUrlW(arr->rgwszUrl[i], ctx_oid, dwFlags, dwTimeout, &obj, nullptr, pCredentials, nullptr, nullptr) && obj) {
            if (ctx_oid == (const char *)2 && !(dwFlags & CRYPT_DONT_CHECK_TIME_VALIDITY_)) {
                if (!crl_valid_at((const CRL_CONTEXT *)obj, when)) {
                    crl_free((const CRL_CONTEXT *)obj);
                    continue;
                }
            }
            *ppvObject = obj;
            return TRUE;
        }
    }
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
    if (!tt_CryptGetObjectUrl(url_oid, pvPara, CRYPT_GET_URL_FROM_EXTENSION_, nullptr, &cb, nullptr, nullptr, nullptr) || !cb)
        return TRUE;
    std::vector<BYTE> buf(cb);
    CRYPT_URL_ARRAY_ *arr = (CRYPT_URL_ARRAY_ *)buf.data();
    if (tt_CryptGetObjectUrl(url_oid, pvPara, CRYPT_GET_URL_FROM_EXTENSION_, arr, &cb, nullptr, nullptr, nullptr)) {
        for (DWORD i = 0; i < arr->cUrl; i++) {
            if (arr->rgwszUrl[i]) cache_delete(w2u(arr->rgwszUrl[i]));
        }
    }
    return TRUE;
}

static WINAPI BOOL tt_CertDllVerifyRevocation(DWORD dwEncodingType, DWORD dwRevType, DWORD cContext, void **rgpvContext,
                                              DWORD dwFlags, CERT_REVOCATION_PARA_ *pRevPara, CERT_REVOCATION_STATUS_ *pRevStatus)
{
    (void)dwEncodingType;
    if (!pRevStatus || !tt_mem_readable(pRevStatus, offsetof(CERT_REVOCATION_STATUS_, fHasFreshnessTime)) ||
        pRevStatus->cbSize < offsetof(CERT_REVOCATION_STATUS_, fHasFreshnessTime))
        return fail(ERROR_INVALID_PARAMETER);
    pRevStatus->dwIndex = 0;
    pRevStatus->dwError = 0;
    pRevStatus->dwReason = 0;
    if (dwRevType != 1 /* CERT_CONTEXT_REVOCATION_TYPE */) {
        pRevStatus->dwError = E_NO_REVOCATION_CHECK;
        return fail(E_NO_REVOCATION_CHECK);
    }
    if (cContext == 0) return TRUE;
    if (!rgpvContext || !tt_mem_readable(rgpvContext, cContext * sizeof(void *)))
        return fail(ERROR_INVALID_PARAMETER);

    const CERT_CONTEXT *issuer = (pRevPara && pRevPara->cbSize >= offsetof(CERT_REVOCATION_PARA_, cCertStore)) ? pRevPara->pIssuerCert : nullptr;
    void *crl_store = (pRevPara && pRevPara->cbSize >= offsetof(CERT_REVOCATION_PARA_, pftTimeToUse)) ? pRevPara->hCrlStore : nullptr;
    uint64_t when = (pRevPara && pRevPara->cbSize >= offsetof(CERT_REVOCATION_PARA_, dwUrlRetrievalTimeout) && pRevPara->pftTimeToUse)
                        ? ft64(*pRevPara->pftTimeToUse) : now_ft();
    DWORD timeout = (pRevPara && pRevPara->cbSize >= offsetof(CERT_REVOCATION_PARA_, fCheckFreshnessTime) && pRevPara->dwUrlRetrievalTimeout)
                        ? pRevPara->dwUrlRetrievalTimeout : DEFAULT_TIMEOUT_MS;

    for (DWORD i = 0; i < cContext; i++) {
        const CERT_CONTEXT *cert = (const CERT_CONTEXT *)rgpvContext[i];
        if (!cert) {
            pRevStatus->dwIndex = i;
            pRevStatus->dwError = E_INVALIDARG_;
            return fail(E_INVALIDARG_);
        }
        int verdict = -1;
        DWORD reason = 0;

        /* 1. Check supplied CRL store if any */
        if (crl_store) {
            for (const CRL_CONTEXT *crl : store_crls(crl_store)) {
                if (verdict < 0) verdict = check_cert_against_crl(cert, crl, issuer, when, &reason);
                crl_free(crl);
            }
        }
        /* 2. Check CRLs via CDP URLs if not yet determined */
        if (verdict < 0) {
            DWORD rflags = (dwFlags & 0x4 /* CERT_VERIFY_CACHE_ONLY_BASED_REVOCATION */) ? CRYPT_CACHE_ONLY_RETRIEVAL_ : 0;
            FT ft_when = ft_of(when);
            void *fetched = nullptr;
            if (tt_CryptGetTimeValidObject((const char *)3 /* TIME_VALID_OID_GET_CRL_FROM_CERT */, (void *)cert, issuer,
                                           &ft_when, rflags, timeout, &fetched, nullptr, nullptr) && fetched) {
                verdict = check_cert_against_crl(cert, (const CRL_CONTEXT *)fetched, issuer, when, &reason);
                crl_free((const CRL_CONTEXT *)fetched);
            }
        }

        if (verdict == 1) {
            pRevStatus->dwIndex = i;
            pRevStatus->dwError = E_REVOKED;
            pRevStatus->dwReason = reason;
            return fail(E_REVOKED);
        }
        if (verdict < 0) {
            pRevStatus->dwIndex = i;
            pRevStatus->dwError = E_REVOCATION_OFFLINE;
            return fail(E_REVOCATION_OFFLINE);
        }
    }
    return TRUE;
}

TT_EXPORTS("cryptnet", cryptnet,
    TT_X(CryptGetObjectUrl), TT_X(CryptRetrieveObjectByUrlA), TT_X(CryptRetrieveObjectByUrlW),
    TT_X(CryptInstallCancelRetrieval), TT_X(CryptUninstallCancelRetrieval), TT_X(CryptCancelAsyncRetrieval),
    TT_X(CryptGetTimeValidObject), TT_X(CryptFlushTimeValidObject), TT_X(CertDllVerifyRevocation))
