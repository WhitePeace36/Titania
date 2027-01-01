/*
 * crypt32 and private keys: CryptAcquireCertificatePrivateKey (CSP or NCrypt handles from a
 * certificate's key provider info or key context), CryptExportPublicKeyInfo(Ex), CryptSignCertificate,
 * CryptSignAndEncodeCertificate, CertCreateSelfSignCertificate and PKCS#12 (PFXImportCertStore,
 * PFXExportCertStore(Ex), PFXIsPFXBlob, PFXVerifyPassword) on OpenSSL. Imported keys go to a new key
 * container of the Enhanced RSA provider (RSA) or to the software KSP (EC keys, PKCS12_*_CNG_KSP).
 */
#include "crypt_int.h"
#include "util/filetime.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/peek_len.h"
#include "util/try_alloc.h"
#include "util/wipe.h"
#include <openssl/err.h>
#include <openssl/pkcs12.h>
#include <openssl/rand.h>
#include <openssl/ec.h>
#include <algorithm>

using namespace cr;

#define CK_API(dll, name) ({ static void *tt_slot_ = nullptr; tt_cached_builtin(&tt_slot_, "" dll, "" name); })

namespace {
constexpr DWORD ACQ_CACHE = 1, ACQ_USE_PROV_INFO = 2, ACQ_COMPARE_KEY = 4, ACQ_SILENT = 0x40, ACQ_ALLOW_NCRYPT = 0x10000, ACQ_PREFER_NCRYPT = 0x20000,
                ACQ_ONLY_NCRYPT = 0x40000, NCRYPT_KEY_SPEC = 0xFFFFFFFF;
typedef BOOL (WINAPI *getprop_t)(const CERT_CONTEXT *, DWORD, void *, DWORD *);
typedef BOOL (WINAPI *setprop_t)(const CERT_CONTEXT *, DWORD, DWORD, const void *);
typedef BOOL (WINAPI *acquire_t)(ULONG_PTR *, const WCHAR *, const WCHAR *, DWORD, DWORD);
typedef BOOL (WINAPI *release_t)(ULONG_PTR, DWORD);
typedef LONG (WINAPI *ncfree_t)(ULONG_PTR);
typedef LONG (WINAPI *translate_t)(ULONG_PTR *, ULONG_PTR *, ULONG_PTR, ULONG_PTR, DWORD, DWORD);
bool spki_matches(EVP_PKEY *k, const CERT_CONTEXT *c)
{
    CERT_CONTEXT cs{};
    CERT_INFO ci{};
    if (!c || !tt_peek_copy(&cs, c, sizeof cs) || !cs.pCertInfo || !tt_peek_copy(&ci, cs.pCertInfo, sizeof ci))
        return false;
    EVP_PKEY *cp = pkey_from_spki(&ci.SubjectPublicKeyInfo);
    bool eq = cp && EVP_PKEY_eq(k, cp) == 1;
    if (cp) EVP_PKEY_free(cp);
    return eq;
}
std::string guid_name()
{
    BYTE g[16]; RAND_bytes(g, 16);
    char b[40];
    snprintf(b, sizeof b, "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x", g[0], g[1], g[2], g[3], g[4], g[5], g[6], g[7], g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15]);
    return b;
}
/* the private key of a provider handle / NCrypt key (referenced) */
EVP_PKEY *key_of_handle(ULONG_PTR h, DWORD spec)
{
    if (ncrypt_is_key(h)) return ncrypt_key_pkey(h);
    if (capi_is_prov(h)) return capi_prov_key(h, spec ? spec : 1);
    return nullptr;
}
} // namespace

static WINAPI BOOL tt_CryptAcquireCertificatePrivateKey(const CERT_CONTEXT *c, DWORD flags, void *para, ULONG_PTR *out, DWORD *spec_out, BOOL *caller_free)
{
    (void)para;
    if (out) {
        if (!tt_mem_writable(out, sizeof *out)) return fail(E_ACCESS_VIOLATION);
        *out = 0;
    }
    if (!c || !out) return fail(E_INVALIDARG_);
    if (!tt_mem_readable(c, sizeof *c)) return fail(E_ACCESS_VIOLATION);
    if (spec_out && !tt_mem_writable(spec_out, sizeof *spec_out)) return fail(E_ACCESS_VIOLATION);
    if (caller_free && !tt_mem_writable(caller_free, sizeof *caller_free)) return fail(E_ACCESS_VIOLATION);
    DWORD ncmode = flags & (ACQ_ALLOW_NCRYPT | ACQ_PREFER_NCRYPT | ACQ_ONLY_NCRYPT);
    getprop_t getprop = (getprop_t)CK_API("crypt32", "CertGetCertificateContextProperty");
    /* a cached key context comes back as is (the certificate owns it) */
    BYTE kc[64]; DWORD kl = sizeof kc;
    if (!(flags & ACQ_USE_PROV_INFO) && getprop(c, 5 /* CERT_KEY_CONTEXT */, kc, &kl) && kl >= sizeof(KEY_CONTEXT)) {
        KEY_CONTEXT *k = (KEY_CONTEXT *)kc;
        bool is_nc = k->dwKeySpec == NCRYPT_KEY_SPEC;
        if (!is_nc || ncmode) {
            *out = k->hCryptProv;
            if (spec_out) *spec_out = k->dwKeySpec;
            if (caller_free) *caller_free = FALSE;
            return TRUE;
        }
    }
    std::vector<BYTE> kv;
    if (!cert_get_prop(c, 2, kv) || kv.size() < sizeof(KEY_PROV_INFO)) return fail(E_NO_KEY_PROPERTY);
    const KEY_PROV_INFO *kpi = (const KEY_PROV_INFO *)kv.data();
    bool machine = kpi->dwFlags & 0x20 /* CRYPT_MACHINE_KEYSET */;
    ULONG_PTR h = 0; DWORD spec = kpi->dwKeySpec, err = 0;
    if (kpi->dwProvType == 0) {   /* a CNG key */
        if (!ncmode) return fail(NTE_BAD_PROV_TYPE_);
        h = ncrypt_open_key(kpi->pwszProvName, kpi->pwszContainerName, kpi->dwKeySpec, machine ? 0x20 : 0, &err);
        if (!h) return fail(err);
        spec = NCRYPT_KEY_SPEC;
    } else {
        ULONG_PTR prov = 0;
        DWORD af = (machine ? 0x20 : 0) | ((flags & ACQ_SILENT) || (kpi->dwFlags & 0x40) ? 0x40 : 0);
        if (!((acquire_t)CK_API("advapi32", "CryptAcquireContextW"))(&prov, kpi->pwszContainerName, kpi->pwszProvName, kpi->dwProvType, af)) return FALSE;
        EVP_PKEY *k = capi_prov_key(prov, spec);
        if (!k) { ((release_t)CK_API("advapi32", "CryptReleaseContext"))(prov, 0); return fail(NTE_NO_KEY_); }
        EVP_PKEY_free(k);
        if (ncmode & (ACQ_PREFER_NCRYPT | ACQ_ONLY_NCRYPT)) {   /* the same key as an NCrypt handle */
            ULONG_PTR nk = 0;
            LONG r = ((translate_t)CK_API("ncrypt", "NCryptTranslateHandle"))(nullptr, &nk, prov, 0, spec, 0);
            ((release_t)CK_API("advapi32", "CryptReleaseContext"))(prov, 0);
            if (r) return fail((DWORD)r);
            h = nk; spec = NCRYPT_KEY_SPEC;
        } else h = prov;
    }
    if (flags & ACQ_COMPARE_KEY) {
        EVP_PKEY *k = key_of_handle(h, spec == NCRYPT_KEY_SPEC ? 0 : spec);
        bool ok = k && spki_matches(k, c);
        if (k) EVP_PKEY_free(k);
        if (!ok) {
            if (spec == NCRYPT_KEY_SPEC) ((ncfree_t)CK_API("ncrypt", "NCryptFreeObject"))(h); else ((release_t)CK_API("advapi32", "CryptReleaseContext"))(h, 0);
            return fail(0x80090015 /* NTE_BAD_PUBLIC_KEY */);
        }
    }
    if ((flags & ACQ_CACHE) || (kpi->dwFlags & 0x1 /* CERT_SET_KEY_CONTEXT_PROP_ID */)) {   /* the certificate keeps (and later releases) the handle */
        KEY_CONTEXT k = { sizeof(KEY_CONTEXT), h, spec };
        ((setprop_t)CK_API("crypt32", "CertSetCertificateContextProperty"))(c, 5, 0, &k);
        if (caller_free) *caller_free = FALSE;
    } else if (caller_free) *caller_free = TRUE;
    *out = h;
    if (spec_out) *spec_out = spec;
    tt_set_last_error(0);
    return TRUE;
}

/* ---- public key export ---- */
static BOOL spki_out(EVP_PKEY *k, SPKI *info, DWORD *len)
{
    std::vector<BYTE> der;
    if (!spki_of_pkey(k, der)) return fail(NTE_BAD_KEY_);
    DWORD err, size = 0;
    void *d = decode_alloc(x509_type(8), der.data(), der.size(), &err, &size);
    if (!d) return fail(err);
    /* repack with pointers into the caller's buffer */
    SPKI *s = (SPKI *)d;
    BOOL r = fill_out(info, len, [&](packer &pk) {
        SPKI *o = pk.alloc<SPKI>();
        char *oid = pk.str(s->Algorithm.pszObjId);
        BYTE *par = pk.bytes(s->Algorithm.Parameters.pbData, s->Algorithm.Parameters.cbData);
        BYTE *key = pk.bytes(s->PublicKey.pbData, s->PublicKey.cbData);
        if (o) { o->Algorithm.pszObjId = oid; o->Algorithm.Parameters = { s->Algorithm.Parameters.cbData, par }; o->PublicKey = { s->PublicKey.cbData, key, s->PublicKey.cUnusedBits }; }
        return pk.pos;
    });
    tt_heap_free(d);
    return r;
}
static WINAPI BOOL tt_CryptExportPublicKeyInfoEx(ULONG_PTR h, DWORD spec, DWORD enc, const char *oid, DWORD flags, void *aux, SPKI *info, DWORD *len)
{
    (void)oid; (void)flags; (void)aux;
    if (!h || !len) return fail(ERROR_INVALID_PARAMETER);
    if (!tt_mem_writable(len, sizeof *len)) return fail(E_ACCESS_VIOLATION);
    if ((enc & 0xFFFF) != 1) return fail(ERROR_FILE_NOT_FOUND);
    EVP_PKEY *k = nullptr;
    if (ncrypt_is_key(h)) k = ncrypt_key_pkey(h);
    else if (capi_is_prov(h)) { k = capi_prov_key(h, spec); if (!k) return fail(NTE_NO_KEY_); }
    else return fail(NTE_BAD_UID_);
    if (!k) return fail(NTE_BAD_KEY_);
    BOOL r = spki_out(k, info, len);
    EVP_PKEY_free(k);
    return r;
}
static WINAPI BOOL tt_CryptExportPublicKeyInfo(ULONG_PTR h, DWORD spec, DWORD enc, SPKI *info, DWORD *len) { return tt_CryptExportPublicKeyInfoEx(h, spec, enc, nullptr, 0, nullptr, info, len); }

/* ---- signing ---- */
namespace {
/* sign data with the key under the algorithm's digest; out little-endian (CryptoAPI order) */
bool sign_data(EVP_PKEY *k, const char *alg_oid, const BYTE *d, size_t n, std::vector<BYTE> &out, DWORD *err)
{
    const EVP_MD *md = md_of_oid(alg_oid);
    if (!md) { *err = NTE_BAD_ALGID_; return false; }
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    if (!c) { *err = 8 /* ERROR_NOT_ENOUGH_MEMORY */; return false; }
    size_t sl = 0;
    bool ok = EVP_DigestSignInit(c, NULL, md, NULL, k) == 1 && EVP_DigestSign(c, NULL, &sl, d, n) == 1;
    if (ok) { out.resize(sl); ok = EVP_DigestSign(c, out.data(), &sl, d, n) == 1; out.resize(sl); }
    EVP_MD_CTX_free(c);
    if (!ok) { *err = NTE_BAD_KEY_; return false; }
    std::reverse(out.begin(), out.end());
    return true;
}
}
static bool is_plain_hash_oid(const char *oid)
{
    return oid && (!strcmp(oid, "1.2.840.113549.2.5") || !strcmp(oid, "1.3.14.3.2.26") ||
                   !strcmp(oid, "2.16.840.1.101.3.4.2.1") || !strcmp(oid, "2.16.840.1.101.3.4.2.2") ||
                   !strcmp(oid, "2.16.840.1.101.3.4.2.3"));
}
static WINAPI BOOL tt_CryptSignCertificate(ULONG_PTR h, DWORD spec, DWORD enc, const BYTE *tbs, DWORD n, ALGID *alg, const void *extra, BYTE *sig, DWORD *len)
{
    (void)extra;
    if (!alg || !len) return fail(E_INVALIDARG_);
    if (!tt_mem_readable(alg, sizeof *alg) || !tt_mem_writable(len, sizeof *len)) return fail(E_ACCESS_VIOLATION);
    ALGID a;
    memcpy(&a, alg, sizeof a);
    if (!a.pszObjId) return fail(NTE_BAD_ALGID_);
    std::string oid;
    bool oom = false;
    if (!tt_peek_guest_astr(a.pszObjId, oid, false, &oom))
        return fail(oom ? ERROR_NOT_ENOUGH_MEMORY : E_ACCESS_VIOLATION);
    if (enc && (enc & 0xFFFF) != 1) return fail(ERROR_FILE_NOT_FOUND);
    if (n && (!tbs || !tt_mem_readable(tbs, n))) return fail(E_ACCESS_VIOLATION);
    if (!h && is_plain_hash_oid(oid.c_str())) {
        const EVP_MD *md = md_of_oid(oid.c_str());
        BYTE hbuf[EVP_MAX_MD_SIZE]; unsigned hl = 0;
        if (!md || EVP_Digest(tbs, n, hbuf, &hl, md, NULL) != 1) return fail(NTE_BAD_ALGID_);
        std::reverse(hbuf, hbuf + hl);
        return put_bytes(hbuf, hl, sig, len);
    }
    if (!h) return fail(ERROR_INVALID_PARAMETER);
    EVP_PKEY *k = key_of_handle(h, spec);
    if (!k) return fail(capi_is_prov(h) ? NTE_NO_KEY_ : ERROR_INVALID_HANDLE);
    std::vector<BYTE> s; DWORD err = 0;
    bool ok = sign_data(k, oid.c_str(), tbs, n, s, &err);
    EVP_PKEY_free(k);
    if (!ok) return fail(err);
    return put_bytes(s.data(), s.size(), sig, len);
}
static WINAPI BOOL tt_CryptSignAndEncodeCertificate(ULONG_PTR h, DWORD spec, DWORD enc, const char *type, const void *info, ALGID *alg, const void *extra, BYTE *out, DWORD *len)
{
    if (!alg || !len) return fail(E_INVALIDARG_);
    if (!tt_mem_readable(alg, sizeof *alg) || !tt_mem_writable(len, sizeof *len)) return fail(E_ACCESS_VIOLATION);
    ALGID a;
    memcpy(&a, alg, sizeof a);
    if ((enc & 0xFFFF) != 1 || !type) return fail(ERROR_FILE_NOT_FOUND);
    uintptr_t id = (uintptr_t)type;
    if (id != 2 && id != 3 && id != 4) return fail(ERROR_FILE_NOT_FOUND);
    if (!info) return fail(E_ACCESS_VIOLATION);
    std::vector<BYTE> tbs; DWORD err = 0;
    if (!encode(type, info, tbs, &err)) return fail(err);
    DWORD sl = 0;
    if (!tt_CryptSignCertificate(h, spec, enc, tbs.data(), (DWORD)tbs.size(), &a, extra, nullptr, &sl)) return FALSE;
    std::vector<BYTE> sig(sl);
    if (!tt_CryptSignCertificate(h, spec, enc, tbs.data(), (DWORD)tbs.size(), &a, extra, sig.data(), &sl)) return FALSE;
    SIGNED_CONTENT sc;
    sc.ToBeSigned = { (DWORD)tbs.size(), tbs.data() };
    sc.SignatureAlgorithm = a;
    sc.Signature = { sl, sig.data(), 0 };
    std::vector<BYTE> cert;
    if (!encode(x509_type(1), &sc, cert, &err)) return fail(err);
    return put_bytes(cert.data(), cert.size(), out, len);
}

/* CertCreateSelfSignCertificate: a v3 certificate for the key of the handle, of the key provider info,
 * or of a new key container (AT_SIGNATURE RSA key) */
struct SYSTEMTIME_ { WORD y, m, dow, d, h, mi, s, ms; };
static bool ft_of_st(const SYSTEMTIME_ *st, uint64_t *out)
{
    if (!st || st->y < 1601 || st->y > 30827 || st->m < 1 || st->m > 12 ||
        st->h > 23 || st->mi > 59 || st->s > 59 || st->ms > 999)
        return false;
    unsigned maxd = (unsigned)tt_days_in_month(st->y, st->m);
    if (st->d < 1 || st->d > maxd) return false;
    int64_t days = tt_days_from_civil(st->y, st->m, st->d) + 134774;
    if (days < 0) return false;
    *out = (uint64_t)(days * 86400 + st->h * 3600 + st->mi * 60 + st->s) * 10000000ull + (uint64_t)st->ms * 10000ull;
    return true;
}
static WINAPI const CERT_CONTEXT *tt_CertCreateSelfSignCertificate(ULONG_PTR h, BLOB *subject, DWORD flags, KEY_PROV_INFO *kpi, ALGID *alg, SYSTEMTIME_ *start, SYSTEMTIME_ *end, EXTS *exts)
{
    if (!subject) return (const CERT_CONTEXT *)(intptr_t)fail(E_INVALIDARG_);
    BLOB subj_snap{};
    if (!tt_peek_copy(&subj_snap, subject, sizeof subj_snap)) return (const CERT_CONTEXT *)(intptr_t)fail(E_ACCESS_VIOLATION);
    if (subj_snap.cbData && (!subj_snap.pbData || !tt_mem_readable(subj_snap.pbData, subj_snap.cbData)))
        return (const CERT_CONTEXT *)(intptr_t)fail(E_ACCESS_VIOLATION);
    KEY_PROV_INFO kpi_snap{};
    std::u16string kpi_cont, kpi_prov;
    if (kpi) {
        if (!tt_peek_copy(&kpi_snap, kpi, sizeof kpi_snap)) return (const CERT_CONTEXT *)(intptr_t)fail(E_ACCESS_VIOLATION);
        bool oom = false;
        if (kpi_snap.pwszContainerName) {
            if (!tt_peek_guest_wstr(kpi_snap.pwszContainerName, kpi_cont, false, &oom))
                return (const CERT_CONTEXT *)(intptr_t)fail(oom ? ERROR_NOT_ENOUGH_MEMORY : E_ACCESS_VIOLATION);
            kpi_snap.pwszContainerName = (WCHAR *)kpi_cont.c_str();
        }
        if (kpi_snap.pwszProvName) {
            if (!tt_peek_guest_wstr(kpi_snap.pwszProvName, kpi_prov, false, &oom))
                return (const CERT_CONTEXT *)(intptr_t)fail(oom ? ERROR_NOT_ENOUGH_MEMORY : E_ACCESS_VIOLATION);
            kpi_snap.pwszProvName = (WCHAR *)kpi_prov.c_str();
        }
        size_t kpi_pp_bytes = 0;
        if (kpi_snap.cProvParam && (!kpi_snap.rgProvParam || !tt::checked_mul((size_t)kpi_snap.cProvParam, sizeof(*kpi_snap.rgProvParam), &kpi_pp_bytes) ||
                                    !tt_mem_readable(kpi_snap.rgProvParam, kpi_pp_bytes)))
            return (const CERT_CONTEXT *)(intptr_t)fail(E_ACCESS_VIOLATION);
        kpi = &kpi_snap;
    }
    ALGID alg_snap{};
    if (alg) {
        if (!tt_peek_copy(&alg_snap, alg, sizeof alg_snap)) return (const CERT_CONTEXT *)(intptr_t)fail(E_ACCESS_VIOLATION);
        if (alg_snap.pszObjId && !tt_peek_len(alg_snap.pszObjId, nullptr))
            return (const CERT_CONTEXT *)(intptr_t)fail(E_ACCESS_VIOLATION);
        if (alg_snap.Parameters.cbData && (!alg_snap.Parameters.pbData || !tt_mem_readable(alg_snap.Parameters.pbData, alg_snap.Parameters.cbData)))
            return (const CERT_CONTEXT *)(intptr_t)fail(E_ACCESS_VIOLATION);
        alg = &alg_snap;
    }
    uint64_t nb_ft = 0, na_ft = 0;
    if (start) {
        SYSTEMTIME_ st_snap{};
        if (!tt_peek_copy(&st_snap, start, sizeof st_snap)) return (const CERT_CONTEXT *)(intptr_t)fail(E_ACCESS_VIOLATION);
        if (!ft_of_st(&st_snap, &nb_ft)) return (const CERT_CONTEXT *)(intptr_t)fail(E_INVALIDARG_);
    }
    if (end) {
        SYSTEMTIME_ en_snap{};
        if (!tt_peek_copy(&en_snap, end, sizeof en_snap)) return (const CERT_CONTEXT *)(intptr_t)fail(E_ACCESS_VIOLATION);
        if (!ft_of_st(&en_snap, &na_ft)) return (const CERT_CONTEXT *)(intptr_t)fail(E_INVALIDARG_);
    }
    std::vector<EXT> ext_vec;
    if (exts) {
        EXTS exts_snap{};
        if (!tt_peek_copy(&exts_snap, exts, sizeof exts_snap)) return (const CERT_CONTEXT *)(intptr_t)fail(E_ACCESS_VIOLATION);
        if (exts_snap.cExtension) {
            size_t ext_bytes = 0;
            if (!exts_snap.rgExtension || !tt::checked_mul((size_t)exts_snap.cExtension, sizeof(EXT), &ext_bytes) ||
                !tt_mem_readable(exts_snap.rgExtension, ext_bytes))
                return (const CERT_CONTEXT *)(intptr_t)fail(E_ACCESS_VIOLATION);
            if (!tt::try_vec_grow(ext_vec, exts_snap.cExtension))
                return (const CERT_CONTEXT *)(intptr_t)fail(ERROR_NOT_ENOUGH_MEMORY);
            ext_vec.resize(exts_snap.cExtension);
            if (!tt_peek_copy(ext_vec.data(), exts_snap.rgExtension, ext_bytes))
                return (const CERT_CONTEXT *)(intptr_t)fail(E_ACCESS_VIOLATION);
            for (const EXT &e : ext_vec) {
                if (!e.pszObjId || !tt_peek_len(e.pszObjId, nullptr))
                    return (const CERT_CONTEXT *)(intptr_t)fail(E_ACCESS_VIOLATION);
                if (e.Value.cbData && (!e.Value.pbData || !tt_mem_readable(e.Value.pbData, e.Value.cbData)))
                    return (const CERT_CONTEXT *)(intptr_t)fail(E_ACCESS_VIOLATION);
            }
        }
    }
    bool own_prov = false; DWORD spec = AT_SIGNATURE_DEFAULT;
    std::vector<WCHAR> cont, pname;
    KEY_PROV_INFO made = {};
    if (!h) {
        acquire_t acq = (acquire_t)CK_API("advapi32", "CryptAcquireContextW");
        if (kpi) {
            if (kpi->dwProvType == 0) {
                DWORD err = 0;
                h = ncrypt_open_key(kpi->pwszProvName, kpi->pwszContainerName, kpi->dwKeySpec, kpi->dwFlags & 0x20, &err);
                if (!h) return (const CERT_CONTEXT *)(intptr_t)fail(err);
            } else if (!acq(&h, kpi->pwszContainerName, kpi->pwszProvName, kpi->dwProvType, kpi->dwFlags & 0x60) &&
                       !acq(&h, kpi->pwszContainerName, kpi->pwszProvName, kpi->dwProvType, (kpi->dwFlags & 0x60) | 8 /* CRYPT_NEWKEYSET */)) {
                return nullptr;
            }
            spec = kpi->dwKeySpec ? kpi->dwKeySpec : AT_SIGNATURE_DEFAULT;
        } else {
            cont = u2w(guid_name());
            pname = u2w("Microsoft Strong Cryptographic Provider");
            if (!acq(&h, cont.data(), pname.data(), 1, 8 /* CRYPT_NEWKEYSET */)) return nullptr;
            made = { cont.data(), pname.data(), 1, 0, 0, nullptr, AT_SIGNATURE_DEFAULT };
            kpi = &made;
        }
        own_prov = true;
        if (capi_is_prov(h)) {
            EVP_PKEY *k = capi_prov_key(h, spec);
            if (!k) {   /* no key of this spec yet: make one */
                ULONG_PTR key = 0;
                if (!((BOOL (WINAPI *)(ULONG_PTR, DWORD, DWORD, ULONG_PTR *))CK_API("advapi32", "CryptGenKey"))(h, spec, (2048u << 16) | 1, &key)) { ((release_t)CK_API("advapi32", "CryptReleaseContext"))(h, 0); return nullptr; }
                ((BOOL (WINAPI *)(ULONG_PTR))CK_API("advapi32", "CryptDestroyKey"))(key);
            } else EVP_PKEY_free(k);
        }
    } else {
        if (kpi && kpi->dwKeySpec) spec = kpi->dwKeySpec;
        if (!kpi && !(flags & 2 /* CERT_CREATE_SELFSIGN_NO_KEY_INFO */) && capi_is_prov(h)) {
            /* Windows queries PP_CONTAINER/PP_NAME/PP_PROVTYPE to attach CERT_KEY_PROV_INFO_PROP_ID;
             * an ephemeral CRYPT_VERIFYCONTEXT handle has no container and fails unless NO_KEY_INFO is set. */
            typedef BOOL (WINAPI *gpp_t)(ULONG_PTR, DWORD, BYTE *, DWORD *, DWORD);
            gpp_t gpp = (gpp_t)CK_API("advapi32", "CryptGetProvParam");
            auto get_prov_str = [&](DWORD param, std::string &out) -> bool {
                DWORD len = 0;
                if (!gpp || !gpp(h, param, nullptr, &len, 0)) return false;
                if (len == 0) { out.clear(); return true; }
                size_t cap = 0;
                std::vector<char> buf;
                if (!tt::checked_add((size_t)len, (size_t)1u, &cap) || !tt::try_vec_grow(buf, cap)) {
                    tt_set_last_error(8 /* ERROR_NOT_ENOUGH_MEMORY */);
                    return false;
                }
                buf.assign(cap, 0);
                DWORD got = len;
                if (!gpp(h, param, (BYTE *)buf.data(), &got, 0)) return false;
                size_t slen = got < buf.size() ? (size_t)got : buf.size() - 1u;
                buf[slen] = 0;
                size_t out_len = strnlen(buf.data(), slen);
                if (!tt::try_str_reserve(out, out_len)) {
                    tt_set_last_error(8 /* ERROR_NOT_ENOUGH_MEMORY */);
                    return false;
                }
                out.assign(buf.data(), out_len);
                return true;
            };
            std::string cname, pname_a;
            if (!get_prov_str(6 /* PP_CONTAINER */, cname)) return nullptr;
            if (!get_prov_str(4 /* PP_NAME */, pname_a)) pname_a.clear();
            DWORD ptype = 1, ptlen = sizeof ptype;
            gpp(h, 16 /* PP_PROVTYPE */, (BYTE *)&ptype, &ptlen, 0);
            cont = u2w(cname);
            pname = u2w(pname_a);
            made = { cont.data(), pname[0] ? pname.data() : nullptr, ptype, 0, 0, nullptr, spec };
            kpi = &made;
        }
    }
    EVP_PKEY *k = key_of_handle(h, spec);
    auto cleanup = [&]() { if (own_prov) { if (ncrypt_is_key(h)) ((ncfree_t)CK_API("ncrypt", "NCryptFreeObject"))(h); else ((release_t)CK_API("advapi32", "CryptReleaseContext"))(h, 0); } };
    if (!k) { cleanup(); return (const CERT_CONTEXT *)(intptr_t)fail(NTE_NO_KEY_); }
    std::vector<BYTE> spki_der;
    spki_of_pkey(k, spki_der);
    DWORD err = 0;
    SPKI *spki = (SPKI *)decode_alloc(x509_type(8), spki_der.data(), spki_der.size(), &err);
    if (!spki) { EVP_PKEY_free(k); cleanup(); return (const CERT_CONTEXT *)(intptr_t)fail(err ? err : NTE_FAIL_); }
    BYTE serial[16]; RAND_bytes(serial, 16); serial[15] &= 0x7f;
    CERT_INFO ci; memset(&ci, 0, sizeof ci);
    ci.dwVersion = 2;
    ci.SerialNumber = { 16, serial };
    char sha256rsa[] = "1.2.840.113549.1.1.11", sha256ecdsa[] = "1.2.840.10045.4.3.2";
    ALGID def = { EVP_PKEY_is_a(k, "EC") ? sha256ecdsa : sha256rsa, { 0, nullptr } };
    ALGID sa = alg ? *alg : def;
    /* the TBS encoder writes empty parameters as absent, the outer one as NULL: make both say NULL */
    static BYTE asn_null[] = { 5, 0 };
    if (!sa.Parameters.cbData) sa.Parameters = { sizeof asn_null, asn_null };
    ci.SignatureAlgorithm = sa;
    ci.Issuer = subj_snap; ci.Subject = subj_snap;
    uint64_t now = now_ft();
    ci.NotBefore = ft_of(start ? nb_ft : now);
    ci.NotAfter = ft_of(end ? na_ft : ft64(ci.NotBefore) + 365ull * 86400 * 10000000);
    ci.SubjectPublicKeyInfo = *spki;
    if (!ext_vec.empty()) { ci.cExtension = (DWORD)ext_vec.size(); ci.rgExtension = ext_vec.data(); }
    std::vector<BYTE> tbs;
    bool ok = encode(x509_type(2), &ci, tbs, &err);
    std::vector<BYTE> sig;
    if (ok && !(flags & 1 /* CERT_CREATE_SELFSIGN_NO_SIGN */)) ok = sign_data(k, sa.pszObjId, tbs.data(), tbs.size(), sig, &err);
    tt_heap_free(spki);
    EVP_PKEY_free(k);
    std::vector<BYTE> cert;
    if (ok) {
        SIGNED_CONTENT sc = { { (DWORD)tbs.size(), tbs.data() }, sa, { (DWORD)sig.size(), sig.data(), 0 } };
        ok = encode(x509_type(1), &sc, cert, &err);
    }
    if (!ok) { cleanup(); return (const CERT_CONTEXT *)(intptr_t)fail(err); }
    const CERT_CONTEXT *c = cert_create(cert.data(), cert.size());
    if (c && kpi && !(flags & 2 /* CERT_CREATE_SELFSIGN_NO_KEY_INFO */)) ((setprop_t)CK_API("crypt32", "CertSetCertificateContextProperty"))(c, 2, 0, kpi);
    cleanup();
    return c;
}

/* ================================================================== PKCS#12 */
namespace {
bool pfx_parse(const BLOB *b, const WCHAR *pw, PKCS12 **out, std::u16string *pw_snap = nullptr)
{
    BLOB bl{};
    if (!b || !tt_peek_copy(&bl, b, sizeof bl)) return false;
    if (!bl.pbData || !bl.cbData || (sizeof(long) < 8 && bl.cbData > (DWORD)LONG_MAX)) return false;
    if (!tt_mem_readable(bl.pbData, bl.cbData)) return false;
    std::u16string pw_local;
    std::u16string &pw_dst = pw_snap ? *pw_snap : pw_local;
    tt_wipe_on_exit w_pw_local{ pw_local };
    if (pw && !tt_peek_guest_wstr(pw, pw_dst)) return false;
    std::vector<uint8_t> raw;
    if (!tt::try_vec_grow(raw, bl.cbData)) return false;
    raw.resize(bl.cbData);
    if (!tt_peek_copy(raw.data(), bl.pbData, bl.cbData)) return false;
    const unsigned char *p = raw.data();
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    /* Bind PKCS12 to the isolated legacy libctx so legacy RC2/3DES/SHA1 PFX blobs work without
     * polluting the process-wide default OSSL_LIB_CTX. */
    OSSL_LIB_CTX *lctx = cr::legacy_libctx();
    PKCS12 *p12 = lctx ? PKCS12_init_ex(NID_pkcs7_data, lctx, nullptr) : nullptr;
    if (lctx && !p12) return false;
    if (!d2i_PKCS12(&p12, &p, (long)bl.cbData)) { PKCS12_free(p12); return false; }
#else
    PKCS12 *p12 = d2i_PKCS12(NULL, &p, (long)bl.cbData);
    if (!p12) return false;
#endif
    *out = p12;
    return true;
}
/* the password as OpenSSL wants it; NULL and "" both stand for the empty password */
bool pfx_mac_ok(PKCS12 *p12, const WCHAR *pw, std::string &utf8, const char **use)
{
    utf8 = pw ? w2u(pw) : "";
    if (!PKCS12_mac_present(p12)) {
        /* MAC-less PFX: verify safe-bag decryption instead of blindly accepting any password */
        auto try_parse = [&](const char *p) {
            EVP_PKEY *k = nullptr; X509 *x = nullptr; STACK_OF(X509) *ca = nullptr;
            int ok = PKCS12_parse(p12, p, &k, &x, &ca);
            EVP_PKEY_free(k); X509_free(x); sk_X509_pop_free(ca, X509_free);
            if (!ok) ERR_clear_error();
            return ok != 0;
        };
        if (try_parse(utf8.c_str())) { *use = utf8.c_str(); return true; }
        if (utf8.empty() && try_parse(nullptr)) { *use = nullptr; return true; }
        return false;
    }
    if (PKCS12_verify_mac(p12, utf8.c_str(), -1)) { *use = utf8.c_str(); return true; }
    if (utf8.empty() && PKCS12_verify_mac(p12, NULL, 0)) { *use = nullptr; return true; }
    ERR_clear_error();
    return false;
}
}
static WINAPI BOOL tt_PFXIsPFXBlob(BLOB *b)
{
    PKCS12 *p12 = nullptr;
    if (!pfx_parse(b, nullptr, &p12)) { tt_set_last_error(0); return FALSE; }
    PKCS12_free(p12);
    return TRUE;
}
static WINAPI BOOL tt_PFXVerifyPassword(BLOB *b, const WCHAR *pw, DWORD flags)
{
    (void)flags;
    if (!b) return fail(ERROR_INVALID_PARAMETER);
    PKCS12 *p12 = nullptr;
    std::u16string pw_snap;
    tt_wipe_on_exit w_pw{ pw_snap };
    if (!pfx_parse(b, pw, &p12, &pw_snap)) return fail(E_BAD_ENCODE);
    std::string u; const char *use;
    tt_wipe_on_exit w_u{ u };
    BOOL r = pfx_mac_ok(p12, pw ? (const WCHAR *)pw_snap.c_str() : nullptr, u, &use);
    PKCS12_free(p12);
    return r;
}
static WINAPI void *tt_PFXImportCertStore(BLOB *b, const WCHAR *pw, DWORD flags)
{
    PKCS12 *p12 = nullptr;
    if (!b) return (void *)(intptr_t)fail(ERROR_INVALID_PARAMETER);
    std::u16string pw_snap;
    tt_wipe_on_exit w_pw{ pw_snap };
    if (!pfx_parse(b, pw, &p12, &pw_snap)) return (void *)(intptr_t)fail(E_BAD_ENCODE);
    /* a PFX without readable authenticated safes (just the outer header) is malformed, not a password matter */
    STACK_OF(PKCS7) *safes = PKCS12_unpack_authsafes(p12);
    if (!safes) { PKCS12_free(p12); return (void *)(intptr_t)fail(E_BAD_ENCODE); }
    sk_PKCS7_pop_free(safes, PKCS7_free);
    std::string u; const char *use = nullptr;
    tt_wipe_on_exit w_u{ u };
    if (!pfx_mac_ok(p12, pw ? (const WCHAR *)pw_snap.c_str() : nullptr, u, &use)) { PKCS12_free(p12); return (void *)(intptr_t)fail(86 /* ERROR_INVALID_PASSWORD */); }
    EVP_PKEY *key = nullptr; X509 *leaf = nullptr; STACK_OF(X509) *ca = nullptr;
    if (!PKCS12_parse(p12, use, &key, &leaf, &ca) &&
        !(u.empty() && PKCS12_parse(p12, use ? nullptr : "", &key, &leaf, &ca))) {
        PKCS12_free(p12);
        return (void *)(intptr_t)fail(86);
    }
    /* the friendly name of the bags */
    std::string friendly;
    if (leaf) { int l = 0; const unsigned char *a = X509_alias_get0(leaf, &l); if (a && l > 0) friendly.assign((const char *)a, (size_t)l); }
    PKCS12_free(p12);
    void *s = store_new_memory();
    typedef BOOL (WINAPI *addenc_t)(void *, DWORD, const BYTE *, DWORD, DWORD, const CERT_CONTEXT **);
    addenc_t addenc = (addenc_t)CK_API("crypt32", "CertAddEncodedCertificateToStore");
    const CERT_CONTEXT *lc = nullptr;
    auto add = [&](X509 *x, const CERT_CONTEXT **out) {
        unsigned char *d = NULL; int l = i2d_X509(x, &d);
        if (l > 0) addenc(s, 1, d, (DWORD)l, 4 /* ALWAYS */, out);
        OPENSSL_free(d);
    };
    if (leaf) add(leaf, &lc);
    for (int i = 0; ca && i < sk_X509_num(ca); i++) add(sk_X509_value(ca, i), nullptr);
    BOOL ok = TRUE;
    if (lc && !friendly.empty()) { std::vector<WCHAR> w = u2w(friendly); BLOB fb = { (DWORD)w.size() * 2, (BYTE *)w.data() }; ((setprop_t)CK_API("crypt32", "CertSetCertificateContextProperty"))(lc, 11, 0, &fb); }
    if (key && lc) {
        bool exportable = flags & 1, machine = flags & 0x20;
        bool cng = (flags & 0x300) || !EVP_PKEY_is_a(key, "RSA");
        std::vector<WCHAR> cont = u2w(guid_name());
        DWORD err = 0;
        if ((flags & 0x8000 /* PKCS12_NO_PERSIST_KEY */) && !cng) {
            /* the key lives only in this process: an ephemeral CryptoAPI key (CRYPT_VERIFYCONTEXT) as AT_KEYEXCHANGE in
             * the certificate's CERT_KEY_CONTEXT, which owns the provider (Windows; Wine's store.c) */
            ULONG_PTR prov = 0;
            if (((acquire_t)CK_API("advapi32", "CryptAcquireContextW"))(&prov, nullptr, nullptr, 24 /* PROV_RSA_AES */, 0xF0000000 /* CRYPT_VERIFYCONTEXT */) &&
                capi_import_pkey(prov, key, 1 /* AT_KEYEXCHANGE */, exportable, &err)) {
                KEY_CONTEXT kc = { sizeof kc, prov, 1 };
                if (((setprop_t)CK_API("crypt32", "CertSetCertificateContextProperty"))(lc, 5 /* CERT_KEY_CONTEXT_PROP_ID */, 0, &kc)) prov = 0;
                else { err = tt_get_last_error(); ok = FALSE; }
            } else ok = FALSE;
            if (prov) ((release_t)CK_API("advapi32", "CryptReleaseContext"))(prov, 0);
        } else if (flags & 0x8000 /* PKCS12_NO_PERSIST_KEY */) {
            /* CNG asked for (or not RSA): an NCrypt key handle on the certificate */
            ULONG_PTR prov = 0, nk = 0;
            typedef LONG (WINAPI *open_t)(ULONG_PTR *, const WCHAR *, DWORD);
            typedef LONG (WINAPI *imp_t)(ULONG_PTR, ULONG_PTR, const WCHAR *, void *, ULONG_PTR *, BYTE *, DWORD, DWORD);
            PKCS8_PRIV_KEY_INFO *p8 = EVP_PKEY2PKCS8(key);
            unsigned char *der = NULL; int l = p8 ? i2d_PKCS8_PRIV_KEY_INFO(p8, &der) : 0;
            PKCS8_PRIV_KEY_INFO_free(p8);
            std::vector<WCHAR> t = u2w("PKCS8_PRIVATEKEY");
            typedef LONG (WINAPI *set_t)(ULONG_PTR, const WCHAR *, BYTE *, DWORD, DWORD);
            std::vector<WCHAR> ep = u2w("Export Policy");
            DWORD pol = exportable ? 3 : 0;   /* CRYPT_EXPORTABLE: NCRYPT_ALLOW_EXPORT | NCRYPT_ALLOW_PLAINTEXT_EXPORT */
            if (l > 0 && !((open_t)CK_API("ncrypt", "NCryptOpenStorageProvider"))(&prov, nullptr, 0) &&
                !((imp_t)CK_API("ncrypt", "NCryptImportKey"))(prov, 0, t.data(), nullptr, &nk, der, (DWORD)l, 0x400 /* NCRYPT_DO_NOT_FINALIZE */) &&
                !((set_t)CK_API("ncrypt", "NCryptSetProperty"))(nk, ep.data(), (BYTE *)&pol, 4, 0) &&
                !((LONG (WINAPI *)(ULONG_PTR, DWORD))CK_API("ncrypt", "NCryptFinalizeKey"))(nk, 0)) {
                if (!((setprop_t)CK_API("crypt32", "CertSetCertificateContextProperty"))(lc, 78 /* CERT_NCRYPT_KEY_HANDLE_PROP_ID */, 0, (const void *)nk)) {
                    err = tt_get_last_error();
                    ((ncfree_t)CK_API("ncrypt", "NCryptFreeObject"))(nk);
                    ok = FALSE;
                }
            } else { if (nk) ((ncfree_t)CK_API("ncrypt", "NCryptFreeObject"))(nk); ok = FALSE; }
            if (der) { OPENSSL_cleanse(der, (size_t)l); OPENSSL_free(der); }
            if (prov) ((ncfree_t)CK_API("ncrypt", "NCryptFreeObject"))(prov);
        } else if (cng) {
            std::vector<WCHAR> pn = u2w("Microsoft Software Key Storage Provider");
            if (ncrypt_store_pkey(pn.data(), cont.data(), key, machine, exportable, &err)) {
                KEY_PROV_INFO k = { cont.data(), pn.data(), 0, machine ? 0x20u : 0u, 0, nullptr, 0 };
                ((setprop_t)CK_API("crypt32", "CertSetCertificateContextProperty"))(lc, 2, 0, &k);
            } else ok = FALSE;
        } else {
            /* PROV_RSA_AES (24) supports SHA-256 signing; PROV_RSA_FULL (1) only hashes MD5/SHA-1 */
            std::vector<WCHAR> pn = u2w("Microsoft Enhanced RSA and AES Cryptographic Provider");
            ULONG_PTR prov = 0;
            if (((acquire_t)CK_API("advapi32", "CryptAcquireContextW"))(&prov, cont.data(), pn.data(), 24, 8 | (machine ? 0x20 : 0)) &&
                capi_import_pkey(prov, key, 1 /* AT_KEYEXCHANGE */, exportable, &err)) {
                KEY_PROV_INFO k = { cont.data(), pn.data(), 24, machine ? 0x20u : 0u, 0, nullptr, 1 };
                ((setprop_t)CK_API("crypt32", "CertSetCertificateContextProperty"))(lc, 2, 0, &k);
            } else ok = FALSE;
            if (prov) ((release_t)CK_API("advapi32", "CryptReleaseContext"))(prov, 0);
        }
        if (!ok && !err) err = NTE_FAIL_;
        if (!ok) tt_set_last_error(err);
    }
    if (lc) cert_free(lc);
    EVP_PKEY_free(key); X509_free(leaf); sk_X509_pop_free(ca, X509_free);
    if (!ok) { store_close(s); return nullptr; }
    return s;
}
static WINAPI BOOL tt_PFXExportCertStoreEx(void *store, BLOB *out, const WCHAR *pw, void *res, DWORD flags)
{
    (void)res;
    if (!out || (flags & ~0x33F7u)) return fail(ERROR_INVALID_PARAMETER);
    if (!tt_mem_writable(out, sizeof *out)) return fail(E_ACCESS_VIOLATION);
    std::u16string pw_snap;
    tt_wipe_on_exit w_pw{ pw_snap };
    bool oom = false;
    if (pw && !tt_peek_guest_wstr(pw, pw_snap, false, &oom))
        return fail(oom ? ERROR_NOT_ENOUGH_MEMORY : E_ACCESS_VIOLATION);
    if (!store_is(store)) return fail(store ? E_INVALIDARG_ : ERROR_INVALID_PARAMETER);
    std::string u = pw ? w2u((const WCHAR *)pw_snap.c_str()) : "";
    tt_wipe_on_exit w_u{ u };
    std::vector<const CERT_CONTEXT *> certs = store_certs(store);
    EVP_PKEY *key = nullptr; X509 *keycert = nullptr;
    STACK_OF(X509) *ca = sk_X509_new_null();
    std::string friendly;
    BOOL ok = TRUE; DWORD err = 0;
    for (const CERT_CONTEXT *c : certs) {
        X509 *x = cert_x509(c);
        bool has_key = false;
        if ((flags & 4 /* EXPORT_PRIVATE_KEYS */) && !keycert) {
            ULONG_PTR h = 0; DWORD spec = 0; BOOL fr = FALSE;
            if (tt_CryptAcquireCertificatePrivateKey(c, ACQ_ALLOW_NCRYPT | ACQ_SILENT, nullptr, &h, &spec, &fr)) {
                bool exportable;
                if (spec == NCRYPT_KEY_SPEC) {
                    DWORD pol = 0, r = 0;
                    std::vector<WCHAR> pn = u2w("Export Policy");
                    /* NCRYPT_ALLOW_EXPORT_FLAG: the PFX holds the key encrypted (bug: asked for plaintext export) */
                    exportable = !((LONG (WINAPI *)(ULONG_PTR, const WCHAR *, BYTE *, DWORD, DWORD *, DWORD))CK_API("ncrypt", "NCryptGetProperty"))(h, pn.data(), (BYTE *)&pol, 4, &r, 0) && (pol & 1);
                } else {
                    ULONG_PTR uk = 0; DWORD perm = 0, pl = 4;
                    exportable = ((BOOL (WINAPI *)(ULONG_PTR, DWORD, ULONG_PTR *))CK_API("advapi32", "CryptGetUserKey"))(h, spec, &uk) &&
                                 ((BOOL (WINAPI *)(ULONG_PTR, DWORD, BYTE *, DWORD *, DWORD))CK_API("advapi32", "CryptGetKeyParam"))(uk, 6 /* KP_PERMISSIONS */, (BYTE *)&perm, &pl, 0) && (perm & 4);
                    if (uk) ((BOOL (WINAPI *)(ULONG_PTR))CK_API("advapi32", "CryptDestroyKey"))(uk);
                }
                if (exportable) { key = key_of_handle(h, spec == NCRYPT_KEY_SPEC ? 0 : spec); has_key = key != nullptr; }
                else if (flags & 2 /* REPORT_NOT_ABLE_TO_EXPORT_PRIVATE_KEY */) { ok = FALSE; err = NTE_BAD_KEY_; }
                if (fr) { if (spec == NCRYPT_KEY_SPEC) ((ncfree_t)CK_API("ncrypt", "NCryptFreeObject"))(h); else ((release_t)CK_API("advapi32", "CryptReleaseContext"))(h, 0); }
            } else if (flags & 1 /* REPORT_NO_PRIVATE_KEY */) { ok = FALSE; err = NTE_NO_KEY_; }
        }
        if (has_key) {
            keycert = x;
            std::vector<BYTE> fn;
            if (cert_get_prop(c, 11, fn) && fn.size() >= 2) {
                size_t wc = fn.size() / 2;
                const WCHAR *wp = (const WCHAR *)fn.data();
                while (wc > 0 && wp[wc - 1] == 0) wc--;
                if (wc > 0) {
                    tt::U8 fu(wp, (int)wc);
                    if (fu.c_str()) friendly = fu.c_str();
                }
            }
        } else if (x) sk_X509_push(ca, x);
    }
    std::vector<BYTE> der;
    struct CleanseVec {
        std::vector<BYTE> &v;
        ~CleanseVec() { if (!v.empty()) OPENSSL_cleanse(v.data(), v.size()); }
    } w_der{ der };
    if (ok) {
        PKCS12 *p12 = nullptr;
        if (!key && !keycert && sk_X509_num(ca) == 0) {
            /* Empty store: build a valid empty PKCS#12 structure as Windows does */
            p12 = PKCS12_init(NID_pkcs7_data);
            STACK_OF(PKCS7) *empty_safes = sk_PKCS7_new_null();
            if (p12 && empty_safes && PKCS12_pack_authsafes(p12, empty_safes)) {
                PKCS12_set_mac(p12, u.c_str(), -1, nullptr, 0, PKCS12_DEFAULT_ITER, nullptr);
            } else { PKCS12_free(p12); p12 = nullptr; }
            sk_PKCS7_free(empty_safes);
        } else {
            p12 = PKCS12_create(u.c_str(), friendly.empty() ? nullptr : friendly.c_str(), key, keycert, ca,
                                NID_aes_256_cbc, NID_aes_256_cbc, PKCS12_DEFAULT_ITER, PKCS12_DEFAULT_ITER, 0);
        }
        unsigned char *d = NULL; int l = p12 ? i2d_PKCS12(p12, &d) : 0;
        if (l > 0 && d) {
            if (tt::try_vec_grow(der, (size_t)l)) der.assign(d, d + l);
            else { ok = FALSE; err = 8 /* ERROR_NOT_ENOUGH_MEMORY */; }
        } else { ok = FALSE; err = NTE_FAIL_; }
        if (d) { if (l > 0) OPENSSL_cleanse(d, (size_t)l); OPENSSL_free(d); }
        PKCS12_free(p12);
    }
    sk_X509_free(ca);
    if (key) EVP_PKEY_free(key);
    for (auto *c : certs) cert_free(c);
    if (!ok) return fail(err);
    BLOB ob{};
    if (!tt_peek_copy(&ob, out, sizeof ob)) return fail(E_ACCESS_VIOLATION);
    if (der.size() > UINT32_MAX) return fail(NTE_FAIL_);
    DWORD dsz = (DWORD)der.size();
    if (!ob.pbData) return tt_poke(&out->cbData, dsz) ? TRUE : fail(E_ACCESS_VIOLATION);
    if (ob.cbData < dsz) {
        if (!tt_poke(&out->cbData, dsz)) return fail(E_ACCESS_VIOLATION);
        return fail(0 /* ERROR_SUCCESS on Win11 */);
    }
    if (dsz && !tt_mem_writable(ob.pbData, dsz)) return fail(E_ACCESS_VIOLATION);
    if (dsz && !tt_poke_copy(ob.pbData, der.data(), dsz)) return fail(E_ACCESS_VIOLATION);
    if (!tt_poke(&out->cbData, dsz)) return fail(E_ACCESS_VIOLATION);
    return TRUE;
}
static WINAPI BOOL tt_PFXExportCertStore(void *store, BLOB *out, const WCHAR *pw, DWORD flags) { return tt_PFXExportCertStoreEx(store, out, pw, nullptr, flags); }

TT_EXPORTS("crypt32", crypt32_keys,
    TT_X(CryptAcquireCertificatePrivateKey), TT_X(CryptExportPublicKeyInfoEx), TT_X(CryptExportPublicKeyInfo), TT_X(CryptSignCertificate),
    TT_X(CryptSignAndEncodeCertificate), TT_X(CertCreateSelfSignCertificate), TT_X(PFXIsPFXBlob), TT_X(PFXVerifyPassword),
    TT_X(PFXImportCertStore), TT_X(PFXExportCertStoreEx), TT_X(PFXExportCertStore))
