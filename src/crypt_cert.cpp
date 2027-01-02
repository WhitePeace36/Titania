/*
 * crypt32 certificate helpers: names (CertGetNameString), searches (CertFind*InStore, issuer and
 * subject lookups), comparisons, extensions and key usage, CRL lookups for a certificate,
 * certificate hashes and signatures (CryptHashCertificate(2), CryptHashPublicKeyInfo,
 * CryptVerifyCertificateSignature(Ex)) and public key import (CryptImportPublicKeyInfo(Ex/Ex2)).
 */
#include "crypt_int.h"
#include "nls.h"
#include "util/ascii.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/try_alloc.h"
#include <limits.h>
#include <openssl/rsa.h>
#include <openssl/ec.h>
#include <openssl/core_names.h>
#include <algorithm>
#include <wctype.h>

using namespace cr;

#define CC_API(dll, name) ({ static void *tt_slot_ = nullptr; tt_cached_builtin(&tt_slot_, "" dll, "" name); })

namespace {
typedef const CERT_CONTEXT *(WINAPI *enum_cert_t)(void *, const CERT_CONTEXT *);
typedef const CRL_CONTEXT *(WINAPI *enum_crl_t)(void *, const CRL_CONTEXT *);
typedef const CTL_CONTEXT *(WINAPI *enum_ctl_t)(void *, const CTL_CONTEXT *);
typedef BOOL (WINAPI *getprop_t)(const void *, DWORD, void *, DWORD *);
/* function-local statics are not thread-safe here: cache with atomics */
enum_cert_t enum_certs()
{
    return (enum_cert_t)CC_API("crypt32", "CertEnumCertificatesInStore");
}
bool get_prop(const CERT_CONTEXT *c, DWORD id, std::vector<BYTE> &v) { return cert_get_prop(c, id, v); }
bool blob_eq(const BLOB &a, const BLOB &b)
{
    return a.cbData == b.cbData && (!a.cbData || (a.pbData && b.pbData &&
           tt_mem_readable(a.pbData, a.cbData) && tt_mem_readable(b.pbData, b.cbData) &&
           !memcmp(a.pbData, b.pbData, a.cbData)));
}
/* Canonical X.509 Name comparison (RFC 5280 via OpenSSL X509_NAME_cmp), with byte-exact fast path.
 * Ensures CertCompareCertificateName / CertGetSubjectCertificateFromStore match OpenSSL's PKCS#7
 * signer resolution even across PrintableString/UTF8String, case, or whitespace differences. */
static bool canon_append_utf8(tt::TryBuf &out, uint32_t cp)
{
    BYTE b[4];
    size_t n = 0;
    if (cp < 0x80) { b[0] = (BYTE)cp; n = 1; }
    else if (cp < 0x800) { b[0] = (BYTE)(0xC0 | (cp >> 6)); b[1] = (BYTE)(0x80 | (cp & 0x3F)); n = 2; }
    else if (cp < 0x10000) { b[0] = (BYTE)(0xE0 | (cp >> 12)); b[1] = (BYTE)(0x80 | ((cp >> 6) & 0x3F)); b[2] = (BYTE)(0x80 | (cp & 0x3F)); n = 3; }
    else if (cp <= 0x10FFFF) { b[0] = (BYTE)(0xF0 | (cp >> 18)); b[1] = (BYTE)(0x80 | ((cp >> 12) & 0x3F)); b[2] = (BYTE)(0x80 | ((cp >> 6) & 0x3F)); b[3] = (BYTE)(0x80 | (cp & 0x3F)); n = 4; }
    else return false;
    return out.append(b, n);
}

static bool canon_dir_string(const tlv &val, tt::TryBuf &out, size_t *off_out, size_t *len_out)
{
    /* Convert DirectoryString (UTF8/Printable/T61/BMP/Universal) to UTF-8 with RFC 5280 / OpenSSL canonicalization:
     * trim leading/trailing ASCII spaces, collapse internal ASCII whitespace to single ' ', ASCII lowercase. */
    tt::TryBuf utf8;
    if (val.tag == 0x1E /* BMPString */) {
        if (val.len & 1u) return false;
        for (size_t i = 0; i < val.len; i += 2) {
            uint32_t cp = ((uint32_t)val.v[i] << 8) | val.v[i + 1];
            if (cp >= 0xD800 && cp <= 0xDBFF && i + 3 < val.len) {
                uint32_t lo = ((uint32_t)val.v[i + 2] << 8) | val.v[i + 3];
                if (lo >= 0xDC00 && lo <= 0xDFFF) { cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00); i += 2; }
            }
            if (!canon_append_utf8(utf8, cp)) return false;
        }
    } else if (val.tag == 0x1C /* UniversalString */) {
        if (val.len & 3u) return false;
        for (size_t i = 0; i < val.len; i += 4) {
            uint32_t cp = ((uint32_t)val.v[i] << 24) | ((uint32_t)val.v[i + 1] << 16) |
                          ((uint32_t)val.v[i + 2] << 8) | val.v[i + 3];
            if (!canon_append_utf8(utf8, cp)) return false;
        }
    } else if (val.tag == 0x14 /* T61String: Latin-1 as OpenSSL ASN1_STRING_to_UTF8 */) {
        for (size_t i = 0; i < val.len; i++) {
            if (!canon_append_utf8(utf8, val.v[i])) return false;
        }
    } else {
        if (!utf8.append(val.v, val.len)) return false;
    }
    const BYTE *p = (const BYTE *)utf8.data();
    size_t n = utf8.size();
    auto is_sp = [](BYTE c) { return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v'; };
    size_t i = 0;
    while (i < n && is_sp(p[i])) i++;
    while (n > i && is_sp(p[n - 1])) n--;
    *off_out = out.size();
    BYTE chunk[2048];
    size_t cn = 0;
    bool prev_sp = false;
    for (; i < n; i++) {
        BYTE c = p[i];
        if (is_sp(c)) {
            if (prev_sp) continue;
            prev_sp = true;
            c = ' ';
        } else {
            prev_sp = false;
            c = (BYTE)tt_ascii_tolower(c);
        }
        chunk[cn++] = c;
        if (cn == sizeof chunk) {
            if (!out.append(chunk, cn)) return false;
            cn = 0;
        }
    }
    if (cn && !out.append(chunk, cn)) return false;
    *len_out = out.size() - *off_out;
    return true;
}

static bool is_dir_str_tag(BYTE tag)
{
    return tag == 0x0C || tag == 0x13 || tag == 0x14 || tag == 0x1C || tag == 0x1E;
}

static bool name_eq_canon_der(const BLOB &a, const BLOB &b)
{
    tlv sa, sb;
    DWORD err = 0;
    if (!der_read(a.pbData, a.cbData, sa, &err) || sa.tag != 0x30 || sa.total != a.cbData) return false;
    if (!der_read(b.pbData, b.cbData, sb, &err) || sb.tag != 0x30 || sb.total != b.cbData) return false;
    der_reader ra(sa.v, sa.len), rb(sb.v, sb.len);
    struct Atv {
        const BYTE *oid;
        size_t oid_len;
        bool dir_str;
        BYTE tag;
        const BYTE *raw;
        size_t val_off;
        size_t val_len;
    };
    auto parse_rdn = [](const tlv &rdn, tt::TryBuf &atvs, tt::TryBuf &pool) -> bool {
        atvs = {};
        pool = {};
        der_reader rr(rdn.v, rdn.len);
        tlv seq, oid, val;
        while (rr.more()) {
            if (!rr.expect(0x30, seq)) return false;
            der_reader rs(seq.v, seq.len);
            if (!rs.expect(0x06, oid) || !rs.next(val) || rs.more()) return false;
            Atv at{};
            at.oid = oid.v;
            at.oid_len = oid.len;
            at.dir_str = is_dir_str_tag(val.tag);
            at.tag = val.tag;
            if (at.dir_str) {
                if (!canon_dir_string(val, pool, &at.val_off, &at.val_len)) return false;
            } else {
                at.raw = val.v;
                at.val_len = val.len;
            }
            if (!atvs.append(&at, sizeof at)) return false;
        }
        return true;
    };
    auto val_ptr = [](const Atv &x, const tt::TryBuf &pool) -> const BYTE * {
        return x.dir_str ? ((const BYTE *)pool.data() + x.val_off) : x.raw;
    };
    auto sort_rdn = [&](Atv *arr, size_t cnt, const tt::TryBuf &pool) {
        std::sort(arr, arr + cnt, [&](const Atv &x, const Atv &y) {
            size_t mo = std::min(x.oid_len, y.oid_len);
            int c = mo ? memcmp(x.oid, y.oid, mo) : 0;
            if (c != 0) return c < 0;
            if (x.oid_len != y.oid_len) return x.oid_len < y.oid_len;
            if (x.dir_str != y.dir_str) return x.dir_str < y.dir_str;
            if (!x.dir_str && x.tag != y.tag) return x.tag < y.tag;
            size_t mv = std::min(x.val_len, y.val_len);
            c = mv ? memcmp(val_ptr(x, pool), val_ptr(y, pool), mv) : 0;
            if (c != 0) return c < 0;
            return x.val_len < y.val_len;
        });
    };
    while (ra.more() && rb.more()) {
        tlv rdna, rdnb;
        if (!ra.expect(0x31, rdna) || !rb.expect(0x31, rdnb)) return false;
        tt::TryBuf atva, atvb, poola, poolb;
        if (!parse_rdn(rdna, atva, poola) || !parse_rdn(rdnb, atvb, poolb)) return false;
        size_t cnt = atva.size() / sizeof(Atv);
        if (cnt != atvb.size() / sizeof(Atv)) return false;
        Atv *va = (Atv *)atva.data();
        Atv *vb = (Atv *)atvb.data();
        if (cnt > 1) {
            sort_rdn(va, cnt, poola);
            sort_rdn(vb, cnt, poolb);
        }
        for (size_t i = 0; i < cnt; i++) {
            if (va[i].oid_len != vb[i].oid_len || (va[i].oid_len && memcmp(va[i].oid, vb[i].oid, va[i].oid_len)))
                return false;
            if (va[i].dir_str != vb[i].dir_str) return false;
            if (!va[i].dir_str && va[i].tag != vb[i].tag) return false;
            if (va[i].val_len != vb[i].val_len ||
                (va[i].val_len && memcmp(val_ptr(va[i], poola), val_ptr(vb[i], poolb), va[i].val_len)))
                return false;
        }
    }
    return !ra.more() && !rb.more();
}
} // namespace
namespace cr {
bool name_eq_canon(const BLOB &a, const BLOB &b)
{
    tt::TryBuf ab, bb;
    if (a.cbData) {
        if (!a.pbData || !ab.resize(a.cbData) || !tt_probe_peek_copy(ab.bytes(), a.pbData, a.cbData)) return false;
    }
    if (b.cbData) {
        if (!b.pbData || !bb.resize(b.cbData) || !tt_probe_peek_copy(bb.bytes(), b.pbData, b.cbData)) return false;
    }
    BLOB sa = { a.cbData, a.cbData ? ab.bytes() : nullptr };
    BLOB sb = { b.cbData, b.cbData ? bb.bytes() : nullptr };
    if (sa.cbData == sb.cbData && (!sa.cbData || !memcmp(sa.pbData, sb.pbData, sa.cbData))) return true;
    if (!sa.cbData || !sb.cbData) return false;
    if (sa.cbData <= 0x100000 && sb.cbData <= 0x100000) {
        const unsigned char *pa = sa.pbData, *pb = sb.pbData;
        X509_NAME *na = d2i_X509_NAME(nullptr, &pa, (long)sa.cbData);
        if (!na) return false;
        if ((size_t)(pa - sa.pbData) != sa.cbData) { X509_NAME_free(na); return false; }
        X509_NAME *nb = d2i_X509_NAME(nullptr, &pb, (long)sb.cbData);
        if (!nb) { X509_NAME_free(na); return false; }
        bool eq = (size_t)(pb - sb.pbData) == sb.cbData && X509_NAME_cmp(na, nb) == 0;
        X509_NAME_free(na);
        X509_NAME_free(nb);
        return eq;
    }
    /* OpenSSL enforces internal X509_NAME_MAX (1 MiB) inside d2i_X509_NAME; handle larger names directly */
    return name_eq_canon_der(sa, sb);
}
} // namespace cr
namespace {
bool name_eq(const BLOB &a, const BLOB &b) { return cr::name_eq_canon(a, b); }
bool find_ext(const CERT_INFO *ci, const char *oid, EXT *out)
{
    if (!ci || !out) return false;
    DWORD cext = ci->cExtension;
    const EXT *rg = ci->rgExtension;
    if (!cext || !rg) return false;
    size_t eb = 0;
    if (!tt::checked_mul((size_t)cext, sizeof(EXT), &eb) || !tt_mem_readable(rg, eb)) return false;
    for (DWORD i = 0; i < cext; i++) {
        EXT ext{};
        std::string eoid;
        if (!tt_peek_copy(&ext, &rg[i], sizeof ext)) return false;
        if (ext.pszObjId && tt_peek_guest_astr(ext.pszObjId, eoid) && eoid == oid) {
            *out = ext;
            return true;
        }
    }
    return false;
}
template <class T> T *decode_ext(const EXT *e, int type, DWORD *err)
{
    if (!e) return nullptr;
    if (e->Value.cbData) {
        tt::TryBuf buf;
        if (!e->Value.pbData) { if (err) *err = E_INVALIDARG_; return nullptr; }
        if (!buf.resize(e->Value.cbData)) { if (err) *err = ERROR_NOT_ENOUGH_MEMORY; return nullptr; }
        if (!tt_probe_peek_copy(buf.bytes(), e->Value.pbData, e->Value.cbData)) { if (err) *err = E_INVALIDARG_; return nullptr; }
        return (T *)decode_alloc(x509_type(type), buf.bytes(), (DWORD)buf.size(), err);
    }
    return (T *)decode_alloc(x509_type(type), nullptr, 0, err);
}
/* signed little-endian integer comparison (ignoring redundant 0x00 / 0xFF sign-extension bytes) */
bool int_eq(const BLOB &a, const BLOB &b)
{
    DWORD na = a.cbData, nb = b.cbData;
    tt::TryBuf ab, bb;
    if (na) {
        if (!a.pbData || !ab.resize(na) || !tt_probe_peek_copy(ab.bytes(), a.pbData, na)) return false;
    }
    if (nb) {
        if (!b.pbData || !bb.resize(nb) || !tt_probe_peek_copy(bb.bytes(), b.pbData, nb)) return false;
    }
    const BYTE *pa = ab.bytes(), *pb = bb.bytes();
    while (na > 1 && pa[na - 1] == 0x00 && !(pa[na - 2] & 0x80)) na--;
    while (na > 1 && pa[na - 1] == 0xFF && (pa[na - 2] & 0x80)) na--;
    if (na == 1 && pa[0] == 0x00) na = 0;
    while (nb > 1 && pb[nb - 1] == 0x00 && !(pb[nb - 2] & 0x80)) nb--;
    while (nb > 1 && pb[nb - 1] == 0xFF && (pb[nb - 2] & 0x80)) nb--;
    if (nb == 1 && pb[0] == 0x00) nb = 0;
    return na == nb && (!na || !memcmp(pa, pb, na));
}
} // namespace

/* ================================================================== comparisons, time, extensions */
static WINAPI BOOL tt_CertCompareIntegerBlob(const BLOB *a, const BLOB *b)
{
    BLOB as{}, bs{};
    return a && b && tt_peek_copy(&as, a, sizeof as) && tt_peek_copy(&bs, b, sizeof bs) && int_eq(as, bs);
}
static WINAPI BOOL tt_CertCompareCertificate(DWORD enc, const CERT_INFO *a, const CERT_INFO *b)
{
    (void)enc;
    CERT_INFO as{}, bs{};
    return a && b && tt_peek_copy(&as, a, sizeof as) && tt_peek_copy(&bs, b, sizeof bs) &&
           name_eq(as.Issuer, bs.Issuer) && int_eq(as.SerialNumber, bs.SerialNumber);
}
static WINAPI BOOL tt_CertCompareCertificateName(DWORD enc, const BLOB *a, const BLOB *b)
{
    (void)enc;
    BLOB as{}, bs{};
    return a && b && tt_peek_copy(&as, a, sizeof as) && tt_peek_copy(&bs, b, sizeof bs) && blob_eq(as, bs);
}
static WINAPI BOOL tt_CertComparePublicKeyInfo(DWORD enc, const SPKI *a, const SPKI *b)
{
    SPKI as{}, bs{};
    if (!a || !b || !tt_peek_copy(&as, a, sizeof as) || !tt_peek_copy(&bs, b, sizeof bs)) return FALSE;
    if ((enc & 0xFFFF) == 1 && as.PublicKey.cbData && bs.PublicKey.cbData &&
        as.Algorithm.pszObjId && bs.Algorithm.pszObjId) {
        std::string oida, oidb;
        if (tt_peek_guest_astr(as.Algorithm.pszObjId, oida) && tt_peek_guest_astr(bs.Algorithm.pszObjId, oidb)) {
            if (oida == "1.2.840.113549.1.1.1" && oidb == "1.2.840.113549.1.1.1") {
                if (!as.PublicKey.pbData || !bs.PublicKey.pbData ||
                    !tt_mem_readable(as.PublicKey.pbData, as.PublicKey.cbData) ||
                    !tt_mem_readable(bs.PublicKey.pbData, bs.PublicKey.cbData))
                    return FALSE;
                tt::TryBuf ba, bb;
                if (!ba.resize(as.PublicKey.cbData) || !bb.resize(bs.PublicKey.cbData) ||
                    !tt_peek_copy(ba.data(), as.PublicKey.pbData, as.PublicKey.cbData) ||
                    !tt_peek_copy(bb.data(), bs.PublicKey.pbData, bs.PublicKey.cbData))
                    return FALSE;
                /* RSA keys compare by their decoded value when X509_ASN_ENCODING is requested */
                DWORD e1, e2, s1 = 0, s2 = 0;
                BYTE *k1 = (BYTE *)decode_alloc(x509_type(19), ba.bytes(), (DWORD)ba.size(), &e1, &s1);
                BYTE *k2 = (BYTE *)decode_alloc(x509_type(19), bb.bytes(), (DWORD)bb.size(), &e2, &s2);
                bool eq = k1 && k2 && s1 == s2 && !memcmp(k1, k2, s1);
                if (k1) tt_heap_free(k1);
                if (k2) tt_heap_free(k2);
                if (k1 || k2) return eq;
            }
        }
    }
    if (as.PublicKey.cbData != bs.PublicKey.cbData || as.PublicKey.cUnusedBits != bs.PublicKey.cUnusedBits) return FALSE;
    if (!as.PublicKey.cbData) return TRUE;
    if (!as.PublicKey.pbData || !bs.PublicKey.pbData ||
        !tt_mem_readable(as.PublicKey.pbData, as.PublicKey.cbData) ||
        !tt_mem_readable(bs.PublicKey.pbData, bs.PublicKey.cbData))
        return FALSE;
    BYTE ca[2048], cb[2048];
    for (DWORD off = 0; off < as.PublicKey.cbData;) {
        size_t take = std::min<size_t>(sizeof ca, (size_t)(as.PublicKey.cbData - off));
        if (!tt_peek_copy(ca, as.PublicKey.pbData + off, take) ||
            !tt_peek_copy(cb, bs.PublicKey.pbData + off, take) ||
            memcmp(ca, cb, take))
            return FALSE;
        off += (DWORD)take;
    }
    return TRUE;
}
static WINAPI DWORD tt_CertGetPublicKeyLength(DWORD enc, const SPKI *k)
{
    if ((enc & 0xFFFF) != 1) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return 0; }
    SPKI ks{};
    if (!k || !tt_peek_copy(&ks, k, sizeof ks)) { tt_set_last_error(E_INVALIDARG_); return 0; }
    std::string oid_s;
    if (ks.Algorithm.pszObjId) {
        if (!tt_peek_guest_astr(ks.Algorithm.pszObjId, oid_s)) { tt_set_last_error(E_INVALIDARG_); return 0; }
        ks.Algorithm.pszObjId = const_cast<char *>(oid_s.c_str());
    }
    const char *oid = ks.Algorithm.pszObjId;
    if (!ks.PublicKey.cbData || !ks.PublicKey.pbData) { tt_set_last_error(E_ASN1_EOD); return 0; }
    if (!tt_mem_readable(ks.PublicKey.pbData, ks.PublicKey.cbData)) { tt_set_last_error(E_INVALIDARG_); return 0; }
    k = &ks;
    if (oid && (!strcmp(oid, "1.2.840.10045.2.1") /* ECC */)) {
        EVP_PKEY *p = pkey_from_spki(k);
        if (!p) { tt_set_last_error(NTE_BAD_ALGID_); return 0; }
        DWORD bits = (DWORD)EVP_PKEY_get_bits(p);
        EVP_PKEY_free(p);
        return bits;
    }
    if (oid && (!strcmp(oid, "1.2.840.113549.1.3.1") /* DH */ || !strcmp(oid, "1.2.840.10040.4.1") /* DSA */ || !strcmp(oid, "1.2.840.10046.2.1") /* X942 DH */)) {
        tlv t; DWORD err = 0;
        if (!der_read(k->PublicKey.pbData, k->PublicKey.cbData, t, &err)) { tt_set_last_error(err); return 0; }
        if (t.tag != 0x02) { tt_set_last_error(E_ASN1_BADTAG); return 0; }
        const BYTE *p = t.v; size_t n = t.len;
        while (n > 1 && *p == 0) { p++; n--; }
        return (DWORD)(n * 8);
    }
    /* Default (RSA and unrecognized OIDs on Windows): decode RSAPublicKey SEQUENCE { INTEGER modulus, INTEGER exponent } */
    tlv t, mod, exp; DWORD err = 0;
    if (!der_read(k->PublicKey.pbData, k->PublicKey.cbData, t, &err)) { tt_set_last_error(err); return 0; }
    if (t.tag != 0x30) { tt_set_last_error(E_ASN1_BADTAG); return 0; }
    der_reader r(t.v, t.len);
    if (!r.expect(0x02, mod) || !r.expect(0x02, exp)) { tt_set_last_error(r.err ? r.err : E_ASN1_BADTAG); return 0; }
    const BYTE *p = mod.v; size_t n = mod.len;
    while (n > 0 && *p == 0) { p++; n--; }
    /* Win7+/Win11 26100 rejects sub-64-bit or non-64-bit-aligned RSA moduli with NTE_BAD_LEN (crypt32:cert:4410/4423/4429) */
    if (n < 8 || (n % 8) != 0) { tt_set_last_error(0x80090004u /* NTE_BAD_LEN */); return 0; }
    return (DWORD)(n * 8);
}
static WINAPI LONG tt_CertVerifyTimeValidity(const FT *t, const CERT_INFO *i)
{
    CERT_INFO is{};
    FT ts{};
    if (!i || !tt_peek_copy(&is, i, sizeof is)) { tt_set_last_error(E_INVALIDARG_); return -1; }
    if (t && !tt_peek_copy(&ts, t, sizeof ts)) { tt_set_last_error(E_INVALIDARG_); return -1; }
    uint64_t now = t ? ft64(ts) : now_ft();
    if (now < ft64(is.NotBefore)) return -1;
    if (now > ft64(is.NotAfter)) return 1;
    return 0;
}
static WINAPI LONG tt_CertVerifyCRLTimeValidity(const FT *t, const CRL_INFO *i)
{
    CRL_INFO is{};
    FT ts{};
    if (!i || !tt_peek_copy(&is, i, sizeof is)) { tt_set_last_error(E_INVALIDARG_); return -1; }
    if (t && !tt_peek_copy(&ts, t, sizeof ts)) { tt_set_last_error(E_INVALIDARG_); return -1; }
    uint64_t now = t ? ft64(ts) : now_ft();
    if (now < ft64(is.ThisUpdate)) return -1;
    if (ft64(is.NextUpdate) && now > ft64(is.NextUpdate)) return 1;
    return 0;
}
static WINAPI BOOL tt_CertVerifyValidityNesting(const CERT_INFO *s, const CERT_INFO *i)
{
    CERT_INFO ss{};
    if (!s || !i || !tt_peek_copy(&ss, s, sizeof ss)) return FALSE;
    return tt_CertVerifyTimeValidity(&ss.NotBefore, i) == 0 && tt_CertVerifyTimeValidity(&ss.NotAfter, i) == 0;
}
static bool oid_eq(const char *a, const std::string &b)
{
    std::string sa;
    return a && tt_peek_guest_astr(a, sa) && sa == b;
}
static WINAPI EXT *tt_CertFindExtension(const char *oid, DWORD n, EXT *exts)
{
    size_t eb = 0;
    if (!n) return nullptr;
    std::string oid_s;
    if (!oid || !tt_peek_guest_astr(oid, oid_s) || !exts ||
        !tt::checked_mul((size_t)n, sizeof(EXT), &eb) || !tt_mem_readable(exts, eb)) return (EXT *)(intptr_t)fail(E_INVALIDARG_);
    for (DWORD i = 0; i < n; i++) {
        const char *eid = nullptr;
        if (!tt_peek_copy(&eid, &exts[i].pszObjId, sizeof eid)) return (EXT *)(intptr_t)fail(E_INVALIDARG_);
        if (oid_eq(eid, oid_s)) return &exts[i];
    }
    return nullptr;   /* not found: Windows leaves the last error alone */
}
static WINAPI ATTR *tt_CertFindAttribute(const char *oid, DWORD n, ATTR *a)
{
    size_t ab = 0;
    if (!n) return nullptr;
    std::string oid_s;
    if (!oid || !tt_peek_guest_astr(oid, oid_s) || !a ||
        !tt::checked_mul((size_t)n, sizeof(ATTR), &ab) || !tt_mem_readable(a, ab)) return (ATTR *)(intptr_t)fail(E_INVALIDARG_);
    for (DWORD i = 0; i < n; i++) {
        const char *aid = nullptr;
        if (!tt_peek_copy(&aid, &a[i].pszObjId, sizeof aid)) return (ATTR *)(intptr_t)fail(E_INVALIDARG_);
        if (oid_eq(aid, oid_s)) return &a[i];
    }
    return nullptr;   /* not found: Windows leaves the last error alone */
}
static WINAPI RDN_ATTR *tt_CertFindRDNAttr(const char *oid, NAME_INFO *ni)
{
    size_t rb = 0;
    std::string oid_s;
    NAME_INFO nis{};
    if (!oid || !tt_peek_guest_astr(oid, oid_s) ||
        !ni || !tt_peek_copy(&nis, ni, sizeof nis)) return (RDN_ATTR *)(intptr_t)fail(E_INVALIDARG_);
    if (nis.cRDN && (!nis.rgRDN || !tt::checked_mul((size_t)nis.cRDN, sizeof(RDN), &rb) || !tt_mem_readable(nis.rgRDN, rb)))
        return (RDN_ATTR *)(intptr_t)fail(E_INVALIDARG_);
    for (DWORD i = 0; i < nis.cRDN; i++) {
        RDN rdn{};
        size_t ab = 0;
        if (!tt_peek_copy(&rdn, &nis.rgRDN[i], sizeof rdn)) return (RDN_ATTR *)(intptr_t)fail(E_INVALIDARG_);
        if (rdn.cRDNAttr && (!rdn.rgRDNAttr ||
            !tt::checked_mul((size_t)rdn.cRDNAttr, sizeof(RDN_ATTR), &ab) ||
            !tt_mem_readable(rdn.rgRDNAttr, ab))) return (RDN_ATTR *)(intptr_t)fail(E_INVALIDARG_);
        for (DWORD k = 0; k < rdn.cRDNAttr; k++) {
            const char *rid = nullptr;
            if (!tt_peek_copy(&rid, &rdn.rgRDNAttr[k].pszObjId, sizeof rid)) return (RDN_ATTR *)(intptr_t)fail(E_INVALIDARG_);
            if (oid_eq(rid, oid_s)) return &rdn.rgRDNAttr[k];
        }
    }
    return nullptr;   /* not found: Windows leaves the last error alone */
}
/* CertIsRDNAttrsInCertificateName: every attribute of the RDN is in the name (CERT_UNICODE_IS_RDN_ATTRS_FLAG: values are UTF-16) */
static WINAPI BOOL tt_CertIsRDNAttrsInCertificateName(DWORD enc, DWORD flags, const BLOB *name, const RDN *rdn)
{
    if ((enc & 0xFFFF) != 1) return fail(ERROR_FILE_NOT_FOUND);
    BLOB ns{}; RDN rs{};
    size_t rab = 0;
    if (!name || !rdn || !tt_peek_copy(&ns, name, sizeof ns) || !tt_peek_copy(&rs, rdn, sizeof rs)) return fail(E_INVALIDARG_);
    if (ns.cbData && (!ns.pbData || !tt_mem_readable(ns.pbData, ns.cbData))) return fail(E_INVALIDARG_);
    if (rs.cRDNAttr && (!rs.rgRDNAttr || !tt::checked_mul((size_t)rs.cRDNAttr, sizeof(RDN_ATTR), &rab) || !tt_mem_readable(rs.rgRDNAttr, rab)))
        return fail(E_INVALIDARG_);
    bool unicode = flags & 1, nocase = flags & 2;
    DWORD err;
    NAME_INFO *ni = (NAME_INFO *)decode_alloc(x509_type(unicode ? 20 : 7), ns.pbData, ns.cbData, &err);
    if (!ni) return fail(err);
    bool all = true;
    for (DWORD k = 0; k < rs.cRDNAttr && all; k++) {
        RDN_ATTR want{};
        if (!tt_peek_copy(&want, &rs.rgRDNAttr[k], sizeof want)) { all = false; break; }
        std::string want_oid;
        if (want.pszObjId && !tt_peek_guest_astr(want.pszObjId, want_oid)) { all = false; break; }
        std::u16string want_w;
        std::vector<BYTE> want_bytes;
        const BYTE *wptr = nullptr;
        size_t wn = want.Value.cbData;
        if (unicode && !wn && want.Value.pbData) {
            if (!tt_peek_guest_wstr((const WCHAR *)want.Value.pbData, want_w) ||
                !tt::checked_mul(want_w.size(), sizeof(WCHAR), &wn)) { all = false; break; }
            wptr = reinterpret_cast<const BYTE *>(want_w.data());
        } else if (wn) {
            if (!want.Value.pbData || !tt_mem_readable(want.Value.pbData, wn) || !tt::try_vec_grow(want_bytes, wn)) { all = false; break; }
            want_bytes.resize(wn);
            if (!tt_probe_peek_copy(want_bytes.data(), want.Value.pbData, wn)) { all = false; break; }
            wptr = want_bytes.data();
        }
        bool found = false;
        for (DWORD i = 0; i < ni->cRDN && !found; i++)
            for (DWORD j = 0; j < ni->rgRDN[i].cRDNAttr && !found; j++) {
                const RDN_ATTR &have = ni->rgRDN[i].rgRDNAttr[j];
                if (want.pszObjId && (!have.pszObjId || want_oid != have.pszObjId)) continue;
                if (want.dwValueType && want.dwValueType != have.dwValueType) continue;
                if (wn != have.Value.cbData) continue;
                bool eq = true;
                if (unicode && nocase && (wn & 1u) == 0) {
                    for (size_t u = 0; u < wn / 2 && eq; u++) {
                        WCHAR x = 0, y = 0;
                        memcpy(&x, wptr + u * 2, sizeof x);
                        memcpy(&y, have.Value.pbData + u * 2, sizeof y);
                        eq = tt_upcase16(x) == tt_upcase16(y);
                    }
                } else {
                    for (size_t b = 0; b < wn && eq; b++) {
                        BYTE x = wptr[b], y = have.Value.pbData[b];
                        eq = nocase ? tt_ascii_tolower(x) == tt_ascii_tolower(y) : x == y;
                    }
                }
                found = eq;
            }
        all = found;
    }
    tt_heap_free(ni);
    if (!all) return fail(E_NO_MATCH);
    return TRUE;
}

/* ---- key usage ---- */
static WINAPI BOOL tt_CertGetIntendedKeyUsage(DWORD enc, const CERT_INFO *ci, BYTE *usage, DWORD n)
{
    CERT_INFO cis{};
    if (!enc || !ci || !tt_peek_copy(&cis, ci, sizeof cis)) return fail(E_INVALIDARG_);
    if ((enc & 0xFFFF) != 1 || !usage || !n) { tt_set_last_error(0); return FALSE; }
    if (!tt_mem_writable(usage, n)) return fail(E_INVALIDARG_);
    memset(usage, 0, n);
    EXT ext{};
    if (!find_ext(&cis, "2.5.29.15", &ext)) { tt_set_last_error(0); return FALSE; }
    DWORD err;
    BITBLOB *b = decode_ext<BITBLOB>(&ext, 14, &err);
    if (!b) return fail(err);
    if (usage) {
        DWORD copy_n = std::min<DWORD>(n, b->cbData);
        if (copy_n && !tt_probe_poke_copy(usage, b->pbData, copy_n)) { tt_heap_free(b); return fail(E_INVALIDARG_); }
    }
    tt_heap_free(b);
    return TRUE;
}
namespace {
/* the EKU extension (or the legacy CTL usage of the property) */
bool eku_ext(const CERT_CONTEXT *c, std::vector<std::string> &out, bool *present)
{
    *present = false;
    CERT_CONTEXT cc{}; CERT_INFO ci{};
    if (!c || !tt_peek_copy(&cc, c, sizeof cc) || !cc.pCertInfo || !tt_peek_copy(&ci, cc.pCertInfo, sizeof ci)) return true;
    EXT ext{};
    if (!find_ext(&ci, "2.5.29.37", &ext)) return true;
    DWORD err;
    USAGE *u = decode_ext<USAGE>(&ext, 36, &err);
    if (!u) { tt_set_last_error(err); return false; }
    *present = true;
    for (DWORD i = 0; i < u->cUsageIdentifier; i++) out.push_back(u->rgpszUsageIdentifier[i]);
    tt_heap_free(u);
    return true;
}
bool eku_prop(const CERT_CONTEXT *c, std::vector<std::string> &out, bool *present)
{
    std::vector<BYTE> v;
    *present = false;
    if (!get_prop(c, 9 /* CERT_ENHKEY_USAGE_PROP_ID */, v)) return true;
    DWORD err;
    USAGE *u = (USAGE *)decode_alloc(x509_type(36), v.data(), v.size(), &err);
    if (!u) return true;
    *present = true;
    for (DWORD i = 0; i < u->cUsageIdentifier; i++) out.push_back(u->rgpszUsageIdentifier[i]);
    tt_heap_free(u);
    return true;
}
BOOL usage_out(const std::vector<std::string> &ids, void *out, DWORD *len)
{
    return fill_out(out, len, [&](packer &pk) {
        USAGE *u = pk.alloc<USAGE>();
        char **arr = ids.empty() ? nullptr : pk.alloc<char *>(ids.size());
        if (u) { u->cUsageIdentifier = (DWORD)ids.size(); u->rgpszUsageIdentifier = arr; }
        for (size_t i = 0; i < ids.size(); i++) { char *s = pk.str(ids[i]); if (arr) arr[i] = s; }
        return pk.pos;
    });
}
}
/* CertGetEnhancedKeyUsage: the extension, the property, or their intersection; no usage at all ->
 * cUsageIdentifier 0 and CRYPT_E_NOT_FOUND as last error (valid for every usage) */
static WINAPI BOOL tt_CertGetEnhancedKeyUsage(const CERT_CONTEXT *c, DWORD flags, void *out, DWORD *len)
{
    if (!len || !tt_mem_writable(len, sizeof(DWORD))) return fail(ERROR_INVALID_PARAMETER);
    if (!c || !cert_is(c)) return fail(ERROR_INVALID_PARAMETER);
    if (out && *len && !tt_mem_writable(out, *len)) return fail(ERROR_INVALID_PARAMETER);
    std::vector<std::string> ext, prop;
    bool has_ext = false, has_prop = false;
    if (!(flags & 4 /* CERT_FIND_PROP_ONLY_ENHKEY_USAGE_FLAG */) && !eku_ext(c, ext, &has_ext)) return FALSE;
    if (!(flags & 2 /* CERT_FIND_EXT_ONLY_ENHKEY_USAGE_FLAG */)) eku_prop(c, prop, &has_prop);
    if ((flags & 2) && !has_ext) return fail(E_NOT_FOUND);
    if ((flags & 4) && !has_prop) return fail(E_NOT_FOUND);
    std::vector<std::string> ids;
    if (has_ext && has_prop) { for (auto &x : ext) if (std::find(prop.begin(), prop.end(), x) != prop.end()) ids.push_back(x); }
    else if (has_ext) ids = ext;
    else if (has_prop) ids = prop;
    if (!usage_out(ids, out, len)) return FALSE;
    tt_set_last_error((has_ext || has_prop) ? 0 : (DWORD)E_NOT_FOUND);
    return TRUE;
}
static WINAPI BOOL tt_CertSetEnhancedKeyUsage(const CERT_CONTEXT *c, const USAGE *u)
{
    typedef BOOL (WINAPI *set_t)(const CERT_CONTEXT *, DWORD, DWORD, const void *);
    if (!c) return fail(E_INVALIDARG_);
    if (!u) return ((set_t)CC_API("crypt32", "CertSetCertificateContextProperty"))(c, 9, 0, nullptr);
    if (!tt_mem_readable(u, sizeof *u)) return fail(E_INVALIDARG_);
    std::vector<BYTE> d; DWORD err;
    if (!encode(x509_type(36), u, d, &err)) return fail(err);
    BLOB b = { (DWORD)d.size(), d.data() };
    return ((set_t)CC_API("crypt32", "CertSetCertificateContextProperty"))(c, 9, 0, &b);
}
static BOOL change_eku(const CERT_CONTEXT *c, const char *oid, bool add)
{
    std::string oid_s;
    bool oom = false;
    if (!c || !oid || !tt_peek_guest_astr(oid, oid_s, false, &oom))
        return fail(oom ? ERROR_NOT_ENOUGH_MEMORY : E_INVALIDARG_);
    std::vector<std::string> ids; bool present;
    eku_prop(c, ids, &present);
    auto it = std::find(ids.begin(), ids.end(), oid_s);
    if (add) {
        if (it != ids.end()) return TRUE;
        if (!tt::try_vec_grow(ids, ids.size() + 1u)) return fail(ERROR_NOT_ENOUGH_MEMORY);
        ids.push_back(std::move(oid_s));
    } else {
        if (it == ids.end()) return TRUE;
        ids.erase(it);
        if (ids.empty()) return tt_CertSetEnhancedKeyUsage(c, nullptr);
    }
    std::vector<char *> p;
    if (!tt::try_vec_grow(p, ids.size())) return fail(ERROR_NOT_ENOUGH_MEMORY);
    for (auto &s : ids) p.push_back((char *)s.c_str());
    USAGE u = { (DWORD)p.size(), p.data() };
    return tt_CertSetEnhancedKeyUsage(c, &u);
}
static WINAPI BOOL tt_CertAddEnhancedKeyUsageIdentifier(const CERT_CONTEXT *c, const char *oid) { return change_eku(c, oid, true); }
static WINAPI BOOL tt_CertRemoveEnhancedKeyUsageIdentifier(const CERT_CONTEXT *c, const char *oid)
{
    if (!c && !oid) return fail(ERROR_INVALID_PARAMETER);
    return change_eku(c, oid, false);
}
/* CertGetValidUsages: the usages all the certificates allow; -1 when every usage is allowed */
static WINAPI BOOL tt_CertGetValidUsages(DWORD n, const CERT_CONTEXT **certs, int *count, char **oids, DWORD *len)
{
    if (!count || !len || !tt_mem_writable(count, sizeof *count) || !tt_mem_writable(len, sizeof *len))
        return fail(ERROR_INVALID_PARAMETER);
    size_t bytes = 0;
    if (n && (!certs || !tt::checked_mul((size_t)n, sizeof(CERT_CONTEXT *), &bytes) || !tt_mem_readable(certs, bytes))) return fail(ERROR_INVALID_PARAMETER);
    bool all = true;
    std::vector<std::string> set;
    for (DWORD i = 0; i < n; i++) {
        const CERT_CONTEXT *ci = certs[i];
        DWORD sz = 0;
        if (!tt_CertGetEnhancedKeyUsage(ci, 0, nullptr, &sz)) return FALSE;
        std::vector<BYTE> buf(sz);
        if (!tt_CertGetEnhancedKeyUsage(ci, 0, buf.data(), &sz)) return FALSE;
        USAGE *u = (USAGE *)buf.data();
        if (!u->cUsageIdentifier && tt_get_last_error() == E_NOT_FOUND) continue;   /* all usages */
        std::vector<std::string> mine(u->rgpszUsageIdentifier, u->rgpszUsageIdentifier + u->cUsageIdentifier);
        if (all) { set = mine; all = false; }
        else { std::vector<std::string> keep; for (auto &x : set) if (std::find(mine.begin(), mine.end(), x) != mine.end()) keep.push_back(x); set = keep; }
    }
    if (all) { *count = -1; *len = 0; return TRUE; }
    size_t need = set.size() * sizeof(char *);
    for (auto &s : set) need += s.size() + 1;
    *count = (int)set.size();
    if (!oids) { *len = (DWORD)need; return TRUE; }
    DWORD cap = *len;
    if (cap < need) { *len = (DWORD)need; return fail(ERROR_MORE_DATA); }
    if (need && !tt_mem_writable(oids, need)) return fail(ERROR_INVALID_PARAMETER);
    char *p = (char *)(oids + set.size());
    for (size_t i = 0; i < set.size(); i++) { oids[i] = p; memcpy(p, set[i].c_str(), set[i].size() + 1); p += set[i].size() + 1; }
    *len = (DWORD)need;
    return TRUE;
}

/* ================================================================== names */
namespace {
const ALT_INFO *alt_names(const CERT_CONTEXT *c, bool issuer, void **free_me)
{
    *free_me = nullptr;
    CERT_CONTEXT cc{}; CERT_INFO ci{};
    if (!c || !tt_peek_copy(&cc, c, sizeof cc) || !cc.pCertInfo || !tt_peek_copy(&ci, cc.pCertInfo, sizeof ci)) return nullptr;
    EXT ext{};
    bool found = find_ext(&ci, issuer ? "2.5.29.18" : "2.5.29.17", &ext);
    if (!found) found = find_ext(&ci, issuer ? "2.5.29.8" : "2.5.29.7", &ext);
    if (!found) return nullptr;
    DWORD err;
    ALT_INFO *a = decode_ext<ALT_INFO>(&ext, 12, &err);
    *free_me = a;
    return a;
}
std::vector<WCHAR> attr_value(const BLOB &name, const char *oid)
{
    DWORD err;
    NAME_INFO *ni = (NAME_INFO *)decode_alloc(x509_type(20), name.pbData, name.cbData, &err);
    std::vector<WCHAR> v;
    if (!ni) return v;
    /* the last (most specific) RDN with that attribute, as Windows picks the CN */
    for (DWORD i = ni->cRDN; i > 0 && v.empty(); i--)
        for (DWORD k = 0; k < ni->rgRDN[i - 1].cRDNAttr; k++)
            if (!strcmp(ni->rgRDN[i - 1].rgRDNAttr[k].pszObjId, oid)) {
                const WCHAR *w = (const WCHAR *)ni->rgRDN[i - 1].rgRDNAttr[k].Value.pbData;
                v.assign(w, w + ni->rgRDN[i - 1].rgRDNAttr[k].Value.cbData / 2);
                break;
            }
    tt_heap_free(ni);
    return v;
}
std::vector<WCHAR> first_attr(const BLOB &name)
{
    DWORD err;
    NAME_INFO *ni = (NAME_INFO *)decode_alloc(x509_type(20), name.pbData, name.cbData, &err);
    std::vector<WCHAR> v;
    if (ni && ni->cRDN && ni->rgRDN[0].cRDNAttr) { const RDN_ATTR &a = ni->rgRDN[0].rgRDNAttr[0]; v.assign((const WCHAR *)a.Value.pbData, (const WCHAR *)a.Value.pbData + a.Value.cbData / 2); }
    if (ni) tt_heap_free(ni);
    return v;
}
void wcat(std::vector<WCHAR> &o, const WCHAR *w) { while (w && *w) o.push_back(*w++); }
/* the name per CertGetNameString's type; multi: NUL-separated list (CERT_NAME_SEARCH_ALL_NAMES_FLAG) */
std::vector<WCHAR> get_name(const CERT_CONTEXT *c, DWORD type, DWORD flags, void *para, bool *multi)
{
    *multi = false;
    if (!c || !c->pCertInfo) return {};
    bool issuer = flags & 1;
    const BLOB &name = issuer ? c->pCertInfo->Issuer : c->pCertInfo->Subject;
    std::vector<WCHAR> out;
    void *fa;
    switch (type) {
    case 1: {   /* CERT_NAME_EMAIL_TYPE */
        const ALT_INFO *a = alt_names(c, issuer, &fa);
        for (DWORD i = 0; a && i < a->cAltEntry && out.empty(); i++) if (a->rgAltEntry[i].dwAltNameChoice == 2) wcat(out, a->rgAltEntry[i].pwsz);
        if (fa) tt_heap_free(fa);
        if (out.empty()) out = attr_value(name, "1.2.840.113549.1.9.1");
        break;
    }
    case 2: {   /* RDN */
        DWORD st = 1;
        if (para && !tt_peek_copy(&st, para, sizeof st)) { tt_set_last_error(E_INVALIDARG_); break; }
        out = name_to_str(name, st);
        break;
    }
    case 3:   /* ATTR: no OID is the e-mail address, then the common, unit and organization names */
        if (para) {
            std::string oid;
            if (!tt_peek_guest_astr((const char *)para, oid)) {
                tt_set_last_error(E_INVALIDARG_);
                break;
            }
            out = attr_value(name, oid.c_str());
        } else {
            for (const char *o : { "1.2.840.113549.1.9.1", "2.5.4.3", "2.5.4.11", "2.5.4.10" })
                if (out.empty()) out = attr_value(name, o);
        }
        break;
    case 5: if (!issuer) {                                                                /* FRIENDLY_DISPLAY */
        std::vector<BYTE> v;
        if (get_prop(c, 11, v) && v.size() >= 2) { const WCHAR *w = (const WCHAR *)v.data(); size_t n = 0; while (n < v.size() / 2 && w[n]) n++; out.assign(w, w + n); break; }
    }
    /* fall through */
    case 4: {   /* SIMPLE_DISPLAY: CN, OU, O, the first attribute, the e-mail address */
        static const char *const order[] = { "2.5.4.3", "2.5.4.11", "2.5.4.10" };
        for (const char *o : order) if (out.empty()) out = attr_value(name, o);
        if (out.empty()) out = first_attr(name);
        if (out.empty()) {
            const ALT_INFO *a = alt_names(c, issuer, &fa);
            for (DWORD i = 0; a && i < a->cAltEntry && out.empty(); i++) if (a->rgAltEntry[i].dwAltNameChoice == 2) wcat(out, a->rgAltEntry[i].pwsz);
            if (fa) tt_heap_free(fa);
        }
        break;
    }
    case 6: {   /* DNS: the alternative names' DNS entries, else the CN */
        const ALT_INFO *a = alt_names(c, issuer, &fa);
        bool all = flags & 2;
        for (DWORD i = 0; a && i < a->cAltEntry; i++) if (a->rgAltEntry[i].dwAltNameChoice == 3) {
            if (!out.empty() && !all) break;
            if (!out.empty()) out.push_back(0);
            wcat(out, a->rgAltEntry[i].pwsz);
        }
        if (fa) tt_heap_free(fa);
        if (out.empty()) out = attr_value(name, "2.5.4.3");
        *multi = all;
        break;
    }
    case 7: {   /* URL */
        const ALT_INFO *a = alt_names(c, issuer, &fa);
        for (DWORD i = 0; a && i < a->cAltEntry && out.empty(); i++) if (a->rgAltEntry[i].dwAltNameChoice == 7) wcat(out, a->rgAltEntry[i].pwsz);
        if (fa) tt_heap_free(fa);
        break;
    }
    case 8: {   /* UPN: otherName szOID_NT_PRINCIPAL_NAME */
        const ALT_INFO *a = alt_names(c, issuer, &fa);
        for (DWORD i = 0; a && i < a->cAltEntry && out.empty(); i++)
            if (a->rgAltEntry[i].dwAltNameChoice == 1 && a->rgAltEntry[i].pOtherName && !strcmp(a->rgAltEntry[i].pOtherName->pszObjId, "1.3.6.1.4.1.311.20.2.3")) {
                tlv t; DWORD e;
                if (der_read(a->rgAltEntry[i].pOtherName->Value.pbData, a->rgAltEntry[i].pOtherName->Value.cbData, t, &e)) { std::vector<WCHAR> w = u2w(std::string((const char *)t.v, t.len)); w.pop_back(); out = w; }
            }
        if (fa) tt_heap_free(fa);
        break;
    }
    default: break;
    }
    return out;
}
}
static WINAPI DWORD tt_CertGetNameStringW(const CERT_CONTEXT *c, DWORD type, DWORD flags, void *para, WCHAR *out, DWORD cch)
{
    bool multi = false;
    bool valid = cert_is(c);
    if (!valid) tt_set_last_error(E_INVALIDARG_);
    std::vector<WCHAR> s = valid ? get_name(c, type, flags, para, &multi) : std::vector<WCHAR>();
    s.push_back(0);
    if (multi) s.push_back(0);   /* a multi-string ends with two NULs */
    DWORD n = (DWORD)s.size();
    if (!out || !cch) return n;
    if (n > cch) { n = cch; s[n - 1] = 0; if (multi && n >= 2) s[n - 2] = 0; }
    if (!tt_mem_writable(out, n * sizeof(WCHAR))) { tt_set_last_error(E_INVALIDARG_); return 1; }
    memcpy(out, s.data(), n * 2);
    return n;
}
static WINAPI DWORD tt_CertGetNameStringA(const CERT_CONTEXT *c, DWORD type, DWORD flags, void *para, char *out, DWORD cch)
{
    bool multi = false;
    bool valid = cert_is(c);
    if (!valid) tt_set_last_error(E_INVALIDARG_);
    std::vector<WCHAR> w = valid ? get_name(c, type, flags, para, &multi) : std::vector<WCHAR>();
    std::string a;
    size_t st = 0;
    for (size_t i = 0; i <= w.size(); i++) if (i == w.size() || !w[i]) {
        std::vector<WCHAR> part(w.begin() + (long)st, w.begin() + (long)i); part.push_back(0);
        tt::A8 pa(part.data()); a += pa.c_str() ? pa.c_str() : ""; if (i < w.size()) a += '\0';   /* the ANSI code page (bug: UTF-8) */
        st = i + 1;
    }
    a += '\0';
    if (multi) a += '\0';
    DWORD n = (DWORD)a.size();
    if (!out || !cch) return n;
    if (!tt_mem_writable(out, n > cch ? cch : n)) { tt_set_last_error(E_INVALIDARG_); return 1; }
    /* too small: Windows' conversion fills the buffer, then the call returns an empty string (1) */
    if (n > cch) { memcpy(out, a.data(), cch); out[0] = 0; return 1; }
    memcpy(out, a.data(), n);
    return n;
}

/* ================================================================== signatures and hashes */
namespace cr {
EVP_PKEY *pkey_from_spki(const SPKI *spki)
{
    SPKI s{};
    if (!spki || !tt_peek_copy(&s, spki, sizeof s)) return nullptr;
    std::string oid_s;
    if (s.Algorithm.pszObjId) {
        if (!tt_peek_guest_astr(s.Algorithm.pszObjId, oid_s)) return nullptr;
        s.Algorithm.pszObjId = const_cast<char *>(oid_s.c_str());
    }
    tt::TryBuf params_buf, pub_buf;
    if (s.Algorithm.Parameters.cbData) {
        if (!s.Algorithm.Parameters.pbData || !params_buf.resize(s.Algorithm.Parameters.cbData) ||
            !tt_probe_peek_copy(params_buf.bytes(), s.Algorithm.Parameters.pbData, s.Algorithm.Parameters.cbData))
            return nullptr;
        s.Algorithm.Parameters.pbData = params_buf.bytes();
    }
    if (s.PublicKey.cbData) {
        if (!s.PublicKey.pbData || !pub_buf.resize(s.PublicKey.cbData) ||
            !tt_probe_peek_copy(pub_buf.bytes(), s.PublicKey.pbData, s.PublicKey.cbData))
            return nullptr;
        s.PublicKey.pbData = pub_buf.bytes();
    }
    std::vector<BYTE> der; DWORD err;
    if (!encode(x509_type(8), &s, der, &err)) return nullptr;
    const unsigned char *p = der.data();
    return d2i_PUBKEY(NULL, &p, (long)der.size());
}
bool spki_of_pkey(EVP_PKEY *k, std::vector<BYTE> &der)
{
    unsigned char *b = NULL; int l = i2d_PUBKEY(k, &b);
    if (l <= 0) return false;
    der.assign(b, b + l); OPENSSL_free(b);
    return true;
}
}
namespace {
/* verify the signature of a signed structure (certificate, CRL, request): SEQUENCE { tbs, alg, BIT STRING } */
bool verify_signed(const BYTE *d, size_t n, EVP_PKEY *key, DWORD *err)
{
    tlv t, tbs, alg, sig;
    if (!der_read(d, n, t, err) || t.tag != 0x30) { if (!*err) *err = E_ASN1_BADTAG; return false; }
    der_reader r(t.v, t.len);
    if (!r.next(tbs) || !r.expect(0x30, alg) || !r.expect(0x03, sig) || !sig.len) { *err = r.err ? r.err : E_ASN1_BADTAG; return false; }
    der_reader ra(alg.v, alg.len); tlv oid, params;
    if (!ra.expect(0x06, oid)) { *err = ra.err; return false; }
    std::string o = oid_decode(oid.v, oid.len);
    bool have_params = ra.more() && ra.next(params);
    const EVP_MD *md = md_of_oid(o.c_str());
    bool pss = o == "1.2.840.113549.1.1.10";
    int saltlen = 20;
    if (pss) {   /* RSASSA-PSS-params: [0] hashAlgorithm, [1] maskGen, [2] saltLength */
        md = EVP_sha1();
        if (have_params && params.tag == 0x30) {
            der_reader rp(params.v, params.len); tlv x;
            while (rp.more() && rp.next(x)) {
                der_reader ri(x.v, x.len); tlv in;
                if (x.tag == 0xA0 && ri.expect(0x30, in)) { der_reader rh(in.v, in.len); tlv ho; if (rh.expect(0x06, ho)) { std::string hs = oid_decode(ho.v, ho.len); if (const EVP_MD *m = md_of_oid(hs.c_str())) md = m; } }
                else if (x.tag == 0xA2 && ri.expect(0x02, in) && in.len <= 4) { saltlen = 0; for (size_t i = 0; i < in.len; i++) saltlen = saltlen << 8 | in.v[i]; }
            }
        }
    } else if (o == "1.3.101.112") md = nullptr;   /* Ed25519: no separate digest */
    else if (!md) { *err = NTE_BAD_ALGID_; return false; }
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) { *err = 8 /* ERROR_NOT_ENOUGH_MEMORY */; return false; }
    EVP_PKEY_CTX *pctx = nullptr;
    bool ok = EVP_DigestVerifyInit(ctx, &pctx, md, NULL, key) == 1;
    if (ok && pss) ok = EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PSS_PADDING) == 1 && EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, saltlen) == 1;
    ok = ok && EVP_DigestVerify(ctx, sig.v + 1, sig.len - 1, tbs.start, tbs.total) == 1;
    EVP_MD_CTX_free(ctx);
    if (!ok) *err = NTE_BAD_SIGNATURE_;
    return ok;
}
}
namespace cr {
bool verify_signed_blob(const BYTE *d, size_t n, const SPKI *issuer_key, DWORD *err)
{
    EVP_PKEY *k = pkey_from_spki(issuer_key);
    if (!k) { *err = NTE_BAD_ALGID_; return false; }
    bool ok = verify_signed(d, n, k, err);
    EVP_PKEY_free(k);
    return ok;
}
}
/* CryptVerifyCertificateSignatureEx: subject a blob, certificate or CRL; issuer a public key or certificate */
static WINAPI BOOL tt_CryptVerifyCertificateSignatureEx(ULONG_PTR prov, DWORD enc, DWORD stype, void *subject, DWORD itype, void *issuer, DWORD flags, void *extra)
{
    (void)prov; (void)flags; (void)extra;
    if (stype < 1 || stype > 3) return fail(E_INVALIDARG_);
    if ((enc & 0xFFFF) != 1) return fail(ERROR_FILE_NOT_FOUND);
    const BYTE *d = nullptr; DWORD n = 0;
    switch (stype) {
    case 1: { BLOB b{}; if (!subject || !tt_peek_copy(&b, subject, sizeof b)) return fail(E_INVALIDARG_); d = b.pbData; n = b.cbData; break; }   /* SUBJECT_BLOB */
    case 2: { CERT_CONTEXT c{}; if (!subject || !tt_peek_copy(&c, subject, sizeof c)) return fail(E_INVALIDARG_); d = c.pbCertEncoded; n = c.cbCertEncoded; break; }
    case 3: { CRL_CONTEXT c{}; if (!subject || !tt_peek_copy(&c, subject, sizeof c)) return fail(E_INVALIDARG_); d = c.pbCrlEncoded; n = c.cbCrlEncoded; break; }
    default: return fail(E_INVALIDARG_);
    }
    if (!n) return fail(E_ASN1_EOD);
    if (!d || !tt_mem_readable(d, n)) return fail(E_ACCESS_VIOLATION);
    if (itype < 1 || itype > 4) return fail(E_INVALIDARG_);
    SPKI key_snap{};
    const SPKI *key = nullptr;
    switch (itype) {
    case 1: if (issuer && tt_peek_copy(&key_snap, issuer, sizeof key_snap)) key = &key_snap; break;   /* ISSUER_PUBKEY */
    case 2: { CERT_CONTEXT ic{}; CERT_INFO ici{};
              if (issuer && tt_peek_copy(&ic, issuer, sizeof ic) && ic.pCertInfo && tt_peek_copy(&ici, ic.pCertInfo, sizeof ici)) {
                  key_snap = ici.SubjectPublicKeyInfo; key = &key_snap;
              }
              break; }   /* ISSUER_CERT */
    case 3: {   /* ISSUER_CHAIN: leaf element rgpChain[0]->rgpElement[0]->pCertContext */
              struct CH_ELEM { DWORD cbSize; const CERT_CONTEXT *pCertContext; };
              struct CH_SIMPLE { DWORD cbSize; DWORD dwErr, dwInfo, cElement; CH_ELEM **rgpElement; };
              struct CH_CTX { DWORD cbSize; DWORD dwErr, dwInfo, cChain; CH_SIMPLE **rgpChain; };
              CH_CTX ch{}; CH_SIMPLE *s0 = nullptr, sc{}; CH_ELEM *e0 = nullptr, el{};
              CERT_CONTEXT ic{}; CERT_INFO ici{};
              if (issuer && tt_peek_copy(&ch, issuer, sizeof ch) &&
                  ch.cbSize >= sizeof ch && ch.cChain > 0 && ch.rgpChain &&
                  tt_peek_copy(&s0, ch.rgpChain, sizeof s0) && s0 &&
                  tt_peek_copy(&sc, s0, sizeof sc) &&
                  sc.cbSize >= sizeof sc && sc.cElement > 0 && sc.rgpElement &&
                  tt_peek_copy(&e0, sc.rgpElement, sizeof e0) && e0 &&
                  tt_peek_copy(&el, e0, sizeof el) &&
                  el.cbSize >= sizeof el && el.pCertContext &&
                  tt_peek_copy(&ic, el.pCertContext, sizeof ic) &&
                  ic.pCertInfo && tt_peek_copy(&ici, ic.pCertInfo, sizeof ici)) {
                  key_snap = ici.SubjectPublicKeyInfo; key = &key_snap;
              }
              break; }
    case 4: return fail(E_INVALIDARG_);                                                    /* ISSUER_NULL */
    default: return fail(E_INVALIDARG_);
    }
    if (!key) return fail(E_INVALIDARG_);
    DWORD err = 0;
    if (!verify_signed_blob(d, n, key, &err)) return fail(err);
    tt_set_last_error(0);
    return TRUE;
}
static WINAPI BOOL tt_CryptVerifyCertificateSignature(ULONG_PTR prov, DWORD enc, const BYTE *d, DWORD n, const SPKI *key)
{
    BLOB b = { n, (BYTE *)d };
    return tt_CryptVerifyCertificateSignatureEx(prov, enc, 1, &b, 1, (void *)key, 0, nullptr);
}
static BOOL hash_out(const EVP_MD *md, const BYTE *d, size_t n, BYTE *out, DWORD *len)
{
    if (!len || (n && !d)) return fail(E_INVALIDARG_);
    if (!tt_mem_writable(len, sizeof *len)) return fail(E_ACCESS_VIOLATION);
    if (n && !tt_mem_readable(d, n)) return fail(E_ACCESS_VIOLATION);
    BYTE h[EVP_MAX_MD_SIZE]; unsigned l = 0;
    if (!md || EVP_Digest(d, n, h, &l, md, NULL) != 1) return fail(NTE_BAD_ALGID_);
    return put_bytes(h, l, out, len);
}
static WINAPI BOOL tt_CryptHashCertificate(ULONG_PTR prov, DWORD algid, DWORD flags, const BYTE *d, DWORD n, BYTE *out, DWORD *len)
{
    if (prov) {
        DWORD sz = 0;
        auto gp = (BOOL (WINAPI *)(ULONG_PTR, DWORD, BYTE *, DWORD *, DWORD))CC_API("advapi32", "CryptGetProvParam");
        if (!gp || !gp(prov, 4 /* PP_NAME */, nullptr, &sz, 0)) return fail(ERROR_INVALID_PARAMETER);
    }
    if (flags) return fail(ERROR_INVALID_PARAMETER);
    return hash_out(md_of_algid(algid ? algid : 0x8004), d, n, out, len);
}
static WINAPI BOOL tt_CryptHashCertificate2(const WCHAR *alg, DWORD flags, void *res, const BYTE *d, DWORD n, BYTE *out, DWORD *len)
{
    (void)flags; (void)res;
    std::u16string aw;
    if (!alg || !tt_peek_guest_wstr(alg, aw)) return fail(E_INVALIDARG_);
    if (aw.empty()) return fail(0xC000000Du /* STATUS_INVALID_PARAMETER */);
    std::string a = w2u(reinterpret_cast<const WCHAR *>(aw.c_str()));
    const EVP_MD *md = !strcasecmp(a.c_str(), "SHA1") ? EVP_sha1() : !strcasecmp(a.c_str(), "SHA256") ? EVP_sha256() : !strcasecmp(a.c_str(), "SHA384") ? EVP_sha384() :
                       !strcasecmp(a.c_str(), "SHA512") ? EVP_sha512() : !strcasecmp(a.c_str(), "MD5") ? EVP_md5() : nullptr;
    if (!md) return fail(0xC0000225 /* STATUS_NOT_FOUND, as Windows passes it on */);
    return hash_out(md, d, n, out, len);
}
static WINAPI BOOL tt_CryptHashPublicKeyInfo(ULONG_PTR prov, DWORD algid, DWORD flags, DWORD enc, const SPKI *spki, BYTE *out, DWORD *len)
{
    (void)prov; (void)flags;
    if ((enc & 0xFFFF) != 1) return fail(ERROR_FILE_NOT_FOUND);
    SPKI s{};
    if (!spki || !len || !tt_peek_copy(&s, spki, sizeof s)) return fail(E_INVALIDARG_);
    std::string alg_oid;
    if (s.Algorithm.pszObjId) {
        if (!tt_peek_guest_astr(s.Algorithm.pszObjId, alg_oid)) return fail(E_INVALIDARG_);
        s.Algorithm.pszObjId = alg_oid.data();
    }
    if (s.PublicKey.cbData && (!s.PublicKey.pbData || !tt_mem_readable(s.PublicKey.pbData, s.PublicKey.cbData))) return fail(E_INVALIDARG_);
    std::vector<BYTE> der; DWORD err;
    if (!encode_spki_no_null(s, der, &err)) return fail(err);
    /* Windows defaults CryptHashPublicKeyInfo to CALG_MD5 (0x8003) when algid == 0. */
    return hash_out(md_of_algid(algid ? algid : 0x8003), der.data(), der.size(), out, len);
}
/* CryptHashToBeSigned: hash the to-be-signed part using the signed structure's SignatureAlgorithm OID */
static WINAPI BOOL tt_CryptHashToBeSigned(ULONG_PTR prov, DWORD enc, const BYTE *d, DWORD n, BYTE *out, DWORD *len)
{
    (void)prov;
    if ((enc & 0xFFFF) != 1) return fail(ERROR_FILE_NOT_FOUND);
    if (!len) return fail(E_INVALIDARG_);
    if (!tt_mem_writable(len, sizeof *len)) return fail(E_ACCESS_VIOLATION);
    if (!d && n) return fail(E_ACCESS_VIOLATION);
    if (!n || !d) return fail(E_ASN1_EOD);
    if (!tt_mem_readable(d, n)) return fail(E_ACCESS_VIOLATION);
    if (d[0] != 0x30) return fail(E_ASN1_BADTAG);
    tlv t, tbs, alg, sig, oid_tlv; DWORD err;
    if (!der_read(d, n, t, &err)) return fail(err);
    der_reader r(t.v, t.len);
    if (!r.next(tbs) || !r.next(alg) || alg.tag != 0x30 || !r.next(sig) || sig.tag != 0x03)
        return fail(E_ASN1_CORRUPT);
    der_reader ar(alg.v, alg.len);
    if (!ar.next(oid_tlv) || oid_tlv.tag != 0x06)
        return fail(E_ASN1_CORRUPT);
    std::string oid = oid_decode(oid_tlv.v, oid_tlv.len);
    const EVP_MD *md = md_of_oid(oid.c_str());
    if (!md) return fail(NTE_BAD_ALGID_);
    return hash_out(md, tbs.start, tbs.total, out, len);
}

/* ---- public key import ---- */
static WINAPI BOOL tt_CryptImportPublicKeyInfoEx(ULONG_PTR prov, DWORD enc, const SPKI *spki, DWORD algid, DWORD flags, void *aux, ULONG_PTR *key)
{
    (void)flags; (void)aux;
    SPKI s{};
    if (!spki || !key || !tt_peek_copy(&s, spki, sizeof s) || !tt_mem_writable(key, sizeof *key)) return fail(E_INVALIDARG_);
    if ((enc & 0xFFFF) != 1) return fail(ERROR_FILE_NOT_FOUND);
    std::string oid_s;
    if (!s.Algorithm.pszObjId || !tt_peek_guest_astr(s.Algorithm.pszObjId, oid_s)) return fail(ERROR_FILE_NOT_FOUND);
    if (s.PublicKey.cbData && (!s.PublicKey.pbData || !tt_mem_readable(s.PublicKey.pbData, s.PublicKey.cbData)))
        return fail(E_INVALIDARG_);
    if (s.PublicKey.cbData && s.PublicKey.pbData && s.PublicKey.pbData[0] != 0x30)
        return fail(0x8009310Bu /* CRYPT_E_ASN1_BADTAG */);
    DWORD err, size = 0;
    BYTE *blob = (BYTE *)decode_alloc(x509_type(19), s.PublicKey.pbData, s.PublicKey.cbData, &err, &size);
    if (!blob) return fail(err);
    if (oid_s != "1.2.840.113549.1.1.1" && oid_s != "1.2.840.113549.1.1.10") {
        tt_heap_free(blob);
        return fail(ERROR_FILE_NOT_FOUND);
    }
    if (!prov) {
        tt_heap_free(blob);
        return fail(ERROR_INVALID_PARAMETER);
    }
    if (algid) memcpy(blob + 4, &algid, 4);
    typedef BOOL (WINAPI *import_t)(ULONG_PTR, const BYTE *, DWORD, ULONG_PTR, DWORD, ULONG_PTR *);
    BOOL r = ((import_t)CC_API("advapi32", "CryptImportKey"))(prov, blob, size, 0, 0, key);
    tt_heap_free(blob);
    return r;
}
static WINAPI BOOL tt_CryptImportPublicKeyInfo(ULONG_PTR prov, DWORD enc, const SPKI *spki, ULONG_PTR *key) { return tt_CryptImportPublicKeyInfoEx(prov, enc, spki, 0, 0, nullptr, key); }
/* CryptImportPublicKeyInfoEx2: a CNG key handle (RSA or ECC P-256/384/521) */
static WINAPI BOOL tt_CryptImportPublicKeyInfoEx2(DWORD enc, const SPKI *spki, DWORD flags, void *aux, void **key)
{
    (void)flags; (void)aux;
    if (!spki || !key || !tt_mem_readable(spki, sizeof *spki) || !tt_mem_writable(key, sizeof *key)) return fail(E_INVALIDARG_);
    if ((enc & 0xFFFF) != 1) return fail(ERROR_FILE_NOT_FOUND);
    typedef LONG (WINAPI *open_t)(void **, const WCHAR *, const WCHAR *, DWORD);
    typedef LONG (WINAPI *imp_t)(void *, void *, const WCHAR *, void **, const BYTE *, ULONG, ULONG);
    typedef LONG (WINAPI *close_t)(void *, ULONG);
    std::vector<BYTE> blob;
    const char *alg = nullptr, *btype = nullptr;
    EVP_PKEY *k = pkey_from_spki(spki);
    if (!k) return fail(0x80091002u /* CRYPT_E_UNKNOWN_ALGO */);
    if (EVP_PKEY_is_a(k, "RSA") || EVP_PKEY_is_a(k, "RSA-PSS")) {
        BIGNUM *nn = nullptr, *e = nullptr;
        if (EVP_PKEY_get_bn_param(k, OSSL_PKEY_PARAM_RSA_N, &nn) != 1 ||
            EVP_PKEY_get_bn_param(k, OSSL_PKEY_PARAM_RSA_E, &e) != 1 || !nn || !e) {
            BN_free(nn); BN_free(e); EVP_PKEY_free(k);
            return fail(NTE_BAD_KEY_);
        }
        DWORD ml = (DWORD)BN_num_bytes(nn), el = (DWORD)BN_num_bytes(e);
        DWORD h[6] = { 0x31415352, ml * 8, el, ml, 0, 0 };
        blob.resize(24 + el + ml);
        memcpy(blob.data(), h, 24); BN_bn2bin(e, blob.data() + 24); BN_bn2bin(nn, blob.data() + 24 + el);
        BN_free(nn); BN_free(e);
        alg = "RSA"; btype = "RSAPUBLICBLOB";
    } else if (EVP_PKEY_is_a(k, "EC")) {
        int bits = EVP_PKEY_get_bits(k);
        DWORD magic = bits == 256 ? 0x31534345 : bits == 384 ? 0x33534345 : bits == 521 ? 0x35534345 : 0;   /* ECDSA public magics */
        alg = bits == 256 ? "ECDSA_P256" : bits == 384 ? "ECDSA_P384" : "ECDSA_P521";
        size_t pl = 0;
        if (EVP_PKEY_get_octet_string_param(k, OSSL_PKEY_PARAM_PUB_KEY, NULL, 0, &pl) != 1 || !pl) {
            EVP_PKEY_free(k); return fail(ERROR_FILE_NOT_FOUND);
        }
        std::vector<BYTE> pt(pl);
        if (EVP_PKEY_get_octet_string_param(k, OSSL_PKEY_PARAM_PUB_KEY, pt.data(), pl, &pl) != 1) {
            EVP_PKEY_free(k); return fail(ERROR_FILE_NOT_FOUND);
        }
        DWORD cb = (DWORD)((bits + 7) / 8);
        if (!magic || pl != 1 + 2 * cb || pt[0] != 4) { EVP_PKEY_free(k); return fail(ERROR_FILE_NOT_FOUND); }
        blob.resize(8 + 2 * cb);
        memcpy(blob.data(), &magic, 4); memcpy(blob.data() + 4, &cb, 4); memcpy(blob.data() + 8, pt.data() + 1, 2 * cb);
        btype = "ECCPUBLICBLOB";
    }
    EVP_PKEY_free(k);
    if (!alg) return fail(ERROR_FILE_NOT_FOUND);
    void *h = nullptr;
    std::vector<WCHAR> wa = u2w(alg), wb = u2w(btype);
    LONG st = ((open_t)CC_API("bcrypt", "BCryptOpenAlgorithmProvider"))(&h, wa.data(), nullptr, 0);
    if (st) return fail((DWORD)st);
    st = ((imp_t)CC_API("bcrypt", "BCryptImportKeyPair"))(h, nullptr, wb.data(), key, blob.data(), (ULONG)blob.size(), 0);
    ((close_t)CC_API("bcrypt", "BCryptCloseAlgorithmProvider"))(h, 0);   /* the key keeps what it needs */
    if (st) return fail((DWORD)st);
    return TRUE;
}

/* ================================================================== finding certificates */
namespace {
void lower_wchars(WCHAR *p, size_t n) { for (size_t i = 0; i < n; i++) p[i] = p[i] < 128 ? (WCHAR)tolower((unsigned char)p[i]) : (WCHAR)tt_downcase16_hot(p[i]); }
std::vector<WCHAR> lower(std::vector<WCHAR> v) { lower_wchars(v.data(), v.size()); return v; }
bool wcontains(const std::vector<WCHAR> &hay, const WCHAR *needle, size_t nlen)
{
    if (!nlen) return true;
    return std::search(hay.begin(), hay.end(), needle, needle + nlen) != hay.end();
}
bool has_private_key(const CERT_CONTEXT *c)
{
    std::vector<BYTE> v;
    return get_prop(c, 2, v) || get_prop(c, 5, v) || get_prop(c, 78, v);
}
bool match_eku(const CERT_CONTEXT *c, DWORD flags, const USAGE *want)
{
    USAGE ws{};
    if (want) {
        if (!tt_peek_copy(&ws, want, sizeof ws)) return false;
        size_t ub = 0;
        if (ws.cUsageIdentifier && (!ws.rgpszUsageIdentifier || !tt::checked_mul((size_t)ws.cUsageIdentifier, sizeof(char *), &ub) ||
                                    !tt_mem_readable(ws.rgpszUsageIdentifier, ub))) return false;
    }
    DWORD sz = 0;
    if (!tt_CertGetEnhancedKeyUsage(c, flags & 6, nullptr, &sz)) return false;
    std::vector<BYTE> buf(sz);
    if (!tt_CertGetEnhancedKeyUsage(c, flags & 6, buf.data(), &sz)) return false;
    bool all_usages = tt_get_last_error() == E_NOT_FOUND;
    USAGE *u = (USAGE *)buf.data();
    if (!want || !ws.cUsageIdentifier) {
        if (flags & 8 /* CERT_FIND_NO_ENHKEY_USAGE_FLAG */) return all_usages && !u->cUsageIdentifier;
        return true;
    }
    if (all_usages && !u->cUsageIdentifier) return !(flags & 1) || true;   /* valid for every usage */
    auto has = [&](const char *oid) {
        std::string o;
        if (!oid || !tt_peek_guest_astr(oid, o)) return false;
        for (DWORD i = 0; i < u->cUsageIdentifier; i++) if (!strcmp(u->rgpszUsageIdentifier[i], o.c_str())) return true;
        return false;
    };
    if (flags & 0x10 /* CERT_FIND_OR_ENHKEY_USAGE_FLAG */) {
        for (DWORD i = 0; i < ws.cUsageIdentifier; i++) {
            void *op = nullptr;
            if (tt_peek_ptr(&ws.rgpszUsageIdentifier[i], &op) && has((const char *)op)) return true;
        }
        return false;
    }
    for (DWORD i = 0; i < ws.cUsageIdentifier; i++) {
        void *op = nullptr;
        if (!tt_peek_ptr(&ws.rgpszUsageIdentifier[i], &op) || !has((const char *)op)) return false;
    }
    return true;
}
bool hex_blob(const WCHAR *s, std::vector<BYTE> &out)
{
    std::u16string ws;
    if (!s || !tt_peek_guest_wstr(s, ws)) return false;
    int hi = -1;
    for (char16_t ch : ws) {
        int v = ch >= '0' && ch <= '9' ? ch - '0' : ch >= 'a' && ch <= 'f' ? ch - 'a' + 10 : ch >= 'A' && ch <= 'F' ? ch - 'A' + 10 : -1;
        if (v < 0) { if (ch == ' ' || ch == '\t' || ch == ':') continue; return false; }
        if (hi < 0) hi = v; else { out.push_back((BYTE)(hi << 4 | v)); hi = -1; }
    }
    return hi < 0;
}
bool issuer_matches(const CERT_CONTEXT *subject, const CERT_CONTEXT *cand)
{
    CERT_CONTEXT scc{}, ccc{};
    CERT_INFO sci{}, cci{};
    if (!subject || !cand || !tt_peek_copy(&scc, subject, sizeof scc) || !tt_peek_copy(&ccc, cand, sizeof ccc) ||
        !scc.pCertInfo || !ccc.pCertInfo || !tt_peek_copy(&sci, scc.pCertInfo, sizeof sci) ||
        !tt_peek_copy(&cci, ccc.pCertInfo, sizeof cci)) return false;
    if (!name_eq(sci.Issuer, cci.Subject)) return false;
    EXT ext{};
    DWORD err;
    if (find_ext(&sci, "2.5.29.35", &ext)) {
        if (AKI2 *a = decode_ext<AKI2>(&ext, 31, &err)) {
            bool ok = true;
            if (a->KeyId.cbData) {
                BYTE buf[64]; DWORD l = sizeof buf;
                typedef BOOL (WINAPI *gp_t)(const CERT_CONTEXT *, DWORD, void *, DWORD *);
                ok = ((gp_t)CC_API("crypt32", "CertGetCertificateContextProperty"))(cand, 20, buf, &l) && l == a->KeyId.cbData && !memcmp(buf, a->KeyId.pbData, l);
            } else if (a->AuthorityCertSerialNumber.cbData) ok = int_eq(a->AuthorityCertSerialNumber, cci.SerialNumber);
            tt_heap_free(a);
            return ok;
        }
    }
    return true;
}
bool match_cert(const CERT_CONTEXT *c, DWORD enc, DWORD fflags, DWORD type, const void *para)
{
    (void)enc;
    if (!c || !c->pCertInfo) return false;
    DWORD cmp = type >> 16, info = type & 0xFFFF;
    const CERT_INFO *ci = c->pCertInfo;
    const BLOB &name = info == 4 /* CERT_INFO_ISSUER_FLAG */ ? ci->Issuer : ci->Subject;
    std::vector<BYTE> v;
    switch (cmp) {
    case 0: return true;
    case 1: case 4: case 14: case 15: case 18: {   /* SHA1, MD5, SIGNATURE_HASH, KEY_IDENTIFIER, PUBKEY_MD5 */
        BLOB b{};
        DWORD id = cmp == 1 ? 3 : cmp == 4 ? 4 : cmp == 14 ? 15 : cmp == 15 ? 20 : 25;
        return para && tt_peek_copy(&b, para, sizeof b) && get_prop(c, id, v) && v.size() == b.cbData &&
               (!v.size() || (b.pbData && tt_mem_readable(b.pbData, v.size()) && !memcmp(v.data(), b.pbData, v.size())));
    }
    case 20: {   /* HASH_STR */
        std::vector<BYTE> want;
        return para && hex_blob((const WCHAR *)para, want) && get_prop(c, 3, v) && v == want;
    }
    case 2: { BLOB b{}; return para && tt_peek_copy(&b, para, sizeof b) && name_eq(b, name); }
    case 3: return para && tt_CertIsRDNAttrsInCertificateName(1, fflags, &name, (const RDN *)para);
    case 5: { DWORD pid = 0; return para && tt_peek_copy(&pid, para, sizeof pid) && get_prop(c, pid, v); }
    case 6: return para && tt_CertComparePublicKeyInfo(1, &ci->SubjectPublicKeyInfo, (const SPKI *)para);
    case 7: case 8: {   /* NAME_STR_A / NAME_STR_W: a case-insensitive part of the name */
        std::u16string needle;   /* lowercased UTF-16 needle; NAME_STR_A: the ANSI code page (bug: UTF-8) */
        if (cmp == 7) {
            if (para) {
                std::string sb;
                if (!tt_peek_guest_astr((const char *)para, sb) || sb.size() > (size_t)INT_MAX) return false;
                tt::A16 na(sb.c_str());
                const WCHAR *w = na.c_str();
                if (!w) return false;
                needle.assign(reinterpret_cast<const char16_t *>(w));
                if (!needle.empty()) lower_wchars(reinterpret_cast<WCHAR *>(&needle[0]), needle.size());
            }
        } else if (para) {
            if (!tt_peek_guest_wstr((const WCHAR *)para, needle)) return false;
            if (!needle.empty()) lower_wchars(reinterpret_cast<WCHAR *>(&needle[0]), needle.size());
        }
        const WCHAR *np = reinterpret_cast<const WCHAR *>(needle.data());
        size_t nlen = needle.size();
        std::vector<WCHAR> hay = name_to_str(name, 1 /* CERT_SIMPLE_NAME_STR */);
        if (wcontains(lower(hay), np, nlen)) return true;
        hay = name_to_str(name, 3 | 0x10000000);
        return wcontains(lower(hay), np, nlen);
    }
    case 9: { DWORD spec = 0, want_spec = 0; DWORD l = 4; typedef BOOL (WINAPI *gp_t)(const CERT_CONTEXT *, DWORD, void *, DWORD *);
              return para && tt_peek_copy(&want_spec, para, sizeof want_spec) &&
                     ((gp_t)CC_API("crypt32", "CertGetCertificateContextProperty"))(c, 6, &spec, &l) && spec == want_spec; }
    case 10: return match_eku(c, fflags, (const USAGE *)para);
    case 11: { CERT_INFO w{}; return para && tt_peek_copy(&w, para, sizeof w) && name_eq(w.Issuer, ci->Issuer) && int_eq(w.SerialNumber, ci->SerialNumber); }
    case 12: { const CERT_CONTEXT *s = (const CERT_CONTEXT *)para; return s && issuer_matches(s, c); }
    case 13: { CERT_CONTEXT o{}; return para && tt_peek_copy(&o, para, sizeof o) && o.cbCertEncoded == c->cbCertEncoded &&
               (!c->cbCertEncoded || (o.pbCertEncoded && tt_mem_readable(o.pbCertEncoded, c->cbCertEncoded) &&
                                      !memcmp(o.pbCertEncoded, c->pbCertEncoded, c->cbCertEncoded))); }
    case 16: {   /* CERT_ID */
        CERT_ID id{};
        if (!para || !tt_peek_copy(&id, para, sizeof id)) return false;
        if (id.dwIdChoice == 1) return name_eq(id.IssuerSerialNumber.Issuer, ci->Issuer) && int_eq(id.IssuerSerialNumber.SerialNumber, ci->SerialNumber);
        if (id.dwIdChoice == 2) return get_prop(c, 20, v) && v.size() == id.KeyId.cbData && (!v.size() || (id.KeyId.pbData && tt_mem_readable(id.KeyId.pbData, v.size()) && !memcmp(v.data(), id.KeyId.pbData, v.size())));
        if (id.dwIdChoice == 3) return get_prop(c, 3, v) && v.size() == id.HashId.cbData && (!v.size() || (id.HashId.pbData && tt_mem_readable(id.HashId.pbData, v.size()) && !memcmp(v.data(), id.HashId.pbData, v.size())));
        return false;
    }
    case 21: return has_private_key(c);
    default: return false;
    }
}
bool valid_find_type(DWORD type)
{
    DWORD cmp = type >> 16, info = type & 0xFFFF;
    if (cmp > 21 || cmp == 17 || cmp == 19) return false;
    if ((cmp == 2 || cmp == 3 || cmp == 7 || cmp == 8) && info != 4 && info != 7) return false;
    return true;
}
}
namespace cr {
const CERT_CONTEXT *store_enum_by_sha1(void *h, const BYTE sha1[20], bool by_data_sha1, const CERT_CONTEXT *prev);
const CERT_CONTEXT *store_enum_by_subject(void *h, const BYTE *der, DWORD cb, const CERT_CONTEXT *prev, bool *indexed);
}
static WINAPI const CERT_CONTEXT *tt_CertFindCertificateInStore(void *s, DWORD enc, DWORD fflags, DWORD type, const void *para, const CERT_CONTEXT *prev)
{
    if (!s || !valid_find_type(type)) { if (prev) cert_free(prev); return (const CERT_CONTEXT *)(intptr_t)fail(E_INVALIDARG_); }
    DWORD cmp = type >> 16, info = type & 0xFFFF;
    const CERT_CONTEXT *c = prev;
    if (cmp == 1 && para) {   /* CERT_FIND_SHA1_HASH */
        BLOB b{};
        BYTE sha1[20];
        if (tt_peek_copy(&b, para, sizeof b) && b.cbData == 20 && b.pbData && tt_peek_copy(sha1, b.pbData, 20)) {
            while ((c = cr::store_enum_by_sha1(s, sha1, false, c))) if (match_cert(c, enc, fflags, type, para)) return c;
            if (tt_get_last_error() != E_INVALIDARG_) tt_set_last_error(E_NOT_FOUND);
            return nullptr;
        }
    } else if (cmp == 20 && para) {   /* CERT_FIND_HASH_STR */
        std::vector<BYTE> want;
        if (hex_blob((const WCHAR *)para, want) && want.size() == 20) {
            while ((c = cr::store_enum_by_sha1(s, want.data(), false, c))) if (match_cert(c, enc, fflags, type, para)) return c;
            if (tt_get_last_error() != E_INVALIDARG_) tt_set_last_error(E_NOT_FOUND);
            return nullptr;
        }
    } else if (cmp == 13 && para) {   /* CERT_FIND_EXISTING */
        CERT_CONTEXT o{};
        if (tt_peek_copy(&o, para, sizeof o) && o.cbCertEncoded && o.pbCertEncoded && tt_mem_readable(o.pbCertEncoded, o.cbCertEncoded)) {
            tt::TryBuf der;
            if (der.resize(o.cbCertEncoded) && tt_peek_copy(der.bytes(), o.pbCertEncoded, o.cbCertEncoded)) {
                BYTE sha1[20]; unsigned sl = 0;
                if (EVP_Digest(der.bytes(), der.size(), sha1, &sl, EVP_sha1(), nullptr) == 1 && sl == 20) {
                    while ((c = cr::store_enum_by_sha1(s, sha1, true, c))) if (match_cert(c, enc, fflags, type, para)) return c;
                    if (tt_get_last_error() != E_INVALIDARG_) tt_set_last_error(E_NOT_FOUND);
                    return nullptr;
                }
            }
        }
    } else if (cmp == 2 && info == 7 && para) {   /* CERT_FIND_SUBJECT_NAME */
        BLOB b{};
        if (tt_peek_copy(&b, para, sizeof b) && b.cbData &&
#if LONG_MAX < UINT32_MAX
            b.cbData <= (DWORD)LONG_MAX &&
#endif
            b.pbData && tt_mem_readable(b.pbData, b.cbData)) {
            tt::TryBuf der;
            if (der.resize(b.cbData) && tt_peek_copy(der.bytes(), b.pbData, b.cbData)) {
                bool indexed = false;
                const CERT_CONTEXT *first = cr::store_enum_by_subject(s, der.bytes(), (DWORD)der.size(), c, &indexed);
                if (indexed) {
                    c = first;
                    while (c) {
                        if (match_cert(c, enc, fflags, type, para)) return c;
                        c = cr::store_enum_by_subject(s, der.bytes(), (DWORD)der.size(), c, nullptr);
                    }
                    if (tt_get_last_error() != E_INVALIDARG_) tt_set_last_error(E_NOT_FOUND);
                    return nullptr;
                }
            }
        }
    }
    while ((c = enum_certs()(s, c))) if (match_cert(c, enc, fflags, type, para)) return c;
    if (tt_get_last_error() != E_INVALIDARG_) tt_set_last_error(E_NOT_FOUND);
    return nullptr;
}
static WINAPI const CERT_CONTEXT *tt_CertGetSubjectCertificateFromStore(void *s, DWORD enc, const CERT_INFO *id)
{
    if ((enc & 0xFFFF) != 1 || !id) return (const CERT_CONTEXT *)(intptr_t)fail(E_INVALIDARG_);
    return tt_CertFindCertificateInStore(s, enc, 0, 11u << 16, id, nullptr);
}
static bool verify_signed_guest_blob(const BYTE *pb, DWORD cb, const SPKI *spki, DWORD *err)
{
    if (!pb || !cb || !tt_mem_readable(pb, cb)) return false;
    std::vector<BYTE> enc;
    if (!tt::try_vec_grow(enc, cb)) return false;
    enc.resize(cb);
    if (!tt_peek_copy(enc.data(), pb, cb)) return false;
    return verify_signed_blob(enc.data(), enc.size(), spki, err);
}
/* the CERT_STORE_*_FLAG checks of CertGetIssuerCertificateFromStore / CertVerifySubjectCertificateContext:
 * passed checks clear their bit; CERT_STORE_NO_CRL_FLAG is set when no CRL was found */
static BOOL verify_subject(const CERT_CONTEXT *subject, const CERT_CONTEXT *issuer, DWORD *flags)
{
    if (*flags & ~0x30007u) return fail(E_INVALIDARG_);
    CERT_CONTEXT sub_ctx{};
    CERT_INFO sub_info{};
    if (!subject || !tt_peek_copy(&sub_ctx, subject, sizeof sub_ctx) || !sub_ctx.pCertInfo ||
        !tt_peek_copy(&sub_info, sub_ctx.pCertInfo, sizeof sub_info)) return fail(E_INVALIDARG_);
    CERT_CONTEXT iss_ctx{};
    CERT_INFO iss_info{};
    if (issuer && (!tt_peek_copy(&iss_ctx, issuer, sizeof iss_ctx) || !iss_ctx.pCertInfo ||
                   !tt_peek_copy(&iss_info, iss_ctx.pCertInfo, sizeof iss_info))) return fail(E_INVALIDARG_);
    if (*flags & 1) {   /* SIGNATURE */
        DWORD err;
        if (issuer && verify_signed_guest_blob(sub_ctx.pbCertEncoded, sub_ctx.cbCertEncoded, &iss_info.SubjectPublicKeyInfo, &err))
            *flags &= ~1u;
    }
    if (*flags & 2) {
        uint64_t now = now_ft();
        if (now >= ft64(sub_info.NotBefore) && now <= ft64(sub_info.NotAfter)) *flags &= ~2u;
    }
    if (*flags & 4) {   /* REVOCATION: the issuer's CRLs in the issuer's store */
        bool any = false, revoked = false;
        if (issuer && iss_ctx.hCertStore)
            for (const CRL_CONTEXT *crl : store_crls(iss_ctx.hCertStore)) {
                if (crl && crl->pCrlInfo && name_eq(crl->pCrlInfo->Issuer, iss_info.Subject)) {
                    any = true;
                    for (DWORD i = 0; i < crl->pCrlInfo->cCRLEntry; i++) if (int_eq(crl->pCrlInfo->rgCRLEntry[i].SerialNumber, sub_info.SerialNumber)) revoked = true;
                }
                crl_free(crl);
            }
        if (!any) *flags |= 0x10000;   /* CERT_STORE_NO_CRL_FLAG; REVOCATION stays set: not checked */
        else if (!revoked) *flags &= ~4u;
    }
    return TRUE;
}
static WINAPI BOOL tt_CertVerifySubjectCertificateContext(const CERT_CONTEXT *subject, const CERT_CONTEXT *issuer, DWORD *flags)
{
    DWORD f = 0;
    if (!flags || !tt_mem_writable(flags, sizeof *flags) || !tt_peek_copy(&f, flags, sizeof f) || (f & ~7u)) return fail(E_INVALIDARG_);
    if (!f) return TRUE;
    if (!subject) return fail(E_INVALIDARG_);
    if ((f & 1) && !issuer) return fail(E_INVALIDARG_);
    if (!verify_subject(subject, issuer, &f)) return FALSE;
    if (!tt_poke_copy(flags, &f, sizeof f)) return fail(E_INVALIDARG_);
    return TRUE;
}
static WINAPI const CERT_CONTEXT *tt_CertGetIssuerCertificateFromStore(void *s, const CERT_CONTEXT *subject, const CERT_CONTEXT *prev, DWORD *flags)
{
    DWORD f = 0;
    CERT_CONTEXT sub_ctx{};
    CERT_INFO sub_info{};
    if (!subject || !flags || !tt_mem_writable(flags, sizeof *flags) || !tt_peek_copy(&f, flags, sizeof f) || (f & ~7u) ||
        !tt_peek_copy(&sub_ctx, subject, sizeof sub_ctx) || !sub_ctx.pCertInfo ||
        !tt_peek_copy(&sub_info, sub_ctx.pCertInfo, sizeof sub_info)) {
        if (prev) cert_free(prev);
        return (const CERT_CONTEXT *)(intptr_t)fail(E_INVALIDARG_);
    }
    if (!s) { if (prev) cert_free(prev); return (const CERT_CONTEXT *)(intptr_t)fail(E_NOT_FOUND); }
    if (name_eq(sub_info.Subject, sub_info.Issuer) && !prev) {
        /* self-signed: no issuer to find */
        DWORD err;
        if (verify_signed_guest_blob(sub_ctx.pbCertEncoded, sub_ctx.cbCertEncoded, &sub_info.SubjectPublicKeyInfo, &err))
            return (const CERT_CONTEXT *)(intptr_t)fail(E_SELF_SIGNED);
    }
    const CERT_CONTEXT *c = tt_CertFindCertificateInStore(s, 1, 0, 12u << 16 /* CERT_FIND_ISSUER_OF */, subject, prev);
    if (!c) return nullptr;
    verify_subject(subject, c, &f);
    tt_poke_copy(flags, &f, sizeof f);
    return c;
}

/* ---- CRLs and CTLs ---- */
struct CRL_FIND_ISSUED_FOR_PARA_ { const CERT_CONTEXT *pSubjectCert, *pIssuerCert; };
static bool crl_is_delta(const CRL_INFO *i) { for (DWORD k = 0; k < i->cExtension; k++) if (!strcmp(i->rgExtension[k].pszObjId, "2.5.29.27")) return true; return false; }
static WINAPI const CRL_CONTEXT *tt_CertFindCRLInStore(void *s, DWORD enc, DWORD fflags, DWORD type, const void *para, const CRL_CONTEXT *prev)
{
    (void)enc;
    if (type > 3) { if (prev) crl_free(prev); return (const CRL_CONTEXT *)(intptr_t)fail(E_INVALIDARG_); }
    enum_crl_t en = (enum_crl_t)CC_API("crypt32", "CertEnumCRLsInStore");
    const CRL_CONTEXT *c = prev;
    while ((c = en(s, c))) {
        bool m = false;
        const CRL_INFO *ci = c->pCrlInfo;
        switch (type) {
        case 0: m = true; break;
        case 1: {   /* CRL_FIND_ISSUED_BY */
            const CERT_CONTEXT *iss = (const CERT_CONTEXT *)para;
            CERT_CONTEXT icc{};
            CERT_INFO ici{};
            if (iss && (!tt_peek_copy(&icc, iss, sizeof icc) || !icc.pCertInfo || !tt_peek_copy(&ici, icc.pCertInfo, sizeof ici))) break;
            m = !iss || name_eq(ci->Issuer, ici.Subject);
            if (m && iss && (fflags & 1 /* AKI */)) {
                const EXT *aki = nullptr;
                for (DWORD i = 0; i < ci->cExtension; i++)
                    if (ci->rgExtension[i].pszObjId && !strcmp(ci->rgExtension[i].pszObjId, "2.5.29.35")) { aki = &ci->rgExtension[i]; break; }
                if (aki) {
                    DWORD e;
                    AKI2 *a = decode_ext<AKI2>(aki, 31, &e);
                    if (!a) m = false;
                    else {
                        if (a->KeyId.cbData) {
                            BYTE buf[64]; DWORD l = sizeof buf;
                            typedef BOOL (WINAPI *gp_t)(const CERT_CONTEXT *, DWORD, void *, DWORD *);
                            m = ((gp_t)CC_API("crypt32", "CertGetCertificateContextProperty"))(iss, 20, buf, &l) && l == a->KeyId.cbData && !memcmp(buf, a->KeyId.pbData, l);
                        } else if (a->AuthorityCertSerialNumber.cbData) {
                            m = int_eq(a->AuthorityCertSerialNumber, ici.SerialNumber);
                        }
                        tt_heap_free(a);
                    }
                }
            }
            if (m && iss && (fflags & 2 /* SIGNATURE */)) { DWORD e; m = verify_signed_blob(c->pbCrlEncoded, c->cbCrlEncoded, &ici.SubjectPublicKeyInfo, &e); }
            if (m && (fflags & 4 /* DELTA */)) m = crl_is_delta(ci);
            if (m && (fflags & 8 /* BASE */)) m = !crl_is_delta(ci);
            break;
        }
        case 2: {
            CRL_CONTEXT o{};
            if (para && tt_peek_copy(&o, para, sizeof o) && o.cbCrlEncoded == c->cbCrlEncoded) {
                if (!c->cbCrlEncoded) {
                    m = true;
                } else if (o.pbCrlEncoded) {
                    tt::TryBuf tmp;
                    m = tmp.resize(c->cbCrlEncoded) && tt_probe_peek_copy(tmp.bytes(), o.pbCrlEncoded, c->cbCrlEncoded) &&
                        !memcmp(tmp.bytes(), c->pbCrlEncoded, c->cbCrlEncoded);
                }
            }
            break;
        }
        case 3: { CRL_FIND_ISSUED_FOR_PARA_ p{};
                  CERT_CONTEXT sub_cc{}, iss_cc{};
                  CERT_INFO sub_ci{}, iss_ci{};
                  m = para && tt_peek_copy(&p, para, sizeof p) && p.pSubjectCert && p.pIssuerCert &&
                      tt_peek_copy(&sub_cc, p.pSubjectCert, sizeof sub_cc) && sub_cc.pCertInfo &&
                      tt_peek_copy(&sub_ci, sub_cc.pCertInfo, sizeof sub_ci) &&
                      tt_peek_copy(&iss_cc, p.pIssuerCert, sizeof iss_cc) && iss_cc.pCertInfo &&
                      tt_peek_copy(&iss_ci, iss_cc.pCertInfo, sizeof iss_ci) &&
                      name_eq(ci->Issuer, iss_ci.Subject) &&
                      name_eq(ci->Issuer, sub_ci.Issuer); break; }
        }
        if (m) return c;
    }
    if (tt_get_last_error() != E_INVALIDARG_) tt_set_last_error(E_NOT_FOUND);
    return nullptr;
}
static WINAPI const CRL_CONTEXT *tt_CertGetCRLFromStore(void *s, const CERT_CONTEXT *issuer, const CRL_CONTEXT *prev, DWORD *flags)
{
    /* SIGNATURE, TIME_VALIDITY, BASE_CRL (0x100), DELTA_CRL (0x200) */
    DWORD fl = 0;
    if (!flags || !tt_mem_writable(flags, sizeof *flags) || !tt_peek_copy(&fl, flags, sizeof fl) || (fl & ~0x303u)) {
        if (prev) crl_free(prev);
        return (const CRL_CONTEXT *)(intptr_t)fail(E_INVALIDARG_);
    }
    CERT_CONTEXT icc{};
    CERT_INFO ici{};
    if (issuer && (!tt_peek_copy(&icc, issuer, sizeof icc) || !icc.pCertInfo || !tt_peek_copy(&ici, icc.pCertInfo, sizeof ici))) {
        if (prev) crl_free(prev);
        return (const CRL_CONTEXT *)(intptr_t)fail(E_INVALIDARG_);
    }
    DWORD kind = fl & 0x300;   /* only one of them: CRLs of that kind (CRL_FIND_ISSUED_BY_BASE/DELTA_FLAG) */
    const CRL_CONTEXT *c = tt_CertFindCRLInStore(s, 1, kind == 0x100 ? 8 : kind == 0x200 ? 4 : 0, 1, issuer, prev);
    if (!c) return nullptr;
    if ((fl & 1) && issuer) { DWORD e; if (verify_signed_blob(c->pbCrlEncoded, c->cbCrlEncoded, &ici.SubjectPublicKeyInfo, &e)) fl &= ~1u; }
    if (fl & 2) { if (tt_CertVerifyCRLTimeValidity(nullptr, c->pCrlInfo) == 0) fl &= ~2u; }
    tt_poke_copy(flags, &fl, sizeof fl);
    return c;
}
static WINAPI BOOL tt_CertFindCertificateInCRL(const CERT_CONTEXT *cert, const CRL_CONTEXT *crl, DWORD flags, void *res, CRL_ENTRY **out)
{
    (void)flags; (void)res;
    if (!cert || !crl || !out || !tt_mem_writable(out, sizeof *out)) return fail(E_INVALIDARG_);
    *out = nullptr;
    CERT_CONTEXT cs{}; CERT_INFO ci{}; CRL_CONTEXT crls{}; CRL_INFO crli{};
    if (!tt_peek_copy(&cs, cert, sizeof cs) || !cs.pCertInfo || !tt_peek_copy(&ci, cs.pCertInfo, sizeof ci) ||
        !tt_peek_copy(&crls, crl, sizeof crls) || !crls.pCrlInfo || !tt_peek_copy(&crli, crls.pCrlInfo, sizeof crli))
        return fail(E_INVALIDARG_);
    size_t eb = 0;
    if (crli.cCRLEntry && (!crli.rgCRLEntry || !tt::checked_mul((size_t)crli.cCRLEntry, sizeof(CRL_ENTRY), &eb) || !tt_mem_readable(crli.rgCRLEntry, eb)))
        return fail(E_INVALIDARG_);
    for (DWORD i = 0; i < crli.cCRLEntry; i++)
        if (int_eq(crli.rgCRLEntry[i].SerialNumber, ci.SerialNumber)) { *out = &crli.rgCRLEntry[i]; break; }
    return TRUE;
}
/* CertIsValidCRLForCertificate: the CRL's issuing distribution point must cover the certificate */
static WINAPI BOOL tt_CertIsValidCRLForCertificate(const CERT_CONTEXT *cert, const CRL_CONTEXT *crl, DWORD flags, void *res)
{
    (void)flags; (void)res;
    CRL_CONTEXT crls{}; CRL_INFO crli{};
    if (!crl || !tt_peek_copy(&crls, crl, sizeof crls) || !crls.pCrlInfo || !tt_peek_copy(&crli, crls.pCrlInfo, sizeof crli))
        return fail(E_INVALIDARG_);
    if (!cert) return TRUE;
    CERT_CONTEXT cs{}; CERT_INFO cinfo{};
    if (!tt_peek_copy(&cs, cert, sizeof cs) || !cs.pCertInfo || !tt_peek_copy(&cinfo, cs.pCertInfo, sizeof cinfo))
        return fail(E_INVALIDARG_);
    size_t eb = 0;
    if (crli.cExtension && (!crli.rgExtension || !tt::checked_mul((size_t)crli.cExtension, sizeof(EXT), &eb) || !tt_mem_readable(crli.rgExtension, eb)))
        return fail(E_INVALIDARG_);
    EXT idp{};
    bool have_idp = false;
    for (DWORD i = 0; i < crli.cExtension; i++) {
        EXT ext{};
        std::string eoid;
        if (tt_peek_copy(&ext, &crli.rgExtension[i], sizeof ext) &&
            ext.pszObjId && tt_peek_guest_astr(ext.pszObjId, eoid) && eoid == "2.5.29.28") {
            idp = ext;
            have_idp = true;
        }
    }
    if (!have_idp) return TRUE;
    DWORD err;
    ISSUING_DP *ip = decode_ext<ISSUING_DP>(&idp, 54, &err);
    if (!ip) return fail(err);
    bool ok = true;
    EXT bc{};
    bool is_ca = false;
    if (find_ext(&cinfo, "2.5.29.19", &bc)) {
        if (BASIC2 *b = decode_ext<BASIC2>(&bc, 15, &err)) { is_ca = b->fCA; tt_heap_free(b); }
    }
    if (ip->fOnlyContainsUserCerts && is_ca) ok = false;
    if (ip->fOnlyContainsCACerts && !is_ca) ok = false;
    if (ok && ip->DistPointName.dwDistPointNameChoice == 1) {
        /* the certificate's CRL distribution points must name the same place */
        EXT cdp{};
        DIST_POINTS *d = find_ext(&cinfo, "2.5.29.31", &cdp) ? decode_ext<DIST_POINTS>(&cdp, 35, &err) : nullptr;
        if (d) {
            bool any = false;
            for (DWORD i = 0; i < d->cDistPoint && !any; i++)
                for (DWORD k = 0; d->rgDistPoint[i].DistPointName.dwDistPointNameChoice == 1 && k < d->rgDistPoint[i].DistPointName.FullName.cAltEntry && !any; k++)
                    for (DWORD m = 0; m < ip->DistPointName.FullName.cAltEntry && !any; m++) {
                        const ALT_ENTRY &a = d->rgDistPoint[i].DistPointName.FullName.rgAltEntry[k], &b = ip->DistPointName.FullName.rgAltEntry[m];
                        if (a.dwAltNameChoice != b.dwAltNameChoice) continue;
                        if (a.dwAltNameChoice == 7 || a.dwAltNameChoice == 3 || a.dwAltNameChoice == 2) {
                            const WCHAR *x = a.pwsz, *y = b.pwsz;
                            if (x && y) { while (*x && *x == *y) { x++; y++; } any = !*x && !*y; }
                        }
                        else any = blob_eq(a.blob, b.blob);
                    }
            ok = any;
            tt_heap_free(d);
        } else ok = false;
    }
    tt_heap_free(ip);
    if (!ok) return fail(E_NO_MATCH);
    return TRUE;
}
static WINAPI BOOL tt_CertVerifyCRLRevocation(DWORD enc, const CERT_INFO *subject, DWORD n, CRL_INFO **crls)
{
    (void)enc;
    if (!n) return TRUE;
    CERT_INFO sub{};
    size_t cb = 0;
    if (!subject || !tt_peek_copy(&sub, subject, sizeof sub) || !crls ||
        !tt::checked_mul((size_t)n, sizeof(CRL_INFO *), &cb) || !tt_mem_readable(crls, cb)) return fail(E_INVALIDARG_);
    for (DWORD i = 0; i < n; i++) {
        CRL_INFO ci{};
        if (!crls[i] || !tt_peek_copy(&ci, crls[i], sizeof ci)) continue;
        size_t eb = 0;
        if (ci.cCRLEntry && (!ci.rgCRLEntry || !tt::checked_mul((size_t)ci.cCRLEntry, sizeof(CRL_ENTRY), &eb) || !tt_mem_readable(ci.rgCRLEntry, eb)))
            continue;
        for (DWORD k = 0; k < ci.cCRLEntry; k++)
            if (int_eq(ci.rgCRLEntry[k].SerialNumber, sub.SerialNumber)) return FALSE;
    }
    return TRUE;
}
static WINAPI const CTL_CONTEXT *tt_CertFindCTLInStore(void *s, DWORD enc, DWORD fflags, DWORD type, const void *para, const CTL_CONTEXT *prev)
{
    (void)enc; (void)fflags;
    enum_ctl_t en = (enum_ctl_t)CC_API("crypt32", "CertEnumCTLsInStore");
    if (type > 5) { if (prev) ((BOOL (WINAPI *)(const CTL_CONTEXT *))CC_API("crypt32", "CertFreeCTLContext"))(prev); return (const CTL_CONTEXT *)(intptr_t)fail(E_INVALIDARG_); }
    const CTL_CONTEXT *c = prev;
    typedef BOOL (WINAPI *gp_t)(const CTL_CONTEXT *, DWORD, void *, DWORD *);
    while ((c = en(s, c))) {
        bool m = false;
        switch (type) {
        case 0: m = true; break;
        case 1: case 2: {   /* SHA1 / MD5 hash */
            BLOB b{}; BYTE h[20]; DWORD l = sizeof h;
            m = para && tt_peek_copy(&b, para, sizeof b) && ((gp_t)CC_API("crypt32", "CertGetCTLContextProperty"))(c, type == 1 ? 3 : 4, h, &l) &&
                l == b.cbData && (!l || (b.pbData && tt_mem_readable(b.pbData, l) && !memcmp(h, b.pbData, l)));
            break;
        }
        case 3: {   /* USAGE: CTL_FIND_USAGE_PARA { cbSize, SubjectUsage, ListIdentifier, pSigner } */
            struct up { DWORD cbSize; USAGE SubjectUsage; BLOB ListIdentifier; void *pSigner; };
            up p{};
            bool have_p = para && tt_peek_copy(&p, para, sizeof p);
            if (para && !have_p) break;
            m = true;
            if (have_p && p.SubjectUsage.cUsageIdentifier) {
                size_t ub = 0;
                if (!p.SubjectUsage.rgpszUsageIdentifier || !tt::checked_mul((size_t)p.SubjectUsage.cUsageIdentifier, sizeof(char *), &ub) ||
                    !tt_mem_readable(p.SubjectUsage.rgpszUsageIdentifier, ub)) { m = false; break; }
                for (DWORD i = 0; i < p.SubjectUsage.cUsageIdentifier && m; i++) {
                    void *op = nullptr;
                    std::string o;
                    if (!tt_peek_ptr(&p.SubjectUsage.rgpszUsageIdentifier[i], &op) ||
                        !op || !tt_peek_guest_astr((const char *)op, o)) { m = false; break; }
                    bool f = false;
                    for (DWORD k = 0; k < c->pCtlInfo->SubjectUsage.cUsageIdentifier; k++) if (!strcmp(o.c_str(), c->pCtlInfo->SubjectUsage.rgpszUsageIdentifier[k])) f = true;
                    m = f;
                }
            }
            if (m && have_p && p.ListIdentifier.cbData) m = blob_eq(p.ListIdentifier, c->pCtlInfo->ListIdentifier);
            break;
        }
        case 4: {   /* SUBJECT: CTL_FIND_SUBJECT_PARA { cbSize, pUsagePara, dwSubjectType, pvSubject } (a CERT_CONTEXT: its SHA-1) */
            struct sp { DWORD cbSize; void *pUsagePara; DWORD dwSubjectType; const void *pvSubject; };
            sp p{};
            if (para && tt_peek_copy(&p, para, sizeof p) && p.dwSubjectType == 2 /* CTL_CERT_SUBJECT_TYPE (bug: tested CTL_ANY_SUBJECT_TYPE, 1) */) {
                std::vector<BYTE> h;
                if (cert_get_prop((const CERT_CONTEXT *)p.pvSubject, 3, h))
                    for (DWORD i = 0; i < c->pCtlInfo->cCTLEntry && !m; i++) m = c->pCtlInfo->rgCTLEntry[i].SubjectIdentifier.cbData == h.size() && !memcmp(c->pCtlInfo->rgCTLEntry[i].SubjectIdentifier.pbData, h.data(), h.size());
            }
            break;
        }
        case 5: { CTL_CONTEXT o{}; m = para && tt_peek_copy(&o, para, sizeof o) && o.cbCtlEncoded == c->cbCtlEncoded &&
                  (!c->cbCtlEncoded || (o.pbCtlEncoded && tt_mem_readable(o.pbCtlEncoded, c->cbCtlEncoded) &&
                                        !memcmp(o.pbCtlEncoded, c->pbCtlEncoded, c->cbCtlEncoded))); break; }
        }
        if (m) return c;
    }
    if (tt_get_last_error() != E_INVALIDARG_) tt_set_last_error(E_NOT_FOUND);
    return nullptr;
}

TT_EXPORTS("crypt32", crypt32_cert,
    TT_X(CertCompareIntegerBlob), TT_X(CertCompareCertificate), TT_X(CertCompareCertificateName), TT_X(CertComparePublicKeyInfo),
    TT_X(CertGetPublicKeyLength), TT_X(CertVerifyTimeValidity), TT_X(CertVerifyCRLTimeValidity), TT_X(CertVerifyValidityNesting),
    TT_X(CertFindExtension), TT_X(CertFindAttribute), TT_X(CertFindRDNAttr), TT_X(CertIsRDNAttrsInCertificateName),
    TT_X(CertGetIntendedKeyUsage), TT_X(CertGetEnhancedKeyUsage), TT_X(CertSetEnhancedKeyUsage), TT_X(CertAddEnhancedKeyUsageIdentifier),
    TT_X(CertRemoveEnhancedKeyUsageIdentifier), TT_X(CertGetValidUsages), TT_X(CertGetNameStringW), TT_X(CertGetNameStringA),
    TT_X(CryptVerifyCertificateSignatureEx), TT_X(CryptVerifyCertificateSignature), TT_X(CryptHashCertificate), TT_X(CryptHashCertificate2),
    TT_X(CryptHashPublicKeyInfo), TT_X(CryptHashToBeSigned), TT_X(CryptImportPublicKeyInfoEx), TT_X(CryptImportPublicKeyInfo),
    TT_X(CryptImportPublicKeyInfoEx2), TT_X(CertFindCertificateInStore), TT_X(CertGetSubjectCertificateFromStore),
    TT_X(CertVerifySubjectCertificateContext), TT_X(CertGetIssuerCertificateFromStore), TT_X(CertFindCRLInStore), TT_X(CertGetCRLFromStore),
    TT_X(CertFindCertificateInCRL), TT_X(CertIsValidCRLForCertificate), TT_X(CertVerifyCRLRevocation), TT_X(CertFindCTLInStore))
