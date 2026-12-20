/*
 * Wave 1388 regression tests (Win11 10.0.26100 Conformance Burn-Down: msvcrt, crypt32, cryptnet):
 *  1. msvcrt $I10_OUTPUT: exact 80-bit _LDBL12 scaling & guard-digit layout (remain '9' vs '0',
 *     untouched trailing buffer bytes, edge cases, extreme exponents, subnormals, NaN/Inf).
 *  2. cryptnet / crypt32 RFC 6960 OCSP revocation verification (loopback 127.0.0.1 HTTP responder):
 *     - CertVerifyRevocation + CertGetCertificateChain(CERT_CHAIN_REVOCATION_CHECK_END_CERT) GOOD
 *     - OCSP disk-cache hit (CERT_VERIFY_CACHE_ONLY_BASED_REVOCATION / offline after initial fetch)
 *     - OCSP REVOKED with CRL reason code (CRL_REASON_KEY_COMPROMISE) via both APIs
 *     - Forged OCSP response (signed by untrusted key) rejected as CRYPT_E_REVOCATION_OFFLINE
 *     - Offline / HTTP 500 OCSP responder reported as CRYPT_E_REVOCATION_OFFLINE
 *  3. crypt32 AIA caIssuers intermediate CA retrieval over loopback HTTP:
 *     - Raw DER certificate (.cer), PEM armored certificate (.pem), and PKCS#7 certs-only bag (.p7c).
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#define CERT_REVOCATION_PARA_HAS_EXTRA_FIELDS
#include <wincrypt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

/* ==================== 1. msvcrt $I10_OUTPUT ==================== */
#pragma pack(push, 1)
typedef struct {
    uint32_t lo;
    uint32_t hi;
    uint16_t exp;
} LD80;

typedef struct {
    short pos;
    char sign;
    BYTE len;
    char str[22];
} I10_OUT;
#pragma pack(pop)

typedef int (__cdecl *pfn_I10_OUTPUT)(LD80, int, int, I10_OUT *);

static void test_i10_output(void)
{
    HMODULE hMsvcrt = LoadLibraryA("msvcrt.dll");
    CHECK(hMsvcrt != NULL, "LoadLibraryA(msvcrt.dll) failed");
    if (!hMsvcrt) return;
    pfn_I10_OUTPUT fn = (pfn_I10_OUTPUT)GetProcAddress(hMsvcrt, "$I10_OUTPUT");
    CHECK(fn != NULL, "GetProcAddress($I10_OUTPUT) failed");
    if (!fn) return;

    struct {
        LD80 d;
        int size, flags;
        short pos;
        char sign;
        BYTE len;
        const char *str;
        int ret;
        const char *remain;
    } cases[] = {
        /* Exact Win11 10.0.26100 guard-digit + trailing-zero layout */
        { { 0x00000000u, 0x00000000u, 0x0000u }, 10, 0,   0, ' ',  1, "0",                     1, "" },
        { { 0x00000000u, 0x80000000u, 0x3fffu }, 10, 0,   1, ' ',  1, "1",                     1, "000000009" },
        { { 0x00000000u, 0x80000000u, 0xbfffu }, 10, 0,   1, '-',  1, "1",                     1, "000000009" },
        { { 0x0a3d7000u, 0x9d70a3d7u, 0x3fffu }, 10, 0,   1, ' ',  3, "123",                   1, "0000009" },
        { { 0x00000000u, 0x9184e72au, 0x402au }, 10, 0,  14, ' ',  1, "1",                     1, "000000009" },
        { { 0x04675000u, 0xc9f2c9cdu, 0x4062u }, 30, 0,  31, ' ', 21, "100000000000000001988", 1, "" },
        { { 0x4bb41000u, 0xe12e1342u, 0x3fd3u }, 10, 0, -12, ' ',  1, "1",                     1, "000000000" },
        { { 0x00000000u, 0x80000000u, 0x3ffdu }, 10, 0,   0, ' ',  2, "25",                    1, "00000000" },
        { { 0xbf94d800u, 0x800000d6u, 0x3fffu }, 10, 0,   1, ' ',  8, "10000001",              1, "00" },
        { { 0x00000000u, 0x80000000u, 0x7fffu }, 10, 0,   1, ' ',  5, "1#INF",                 0, "" },
        { { 0x00000000u, 0x80000000u, 0xffffu }, 10, 0,   1, '-',  5, "1#INF",                 0, "" },
        { { 0x00000001u, 0x80000000u, 0x7fffu }, 10, 0,   1, ' ',  6, "1#SNAN",                0, "" },
        { { 0x00000000u, 0xc0000000u, 0x7fffu }, 10, 0,   1, ' ',  6, "1#QNAN",                0, "" },
        /* flag = 1 */
        { { 0x00000000u, 0x80000000u, 0x3fffu }, 10, 1,   1, ' ',  1, "1",                     1, "0000000009" },
        { { 0x00000000u, 0x80000000u, 0xbfffu }, 10, 1,   1, '-',  1, "1",                     1, "0000000009" },
        { { 0x0a3d7000u, 0x9d70a3d7u, 0x3fffu }, 10, 1,   1, ' ',  3, "123",                   1, "00000009" },
        { { 0x00000000u, 0x9184e72au, 0x402au }, 10, 1,  14, ' ',  1, "1",                     1, "00000000000000000009" },
        { { 0x4bb41000u, 0xe12e1342u, 0x3fd3u }, 10, 1,   0, ' ',  1, "0",                     1, "" },
        { { 0xe57a4000u, 0xd6bf94d5u, 0x3fe7u }, 10, 1,  -6, ' ',  1, "1",                     1, "09" },
        { { 0x00000000u, 0x80000000u, 0x3ffdu }, 10, 1,   0, ' ',  2, "25",                    1, "00000000" },
        { { 0xbf94d800u, 0x800000d6u, 0x3fffu }, 10, 1,   1, ' ',  8, "10000001",              1, "000" },
        /* Small/zero buffers and exact integers */
        { { 0x00000000u, 0xf6000000u, 0x4005u },  2, 0,   3, ' ',  2, "12",                    1, "" },
        { { 0x00000000u, 0xf6000000u, 0x4005u },  0, 0,   0, ' ',  1, "0",                     1, "" },
        { { 0x00000000u, 0xf6000000u, 0x4005u },  2, 1,   3, ' ',  3, "123",                   1, "09" },
        { { 0x0a3d7000u, 0xfd70a3d7u, 0x3ffeu },  1, 0,   1, ' ',  1, "1",                     1, "" },
        { { 0x00000000u, 0x9a5db800u, 0x4013u },  2, 0,   7, ' ',  2, "13",                    1, "" },
        { { 0x00000000u, 0x9a5db800u, 0x4013u },  2, 1,   7, ' ',  7, "1264567",               1, "00" },
        { { 0x00000000u, 0x932c05a6u, 0x401du },  2, 1,  10, ' ', 10, "1234567891",            1, "09" },
    };

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        I10_OUT out;
        memset(out.str, '#', sizeof(out.str));
        int ret = fn(cases[i].d, cases[i].size, cases[i].flags, &out);
        size_t rlen = strlen(cases[i].remain);
        CHECK(ret == cases[i].ret, "i10[%zu]: ret=%d want=%d", i, ret, cases[i].ret);
        CHECK(out.pos == cases[i].pos, "i10[%zu]: pos=%d want=%d", i, out.pos, cases[i].pos);
        CHECK(out.sign == cases[i].sign, "i10[%zu]: sign=%c want=%c", i, out.sign, cases[i].sign);
        CHECK(out.len == cases[i].len, "i10[%zu]: len=%u want=%u", i, out.len, cases[i].len);
        CHECK(strcmp(out.str, cases[i].str) == 0, "i10[%zu]: str=%s want=%s", i, out.str, cases[i].str);
        CHECK(memcmp(out.str + out.len + 1, cases[i].remain, rlen) == 0,
              "i10[%zu]: remain='%.21s' want='%s'", i, out.str + out.len + 1, cases[i].remain);
        int tail_ok = 1;
        for (size_t j = (size_t)out.len + 1 + rlen; j < sizeof(out.str); j++) {
            if (out.str[j] != '#') { tail_ok = 0; break; }
        }
        CHECK(tail_ok, "i10[%zu]: buffer overrun past len+1+rlen", i);
    }

    /* Extreme exponents and subnormals must not crash or overflow */
    I10_OUT out;
    LD80 ld_max = { 0xffffffffu, 0xffffffffu, 0x7ffeu }; /* ~1.1897e+4932 */
    memset(out.str, '#', sizeof(out.str));
    CHECK(fn(ld_max, 5, 0, &out) == 1 && out.pos == 4933 && strcmp(out.str, "11897") == 0,
          "i10 ld_max: pos=%d str=%s", out.pos, out.str);

    LD80 ld_sub = { 0x00000001u, 0x00000000u, 0x0000u }; /* 2^-16445 ~ 3.645e-4951 */
    memset(out.str, '#', sizeof(out.str));
    CHECK(fn(ld_sub, 4, 0, &out) == 1 && out.pos == -4950 && strcmp(out.str, "3645") == 0,
          "i10 ld_sub: pos=%d str=%s", out.pos, out.str);

    LD80 ld_one = { 0x00000000u, 0x80000000u, 0x3fffu };
    memset(out.str, '#', sizeof(out.str));
    CHECK(fn(ld_one, -5, 0, &out) == 1 && out.pos == 0 && strcmp(out.str, "0") == 0,
          "i10 neg prec: pos=%d str=%s", out.pos, out.str);
}

/* ==================== 2 & 3. OCSP + AIA Helpers ==================== */
static BYTE *encode_name(const char *x500, DWORD *out_len)
{
    DWORD cb = 0;
    if (!CertStrToNameA(X509_ASN_ENCODING, x500, CERT_X500_NAME_STR, NULL, NULL, &cb, NULL)) return NULL;
    BYTE *buf = (BYTE *)malloc(cb);
    if (!buf) return NULL;
    if (!CertStrToNameA(X509_ASN_ENCODING, x500, CERT_X500_NAME_STR, NULL, buf, &cb, NULL)) { free(buf); return NULL; }
    *out_len = cb;
    return buf;
}

static BOOL encode_obj(const char *lpszType, const void *pvStruct, BYTE **out, DWORD *out_len)
{
    DWORD cb = 0;
    if (!CryptEncodeObjectEx(X509_ASN_ENCODING, lpszType, pvStruct, 0, NULL, NULL, &cb)) return FALSE;
    BYTE *buf = (BYTE *)malloc(cb);
    if (!buf) return FALSE;
    if (!CryptEncodeObjectEx(X509_ASN_ENCODING, lpszType, pvStruct, 0, NULL, buf, &cb)) { free(buf); return FALSE; }
    *out = buf;
    *out_len = cb;
    return TRUE;
}

static PCCERT_CONTEXT make_cert_ex(HCRYPTPROV hIssuerProv, DWORD dwIssuerKeySpec,
                                   const BYTE *issuer_name, DWORD issuer_name_len,
                                   const char *subject_str, BYTE serial_byte,
                                   PCERT_PUBLIC_KEY_INFO subject_spki,
                                   BOOL is_ca,
                                   const char *eku_oid,
                                   const SYSTEMTIME *not_before_opt,
                                   const SYSTEMTIME *not_after_opt,
                                   const wchar_t *ocsp_url,
                                   const wchar_t *ca_issuers_url)
{
    DWORD subj_len = 0;
    BYTE *subj_der = encode_name(subject_str, &subj_len);
    if (!subj_der) return NULL;

    CERT_EXTENSION exts[3];
    DWORD cExt = 0;
    BYTE *bc_der = NULL, *eku_der = NULL, *aia_der = NULL;

    if (is_ca) {
        CERT_BASIC_CONSTRAINTS2_INFO bc = { TRUE, FALSE, 0 };
        DWORD bc_len = 0;
        if (encode_obj(szOID_BASIC_CONSTRAINTS2, &bc, &bc_der, &bc_len)) {
            exts[cExt].pszObjId = (LPSTR)szOID_BASIC_CONSTRAINTS2;
            exts[cExt].fCritical = TRUE;
            exts[cExt].Value.cbData = bc_len;
            exts[cExt].Value.pbData = bc_der;
            cExt++;
        }
    }

    if (eku_oid) {
        LPSTR oids[1] = { (LPSTR)eku_oid };
        CERT_ENHKEY_USAGE eku = { 1, oids };
        DWORD eku_len = 0;
        if (encode_obj(szOID_ENHANCED_KEY_USAGE, &eku, &eku_der, &eku_len)) {
            exts[cExt].pszObjId = (LPSTR)szOID_ENHANCED_KEY_USAGE;
            exts[cExt].fCritical = FALSE;
            exts[cExt].Value.cbData = eku_len;
            exts[cExt].Value.pbData = eku_der;
            cExt++;
        }
    }

    if (ocsp_url || ca_issuers_url) {
        CERT_ACCESS_DESCRIPTION desc[2];
        DWORD cDesc = 0;
        if (ocsp_url) {
            desc[cDesc].pszAccessMethod = (LPSTR)szOID_PKIX_OCSP;
            desc[cDesc].AccessLocation.dwAltNameChoice = CERT_ALT_NAME_URL;
            desc[cDesc].AccessLocation.pwszURL = (LPWSTR)ocsp_url;
            cDesc++;
        }
        if (ca_issuers_url) {
            desc[cDesc].pszAccessMethod = (LPSTR)szOID_PKIX_CA_ISSUERS;
            desc[cDesc].AccessLocation.dwAltNameChoice = CERT_ALT_NAME_URL;
            desc[cDesc].AccessLocation.pwszURL = (LPWSTR)ca_issuers_url;
            cDesc++;
        }
        CERT_AUTHORITY_INFO_ACCESS aia = { cDesc, desc };
        DWORD aia_len = 0;
        if (encode_obj(szOID_AUTHORITY_INFO_ACCESS, &aia, &aia_der, &aia_len)) {
            exts[cExt].pszObjId = (LPSTR)szOID_AUTHORITY_INFO_ACCESS;
            exts[cExt].fCritical = FALSE;
            exts[cExt].Value.cbData = aia_len;
            exts[cExt].Value.pbData = aia_der;
            cExt++;
        }
    }

    SYSTEMTIME st_now, st_before, st_after;
    GetSystemTime(&st_now);
    st_before = not_before_opt ? *not_before_opt : st_now;
    if (!not_before_opt) st_before.wYear -= 1;
    st_after = not_after_opt ? *not_after_opt : st_now;
    if (!not_after_opt) st_after.wYear += 5;

    static BYTE asn_null[2] = { 0x05, 0x00 };
    BYTE serial[4] = { serial_byte, 0x38, 0x13, 0x01 };
    CERT_INFO ci;
    memset(&ci, 0, sizeof(ci));
    ci.dwVersion = CERT_V3;
    ci.SerialNumber.cbData = sizeof(serial);
    ci.SerialNumber.pbData = serial;
    ci.SignatureAlgorithm.pszObjId = (LPSTR)szOID_RSA_SHA256RSA;
    ci.SignatureAlgorithm.Parameters.cbData = sizeof(asn_null);
    ci.SignatureAlgorithm.Parameters.pbData = asn_null;
    ci.Issuer.cbData = issuer_name ? issuer_name_len : subj_len;
    ci.Issuer.pbData = (BYTE *)(issuer_name ? issuer_name : subj_der);
    SystemTimeToFileTime(&st_before, &ci.NotBefore);
    SystemTimeToFileTime(&st_after, &ci.NotAfter);
    ci.Subject.cbData = subj_len;
    ci.Subject.pbData = subj_der;
    ci.SubjectPublicKeyInfo = *subject_spki;
    ci.cExtension = cExt;
    ci.rgExtension = cExt ? exts : NULL;

    CRYPT_ALGORITHM_IDENTIFIER sig_alg;
    memset(&sig_alg, 0, sizeof(sig_alg));
    sig_alg.pszObjId = (LPSTR)szOID_RSA_SHA256RSA;

    DWORD der_len = 0;
    PCCERT_CONTEXT cc = NULL;
    if (CryptSignAndEncodeCertificate(hIssuerProv, dwIssuerKeySpec, X509_ASN_ENCODING,
                                      X509_CERT_TO_BE_SIGNED, &ci, &sig_alg, NULL, NULL, &der_len)) {
        BYTE *der = (BYTE *)malloc(der_len);
        if (der && CryptSignAndEncodeCertificate(hIssuerProv, dwIssuerKeySpec, X509_ASN_ENCODING,
                                                 X509_CERT_TO_BE_SIGNED, &ci, &sig_alg, NULL, der, &der_len)) {
            cc = CertCreateCertificateContext(X509_ASN_ENCODING, der, der_len);
        }
        free(der);
    }
    free(subj_der);
    free(bc_der);
    free(eku_der);
    free(aia_der);
    return cc;
}

static PCCERT_CONTEXT make_cert(HCRYPTPROV hIssuerProv, DWORD dwIssuerKeySpec,
                                const BYTE *issuer_name, DWORD issuer_name_len,
                                const char *subject_str, BYTE serial_byte,
                                PCERT_PUBLIC_KEY_INFO subject_spki,
                                BOOL is_ca,
                                const wchar_t *ocsp_url,
                                const wchar_t *ca_issuers_url)
{
    return make_cert_ex(hIssuerProv, dwIssuerKeySpec, issuer_name, issuer_name_len, subject_str,
                        serial_byte, subject_spki, is_ca, NULL, NULL, NULL, ocsp_url, ca_issuers_url);
}

static PCERT_PUBLIC_KEY_INFO export_spki(HCRYPTPROV hProv, DWORD dwKeySpec)
{
    DWORD cb = 0;
    if (!CryptExportPublicKeyInfo(hProv, dwKeySpec, X509_ASN_ENCODING, NULL, &cb)) return NULL;
    PCERT_PUBLIC_KEY_INFO spki = (PCERT_PUBLIC_KEY_INFO)malloc(cb);
    if (!spki) return NULL;
    if (!CryptExportPublicKeyInfo(hProv, dwKeySpec, X509_ASN_ENCODING, spki, &cb)) { free(spki); return NULL; }
    return spki;
}

static BOOL sha1_hash(const BYTE *data, DWORD len, BYTE out[20])
{
    HCRYPTPROV hProv = 0;
    HCRYPTHASH hHash = 0;
    DWORD cb = 20;
    BOOL ok = FALSE;
    if (CryptAcquireContextA(&hProv, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT)) {
        if (CryptCreateHash(hProv, CALG_SHA1, 0, 0, &hHash)) {
            if (CryptHashData(hHash, data, len, 0) && CryptGetHashParam(hHash, HP_HASHVAL, out, &cb, 0))
                ok = TRUE;
            CryptDestroyHash(hHash);
        }
        CryptReleaseContext(hProv, 0);
    }
    return ok;
}

static BYTE *build_ocsp_response_ex(HCRYPTPROV hSignerProv, DWORD dwSignerKeySpec,
                                    PCCERT_CONTEXT pSignerCert,
                                    PCCERT_CONTEXT pIssuer, PCCERT_CONTEXT pLeaf,
                                    DWORD dwCertStatus, DWORD dwCrlReason,
                                    const SYSTEMTIME *this_opt, const SYSTEMTIME *next_opt, BOOL omit_next,
                                    DWORD *out_len)
{
    BYTE name_hash[20], key_hash[20];
    if (!sha1_hash(pIssuer->pCertInfo->Subject.pbData, pIssuer->pCertInfo->Subject.cbData, name_hash)) return NULL;
    if (!sha1_hash(pIssuer->pCertInfo->SubjectPublicKeyInfo.PublicKey.pbData,
                   pIssuer->pCertInfo->SubjectPublicKeyInfo.PublicKey.cbData, key_hash)) return NULL;

    SYSTEMTIME st_now, st_this, st_next, st_rev;
    GetSystemTime(&st_now);
    st_this = this_opt ? *this_opt : st_now;
    if (!this_opt) st_this.wYear -= 1;
    st_next = next_opt ? *next_opt : st_now;
    if (!next_opt) st_next.wYear += 1;
    st_rev  = st_now; st_rev.wYear  -= 1;

    OCSP_BASIC_REVOKED_INFO rev_info;
    memset(&rev_info, 0, sizeof(rev_info));
    SystemTimeToFileTime(&st_rev, &rev_info.RevocationDate);
    rev_info.dwCrlReasonCode = dwCrlReason;

    OCSP_BASIC_RESPONSE_ENTRY entry;
    memset(&entry, 0, sizeof(entry));
    entry.CertId.HashAlgorithm.pszObjId = (LPSTR)szOID_OIWSEC_sha1;
    entry.CertId.IssuerNameHash.cbData = 20;
    entry.CertId.IssuerNameHash.pbData = name_hash;
    entry.CertId.IssuerKeyHash.cbData = 20;
    entry.CertId.IssuerKeyHash.pbData = key_hash;
    entry.CertId.SerialNumber = pLeaf->pCertInfo->SerialNumber;
    entry.dwCertStatus = dwCertStatus; /* 0 = GOOD, 1 = REVOKED, 2 = UNKNOWN */
    if (dwCertStatus == OCSP_BASIC_REVOKED_CERT_STATUS) entry.pRevokedInfo = &rev_info;
    SystemTimeToFileTime(&st_this, &entry.ThisUpdate);
    if (!omit_next) SystemTimeToFileTime(&st_next, &entry.NextUpdate);

    OCSP_BASIC_RESPONSE_INFO basic;
    memset(&basic, 0, sizeof(basic));
    basic.dwVersion = 0;
    basic.dwResponderIdChoice = OCSP_BASIC_BY_NAME_RESPONDER_ID;
    basic.ByNameResponderId = pSignerCert->pCertInfo->Subject;
    SystemTimeToFileTime(&st_this, &basic.ProducedAt);
    basic.cResponseEntry = 1;
    basic.rgResponseEntry = &entry;

    BYTE *tbs_der = NULL;
    DWORD tbs_len = 0;
    if (!encode_obj(OCSP_BASIC_RESPONSE, &basic, &tbs_der, &tbs_len)) return NULL;

    /* Sign tbs_der with RSA-SHA256 and reverse into big-endian DER signature */
    HCRYPTHASH hHash = 0;
    BYTE *sig = NULL;
    DWORD sig_len = 0;
    BOOL signed_ok = FALSE;
    if (CryptCreateHash(hSignerProv, CALG_SHA_256, 0, 0, &hHash)) {
        if (CryptHashData(hHash, tbs_der, tbs_len, 0) &&
            CryptSignHashA(hHash, dwSignerKeySpec, NULL, 0, NULL, &sig_len)) {
            sig = (BYTE *)malloc(sig_len);
            if (sig && CryptSignHashA(hHash, dwSignerKeySpec, NULL, 0, sig, &sig_len)) {
                for (DWORD i = 0; i < sig_len / 2; i++) {
                    BYTE t = sig[i];
                    sig[i] = sig[sig_len - 1 - i];
                    sig[sig_len - 1 - i] = t;
                }
                signed_ok = TRUE;
            }
        }
        CryptDestroyHash(hHash);
    }
    if (!signed_ok) { free(tbs_der); free(sig); return NULL; }

    CERT_BLOB signer_blob = { pSignerCert->cbCertEncoded, pSignerCert->pbCertEncoded };
    OCSP_BASIC_SIGNED_RESPONSE_INFO bsigned;
    memset(&bsigned, 0, sizeof(bsigned));
    bsigned.ToBeSigned.cbData = tbs_len;
    bsigned.ToBeSigned.pbData = tbs_der;
    bsigned.SignatureInfo.SignatureAlgorithm.pszObjId = (LPSTR)szOID_RSA_SHA256RSA;
    bsigned.SignatureInfo.Signature.cbData = sig_len;
    bsigned.SignatureInfo.Signature.pbData = sig;
    bsigned.SignatureInfo.cCertEncoded = 1;
    bsigned.SignatureInfo.rgCertEncoded = &signer_blob;

    BYTE *bs_der = NULL;
    DWORD bs_len = 0;
    BYTE *resp_der = NULL;
    if (encode_obj(OCSP_BASIC_SIGNED_RESPONSE, &bsigned, &bs_der, &bs_len)) {
        OCSP_RESPONSE_INFO rinfo;
        memset(&rinfo, 0, sizeof(rinfo));
        rinfo.dwStatus = OCSP_SUCCESSFUL_RESPONSE;
        rinfo.pszObjId = (LPSTR)szOID_PKIX_OCSP_BASIC_SIGNED_RESPONSE;
        rinfo.Value.cbData = bs_len;
        rinfo.Value.pbData = bs_der;
        encode_obj(OCSP_RESPONSE, &rinfo, &resp_der, out_len);
    }
    free(bs_der);
    free(sig);
    free(tbs_der);
    return resp_der;
}

static BYTE *build_ocsp_response(HCRYPTPROV hSignerProv, DWORD dwSignerKeySpec,
                                 PCCERT_CONTEXT pIssuer, PCCERT_CONTEXT pLeaf,
                                 DWORD dwCertStatus, DWORD dwCrlReason,
                                 DWORD *out_len)
{
    return build_ocsp_response_ex(hSignerProv, dwSignerKeySpec, pIssuer, pIssuer, pLeaf,
                                  dwCertStatus, dwCrlReason, NULL, NULL, FALSE, out_len);
}

typedef struct {
    const char *path;
    const BYTE *body;
    DWORD body_len;
    const char *ctype;
    int status;
} HttpRoute;

typedef struct {
    SOCKET listen_sock;
    volatile LONG stop;
    volatile LONG hits[16];
    HttpRoute routes[16];
    int nroutes;
} MiniServer;

static DWORD WINAPI mini_server_thread(LPVOID arg)
{
    MiniServer *srv = (MiniServer *)arg;
    while (!InterlockedCompareExchange(&srv->stop, 0, 0)) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(srv->listen_sock, &rfds);
        struct timeval tv = { 0, 50000 };
        if (select(0, &rfds, NULL, NULL, &tv) <= 0) continue;
        SOCKET c = accept(srv->listen_sock, NULL, NULL);
        if (c == INVALID_SOCKET) continue;
        DWORD rto = 2000;
        setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, (const char *)&rto, sizeof(rto));
        char req[4096];
        int total = 0, clen = 0, hdr_end = -1;
        while (total < (int)sizeof(req) - 1) {
            int r = recv(c, req + total, (int)sizeof(req) - 1 - total, 0);
            if (r <= 0) break;
            total += r;
            req[total] = 0;
            if (hdr_end < 0) {
                char *p = strstr(req, "\r\n\r\n");
                if (p) {
                    hdr_end = (int)(p - req) + 4;
                    const char *cl = strstr(req, "Content-Length:");
                    if (!cl) cl = strstr(req, "content-length:");
                    if (cl && cl < p) clen = atoi(cl + 15);
                }
            }
            if (hdr_end >= 0 && total >= hdr_end + clen) break;
        }
        char method[16] = "", path[256] = "";
        sscanf(req, "%15s %255s", method, path);

        int matched = -1;
        for (int i = 0; i < srv->nroutes; i++) {
            if (strcmp(path, srv->routes[i].path) == 0) { matched = i; break; }
        }
        char hdr[512];
        if (matched >= 0) {
            InterlockedIncrement(&srv->hits[matched]);
            const HttpRoute *rt = &srv->routes[matched];
            int hlen = snprintf(hdr, sizeof(hdr),
                "HTTP/1.1 %d %s\r\nContent-Type: %s\r\nContent-Length: %lu\r\nConnection: close\r\n\r\n",
                rt->status, rt->status == 200 ? "OK" : "Error",
                rt->ctype, (unsigned long)rt->body_len);
            send(c, hdr, hlen, 0);
            if (rt->body && rt->body_len) send(c, (const char *)rt->body, (int)rt->body_len, 0);
        } else {
            int hlen = snprintf(hdr, sizeof(hdr),
                "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            send(c, hdr, hlen, 0);
        }
        closesocket(c);
    }
    return 0;
}

static BYTE *make_pem_cert(PCCERT_CONTEXT cc, DWORD *out_len)
{
    DWORD b64_len = 0;
    if (!CryptBinaryToStringA(cc->pbCertEncoded, cc->cbCertEncoded,
                              CRYPT_STRING_BASE64HEADER | CRYPT_STRING_NOCR, NULL, &b64_len))
        return NULL;
    BYTE *buf = (BYTE *)malloc(b64_len + 1);
    if (!buf) return NULL;
    if (!CryptBinaryToStringA(cc->pbCertEncoded, cc->cbCertEncoded,
                              CRYPT_STRING_BASE64HEADER | CRYPT_STRING_NOCR, (LPSTR)buf, &b64_len)) {
        free(buf); return NULL;
    }
    *out_len = b64_len;
    return buf;
}

static BYTE *make_p7c_bag(PCCERT_CONTEXT cc, DWORD *out_len)
{
    HCERTSTORE mem = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, CERT_STORE_CREATE_NEW_FLAG, NULL);
    if (!mem) return NULL;
    CertAddCertificateContextToStore(mem, cc, CERT_STORE_ADD_ALWAYS, NULL);
    CRYPT_DATA_BLOB blob = { 0, NULL };
    BYTE *buf = NULL;
    if (CertSaveStore(mem, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, CERT_STORE_SAVE_AS_PKCS7,
                      CERT_STORE_SAVE_TO_MEMORY, &blob, 0) && blob.cbData) {
        buf = (BYTE *)malloc(blob.cbData);
        blob.pbData = buf;
        if (buf && CertSaveStore(mem, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, CERT_STORE_SAVE_AS_PKCS7,
                                 CERT_STORE_SAVE_TO_MEMORY, &blob, 0)) {
            *out_len = blob.cbData;
        } else {
            free(buf); buf = NULL;
        }
    }
    CertCloseStore(mem, 0);
    return buf;
}

static void test_ocsp_and_aia(void)
{
    WSADATA wsa;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0, "WSAStartup failed");

    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(ls != INVALID_SOCKET, "socket failed");
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    CHECK(bind(ls, (struct sockaddr *)&sa, sizeof(sa)) == 0, "bind failed");
    int salen = sizeof(sa);
    CHECK(getsockname(ls, (struct sockaddr *)&sa, &salen) == 0, "getsockname failed");
    CHECK(listen(ls, 16) == 0, "listen failed");
    unsigned short port = ntohs(sa.sin_port);

    /* Generate RSA keys for Root CA, Intermediate CA, Leaf, and Attacker */
    HCRYPTPROV hRootProv = 0, hInterProv = 0, hLeafProv = 0, hAttackerProv = 0;
    HCRYPTKEY kRoot = 0, kInter = 0, kLeaf = 0, kAtk = 0;
    CHECK(CryptAcquireContextA(&hRootProv, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT), "acquire root");
    CHECK(CryptAcquireContextA(&hInterProv, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT), "acquire inter");
    CHECK(CryptAcquireContextA(&hLeafProv, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT), "acquire leaf");
    CHECK(CryptAcquireContextA(&hAttackerProv, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT), "acquire atk");
    CHECK(CryptGenKey(hRootProv, AT_SIGNATURE, (2048u << 16), &kRoot), "gen root key");
    CHECK(CryptGenKey(hInterProv, AT_SIGNATURE, (2048u << 16), &kInter), "gen inter key");
    CHECK(CryptGenKey(hLeafProv, AT_SIGNATURE, (2048u << 16), &kLeaf), "gen leaf key");
    CHECK(CryptGenKey(hAttackerProv, AT_SIGNATURE, (2048u << 16), &kAtk), "gen atk key");

    PCERT_PUBLIC_KEY_INFO spkiRoot = export_spki(hRootProv, AT_SIGNATURE);
    PCERT_PUBLIC_KEY_INFO spkiInter = export_spki(hInterProv, AT_SIGNATURE);
    PCERT_PUBLIC_KEY_INFO spkiLeaf = export_spki(hLeafProv, AT_SIGNATURE);
    CHECK(spkiRoot && spkiInter && spkiLeaf, "export_spki failed");

    PCCERT_CONTEXT ccRoot = make_cert(hRootProv, AT_SIGNATURE, NULL, 0,
                                      "CN=Wave1388 Root CA", 0x01, spkiRoot, TRUE, NULL, NULL);
    PCCERT_CONTEXT ccInter = make_cert(hRootProv, AT_SIGNATURE,
                                       ccRoot->pCertInfo->Subject.pbData, ccRoot->pCertInfo->Subject.cbData,
                                       "CN=Wave1388 Inter CA", 0x02, spkiInter, TRUE, NULL, NULL);
    CHECK(ccRoot && ccInter, "make CA certs failed");

    wchar_t u_good[128], u_rev[128], u_forged[128], u_err[128];
    wchar_t u_nonext_fresh[128], u_nonext_stale[128], u_deleg_ok[128], u_deleg_exp[128], u_post2038[128];
    wchar_t u_der[128], u_pem[128], u_p7c[128];
    swprintf(u_good, 128, L"http://127.0.0.1:%u/ocsp-good", port);
    swprintf(u_rev, 128, L"http://127.0.0.1:%u/ocsp-rev", port);
    swprintf(u_forged, 128, L"http://127.0.0.1:%u/ocsp-forged", port);
    swprintf(u_err, 128, L"http://127.0.0.1:%u/ocsp-500", port);
    swprintf(u_nonext_fresh, 128, L"http://127.0.0.1:%u/ocsp-nonext-fresh", port);
    swprintf(u_nonext_stale, 128, L"http://127.0.0.1:%u/ocsp-nonext-stale", port);
    swprintf(u_deleg_ok, 128, L"http://127.0.0.1:%u/ocsp-deleg-ok", port);
    swprintf(u_deleg_exp, 128, L"http://127.0.0.1:%u/ocsp-deleg-exp", port);
    swprintf(u_post2038, 128, L"http://127.0.0.1:%u/ocsp-post2038", port);
    swprintf(u_der, 128, L"http://127.0.0.1:%u/inter.cer", port);
    swprintf(u_pem, 128, L"http://127.0.0.1:%u/inter.pem", port);
    swprintf(u_p7c, 128, L"http://127.0.0.1:%u/inter.p7c", port);

    /* Delegated OCSP responder certs (one valid, one expired) signed by Inter CA */
    HCRYPTPROV hDelegProv = 0; HCRYPTKEY kDeleg = 0;
    CHECK(CryptAcquireContextA(&hDelegProv, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT), "acquire deleg");
    CHECK(CryptGenKey(hDelegProv, AT_SIGNATURE, (2048u << 16), &kDeleg), "gen deleg key");
    PCERT_PUBLIC_KEY_INFO spkiDeleg = export_spki(hDelegProv, AT_SIGNATURE);
    SYSTEMTIME st_now_g, st_past_nb, st_past_na, st_2045;
    GetSystemTime(&st_now_g);
    st_past_nb = st_now_g; st_past_nb.wYear = 2020;
    st_past_na = st_now_g; st_past_na.wYear = 2021;
    st_2045 = st_now_g; st_2045.wYear = 2045;
    PCCERT_CONTEXT ccDelegOk = make_cert_ex(hInterProv, AT_SIGNATURE,
                                            ccInter->pCertInfo->Subject.pbData, ccInter->pCertInfo->Subject.cbData,
                                            "CN=Wave1388 Delegated OCSP OK", 0x41, spkiDeleg, FALSE,
                                            szOID_PKIX_KP_OCSP_SIGNING, NULL, NULL, NULL, NULL);
    PCCERT_CONTEXT ccDelegExp = make_cert_ex(hInterProv, AT_SIGNATURE,
                                             ccInter->pCertInfo->Subject.pbData, ccInter->pCertInfo->Subject.cbData,
                                             "CN=Wave1388 Delegated OCSP Expired", 0x42, spkiDeleg, FALSE,
                                             szOID_PKIX_KP_OCSP_SIGNING, &st_past_nb, &st_past_na, NULL, NULL);
    CHECK(ccDelegOk && ccDelegExp, "make delegated OCSP responder certs failed");

    /* Leaf certs for OCSP (issued by Inter CA — tests PARTIAL_CHAIN intermediate issuer!) */
    PCCERT_CONTEXT leafGood = make_cert(hInterProv, AT_SIGNATURE,
                                        ccInter->pCertInfo->Subject.pbData, ccInter->pCertInfo->Subject.cbData,
                                        "CN=good.wave1388.test", 0x11, spkiLeaf, FALSE, u_good, NULL);
    PCCERT_CONTEXT leafRev = make_cert(hInterProv, AT_SIGNATURE,
                                       ccInter->pCertInfo->Subject.pbData, ccInter->pCertInfo->Subject.cbData,
                                       "CN=rev.wave1388.test", 0x12, spkiLeaf, FALSE, u_rev, NULL);
    PCCERT_CONTEXT leafForged = make_cert(hInterProv, AT_SIGNATURE,
                                          ccInter->pCertInfo->Subject.pbData, ccInter->pCertInfo->Subject.cbData,
                                          "CN=forged.wave1388.test", 0x13, spkiLeaf, FALSE, u_forged, NULL);
    PCCERT_CONTEXT leafErr = make_cert(hInterProv, AT_SIGNATURE,
                                       ccInter->pCertInfo->Subject.pbData, ccInter->pCertInfo->Subject.cbData,
                                       "CN=err.wave1388.test", 0x14, spkiLeaf, FALSE, u_err, NULL);
    PCCERT_CONTEXT leafNoNextFresh = make_cert(hInterProv, AT_SIGNATURE,
                                               ccInter->pCertInfo->Subject.pbData, ccInter->pCertInfo->Subject.cbData,
                                               "CN=nonext-fresh.wave1388.test", 0x15, spkiLeaf, FALSE, u_nonext_fresh, NULL);
    PCCERT_CONTEXT leafNoNextStale = make_cert(hInterProv, AT_SIGNATURE,
                                               ccInter->pCertInfo->Subject.pbData, ccInter->pCertInfo->Subject.cbData,
                                               "CN=nonext-stale.wave1388.test", 0x16, spkiLeaf, FALSE, u_nonext_stale, NULL);
    PCCERT_CONTEXT leafDelegOk = make_cert(hInterProv, AT_SIGNATURE,
                                           ccInter->pCertInfo->Subject.pbData, ccInter->pCertInfo->Subject.cbData,
                                           "CN=deleg-ok.wave1388.test", 0x17, spkiLeaf, FALSE, u_deleg_ok, NULL);
    PCCERT_CONTEXT leafDelegExp = make_cert(hInterProv, AT_SIGNATURE,
                                            ccInter->pCertInfo->Subject.pbData, ccInter->pCertInfo->Subject.cbData,
                                            "CN=deleg-exp.wave1388.test", 0x18, spkiLeaf, FALSE, u_deleg_exp, NULL);
    PCCERT_CONTEXT leafPost2038 = make_cert(hInterProv, AT_SIGNATURE,
                                            ccInter->pCertInfo->Subject.pbData, ccInter->pCertInfo->Subject.cbData,
                                            "CN=post2038.wave1388.test", 0x19, spkiLeaf, FALSE, u_post2038, NULL);
    CHECK(leafGood && leafRev && leafForged && leafErr &&
          leafNoNextFresh && leafNoNextStale && leafDelegOk && leafDelegExp && leafPost2038, "make OCSP leaf certs failed");

    /* Leaf certs for AIA caIssuers (DER, PEM, PKCS#7) */
    PCCERT_CONTEXT leafAiaDer = make_cert(hInterProv, AT_SIGNATURE,
                                          ccInter->pCertInfo->Subject.pbData, ccInter->pCertInfo->Subject.cbData,
                                          "CN=aia-der.wave1388.test", 0x21, spkiLeaf, FALSE, NULL, u_der);
    PCCERT_CONTEXT leafAiaPem = make_cert(hInterProv, AT_SIGNATURE,
                                          ccInter->pCertInfo->Subject.pbData, ccInter->pCertInfo->Subject.cbData,
                                          "CN=aia-pem.wave1388.test", 0x22, spkiLeaf, FALSE, NULL, u_pem);
    PCCERT_CONTEXT leafAiaP7c = make_cert(hInterProv, AT_SIGNATURE,
                                          ccInter->pCertInfo->Subject.pbData, ccInter->pCertInfo->Subject.cbData,
                                          "CN=aia-p7c.wave1388.test", 0x23, spkiLeaf, FALSE, NULL, u_p7c);
    CHECK(leafAiaDer && leafAiaPem && leafAiaP7c, "make AIA leaf certs failed");

    DWORD respGoodLen = 0, respRevLen = 0, respForgedLen = 0;
    DWORD respNoNextFreshLen = 0, respNoNextStaleLen = 0, respDelegOkLen = 0, respDelegExpLen = 0, respPost2038Len = 0;
    BYTE *respGood = build_ocsp_response(hInterProv, AT_SIGNATURE, ccInter, leafGood,
                                         OCSP_BASIC_GOOD_CERT_STATUS, 0, &respGoodLen);
    BYTE *respRev = build_ocsp_response(hInterProv, AT_SIGNATURE, ccInter, leafRev,
                                        OCSP_BASIC_REVOKED_CERT_STATUS, CRL_REASON_KEY_COMPROMISE, &respRevLen);
    BYTE *respForged = build_ocsp_response(hAttackerProv, AT_SIGNATURE, ccInter, leafForged,
                                           OCSP_BASIC_GOOD_CERT_STATUS, 0, &respForgedLen);
    BYTE *respNoNextFresh = build_ocsp_response_ex(hInterProv, AT_SIGNATURE, ccInter, ccInter, leafNoNextFresh,
                                                   OCSP_BASIC_GOOD_CERT_STATUS, 0, &st_now_g, NULL, TRUE, &respNoNextFreshLen);
    BYTE *respNoNextStale = build_ocsp_response_ex(hInterProv, AT_SIGNATURE, ccInter, ccInter, leafNoNextStale,
                                                   OCSP_BASIC_GOOD_CERT_STATUS, 0, &st_past_na, NULL, TRUE, &respNoNextStaleLen);
    BYTE *respDelegOk = build_ocsp_response_ex(hDelegProv, AT_SIGNATURE, ccDelegOk, ccInter, leafDelegOk,
                                               OCSP_BASIC_GOOD_CERT_STATUS, 0, NULL, NULL, FALSE, &respDelegOkLen);
    BYTE *respDelegExp = build_ocsp_response_ex(hDelegProv, AT_SIGNATURE, ccDelegExp, ccInter, leafDelegExp,
                                                OCSP_BASIC_GOOD_CERT_STATUS, 0, NULL, NULL, FALSE, &respDelegExpLen);
    BYTE *respPost2038 = build_ocsp_response_ex(hInterProv, AT_SIGNATURE, ccInter, ccInter, leafPost2038,
                                                OCSP_BASIC_GOOD_CERT_STATUS, 0, NULL, &st_2045, FALSE, &respPost2038Len);
    CHECK(respGood && respRev && respForged && respNoNextFresh && respNoNextStale &&
          respDelegOk && respDelegExp && respPost2038, "build_ocsp_response failed");

    DWORD pemLen = 0, p7cLen = 0;
    BYTE *interPem = make_pem_cert(ccInter, &pemLen);
    BYTE *interP7c = make_p7c_bag(ccInter, &p7cLen);
    CHECK(interPem && interP7c, "make PEM/P7C failed");

    MiniServer srv;
    memset(&srv, 0, sizeof(srv));
    srv.listen_sock = ls;
    srv.nroutes = 12;
    srv.routes[0]  = (HttpRoute){ "/ocsp-good",         respGood,               respGoodLen,            "application/ocsp-response", 200 };
    srv.routes[1]  = (HttpRoute){ "/ocsp-rev",          respRev,                respRevLen,             "application/ocsp-response", 200 };
    srv.routes[2]  = (HttpRoute){ "/ocsp-forged",       respForged,             respForgedLen,          "application/ocsp-response", 200 };
    srv.routes[3]  = (HttpRoute){ "/ocsp-500",          NULL,                   0,                      "text/plain",                500 };
    srv.routes[4]  = (HttpRoute){ "/inter.cer",         ccInter->pbCertEncoded, ccInter->cbCertEncoded, "application/pkix-cert",     200 };
    srv.routes[5]  = (HttpRoute){ "/inter.pem",         interPem,               pemLen,                 "application/x-pem-file",    200 };
    srv.routes[6]  = (HttpRoute){ "/inter.p7c",         interP7c,               p7cLen,                 "application/pkcs7-mime",    200 };
    srv.routes[7]  = (HttpRoute){ "/ocsp-nonext-fresh", respNoNextFresh,        respNoNextFreshLen,     "application/ocsp-response", 200 };
    srv.routes[8]  = (HttpRoute){ "/ocsp-nonext-stale", respNoNextStale,        respNoNextStaleLen,     "application/ocsp-response", 200 };
    srv.routes[9]  = (HttpRoute){ "/ocsp-deleg-ok",     respDelegOk,            respDelegOkLen,         "application/ocsp-response", 200 };
    srv.routes[10] = (HttpRoute){ "/ocsp-deleg-exp",    respDelegExp,           respDelegExpLen,        "application/ocsp-response", 200 };
    srv.routes[11] = (HttpRoute){ "/ocsp-post2038",     respPost2038,           respPost2038Len,        "application/ocsp-response", 200 };

    HANDLE hSrv = CreateThread(NULL, 0, mini_server_thread, &srv, 0, NULL);
    CHECK(hSrv != NULL, "CreateThread mini_server failed");

    /* --- 2a. CertVerifyRevocation: OCSP GOOD --- */
    CERT_REVOCATION_PARA rp;
    CERT_REVOCATION_STATUS rs;
    memset(&rp, 0, sizeof(rp));
    rp.cbSize = sizeof(rp);
    rp.pIssuerCert = ccInter;
    rp.dwUrlRetrievalTimeout = 5000;
    memset(&rs, 0, sizeof(rs));
    rs.cbSize = sizeof(rs);
    void *ctx = (void *)leafGood;
    BOOL ok = CertVerifyRevocation(X509_ASN_ENCODING, CERT_CONTEXT_REVOCATION_TYPE, 1, &ctx, 0, &rp, &rs);
    CHECK(ok && rs.dwError == 0 && srv.hits[0] == 1,
          "OCSP GOOD: ok=%d err=%#lx gle=%#lx hits=%ld", ok, rs.dwError, GetLastError(), srv.hits[0]);

    /* --- 2b. OCSP disk-cache hit (no second HTTP request!) --- */
    memset(&rs, 0, sizeof(rs));
    rs.cbSize = sizeof(rs);
    ok = CertVerifyRevocation(X509_ASN_ENCODING, CERT_CONTEXT_REVOCATION_TYPE, 1, &ctx,
                              CERT_VERIFY_CACHE_ONLY_BASED_REVOCATION, &rp, &rs);
    CHECK(ok && rs.dwError == 0 && srv.hits[0] == 1,
          "OCSP cache-only hit: ok=%d err=%#lx hits=%ld", ok, rs.dwError, srv.hits[0]);

    /* --- 2c. CertGetCertificateChain with OCSP GOOD --- */
    HCERTSTORE addStore = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, CERT_STORE_CREATE_NEW_FLAG, NULL);
    CertAddCertificateContextToStore(addStore, ccRoot, CERT_STORE_ADD_ALWAYS, NULL);
    CertAddCertificateContextToStore(addStore, ccInter, CERT_STORE_ADD_ALWAYS, NULL);
    CERT_CHAIN_PARA cpara;
    memset(&cpara, 0, sizeof(cpara));
    cpara.cbSize = sizeof(cpara);
    PCCERT_CHAIN_CONTEXT chain = NULL;
    ok = CertGetCertificateChain(NULL, leafGood, NULL, addStore, &cpara,
                                 CERT_CHAIN_REVOCATION_CHECK_END_CERT, NULL, &chain);
    CHECK(ok && chain != NULL, "CertGetCertificateChain GOOD failed");
    if (chain) {
        DWORD err = chain->TrustStatus.dwErrorStatus;
        CHECK((err & (CERT_TRUST_IS_REVOKED | CERT_TRUST_REVOCATION_STATUS_UNKNOWN | CERT_TRUST_IS_OFFLINE_REVOCATION)) == 0,
              "Chain OCSP GOOD unexpected rev err=%#lx", err);
        CertFreeCertificateChain(chain);
    }

    /* --- 2d. CertVerifyRevocation + Chain: OCSP REVOKED (keyCompromise = 1) --- */
    memset(&rs, 0, sizeof(rs));
    rs.cbSize = sizeof(rs);
    ctx = (void *)leafRev;
    SetLastError(0);
    ok = CertVerifyRevocation(X509_ASN_ENCODING, CERT_CONTEXT_REVOCATION_TYPE, 1, &ctx, 0, &rp, &rs);
    CHECK(!ok && GetLastError() == (DWORD)CRYPT_E_REVOKED && rs.dwError == (DWORD)CRYPT_E_REVOKED &&
          rs.dwReason == CRL_REASON_KEY_COMPROMISE,
          "OCSP REVOKED: ok=%d gle=%#lx err=%#lx reason=%lu", ok, GetLastError(), rs.dwError, rs.dwReason);

    chain = NULL;
    ok = CertGetCertificateChain(NULL, leafRev, NULL, addStore, &cpara,
                                 CERT_CHAIN_REVOCATION_CHECK_END_CERT, NULL, &chain);
    CHECK(ok && chain != NULL, "CertGetCertificateChain REVOKED failed");
    if (chain) {
        CHECK((chain->TrustStatus.dwErrorStatus & CERT_TRUST_IS_REVOKED) != 0,
              "Chain OCSP REVOKED missing CERT_TRUST_IS_REVOKED, got %#lx", chain->TrustStatus.dwErrorStatus);
        CertFreeCertificateChain(chain);
    }

    /* --- 2e. Forged OCSP response (signed by wrong key) must be rejected --- */
    memset(&rs, 0, sizeof(rs));
    rs.cbSize = sizeof(rs);
    ctx = (void *)leafForged;
    SetLastError(0);
    ok = CertVerifyRevocation(X509_ASN_ENCODING, CERT_CONTEXT_REVOCATION_TYPE, 1, &ctx, 0, &rp, &rs);
    CHECK(!ok && GetLastError() == (DWORD)CRYPT_E_REVOCATION_OFFLINE && rs.dwError == (DWORD)CRYPT_E_REVOCATION_OFFLINE &&
          srv.hits[2] == 1,
          "OCSP FORGED: ok=%d gle=%#lx err=%#lx hits=%ld", ok, GetLastError(), rs.dwError, srv.hits[2]);

    /* --- 2f. Offline / HTTP 500 OCSP responder -> CRYPT_E_REVOCATION_OFFLINE --- */
    memset(&rs, 0, sizeof(rs));
    rs.cbSize = sizeof(rs);
    ctx = (void *)leafErr;
    SetLastError(0);
    ok = CertVerifyRevocation(X509_ASN_ENCODING, CERT_CONTEXT_REVOCATION_TYPE, 1, &ctx, 0, &rp, &rs);
    CHECK(!ok && GetLastError() == (DWORD)CRYPT_E_REVOCATION_OFFLINE && rs.dwError == (DWORD)CRYPT_E_REVOCATION_OFFLINE,
          "OCSP 500: ok=%d gle=%#lx err=%#lx", ok, GetLastError(), rs.dwError);

    /* --- 2g. OCSP without nextUpdate: accepted when thisUpdate is fresh, NEVER cached to disk --- */
    memset(&rs, 0, sizeof(rs));
    rs.cbSize = sizeof(rs);
    ctx = (void *)leafNoNextFresh;
    ok = CertVerifyRevocation(X509_ASN_ENCODING, CERT_CONTEXT_REVOCATION_TYPE, 1, &ctx, 0, &rp, &rs);
    CHECK(ok && rs.dwError == 0 && srv.hits[7] == 1,
          "OCSP no-nextUpdate fresh: ok=%d err=%#lx hits=%ld", ok, rs.dwError, srv.hits[7]);
    memset(&rs, 0, sizeof(rs));
    rs.cbSize = sizeof(rs);
    ok = CertVerifyRevocation(X509_ASN_ENCODING, CERT_CONTEXT_REVOCATION_TYPE, 1, &ctx,
                              CERT_VERIFY_CACHE_ONLY_BASED_REVOCATION, &rp, &rs);
    CHECK(!ok && rs.dwError == (DWORD)CRYPT_E_REVOCATION_OFFLINE && srv.hits[7] == 1,
          "OCSP no-nextUpdate must not cache: ok=%d err=%#lx hits=%ld", ok, rs.dwError, srv.hits[7]);

    /* --- 2h. OCSP without nextUpdate and stale thisUpdate -> rejected as offline --- */
    memset(&rs, 0, sizeof(rs));
    rs.cbSize = sizeof(rs);
    ctx = (void *)leafNoNextStale;
    ok = CertVerifyRevocation(X509_ASN_ENCODING, CERT_CONTEXT_REVOCATION_TYPE, 1, &ctx, 0, &rp, &rs);
    CHECK(!ok && rs.dwError == (DWORD)CRYPT_E_REVOCATION_OFFLINE && srv.hits[8] == 1,
          "OCSP no-nextUpdate stale: ok=%d err=%#lx hits=%ld", ok, rs.dwError, srv.hits[8]);

    /* --- 2i. Valid delegated OCSP responder accepted; expired delegated responder rejected --- */
    memset(&rs, 0, sizeof(rs));
    rs.cbSize = sizeof(rs);
    ctx = (void *)leafDelegOk;
    ok = CertVerifyRevocation(X509_ASN_ENCODING, CERT_CONTEXT_REVOCATION_TYPE, 1, &ctx, 0, &rp, &rs);
    CHECK(ok && rs.dwError == 0 && srv.hits[9] == 1,
          "OCSP delegated valid: ok=%d err=%#lx hits=%ld", ok, rs.dwError, srv.hits[9]);
    memset(&rs, 0, sizeof(rs));
    rs.cbSize = sizeof(rs);
    ctx = (void *)leafDelegExp;
    ok = CertVerifyRevocation(X509_ASN_ENCODING, CERT_CONTEXT_REVOCATION_TYPE, 1, &ctx, 0, &rp, &rs);
    CHECK(!ok && rs.dwError == (DWORD)CRYPT_E_REVOCATION_OFFLINE && srv.hits[10] == 1,
          "OCSP delegated expired rejected: ok=%d err=%#lx hits=%ld", ok, rs.dwError, srv.hits[10]);

    /* --- 2j. Post-2038 OCSP nextUpdate (year 2045) accepted on both x86_64 and i386 --- */
    memset(&rs, 0, sizeof(rs));
    rs.cbSize = sizeof(rs);
    ctx = (void *)leafPost2038;
    ok = CertVerifyRevocation(X509_ASN_ENCODING, CERT_CONTEXT_REVOCATION_TYPE, 1, &ctx, 0, &rp, &rs);
    CHECK(ok && rs.dwError == 0 && srv.hits[11] == 1,
          "OCSP post-2038 nextUpdate: ok=%d err=%#lx hits=%ld", ok, rs.dwError, srv.hits[11]);

    /* --- 3. AIA caIssuers retrieval: DER, PEM, PKCS#7 (.p7c) --- */
    /* Use a store containing ONLY Root CA (Intermediate CA must be fetched via AIA!) */
    HCERTSTORE rootOnly = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, CERT_STORE_CREATE_NEW_FLAG, NULL);
    CertAddCertificateContextToStore(rootOnly, ccRoot, CERT_STORE_ADD_ALWAYS, NULL);

    /* Test PKCS#7 first so auto_store doesn't already have ccInter from DER! */
    chain = NULL;
    ok = CertGetCertificateChain(NULL, leafAiaP7c, NULL, rootOnly, &cpara, 0, NULL, &chain);
    CHECK(ok && chain && chain->cChain == 1 && chain->rgpChain[0]->cElement == 3 && srv.hits[6] >= 1,
          "AIA PKCS#7 chain: ok=%d cElem=%lu hits=%ld",
          ok, chain && chain->cChain ? chain->rgpChain[0]->cElement : 0, srv.hits[6]);
    if (chain) CertFreeCertificateChain(chain);

    /* Also test DER & PEM with separate unique Intermediate CAs so each actually fetches over HTTP */
    PCCERT_CONTEXT ccInterPem = make_cert(hRootProv, AT_SIGNATURE,
                                          ccRoot->pCertInfo->Subject.pbData, ccRoot->pCertInfo->Subject.cbData,
                                          "CN=Wave1388 Inter PEM CA", 0x31, spkiInter, TRUE, NULL, NULL);
    PCCERT_CONTEXT ccInterDer = make_cert(hRootProv, AT_SIGNATURE,
                                          ccRoot->pCertInfo->Subject.pbData, ccRoot->pCertInfo->Subject.cbData,
                                          "CN=Wave1388 Inter DER CA", 0x32, spkiInter, TRUE, NULL, NULL);
    DWORD pem2Len = 0;
    BYTE *interPem2 = make_pem_cert(ccInterPem, &pem2Len);
    srv.routes[4].body = ccInterDer->pbCertEncoded; srv.routes[4].body_len = ccInterDer->cbCertEncoded;
    srv.routes[5].body = interPem2;                 srv.routes[5].body_len = pem2Len;

    PCCERT_CONTEXT leafPem2 = make_cert(hInterProv, AT_SIGNATURE,
                                        ccInterPem->pCertInfo->Subject.pbData, ccInterPem->pCertInfo->Subject.cbData,
                                        "CN=aia-pem2.wave1388.test", 0x33, spkiLeaf, FALSE, NULL, u_pem);
    PCCERT_CONTEXT leafDer2 = make_cert(hInterProv, AT_SIGNATURE,
                                        ccInterDer->pCertInfo->Subject.pbData, ccInterDer->pCertInfo->Subject.cbData,
                                        "CN=aia-der2.wave1388.test", 0x34, spkiLeaf, FALSE, NULL, u_der);

    chain = NULL;
    ok = CertGetCertificateChain(NULL, leafPem2, NULL, rootOnly, &cpara, 0, NULL, &chain);
    CHECK(ok && chain && chain->cChain == 1 && chain->rgpChain[0]->cElement == 3 && srv.hits[5] >= 1,
          "AIA PEM chain: ok=%d cElem=%lu hits=%ld",
          ok, chain && chain->cChain ? chain->rgpChain[0]->cElement : 0, srv.hits[5]);
    if (chain) CertFreeCertificateChain(chain);

    chain = NULL;
    ok = CertGetCertificateChain(NULL, leafDer2, NULL, rootOnly, &cpara, 0, NULL, &chain);
    CHECK(ok && chain && chain->cChain == 1 && chain->rgpChain[0]->cElement == 3 && srv.hits[4] >= 1,
          "AIA DER chain: ok=%d cElem=%lu hits=%ld",
          ok, chain && chain->cChain ? chain->rgpChain[0]->cElement : 0, srv.hits[4]);
    if (chain) CertFreeCertificateChain(chain);

    InterlockedExchange(&srv.stop, 1);
    WaitForSingleObject(hSrv, 3000);
    CloseHandle(hSrv);
    closesocket(ls);

    CertCloseStore(rootOnly, 0);
    CertCloseStore(addStore, 0);
    CertFreeCertificateContext(leafDer2);
    CertFreeCertificateContext(leafPem2);
    CertFreeCertificateContext(ccInterDer);
    CertFreeCertificateContext(ccInterPem);
    CertFreeCertificateContext(leafAiaP7c);
    CertFreeCertificateContext(leafAiaPem);
    CertFreeCertificateContext(leafAiaDer);
    CertFreeCertificateContext(leafPost2038);
    CertFreeCertificateContext(leafDelegExp);
    CertFreeCertificateContext(leafDelegOk);
    CertFreeCertificateContext(leafNoNextStale);
    CertFreeCertificateContext(leafNoNextFresh);
    CertFreeCertificateContext(ccDelegExp);
    CertFreeCertificateContext(ccDelegOk);
    CertFreeCertificateContext(leafErr);
    CertFreeCertificateContext(leafForged);
    CertFreeCertificateContext(leafRev);
    CertFreeCertificateContext(leafGood);
    CertFreeCertificateContext(ccInter);
    CertFreeCertificateContext(ccRoot);
    free(interPem2);
    free(interP7c);
    free(interPem);
    free(respPost2038);
    free(respDelegExp);
    free(respDelegOk);
    free(respNoNextStale);
    free(respNoNextFresh);
    free(respForged);
    free(respRev);
    free(respGood);
    free(spkiDeleg);
    free(spkiLeaf);
    free(spkiInter);
    free(spkiRoot);
    CryptDestroyKey(kDeleg);
    CryptDestroyKey(kAtk); CryptDestroyKey(kLeaf); CryptDestroyKey(kInter); CryptDestroyKey(kRoot);
    CryptReleaseContext(hDelegProv, 0);
    CryptReleaseContext(hAttackerProv, 0);
    CryptReleaseContext(hLeafProv, 0);
    CryptReleaseContext(hInterProv, 0);
    CryptReleaseContext(hRootProv, 0);
    WSACleanup();
}

int main(void)
{
    test_i10_output();
    test_ocsp_and_aia();
    if (g_fail == 0) {
        printf("WAVE_1388_CONF_CRT_CRYPTO OK (%d checks)\n", g_pass);
        return 0;
    }
    fprintf(stderr, "WAVE_1388_CONF_CRT_CRYPTO FAILED (%d passed, %d failed)\n", g_pass, g_fail);
    return 1;
}
