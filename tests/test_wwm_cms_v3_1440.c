/*
 * Regression test for Where Winds Meet WinVerifyTrust CMS v3 RFC 3161 timestamp fix
 * and all 5 verified sib-cms-v3-pkcs7 siblings:
 *  1. src/crypt_msg.cpp:2314 (timestamp_ft): expired-leaf Authenticode PE with valid CMS v3
 *     RFC 3161 timestamp (version 3, [1] CertificateChoices, [1] RevocationInfoChoices) passes
 *     WinVerifyTrust; tampering TSTInfo (messageDigest mismatch) is rejected with CERT_E_EXPIRED.
 *  2. src/crypt_msg.cpp:1123 (msg_from_der + callers): CMS v3 SignedData PE & catalog verify.
 *  3. src/mssign32.cpp:2043,1981: SignerAddTimeStampResponseEx accepts CMS v3 token (E_NOTIMPL,
 *     not CRYPT_E_BAD_ENCODE; rejects garbage with CRYPT_E_BAD_ENCODE); SignerCreateTimeStampRequest
 *     succeeds on CMS v3 signed PE.
 *  4. src/wintrust_cat.cpp:676 (decode_ctl_from_cat): CMS v3 .cat file passes IsCatalogFile,
 *     CryptCATOpen/CryptCATGetMemberInfo, and WinVerifyTrust(WTD_CHOICE_CATALOG).
 *  5. src/crypt_cmsg_param.cpp:360,371,421-424: CMSG_CRL_COUNT/CMSG_CRL (and M_ENVELOPED
 *     CMSG_CERT/CMSG_CRL) filter non-0x30 CMS v3 choices (e.g. [1] OCSP).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <softpub.h>
#include <mscat.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;
static int g_checks = 0;
#define CHECK(c, ...) do { \
    g_checks++; \
    if (!(c)) { \
        fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, " (gle=%#lx)\n", (unsigned long)GetLastError()); \
        g_fails++; \
    } \
} while (0)

#ifndef CMSG_CMS_ENCAPSULATED_CONTENT_FLAG
#define CMSG_CMS_ENCAPSULATED_CONTENT_FLAG 0x00008000
#endif

/* ---- Dynamic byte buffer & minimal DER encoder/decoder ---- */
typedef struct {
    BYTE *data;
    size_t len;
    size_t cap;
} Buf;

static void buf_free(Buf *b) { free(b->data); b->data = NULL; b->len = b->cap = 0; }

static BOOL buf_append(Buf *b, const void *p, size_t n)
{
    if (!n) return TRUE;
    if (b->len + n > b->cap) {
        size_t nc = b->cap ? b->cap * 2 : 256;
        while (nc < b->len + n) nc *= 2;
        BYTE *nd = (BYTE *)realloc(b->data, nc);
        if (!nd) return FALSE;
        b->data = nd;
        b->cap = nc;
    }
    memcpy(b->data + b->len, p, n);
    b->len += n;
    return TRUE;
}

static BOOL der_put_tlv(Buf *out, BYTE tag, const BYTE *val, size_t vlen)
{
    BYTE hdr[6];
    size_t hl = 0;
    hdr[hl++] = tag;
    if (vlen < 0x80) {
        hdr[hl++] = (BYTE)vlen;
    } else if (vlen <= 0xFF) {
        hdr[hl++] = 0x81;
        hdr[hl++] = (BYTE)vlen;
    } else if (vlen <= 0xFFFF) {
        hdr[hl++] = 0x82;
        hdr[hl++] = (BYTE)(vlen >> 8);
        hdr[hl++] = (BYTE)vlen;
    } else {
        hdr[hl++] = 0x83;
        hdr[hl++] = (BYTE)(vlen >> 16);
        hdr[hl++] = (BYTE)(vlen >> 8);
        hdr[hl++] = (BYTE)vlen;
    }
    return buf_append(out, hdr, hl) && buf_append(out, val, vlen);
}

static BOOL der_read_tlv(const BYTE *p, const BYTE *end, BYTE *tag,
                         const BYTE **val, size_t *vlen, size_t *total)
{
    if (p + 2 > end) return FALSE;
    *tag = p[0];
    size_t hl = 2, vl = p[1];
    if (vl & 0x80) {
        size_t nb = vl & 0x7F;
        if (nb == 0 || nb > 4 || p + 2 + nb > end) return FALSE;
        vl = 0;
        for (size_t i = 0; i < nb; i++) vl = (vl << 8) | p[2 + i];
        hl = 2 + nb;
    }
    if (hl + vl > (size_t)(end - p)) return FALSE;
    *val = p + hl;
    *vlen = vl;
    *total = hl + vl;
    return TRUE;
}

/* ---- mssign32 & imagehlp typedefs ---- */
typedef struct {
    DWORD cbSize;
    LPCWSTR pwszFileName;
    HANDLE hFile;
} TT_SIGNER_FILE_INFO;

typedef struct {
    DWORD cbSize;
    DWORD *pdwIndex;
    DWORD dwSubjectChoice;
    union { TT_SIGNER_FILE_INFO *pSignerFileInfo; void *pSignerBlobInfo; };
} TT_SIGNER_SUBJECT_INFO;

typedef struct {
    DWORD cbSize;
    PCCERT_CONTEXT pSigningCert;
    DWORD dwCertPolicy;
    HCERTSTORE hCertStore;
} TT_SIGNER_CERT_STORE_INFO;

typedef struct {
    DWORD cbSize;
    DWORD dwCertChoice;
    union { LPCWSTR pwszSpcFile; void *pCertStoreInfo; void *pSpcChainInfo; };
    HWND hwnd;
} TT_SIGNER_CERT;

typedef struct {
    DWORD cbSize;
    ALG_ID algidHash;
    DWORD dwAttrChoice;
    union { void *pAttrAuthcode; };
    PCRYPT_ATTRIBUTES psAuthenticated;
    PCRYPT_ATTRIBUTES psUnauthenticated;
} TT_SIGNER_SIGNATURE_INFO;

typedef struct {
    DWORD cbSize;
    DWORD cbBlob;
    BYTE *pbBlob;
} TT_SIGNER_CONTEXT;

typedef HRESULT (WINAPI *pfn_SignerSignEx)(DWORD, TT_SIGNER_SUBJECT_INFO *, TT_SIGNER_CERT *,
    TT_SIGNER_SIGNATURE_INFO *, void *, LPCWSTR, PCRYPT_ATTRIBUTES, void *, TT_SIGNER_CONTEXT **);
typedef HRESULT (WINAPI *pfn_SignerFreeSignerContext)(TT_SIGNER_CONTEXT *);
typedef HRESULT (WINAPI *pfn_SignerCreateTimeStampRequest)(TT_SIGNER_SUBJECT_INFO *,
    PCRYPT_ATTRIBUTES, void *, BYTE *, DWORD *);
typedef HRESULT (WINAPI *pfn_SignerAddTimeStampResponseEx)(DWORD, TT_SIGNER_SUBJECT_INFO *,
    BYTE *, DWORD, void *, TT_SIGNER_CONTEXT **);

typedef struct _WIN_CERT_HDR {
    DWORD dwLength;
    WORD  wRevision;
    WORD  wCertificateType;
    BYTE  bCertificate[1];
} WIN_CERT_HDR;

typedef BOOL (WINAPI *pfn_ImageRemoveCertificate)(HANDLE, DWORD);
typedef BOOL (WINAPI *pfn_ImageAddCertificate)(HANDLE, WIN_CERT_HDR *, DWORD *);
typedef BOOL (WINAPI *pfn_IsCatalogFile)(HANDLE, WCHAR *);

static BOOL write_all_w(const WCHAR *path, const BYTE *data, DWORD len)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    DWORD wrote = 0;
    BOOL ok = WriteFile(h, data, len, &wrote, NULL) && wrote == len;
    CloseHandle(h);
    return ok;
}

static BOOL read_all_w(const WCHAR *path, Buf *out)
{
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    DWORD sz = GetFileSize(h, NULL);
    if (sz == INVALID_FILE_SIZE) { CloseHandle(h); return FALSE; }
    BYTE *p = (BYTE *)malloc(sz ? sz : 1);
    if (!p) { CloseHandle(h); return FALSE; }
    DWORD got = 0;
    BOOL ok = (!sz || (ReadFile(h, p, sz, &got, NULL) && got == sz));
    CloseHandle(h);
    if (!ok) { free(p); return FALSE; }
    out->data = p; out->len = sz; out->cap = sz ? sz : 1;
    return TRUE;
}

static BOOL replace_pe_sig(const WCHAR *pe_path, const BYTE *sig, size_t sig_len,
                           pfn_ImageRemoveCertificate fn_rm, pfn_ImageAddCertificate fn_add)
{
    HANDLE h = CreateFileW(pe_path, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    fn_rm(h, 0);
    size_t raw_len = 8 + sig_len;
    size_t padded = (raw_len + 7u) & ~7u;
    WIN_CERT_HDR *wc = (WIN_CERT_HDR *)calloc(1, padded);
    if (!wc) { CloseHandle(h); return FALSE; }
    wc->dwLength = (DWORD)raw_len;
    wc->wRevision = 0x0200;
    wc->wCertificateType = 2 /* WIN_CERT_TYPE_PKCS_SIGNED_DATA */;
    memcpy(wc->bCertificate, sig, sig_len);
    DWORD idx = 0;
    BOOL ok = fn_add(h, wc, &idx);
    free(wc);
    CloseHandle(h);
    return ok;
}

static LONG verify_file_wvt(const WCHAR *path)
{
    WINTRUST_FILE_INFO fi;
    memset(&fi, 0, sizeof fi);
    fi.cbStruct = sizeof fi;
    fi.pcwszFilePath = path;
    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    WINTRUST_DATA wd;
    memset(&wd, 0, sizeof wd);
    wd.cbStruct = sizeof wd;
    wd.dwUIChoice = WTD_UI_NONE;
    wd.fdwRevocationChecks = WTD_REVOKE_NONE;
    wd.dwUnionChoice = WTD_CHOICE_FILE;
    wd.pFile = &fi;
    wd.dwStateAction = WTD_STATEACTION_VERIFY;
    LONG r = WinVerifyTrust(NULL, &action, &wd);
    wd.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(NULL, &action, &wd);
    return r;
}

static void sys_time_to_ft(WORD y, WORD m, WORD d, FILETIME *ft)
{
    SYSTEMTIME st;
    memset(&st, 0, sizeof st);
    st.wYear = y; st.wMonth = m; st.wDay = d;
    SystemTimeToFileTime(&st, ft);
}

static BOOL encode_str_name(const WCHAR *name, CERT_NAME_BLOB *blob)
{
    memset(blob, 0, sizeof *blob);
    if (!CertStrToNameW(X509_ASN_ENCODING, name, CERT_X500_NAME_STR, NULL, NULL, &blob->cbData, NULL))
        return FALSE;
    blob->pbData = (BYTE *)malloc(blob->cbData);
    if (!blob->pbData) return FALSE;
    if (!CertStrToNameW(X509_ASN_ENCODING, name, CERT_X500_NAME_STR, NULL, blob->pbData, &blob->cbData, NULL)) {
        free(blob->pbData); blob->pbData = NULL; return FALSE;
    }
    return TRUE;
}

static PCCERT_CONTEXT make_cert(HCRYPTPROV issuer_prov, PCCERT_CONTEXT issuer_cert,
                                HCRYPTPROV subj_prov, const WCHAR *subj_dn,
                                WORD y_start, WORD y_end, BOOL is_ca, const char *eku_oid,
                                const WCHAR *container_name, DWORD serial_byte)
{
    CERT_NAME_BLOB subj = { 0, NULL };
    if (!encode_str_name(subj_dn, &subj)) return NULL;

    DWORD spki_len = 0;
    if (!CryptExportPublicKeyInfo(subj_prov, AT_SIGNATURE, X509_ASN_ENCODING, NULL, &spki_len)) {
        free(subj.pbData); return NULL;
    }
    PCERT_PUBLIC_KEY_INFO spki = (PCERT_PUBLIC_KEY_INFO)malloc(spki_len);
    if (!spki || !CryptExportPublicKeyInfo(subj_prov, AT_SIGNATURE, X509_ASN_ENCODING, spki, &spki_len)) {
        free(spki); free(subj.pbData); return NULL;
    }

    CERT_EXTENSION exts[3];
    DWORD nexts = 0;
    BYTE bc_der[32], ku_der[32], eku_der[64];
    DWORD bc_len = sizeof bc_der, ku_len = sizeof ku_der, eku_len = sizeof eku_der;

    CERT_BASIC_CONSTRAINTS2_INFO bc = { is_ca, FALSE, 0 };
    if (CryptEncodeObjectEx(X509_ASN_ENCODING, X509_BASIC_CONSTRAINTS2, &bc, 0, NULL, bc_der, &bc_len)) {
        exts[nexts].pszObjId = (LPSTR)szOID_BASIC_CONSTRAINTS2;
        exts[nexts].fCritical = TRUE;
        exts[nexts].Value.cbData = bc_len;
        exts[nexts].Value.pbData = bc_der;
        nexts++;
    }
    BYTE ku_bits = is_ca ? (CERT_KEY_CERT_SIGN_KEY_USAGE | CERT_CRL_SIGN_KEY_USAGE) : CERT_DIGITAL_SIGNATURE_KEY_USAGE;
    CRYPT_BIT_BLOB ku_blob = { 1, &ku_bits, 0 };
    if (CryptEncodeObjectEx(X509_ASN_ENCODING, X509_KEY_USAGE, &ku_blob, 0, NULL, ku_der, &ku_len)) {
        exts[nexts].pszObjId = (LPSTR)szOID_KEY_USAGE;
        exts[nexts].fCritical = TRUE;
        exts[nexts].Value.cbData = ku_len;
        exts[nexts].Value.pbData = ku_der;
        nexts++;
    }
    if (eku_oid) {
        LPSTR oid_arr[1] = { (LPSTR)eku_oid };
        CERT_ENHKEY_USAGE eku = { 1, oid_arr };
        if (CryptEncodeObjectEx(X509_ASN_ENCODING, X509_ENHANCED_KEY_USAGE, &eku, 0, NULL, eku_der, &eku_len)) {
            exts[nexts].pszObjId = (LPSTR)szOID_ENHANCED_KEY_USAGE;
            exts[nexts].fCritical = FALSE;
            exts[nexts].Value.cbData = eku_len;
            exts[nexts].Value.pbData = eku_der;
            nexts++;
        }
    }

    BYTE serial_bytes[4] = { (BYTE)serial_byte, 0x14, 0x40, 0x01 };
    CERT_INFO ci;
    memset(&ci, 0, sizeof ci);
    ci.dwVersion = CERT_V3;
    ci.SerialNumber.cbData = sizeof serial_bytes;
    ci.SerialNumber.pbData = serial_bytes;
    ci.SignatureAlgorithm.pszObjId = (LPSTR)szOID_RSA_SHA256RSA;
    ci.Issuer = issuer_cert ? issuer_cert->pCertInfo->Subject : subj;
    sys_time_to_ft(y_start, 1, 1, &ci.NotBefore);
    sys_time_to_ft(y_end, 1, 1, &ci.NotAfter);
    ci.Subject = subj;
    ci.SubjectPublicKeyInfo = *spki;
    ci.cExtension = nexts;
    ci.rgExtension = exts;

    CRYPT_ALGORITHM_IDENTIFIER sig_alg;
    memset(&sig_alg, 0, sizeof sig_alg);
    sig_alg.pszObjId = (LPSTR)szOID_RSA_SHA256RSA;

    DWORD cert_len = 0;
    BYTE *cert_der = NULL;
    PCCERT_CONTEXT ctx = NULL;
    if (CryptSignAndEncodeCertificate(issuer_prov, AT_SIGNATURE, X509_ASN_ENCODING,
                                      X509_CERT_TO_BE_SIGNED, &ci, &sig_alg, NULL, NULL, &cert_len) && cert_len) {
        cert_der = (BYTE *)malloc(cert_len);
        if (cert_der && CryptSignAndEncodeCertificate(issuer_prov, AT_SIGNATURE, X509_ASN_ENCODING,
                                                      X509_CERT_TO_BE_SIGNED, &ci, &sig_alg, NULL, cert_der, &cert_len)) {
            ctx = CertCreateCertificateContext(X509_ASN_ENCODING, cert_der, cert_len);
            if (ctx && container_name) {
                CRYPT_KEY_PROV_INFO kpi;
                memset(&kpi, 0, sizeof kpi);
                kpi.pwszContainerName = (LPWSTR)container_name;
                kpi.dwProvType = PROV_RSA_AES;
                kpi.dwKeySpec = AT_SIGNATURE;
                CertSetCertificateContextProperty(ctx, CERT_KEY_PROV_INFO_PROP_ID, 0, &kpi);
            }
        }
    }
    free(cert_der);
    free(spki);
    free(subj.pbData);
    return ctx;
}

static BOOL make_crl(HCRYPTPROV root_prov, PCCERT_CONTEXT root_cert, Buf *out)
{
    CRL_INFO ci;
    memset(&ci, 0, sizeof ci);
    ci.dwVersion = CRL_V2;
    ci.SignatureAlgorithm.pszObjId = (LPSTR)szOID_RSA_SHA256RSA;
    ci.Issuer = root_cert->pCertInfo->Subject;
    sys_time_to_ft(2020, 1, 1, &ci.ThisUpdate);
    sys_time_to_ft(2035, 1, 1, &ci.NextUpdate);

    CRYPT_ALGORITHM_IDENTIFIER sig_alg;
    memset(&sig_alg, 0, sizeof sig_alg);
    sig_alg.pszObjId = (LPSTR)szOID_RSA_SHA256RSA;

    DWORD len = 0;
    if (!CryptSignAndEncodeCertificate(root_prov, AT_SIGNATURE, X509_ASN_ENCODING,
                                       X509_CERT_CRL_TO_BE_SIGNED, &ci, &sig_alg, NULL, NULL, &len) || !len)
        return FALSE;
    BYTE *der = (BYTE *)malloc(len);
    if (!der) return FALSE;
    BOOL ok = CryptSignAndEncodeCertificate(root_prov, AT_SIGNATURE, X509_ASN_ENCODING,
                                            X509_CERT_CRL_TO_BE_SIGNED, &ci, &sig_alg, NULL, der, &len);
    if (ok) ok = buf_append(out, der, len);
    free(der);
    return ok;
}

/*
 * Upgrade a DER SignedData ContentInfo to CMS v3:
 *  - version -> 3
 *  - [0] certificates -> existing certs + synthetic [1] CertificateChoices (0xA1, AttributeCertificateV1)
 *  - [1] crls -> synthetic [1] OtherRevocationInfoFormat (0xA1, OCSP) + optional real 0x30 CRL
 * Preserves encapContentInfo and signerInfos verbatim so cryptographic signatures remain valid,
 * while legacy d2i_PKCS7 rejects the output!
 */
static BOOL upgrade_sd_to_cms_v3(const BYTE *in, size_t in_len, BOOL add_cert_choice1,
                                 BOOL add_ocsp_crl, const BYTE *real_crl, size_t real_crl_len,
                                 Buf *out)
{
    const BYTE *end = in + in_len;
    BYTE tag = 0; const BYTE *ci_v = NULL; size_t ci_l = 0, tot = 0;
    if (!der_read_tlv(in, end, &tag, &ci_v, &ci_l, &tot) || tag != 0x30) return FALSE;

    const BYTE *p = ci_v, *ci_end = ci_v + ci_l;
    const BYTE *oid_v = NULL, *c0_v = NULL; size_t oid_l = 0, oid_t = 0, c0_l = 0, c0_t = 0;
    if (!der_read_tlv(p, ci_end, &tag, &oid_v, &oid_l, &oid_t) || tag != 0x06) return FALSE;
    const BYTE *oid_start = p;
    p += oid_t;
    if (!der_read_tlv(p, ci_end, &tag, &c0_v, &c0_l, &c0_t) || tag != 0xA0) return FALSE;

    const BYTE *sd_v = NULL; size_t sd_l = 0, sd_t = 0;
    if (!der_read_tlv(c0_v, c0_v + c0_l, &tag, &sd_v, &sd_l, &sd_t) || tag != 0x30) return FALSE;

    const BYTE *sp = sd_v, *sd_end = sd_v + sd_l;
    /* version */
    const BYTE *ver_v = NULL; size_t ver_l = 0, ver_t = 0;
    if (!der_read_tlv(sp, sd_end, &tag, &ver_v, &ver_l, &ver_t) || tag != 0x02) return FALSE;
    sp += ver_t;
    /* digestAlgorithms */
    const BYTE *da_start = sp, *da_v = NULL; size_t da_l = 0, da_t = 0;
    if (!der_read_tlv(sp, sd_end, &tag, &da_v, &da_l, &da_t) || tag != 0x31) return FALSE;
    sp += da_t;
    /* encapContentInfo */
    const BYTE *ec_start = sp, *ec_v = NULL; size_t ec_l = 0, ec_t = 0;
    if (!der_read_tlv(sp, sd_end, &tag, &ec_v, &ec_l, &ec_t) || tag != 0x30) return FALSE;
    sp += ec_t;

    const BYTE *certs_v = NULL, *crls_v = NULL, *sis_start = NULL;
    size_t certs_l = 0, crls_l = 0, sis_t = 0;
    while (sp < sd_end) {
        const BYTE *ev = NULL; size_t el = 0, et = 0;
        if (!der_read_tlv(sp, sd_end, &tag, &ev, &el, &et)) return FALSE;
        if (tag == 0xA0) { certs_v = ev; certs_l = el; }
        else if (tag == 0xA1) { crls_v = ev; crls_l = el; }
        else if (tag == 0x31) { sis_start = sp; sis_t = et; }
        sp += et;
    }
    if (!sis_start) return FALSE;

    Buf sd_body = { 0 };
    static const BYTE ver3[] = { 0x02, 0x01, 0x03 };
    buf_append(&sd_body, ver3, sizeof ver3);
    buf_append(&sd_body, da_start, da_t);
    buf_append(&sd_body, ec_start, ec_t);

    /* [0] certificates */
    if (certs_l || add_cert_choice1) {
        Buf cbuf = { 0 };
        if (certs_l) buf_append(&cbuf, certs_v, certs_l);
        if (add_cert_choice1) {
            /* CMS v3 CertificateChoices [1] IMPLICIT AttributeCertificateV1 (SEQUENCE payload under tag 0xA1) */
            static const BYTE attr_cert_v1[] = { 0xA1, 0x03, 0x02, 0x01, 0x00 };
            buf_append(&cbuf, attr_cert_v1, sizeof attr_cert_v1);
        }
        der_put_tlv(&sd_body, 0xA0, cbuf.data, cbuf.len);
        buf_free(&cbuf);
    }

    /* [1] crls (RevocationInfoChoices) */
    if (crls_l || add_ocsp_crl || real_crl_len) {
        Buf rbuf = { 0 };
        if (crls_l) buf_append(&rbuf, crls_v, crls_l);
        if (add_ocsp_crl) {
            /* CMS v3 RevocationInfoChoice [1] IMPLICIT OtherRevocationInfoFormat { OID 1.3.6.1.5.5.7.16.2, OCTET STRING "OCSP" } */
            static const BYTE ocsp_choice[] = {
                0xA1, 0x10,
                0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x10, 0x02,
                0x04, 0x04, 'O', 'C', 'S', 'P'
            };
            buf_append(&rbuf, ocsp_choice, sizeof ocsp_choice);
        }
        if (real_crl && real_crl_len) buf_append(&rbuf, real_crl, real_crl_len);
        der_put_tlv(&sd_body, 0xA1, rbuf.data, rbuf.len);
        buf_free(&rbuf);
    }

    buf_append(&sd_body, sis_start, sis_t);

    Buf sd_seq = { 0 }, c0 = { 0 }, ci_body = { 0 };
    der_put_tlv(&sd_seq, 0x30, sd_body.data, sd_body.len);
    der_put_tlv(&c0, 0xA0, sd_seq.data, sd_seq.len);
    buf_append(&ci_body, oid_start, oid_t);
    buf_append(&ci_body, c0.data, c0.len);
    BOOL ok = der_put_tlv(out, 0x30, ci_body.data, ci_body.len);

    buf_free(&sd_body); buf_free(&sd_seq); buf_free(&c0); buf_free(&ci_body);
    return ok;
}

/* Attach an unsigned attribute (OID + value DER) to signerInfos[0] of a DER SignedData */
static BOOL attach_unauth_attr(const BYTE *in, size_t in_len,
                               const BYTE *attr_oid_tlv, size_t attr_oid_len,
                               const BYTE *val_der, size_t val_len, Buf *out)
{
    const BYTE *end = in + in_len;
    BYTE tag = 0; const BYTE *ci_v = NULL; size_t ci_l = 0, tot = 0;
    if (!der_read_tlv(in, end, &tag, &ci_v, &ci_l, &tot) || tag != 0x30) return FALSE;

    const BYTE *p = ci_v, *ci_end = ci_v + ci_l;
    const BYTE *oid_start = p, *oid_v = NULL, *c0_v = NULL;
    size_t oid_l = 0, oid_t = 0, c0_l = 0, c0_t = 0;
    if (!der_read_tlv(p, ci_end, &tag, &oid_v, &oid_l, &oid_t) || tag != 0x06) return FALSE;
    p += oid_t;
    if (!der_read_tlv(p, ci_end, &tag, &c0_v, &c0_l, &c0_t) || tag != 0xA0) return FALSE;

    const BYTE *sd_v = NULL; size_t sd_l = 0, sd_t = 0;
    if (!der_read_tlv(c0_v, c0_v + c0_l, &tag, &sd_v, &sd_l, &sd_t) || tag != 0x30) return FALSE;

    Buf sd_body = { 0 };
    const BYTE *sp = sd_v, *sd_end = sd_v + sd_l;
    BOOL patched = FALSE;
    while (sp < sd_end) {
        const BYTE *ev = NULL; size_t el = 0, et = 0;
        if (!der_read_tlv(sp, sd_end, &tag, &ev, &el, &et)) { buf_free(&sd_body); return FALSE; }
        /* signerInfos is the final SET (0x31) at end of SignedData */
        if (tag == 0x31 && sp + et == sd_end) {
            const BYTE *si_v = NULL; size_t si_l = 0, si_t = 0;
            if (!der_read_tlv(ev, ev + el, &tag, &si_v, &si_l, &si_t) || tag != 0x30) {
                buf_free(&sd_body); return FALSE;
            }
            /* Build Attribute ::= SEQUENCE { attr_oid, SET { val_der } } */
            Buf aval_set = { 0 }, attr_body = { 0 }, attr_seq = { 0 };
            der_put_tlv(&aval_set, 0x31, val_der, val_len);
            buf_append(&attr_body, attr_oid_tlv, attr_oid_len);
            buf_append(&attr_body, aval_set.data, aval_set.len);
            der_put_tlv(&attr_seq, 0x30, attr_body.data, attr_body.len);

            /* Rebuild SignerInfo appending attr_seq to [1] unauthAttrs */
            Buf si_body = { 0 }, unauth_body = { 0 };
            const BYTE *sip = si_v, *si_end = si_v + si_l;
            while (sip < si_end) {
                const BYTE *fv = NULL; size_t fl = 0, ft = 0;
                if (!der_read_tlv(sip, si_end, &tag, &fv, &fl, &ft)) break;
                if (tag == 0xA1) buf_append(&unauth_body, fv, fl);
                else buf_append(&si_body, sip, ft);
                sip += ft;
            }
            buf_append(&unauth_body, attr_seq.data, attr_seq.len);
            der_put_tlv(&si_body, 0xA1, unauth_body.data, unauth_body.len);

            Buf si_seq = { 0 };
            der_put_tlv(&si_seq, 0x30, si_body.data, si_body.len);
            der_put_tlv(&sd_body, 0x31, si_seq.data, si_seq.len);

            buf_free(&aval_set); buf_free(&attr_body); buf_free(&attr_seq);
            buf_free(&si_body); buf_free(&unauth_body); buf_free(&si_seq);
            patched = TRUE;
        } else {
            buf_append(&sd_body, sp, et);
        }
        sp += et;
    }
    if (!patched) { buf_free(&sd_body); return FALSE; }

    Buf sd_seq = { 0 }, c0 = { 0 }, ci_body = { 0 };
    der_put_tlv(&sd_seq, 0x30, sd_body.data, sd_body.len);
    der_put_tlv(&c0, 0xA0, sd_seq.data, sd_seq.len);
    buf_append(&ci_body, oid_start, oid_t);
    buf_append(&ci_body, c0.data, c0.len);
    BOOL ok = der_put_tlv(out, 0x30, ci_body.data, ci_body.len);
    buf_free(&sd_body); buf_free(&sd_seq); buf_free(&c0); buf_free(&ci_body);
    return ok;
}

/* Sign data into CMS-encapsulated SignedData (OCTET STRING eContent) with CryptMsgOpenToEncode */
static BOOL cms_sign_content(PCCERT_CONTEXT signer_cert, PCCERT_CONTEXT root_cert,
                             const char *inner_oid, const BYTE *content, DWORD content_len,
                             Buf *out)
{
    HCRYPTPROV_OR_NCRYPT_KEY_HANDLE hkey = 0;
    DWORD keyspec = 0;
    BOOL must_free = FALSE;
    if (!CryptAcquireCertificatePrivateKey(signer_cert, CRYPT_ACQUIRE_SILENT_FLAG, NULL, &hkey, &keyspec, &must_free))
        return FALSE;

    FILETIME ft_st;
    sys_time_to_ft(2020, 6, 1, &ft_st);
    BYTE st_der[64]; DWORD st_len = sizeof st_der;
    CRYPT_ATTR_BLOB st_blob = { 0, st_der };
    CRYPT_ATTRIBUTE auth_attr;
    memset(&auth_attr, 0, sizeof auth_attr);
    if (CryptEncodeObjectEx(X509_ASN_ENCODING, szOID_RSA_signingTime, &ft_st, 0, NULL, st_der, &st_len)) {
        st_blob.cbData = st_len;
        auth_attr.pszObjId = (LPSTR)szOID_RSA_signingTime;
        auth_attr.cValue = 1;
        auth_attr.rgValue = &st_blob;
    }

    CMSG_SIGNER_ENCODE_INFO sei;
    memset(&sei, 0, sizeof sei);
    sei.cbSize = sizeof sei;
    sei.pCertInfo = signer_cert->pCertInfo;
    sei.hCryptProv = hkey;
    sei.dwKeySpec = keyspec;
    sei.HashAlgorithm.pszObjId = (LPSTR)szOID_NIST_sha256;
    if (auth_attr.cValue) {
        sei.cAuthAttr = 1;
        sei.rgAuthAttr = &auth_attr;
    }

    CERT_BLOB certs[2];
    certs[0].cbData = signer_cert->cbCertEncoded; certs[0].pbData = signer_cert->pbCertEncoded;
    certs[1].cbData = root_cert->cbCertEncoded;   certs[1].pbData = root_cert->pbCertEncoded;

    CMSG_SIGNED_ENCODE_INFO smi;
    memset(&smi, 0, sizeof smi);
    smi.cbSize = sizeof smi;
    smi.cSigners = 1;
    smi.rgSigners = &sei;
    smi.cCertEncoded = 2;
    smi.rgCertEncoded = certs;

    HCRYPTMSG hmsg = CryptMsgOpenToEncode(PKCS_7_ASN_ENCODING | X509_ASN_ENCODING,
                                          CMSG_CMS_ENCAPSULATED_CONTENT_FLAG, CMSG_SIGNED,
                                          &smi, (LPSTR)inner_oid, NULL);
    BOOL ok = FALSE;
    if (hmsg) {
        DWORD elen = 0;
        if (CryptMsgUpdate(hmsg, content, content_len, TRUE) &&
            CryptMsgGetParam(hmsg, CMSG_CONTENT_PARAM, 0, NULL, &elen) && elen) {
            BYTE *enc = (BYTE *)malloc(elen);
            if (enc && CryptMsgGetParam(hmsg, CMSG_CONTENT_PARAM, 0, enc, &elen))
                ok = buf_append(out, enc, elen);
            free(enc);
        }
        CryptMsgClose(hmsg);
    }
    if (must_free && hkey) CryptReleaseContext((HCRYPTPROV)hkey, 0);
    return ok;
}

/* Build RFC 3161 TSTInfo DER for SHA-256(sigval) at 2020-06-01T00:00:00Z */
static BOOL build_tst_info(HCRYPTPROV prov, const BYTE *sigval, DWORD sigval_len,
                           BYTE serial_val, Buf *out)
{
    HCRYPTHASH hh = 0;
    BYTE digest[32];
    DWORD dlen = sizeof digest;
    if (!CryptCreateHash(prov, CALG_SHA_256, 0, 0, &hh)) return FALSE;
    BOOL ok = CryptHashData(hh, sigval, sigval_len, 0) &&
              CryptGetHashParam(hh, HP_HASHVAL, digest, &dlen, 0) && dlen == 32;
    CryptDestroyHash(hh);
    if (!ok) return FALSE;

    /* AlgorithmIdentifier SHA-256: SEQUENCE { OID 2.16.840.1.101.3.4.2.1, NULL } */
    static const BYTE sha256_alg[] = {
        0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00
    };
    Buf mi_body = { 0 }, mi_seq = { 0 }, tst_body = { 0 };
    buf_append(&mi_body, sha256_alg, sizeof sha256_alg);
    der_put_tlv(&mi_body, 0x04, digest, 32);
    der_put_tlv(&mi_seq, 0x30, mi_body.data, mi_body.len);

    static const BYTE ver1[] = { 0x02, 0x01, 0x01 };
    static const BYTE pol[]  = { 0x06, 0x04, 0x2A, 0x03, 0x04, 0x01 };
    BYTE ser[3] = { 0x02, 0x01, serial_val };
    static const BYTE gtm[]  = { 0x18, 0x0F, '2','0','2','0','0','6','0','1','0','0','0','0','0','0','Z' };
    buf_append(&tst_body, ver1, sizeof ver1);
    buf_append(&tst_body, pol, sizeof pol);
    buf_append(&tst_body, mi_seq.data, mi_seq.len);
    buf_append(&tst_body, ser, sizeof ser);
    buf_append(&tst_body, gtm, sizeof gtm);

    ok = der_put_tlv(out, 0x30, tst_body.data, tst_body.len);
    buf_free(&mi_body); buf_free(&mi_seq); buf_free(&tst_body);
    return ok;
}

/* Build a minimal CMS v3 EnvelopedData with originatorInfo [0] containing [1] non-cert + real cert and [1] OCSP + real CRL */
static BOOL build_cms_v3_enveloped(PCCERT_CONTEXT cert, const BYTE *real_crl, size_t real_crl_len, Buf *out)
{
    /* originatorInfo [0] IMPLICIT OriginatorInfo { certs [0] IMPLICIT ..., crls [1] IMPLICIT ... } */
    Buf certs_body = { 0 }, crls_body = { 0 }, orig_body = { 0 };
    static const BYTE attr_cert_v1[] = { 0xA1, 0x03, 0x02, 0x01, 0x00 };
    static const BYTE ocsp_choice[] = {
        0xA1, 0x10,
        0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x10, 0x02,
        0x04, 0x04, 'O', 'C', 'S', 'P'
    };
    buf_append(&certs_body, attr_cert_v1, sizeof attr_cert_v1);
    buf_append(&certs_body, cert->pbCertEncoded, cert->cbCertEncoded);
    buf_append(&crls_body, ocsp_choice, sizeof ocsp_choice);
    buf_append(&crls_body, real_crl, real_crl_len);
    der_put_tlv(&orig_body, 0xA0, certs_body.data, certs_body.len);
    der_put_tlv(&orig_body, 0xA1, crls_body.data, crls_body.len);

    /* Minimal KeyTransRecipientInfo: version 2, subjectKeyIdentifier [0] 4 bytes, rsaEncryption, encryptedKey */
    static const BYTE ktri_body[] = {
        0x02, 0x01, 0x02,
        0x80, 0x04, 0xDE, 0xAD, 0xBE, 0xEF,
        0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01, 0x05, 0x00,
        0x04, 0x04, 0x01, 0x02, 0x03, 0x04
    };
    Buf ktri_seq = { 0 }, recip_set = { 0 };
    der_put_tlv(&ktri_seq, 0x30, ktri_body, sizeof ktri_body);
    der_put_tlv(&recip_set, 0x31, ktri_seq.data, ktri_seq.len);

    /* EncryptedContentInfo: id-data, aes-128-cbc + 16-byte IV, [0] IMPLICIT ciphertext */
    static const BYTE eci_body[] = {
        0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01,
        0x30, 0x1D,
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x02,
            0x04, 0x10, 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,
        0x80, 0x10, 0xAA,0xAA,0xAA,0xAA,0xAA,0xAA,0xAA,0xAA,0xAA,0xAA,0xAA,0xAA,0xAA,0xAA,0xAA,0xAA
    };
    Buf eci_seq = { 0 };
    der_put_tlv(&eci_seq, 0x30, eci_body, sizeof eci_body);

    Buf ed_body = { 0 }, ed_seq = { 0 }, c0 = { 0 }, ci_body = { 0 };
    static const BYTE ver2[] = { 0x02, 0x01, 0x02 };
    static const BYTE oid_env[] = { 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x03 };
    buf_append(&ed_body, ver2, sizeof ver2);
    der_put_tlv(&ed_body, 0xA0, orig_body.data, orig_body.len);
    buf_append(&ed_body, recip_set.data, recip_set.len);
    buf_append(&ed_body, eci_seq.data, eci_seq.len);
    der_put_tlv(&ed_seq, 0x30, ed_body.data, ed_body.len);
    der_put_tlv(&c0, 0xA0, ed_seq.data, ed_seq.len);
    buf_append(&ci_body, oid_env, sizeof oid_env);
    buf_append(&ci_body, c0.data, c0.len);
    BOOL ok = der_put_tlv(out, 0x30, ci_body.data, ci_body.len);

    buf_free(&certs_body); buf_free(&crls_body); buf_free(&orig_body);
    buf_free(&ktri_seq); buf_free(&recip_set); buf_free(&eci_seq);
    buf_free(&ed_body); buf_free(&ed_seq); buf_free(&c0); buf_free(&ci_body);
    return ok;
}

int main(void)
{
    HMODULE hm_sign = LoadLibraryA("mssign32.dll");
    HMODULE hm_img  = LoadLibraryA("imagehlp.dll");
    CHECK(hm_sign != NULL && hm_img != NULL, "LoadLibrary mssign32/imagehlp");
    if (!hm_sign || !hm_img) return 1;

    pfn_SignerSignEx fn_SignEx = (pfn_SignerSignEx)(void *)GetProcAddress(hm_sign, "SignerSignEx");
    pfn_SignerFreeSignerContext fn_FreeCtx = (pfn_SignerFreeSignerContext)(void *)GetProcAddress(hm_sign, "SignerFreeSignerContext");
    pfn_SignerCreateTimeStampRequest fn_TsReq = (pfn_SignerCreateTimeStampRequest)(void *)GetProcAddress(hm_sign, "SignerCreateTimeStampRequest");
    pfn_SignerAddTimeStampResponseEx fn_AddTs = (pfn_SignerAddTimeStampResponseEx)(void *)GetProcAddress(hm_sign, "SignerAddTimeStampResponseEx");
    pfn_ImageRemoveCertificate fn_RmCert = (pfn_ImageRemoveCertificate)(void *)GetProcAddress(hm_img, "ImageRemoveCertificate");
    pfn_ImageAddCertificate fn_AddCert = (pfn_ImageAddCertificate)(void *)GetProcAddress(hm_img, "ImageAddCertificate");
    CHECK(fn_SignEx && fn_FreeCtx && fn_TsReq && fn_AddTs && fn_RmCert && fn_AddCert, "GetProcAddress");
    if (g_fails) return 1;

    DWORD pid = GetCurrentProcessId();
    WCHAR c_root[64], c_exp[64], c_val[64], c_tsa[64];
    swprintf(c_root, 64, L"tt_wwm_cmsv3_root_%lu", (unsigned long)pid);
    swprintf(c_exp,  64, L"tt_wwm_cmsv3_exp_%lu",  (unsigned long)pid);
    swprintf(c_val,  64, L"tt_wwm_cmsv3_val_%lu",  (unsigned long)pid);
    swprintf(c_tsa,  64, L"tt_wwm_cmsv3_tsa_%lu",  (unsigned long)pid);

    HCRYPTPROV p_root = 0, p_exp = 0, p_val = 0, p_tsa = 0;
    HCRYPTKEY  k_root = 0, k_exp = 0, k_val = 0, k_tsa = 0;
    CryptAcquireContextW(&p_root, c_root, NULL, PROV_RSA_AES, CRYPT_DELETEKEYSET);
    CryptAcquireContextW(&p_exp,  c_exp,  NULL, PROV_RSA_AES, CRYPT_DELETEKEYSET);
    CryptAcquireContextW(&p_val,  c_val,  NULL, PROV_RSA_AES, CRYPT_DELETEKEYSET);
    CryptAcquireContextW(&p_tsa,  c_tsa,  NULL, PROV_RSA_AES, CRYPT_DELETEKEYSET);

    CHECK(CryptAcquireContextW(&p_root, c_root, NULL, PROV_RSA_AES, CRYPT_NEWKEYSET) &&
          CryptGenKey(p_root, AT_SIGNATURE, (2048u << 16) | CRYPT_EXPORTABLE, &k_root), "gen root key");
    CHECK(CryptAcquireContextW(&p_exp,  c_exp,  NULL, PROV_RSA_AES, CRYPT_NEWKEYSET) &&
          CryptGenKey(p_exp,  AT_SIGNATURE, (2048u << 16) | CRYPT_EXPORTABLE, &k_exp),  "gen exp key");
    CHECK(CryptAcquireContextW(&p_val,  c_val,  NULL, PROV_RSA_AES, CRYPT_NEWKEYSET) &&
          CryptGenKey(p_val,  AT_SIGNATURE, (2048u << 16) | CRYPT_EXPORTABLE, &k_val),  "gen val key");
    CHECK(CryptAcquireContextW(&p_tsa,  c_tsa,  NULL, PROV_RSA_AES, CRYPT_NEWKEYSET) &&
          CryptGenKey(p_tsa,  AT_SIGNATURE, (2048u << 16) | CRYPT_EXPORTABLE, &k_tsa),  "gen tsa key");
    if (k_root) CryptDestroyKey(k_root);
    if (k_exp)  CryptDestroyKey(k_exp);
    if (k_val)  CryptDestroyKey(k_val);
    if (k_tsa)  CryptDestroyKey(k_tsa);

    PCCERT_CONTEXT cert_root = make_cert(p_root, NULL, p_root, L"CN=Titania WWM CMSv3 Root", 2020, 2035, TRUE, NULL, c_root, 0x01);
    PCCERT_CONTEXT cert_exp  = cert_root ? make_cert(p_root, cert_root, p_exp, L"CN=Titania WWM Expired Leaf", 2020, 2021, FALSE, "1.3.6.1.5.5.7.3.3", c_exp, 0x02) : NULL;
    PCCERT_CONTEXT cert_val  = cert_root ? make_cert(p_root, cert_root, p_val, L"CN=Titania WWM Valid Leaf",   2020, 2035, FALSE, "1.3.6.1.5.5.7.3.3", c_val, 0x03) : NULL;
    PCCERT_CONTEXT cert_tsa  = cert_root ? make_cert(p_root, cert_root, p_tsa, L"CN=Titania WWM TSA",          2020, 2035, FALSE, "1.3.6.1.5.5.7.3.8", c_tsa, 0x04) : NULL;
    CHECK(cert_root && cert_exp && cert_val && cert_tsa, "mint test certificates");

    Buf real_crl = { 0 };
    CHECK(cert_root && make_crl(p_root, cert_root, &real_crl) && real_crl.len > 32 && real_crl.data[0] == 0x30, "mint test CRL");

    /* Temporarily trust our test Root CA in the user's Root store */
    HCERTSTORE hRootStore = CertOpenSystemStoreW(0, L"Root");
    PCCERT_CONTEXT added_root = NULL;
    CHECK(hRootStore && cert_root && CertAddCertificateContextToStore(hRootStore, cert_root, CERT_STORE_ADD_REPLACE_EXISTING, &added_root),
          "install temporary test Root CA");

    WCHAR self_path[MAX_PATH] = { 0 }, tmp_dir[MAX_PATH] = { 0 };
    WCHAR pe_exp[MAX_PATH] = { 0 }, pe_cms3[MAX_PATH] = { 0 }, cat_raw[MAX_PATH] = { 0 }, cat_cms3[MAX_PATH] = { 0 }, payload_path[MAX_PATH] = { 0 };
    GetModuleFileNameW(NULL, self_path, MAX_PATH);
    GetTempPathW(MAX_PATH, tmp_dir);
    swprintf(pe_exp,       MAX_PATH, L"%stt_wwm_exp_%lu.exe",     tmp_dir, (unsigned long)pid);
    swprintf(pe_cms3,      MAX_PATH, L"%stt_wwm_cms3_%lu.exe",    tmp_dir, (unsigned long)pid);
    swprintf(cat_raw,      MAX_PATH, L"%stt_wwm_raw_%lu.cat",     tmp_dir, (unsigned long)pid);
    swprintf(cat_cms3,     MAX_PATH, L"%stt_wwm_cms3_%lu.cat",    tmp_dir, (unsigned long)pid);
    swprintf(payload_path, MAX_PATH, L"%stt_wwm_payload_%lu.bin", tmp_dir, (unsigned long)pid);

    /* =========================================================================
     * TEST 1 (P0): Expired-leaf Authenticode PE + CMS v3 RFC 3161 Timestamp
     * ========================================================================= */
    Buf cms3_tst_tok = { 0 };
    if (cert_root && cert_exp && cert_tsa && added_root) {
        CHECK(CopyFileW(self_path, pe_exp, FALSE), "copy PE for expired-leaf test");
        HCERTSTORE hExpStore = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
        CertAddCertificateContextToStore(hExpStore, cert_exp, CERT_STORE_ADD_ALWAYS, NULL);
        CertAddCertificateContextToStore(hExpStore, cert_root, CERT_STORE_ADD_ALWAYS, NULL);

        TT_SIGNER_FILE_INFO sfi = { sizeof sfi, pe_exp, NULL };
        DWORD sidx = 0xFFFFFFFFu;
        TT_SIGNER_SUBJECT_INFO ssi = { sizeof ssi, &sidx, 1, { &sfi } };
        TT_SIGNER_CERT_STORE_INFO scsi = { sizeof scsi, cert_exp, 1, hExpStore };
        TT_SIGNER_CERT sc = { sizeof sc, 2, { NULL }, NULL };
        sc.pCertStoreInfo = &scsi;
        TT_SIGNER_SIGNATURE_INFO sgi = { sizeof sgi, CALG_SHA_256, 0, { NULL }, NULL, NULL };
        TT_SIGNER_CONTEXT *sctx = NULL;
        HRESULT hr = fn_SignEx(0, &ssi, &sc, &sgi, NULL, NULL, NULL, NULL, &sctx);
        CHECK(hr == S_OK && sctx != NULL, "SignerSignEx expired-leaf PE hr=%#lx", (unsigned long)hr);
        if (sctx) fn_FreeCtx(sctx);
        CertCloseStore(hExpStore, 0);

        /* 1a. Without timestamp: expired leaf MUST fail with CERT_E_EXPIRED (0x800B0101) */
        LONG wvr_no_ts = verify_file_wvt(pe_exp);
        CHECK(wvr_no_ts == (LONG)CERT_E_EXPIRED, "expired leaf without timestamp expected CERT_E_EXPIRED, got %#lx", (unsigned long)wvr_no_ts);

        /* Extract embedded PKCS#7 signature & signer 0 encrypted digest */
        DWORD enc = 0, ctype = 0, fmt = 0;
        HCRYPTMSG qmsg = NULL;
        CHECK(CryptQueryObject(CERT_QUERY_OBJECT_FILE, pe_exp, CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
                               CERT_QUERY_FORMAT_FLAG_BINARY, 0, &enc, &ctype, &fmt, NULL, &qmsg, NULL) && qmsg,
              "CryptQueryObject expired-leaf PE");
        if (qmsg) {
            DWORD p7_len = 0, sigval_len = 0;
            CryptMsgGetParam(qmsg, CMSG_ENCODED_MESSAGE, 0, NULL, &p7_len);
            CryptMsgGetParam(qmsg, CMSG_ENCRYPTED_DIGEST, 0, NULL, &sigval_len);
            BYTE *p7_der = (BYTE *)malloc(p7_len ? p7_len : 1);
            BYTE *sigval = (BYTE *)malloc(sigval_len ? sigval_len : 1);
            CHECK(p7_len > 64 && sigval_len >= 128 &&
                  CryptMsgGetParam(qmsg, CMSG_ENCODED_MESSAGE, 0, p7_der, &p7_len) &&
                  CryptMsgGetParam(qmsg, CMSG_ENCRYPTED_DIGEST, 0, sigval, &sigval_len),
                  "extract PKCS#7 and signer0 encrypted digest");
            CryptMsgClose(qmsg);

            /* Build valid RFC 3161 TSTInfo (genTime 2020-06-01, inside expired leaf's 2020..2021 window) */
            Buf tst_der = { 0 }, raw_tok = { 0 };
            CHECK(build_tst_info(p_root, sigval, sigval_len, 0x07, &tst_der), "build TSTInfo");
            CHECK(cms_sign_content(cert_tsa, cert_root, "1.2.840.113549.1.9.16.1.4",
                                   tst_der.data, (DWORD)tst_der.len, &raw_tok),
                  "CMS-sign RFC 3161 TSTInfo");
            /* Upgrade to CMS v3: version=3 + [1] CertificateChoices + [1] RevocationInfoChoices (OCSP) */
            CHECK(upgrade_sd_to_cms_v3(raw_tok.data, raw_tok.len, TRUE, TRUE, NULL, 0, &cms3_tst_tok),
                  "upgrade RFC 3161 token to CMS v3");

            /* OID 1.3.6.1.4.1.311.3.3.1 (szOID_RFC3161_counterSign) */
            static const BYTE oid_rfc3161[] = { 0x06, 0x0A, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x03, 0x03, 0x01 };
            Buf signed_with_ts = { 0 };
            CHECK(attach_unauth_attr(p7_der, p7_len, oid_rfc3161, sizeof oid_rfc3161,
                                     cms3_tst_tok.data, cms3_tst_tok.len, &signed_with_ts),
                  "attach CMS v3 RFC 3161 timestamp to Authenticode signature");
            CHECK(replace_pe_sig(pe_exp, signed_with_ts.data, signed_with_ts.len, fn_RmCert, fn_AddCert),
                  "embed CMS v3 timestamped signature into PE");

            /* 1b. With valid CMS v3 RFC 3161 timestamp: MUST return ERROR_SUCCESS (0)! */
            LONG wvr_with_ts = verify_file_wvt(pe_exp);
            CHECK(wvr_with_ts == 0, "expired leaf WITH valid CMS v3 RFC 3161 timestamp expected 0, got %#lx", (unsigned long)wvr_with_ts);

            /* 1c. Security test: tamper 1 byte inside TSTInfo (serial 0x07 -> 0x08) without re-signing!
             * CMS_SignerInfo_verify() alone does NOT check messageDigest; our explicit messageDigest check MUST reject it! */
            Buf tampered_tok = { 0 };
            buf_append(&tampered_tok, cms3_tst_tok.data, cms3_tst_tok.len);
            BOOL found_tst = FALSE;
            for (size_t i = 0; i + tst_der.len <= tampered_tok.len; i++) {
                if (memcmp(tampered_tok.data + i, tst_der.data, tst_der.len) == 0) {
                    /* Locate serial 02 01 07 inside TSTInfo and flip to 02 01 08 */
                    for (size_t k = 0; k + 3 <= tst_der.len; k++) {
                        if (tampered_tok.data[i + k] == 0x02 && tampered_tok.data[i + k + 1] == 0x01 && tampered_tok.data[i + k + 2] == 0x07) {
                            tampered_tok.data[i + k + 2] = 0x08;
                            found_tst = TRUE;
                            break;
                        }
                    }
                    break;
                }
            }
            CHECK(found_tst, "located embedded TSTInfo serial byte to tamper");
            if (found_tst) {
                Buf signed_bad_ts = { 0 };
                CHECK(attach_unauth_attr(p7_der, p7_len, oid_rfc3161, sizeof oid_rfc3161,
                                         tampered_tok.data, tampered_tok.len, &signed_bad_ts),
                      "attach tampered CMS v3 RFC 3161 timestamp");
                CHECK(replace_pe_sig(pe_exp, signed_bad_ts.data, signed_bad_ts.len, fn_RmCert, fn_AddCert),
                      "embed tampered timestamp signature into PE");
                LONG wvr_tampered = verify_file_wvt(pe_exp);
                CHECK(wvr_tampered == (LONG)CERT_E_EXPIRED,
                      "tampered TSTInfo (messageDigest mismatch) MUST fail with CERT_E_EXPIRED, got %#lx",
                      (unsigned long)wvr_tampered);
                buf_free(&signed_bad_ts);
            }

            buf_free(&tampered_tok);
            buf_free(&signed_with_ts);
            buf_free(&raw_tok);
            buf_free(&tst_der);
            free(p7_der);
            free(sigval);
        }
    }

    /* =========================================================================
     * TEST 2 (P1/P2): SignerAddTimeStampResponseEx, SignerCreateTimeStampRequest,
     *                 and msg_from_der CMS v3 PE verification
     * ========================================================================= */
    if (cert_root && cert_val && cms3_tst_tok.len && added_root) {
        CHECK(CopyFileW(self_path, pe_cms3, FALSE), "copy PE for CMS v3 PE test");
        HCERTSTORE hValStore = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
        CertAddCertificateContextToStore(hValStore, cert_val, CERT_STORE_ADD_ALWAYS, NULL);
        CertAddCertificateContextToStore(hValStore, cert_root, CERT_STORE_ADD_ALWAYS, NULL);

        TT_SIGNER_FILE_INFO sfi = { sizeof sfi, pe_cms3, NULL };
        DWORD sidx = 0xFFFFFFFFu;
        TT_SIGNER_SUBJECT_INFO ssi = { sizeof ssi, &sidx, 1, { &sfi } };
        TT_SIGNER_CERT_STORE_INFO scsi = { sizeof scsi, cert_val, 1, hValStore };
        TT_SIGNER_CERT sc = { sizeof sc, 2, { NULL }, NULL };
        sc.pCertStoreInfo = &scsi;
        TT_SIGNER_SIGNATURE_INFO sgi = { sizeof sgi, CALG_SHA_256, 0, { NULL }, NULL, NULL };
        TT_SIGNER_CONTEXT *sctx = NULL;
        HRESULT hr = fn_SignEx(0, &ssi, &sc, &sgi, NULL, NULL, NULL, NULL, &sctx);
        CHECK(hr == S_OK && sctx != NULL, "SignerSignEx valid-leaf PE hr=%#lx", (unsigned long)hr);
        if (sctx) fn_FreeCtx(sctx);
        CertCloseStore(hValStore, 0);

        /* 2a. SignerAddTimeStampResponseEx with CMS v3 token -> E_NOTIMPL (NOT CRYPT_E_BAD_ENCODE) */
        HRESULT hr_add_cms3 = fn_AddTs(0, &ssi, cms3_tst_tok.data, (DWORD)cms3_tst_tok.len, NULL, NULL);
        CHECK(hr_add_cms3 == E_NOTIMPL,
              "SignerAddTimeStampResponseEx(CMS v3 token) expected E_NOTIMPL, got %#lx", (unsigned long)hr_add_cms3);

        BYTE bad_der[4] = { 0xFF, 0x00, 0x01, 0x02 };
        HRESULT hr_add_bad = fn_AddTs(0, &ssi, bad_der, sizeof bad_der, NULL, NULL);
        CHECK(hr_add_bad == (HRESULT)CRYPT_E_BAD_ENCODE,
              "SignerAddTimeStampResponseEx(garbage) expected CRYPT_E_BAD_ENCODE, got %#lx", (unsigned long)hr_add_bad);

        /* 2b. Re-sign the PE's SpcIndirectDataContent as CMS v3 SignedData (OCTET STRING eContent + version 3 + [1] cert/crl) */
        HCRYPTMSG qmsg = NULL;
        CHECK(CryptQueryObject(CERT_QUERY_OBJECT_FILE, pe_cms3, CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
                               CERT_QUERY_FORMAT_FLAG_BINARY, 0, NULL, NULL, NULL, NULL, &qmsg, NULL) && qmsg,
              "CryptQueryObject valid-leaf PE");
        if (qmsg) {
            DWORD spc_len = 0;
            CryptMsgGetParam(qmsg, CMSG_CONTENT_PARAM, 0, NULL, &spc_len);
            BYTE *spc = (BYTE *)malloc(spc_len ? spc_len : 1);
            CHECK(spc_len > 32 && CryptMsgGetParam(qmsg, CMSG_CONTENT_PARAM, 0, spc, &spc_len),
                  "extract SpcIndirectDataContent");
            CryptMsgClose(qmsg);

            Buf cms_pe_raw = { 0 }, cms_pe_v3 = { 0 };
            CHECK(cms_sign_content(cert_val, cert_root, "1.3.6.1.4.1.311.2.1.4", spc, spc_len, &cms_pe_raw),
                  "CMS-sign SpcIndirectDataContent");
            CHECK(upgrade_sd_to_cms_v3(cms_pe_raw.data, cms_pe_raw.len, TRUE, TRUE, NULL, 0, &cms_pe_v3),
                  "upgrade PE signature to CMS v3");
            CHECK(replace_pe_sig(pe_cms3, cms_pe_v3.data, cms_pe_v3.len, fn_RmCert, fn_AddCert),
                  "embed CMS v3 signature into PE");

            /* SignerCreateTimeStampRequest on CMS v3 signed PE */
            DWORD req_len = 0;
            HRESULT hr_req = fn_TsReq(&ssi, NULL, NULL, NULL, &req_len);
            CHECK(hr_req == S_OK && req_len > 32,
                  "SignerCreateTimeStampRequest(CMS v3 PE) size hr=%#lx len=%lu", (unsigned long)hr_req, (unsigned long)req_len);
            if (hr_req == S_OK && req_len > 32) {
                BYTE *req_buf = (BYTE *)malloc(req_len);
                hr_req = fn_TsReq(&ssi, NULL, NULL, req_buf, &req_len);
                CHECK(hr_req == S_OK && req_buf[0] == 0x30,
                      "SignerCreateTimeStampRequest(CMS v3 PE) fill hr=%#lx tag=%#x", (unsigned long)hr_req, req_buf[0]);
                free(req_buf);
            }

            /* WinVerifyTrust on CMS v3 signed PE (exercises msg_from_der CMS v3 fallback) */
            LONG wvr_cms3_pe = verify_file_wvt(pe_cms3);
            CHECK(wvr_cms3_pe == 0,
                  "WinVerifyTrust(CMS v3 signed PE) expected 0, got %#lx", (unsigned long)wvr_cms3_pe);

            buf_free(&cms_pe_raw);
            buf_free(&cms_pe_v3);
            free(spc);
        }
    }

    /* =========================================================================
     * TEST 3 (P1): CMS v3 .cat catalog decode + WinVerifyTrust(WTD_CHOICE_CATALOG)
     * ========================================================================= */
    if (cert_root && cert_val && added_root) {
        static const BYTE payload_data[] = "TITANIA-WWM-CMS-V3-CATALOG-MEMBER-PAYLOAD";
        CHECK(write_all_w(payload_path, payload_data, (DWORD)(sizeof payload_data - 1)), "write catalog payload");

        /* Create unsigned catalog with our member */
        HANDLE hcat = CryptCATOpen(cat_raw, CRYPTCAT_OPEN_CREATENEW, 0, 0, 0);
        CHECK(hcat != INVALID_HANDLE_VALUE && hcat != NULL, "CryptCATOpen CREATENEW");
        if (hcat != INVALID_HANDLE_VALUE && hcat != NULL) {
            HANDLE hf = CreateFileW(payload_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
            BYTE hash[32]; DWORD hlen = sizeof hash;
            CHECK(hf != INVALID_HANDLE_VALUE && CryptCATAdminCalcHashFromFileHandle(hf, &hlen, hash, 0) && hlen == 20,
                  "calc payload hash for catalog");
            if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);

            WCHAR tag_hex[64] = { 0 };
            for (DWORD i = 0; i < hlen && i < 20; i++) swprintf(tag_hex + i * 2, 4, L"%02X", hash[i]);
            GUID flat_guid = { 0xDE351A42, 0x8E59, 0x11D0, { 0x8C, 0x47, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE } };
            CRYPTCATMEMBER *mem = CryptCATPutMemberInfo(hcat, cat_raw, tag_hex, &flat_guid, 0x200, hlen, hash);
            CHECK(mem != NULL, "CryptCATPutMemberInfo");
            CHECK(CryptCATPersistStore(hcat), "CryptCATPersistStore");
            CryptCATClose(hcat);

            /* Extract CTL DER from raw .cat and wrap in CMS v3 SignedData */
            Buf raw_cat_bytes = { 0 };
            CHECK(read_all_w(cat_raw, &raw_cat_bytes), "read raw .cat");
            HCRYPTMSG cm = CryptMsgOpenToDecode(PKCS_7_ASN_ENCODING | X509_ASN_ENCODING, 0, 0, 0, NULL, NULL);
            CHECK(cm && CryptMsgUpdate(cm, raw_cat_bytes.data, (DWORD)raw_cat_bytes.len, TRUE), "decode raw .cat");
            DWORD ctl_len = 0;
            CHECK(cm && CryptMsgGetParam(cm, CMSG_CONTENT_PARAM, 0, NULL, &ctl_len) && ctl_len > 16, "CTL size");
            BYTE *ctl_der = (BYTE *)malloc(ctl_len ? ctl_len : 1);
            CHECK(cm && ctl_len && CryptMsgGetParam(cm, CMSG_CONTENT_PARAM, 0, ctl_der, &ctl_len), "CTL bytes");
            if (cm) CryptMsgClose(cm);
            buf_free(&raw_cat_bytes);

            Buf cms_cat_raw = { 0 }, cms_cat_v3 = { 0 };
            CHECK(cms_sign_content(cert_val, cert_root, szOID_CTL, ctl_der, ctl_len, &cms_cat_raw),
                  "CMS-sign CTL");
            CHECK(upgrade_sd_to_cms_v3(cms_cat_raw.data, cms_cat_raw.len, TRUE, TRUE, NULL, 0, &cms_cat_v3),
                  "upgrade .cat to CMS v3");
            CHECK(write_all_w(cat_cms3, cms_cat_v3.data, (DWORD)cms_cat_v3.len), "write cmsv3.cat");

            /* 3a. IsCatalogFile + CryptCATOpen + CryptCATGetMemberInfo on CMS v3 .cat */
            pfn_IsCatalogFile fn_IsCat = (pfn_IsCatalogFile)(void *)GetProcAddress(LoadLibraryA("wintrust.dll"), "IsCatalogFile");
            CHECK(fn_IsCat && fn_IsCat(NULL, cat_cms3), "IsCatalogFile(CMS v3 .cat) == TRUE");
            HANDLE hcat3 = CryptCATOpen(cat_cms3, CRYPTCAT_OPEN_EXISTING, 0, 0, 0);
            CHECK(hcat3 != INVALID_HANDLE_VALUE && hcat3 != NULL, "CryptCATOpen(CMS v3 .cat)");
            if (hcat3 != INVALID_HANDLE_VALUE && hcat3 != NULL) {
                CRYPTCATMEMBER *found = CryptCATGetMemberInfo(hcat3, tag_hex);
                CHECK(found != NULL, "CryptCATGetMemberInfo found member in CMS v3 .cat");
                CryptCATClose(hcat3);
            }

            /* 3b. WinVerifyTrust(WTD_CHOICE_CATALOG) against CMS v3 .cat */
            WINTRUST_CATALOG_INFO wci;
            memset(&wci, 0, sizeof wci);
            wci.cbStruct = sizeof wci;
            wci.pcwszCatalogFilePath = cat_cms3;
            wci.pcwszMemberTag = tag_hex;
            wci.pcwszMemberFilePath = payload_path;
            wci.pbCalculatedFileHash = hash;
            wci.cbCalculatedFileHash = hlen;
            GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
            WINTRUST_DATA wd;
            memset(&wd, 0, sizeof wd);
            wd.cbStruct = sizeof wd;
            wd.dwUIChoice = WTD_UI_NONE;
            wd.fdwRevocationChecks = WTD_REVOKE_NONE;
            wd.dwUnionChoice = WTD_CHOICE_CATALOG;
            wd.pCatalog = &wci;
            wd.dwStateAction = WTD_STATEACTION_VERIFY;
            LONG wvr_cat = WinVerifyTrust(NULL, &action, &wd);
            wd.dwStateAction = WTD_STATEACTION_CLOSE;
            WinVerifyTrust(NULL, &action, &wd);
            CHECK(wvr_cat == 0, "WinVerifyTrust(WTD_CHOICE_CATALOG, CMS v3 .cat) expected 0, got %#lx", (unsigned long)wvr_cat);

            buf_free(&cms_cat_raw);
            buf_free(&cms_cat_v3);
            free(ctl_der);
        }
    }

    /* =========================================================================
     * TEST 4 (P3): CMSG_CRL_COUNT / CMSG_CRL (and M_ENVELOPED CERT/CRL) filter
     *              non-0x30 CMS v3 choices (e.g. [1] OCSP OtherRevocationInfoFormat)
     * ========================================================================= */
    if (cert_root && cert_val && real_crl.len) {
        /* 4a. M_SIGNED with [1] OCSP only -> CMSG_CRL_COUNT_PARAM == 0 */
        if (cms3_tst_tok.len) {
            HCRYPTMSG hm = CryptMsgOpenToDecode(PKCS_7_ASN_ENCODING | X509_ASN_ENCODING, 0, 0, 0, NULL, NULL);
            CHECK(hm && CryptMsgUpdate(hm, cms3_tst_tok.data, (DWORD)cms3_tst_tok.len, TRUE), "decode CMS v3 SignedData (OCSP only)");
            if (hm) {
                DWORD ccnt = 99, cl = sizeof ccnt, rcnt = 99, rl = sizeof rcnt;
                CHECK(CryptMsgGetParam(hm, CMSG_CERT_COUNT_PARAM, 0, &ccnt, &cl) && ccnt == 2,
                      "SignedData CMSG_CERT_COUNT_PARAM filters [1] attrCert (got %lu)", (unsigned long)ccnt);
                CHECK(CryptMsgGetParam(hm, CMSG_CRL_COUNT_PARAM, 0, &rcnt, &rl) && rcnt == 0,
                      "SignedData CMSG_CRL_COUNT_PARAM filters [1] OCSP (got %lu)", (unsigned long)rcnt);
                DWORD bl = 0;
                SetLastError(0);
                CHECK(!CryptMsgGetParam(hm, CMSG_CRL_PARAM, 0, NULL, &bl) && GetLastError() == (DWORD)CRYPT_E_INVALID_INDEX,
                      "SignedData CMSG_CRL_PARAM(0) rejects OCSP-only with CRYPT_E_INVALID_INDEX");
                CryptMsgClose(hm);
            }
        }

        /* 4b. M_SIGNED with [1] OCSP BEFORE 1 real 0x30 CRL -> CMSG_CRL_COUNT_PARAM == 1, index 0 returns real CRL */
        static const BYTE dummy_data[] = "hello-cms-v3";
        Buf raw_sd = { 0 }, sd_ocsp_and_crl = { 0 };
        CHECK(cms_sign_content(cert_val, cert_root, szOID_RSA_data, dummy_data, (DWORD)(sizeof dummy_data - 1), &raw_sd),
              "sign dummy data for CRL filter test");
        CHECK(upgrade_sd_to_cms_v3(raw_sd.data, raw_sd.len, TRUE, TRUE, real_crl.data, real_crl.len, &sd_ocsp_and_crl),
              "inject [1] OCSP + real 0x30 CRL into SignedData");
        HCRYPTMSG hm2 = CryptMsgOpenToDecode(PKCS_7_ASN_ENCODING | X509_ASN_ENCODING, 0, 0, 0, NULL, NULL);
        CHECK(hm2 && CryptMsgUpdate(hm2, sd_ocsp_and_crl.data, (DWORD)sd_ocsp_and_crl.len, TRUE), "decode SignedData with OCSP+CRL");
        if (hm2) {
            DWORD rcnt = 99, rl = sizeof rcnt;
            CHECK(CryptMsgGetParam(hm2, CMSG_CRL_COUNT_PARAM, 0, &rcnt, &rl) && rcnt == 1,
                  "SignedData(OCSP+CRL) CMSG_CRL_COUNT_PARAM expected 1, got %lu", (unsigned long)rcnt);
            DWORD crl_sz = 0;
            CHECK(CryptMsgGetParam(hm2, CMSG_CRL_PARAM, 0, NULL, &crl_sz) && crl_sz == real_crl.len,
                  "SignedData(OCSP+CRL) CMSG_CRL_PARAM(0) size=%lu expected=%lu", (unsigned long)crl_sz, (unsigned long)real_crl.len);
            if (crl_sz == real_crl.len) {
                BYTE *got = (BYTE *)malloc(crl_sz);
                CHECK(CryptMsgGetParam(hm2, CMSG_CRL_PARAM, 0, got, &crl_sz) &&
                      got[0] == 0x30 && memcmp(got, real_crl.data, real_crl.len) == 0,
                      "SignedData(OCSP+CRL) CMSG_CRL_PARAM(0) matches real 0x30 CRL");
                free(got);
            }
            DWORD bl = 0;
            SetLastError(0);
            CHECK(!CryptMsgGetParam(hm2, CMSG_CRL_PARAM, 1, NULL, &bl) && GetLastError() == (DWORD)CRYPT_E_INVALID_INDEX,
                  "SignedData(OCSP+CRL) CMSG_CRL_PARAM(1) fails CRYPT_E_INVALID_INDEX");
            /* CMSG_CTRL_DEL_CRL must use the same 0x30-filtered indexing as CMSG_CRL_COUNT/CMSG_CRL */
            DWORD del_bad = 1, del_ok = 0;
            SetLastError(0);
            CHECK(!CryptMsgControl(hm2, 0, CMSG_CTRL_DEL_CRL, &del_bad) && GetLastError() == (DWORD)CRYPT_E_INVALID_INDEX,
                  "SignedData(OCSP+CRL) CMSG_CTRL_DEL_CRL(1) fails CRYPT_E_INVALID_INDEX");
            CHECK(CryptMsgControl(hm2, 0, CMSG_CTRL_DEL_CRL, &del_ok),
                  "SignedData(OCSP+CRL) CMSG_CTRL_DEL_CRL(0) deletes real 0x30 CRL");
            rcnt = 99; rl = sizeof rcnt;
            CHECK(CryptMsgGetParam(hm2, CMSG_CRL_COUNT_PARAM, 0, &rcnt, &rl) && rcnt == 0,
                  "SignedData(OCSP+CRL) CMSG_CRL_COUNT_PARAM == 0 after DEL_CRL(0) (got %lu)", (unsigned long)rcnt);
            SetLastError(0);
            CHECK(!CryptMsgGetParam(hm2, CMSG_CRL_PARAM, 0, NULL, &bl) && GetLastError() == (DWORD)CRYPT_E_INVALID_INDEX,
                  "SignedData(OCSP+CRL) CMSG_CRL_PARAM(0) fails after DEL_CRL(0)");
            CryptMsgClose(hm2);
        }
        buf_free(&raw_sd);
        buf_free(&sd_ocsp_and_crl);

        /* 4c. M_ENVELOPED with originatorInfo [0] containing [1] attrCert + real cert and [1] OCSP + real CRL */
        Buf env_der = { 0 };
        CHECK(build_cms_v3_enveloped(cert_val, real_crl.data, real_crl.len, &env_der), "build CMS v3 EnvelopedData");
        HCRYPTMSG hme = CryptMsgOpenToDecode(PKCS_7_ASN_ENCODING | X509_ASN_ENCODING, 0, 0, 0, NULL, NULL);
        CHECK(hme && CryptMsgUpdate(hme, env_der.data, (DWORD)env_der.len, TRUE), "decode CMS v3 EnvelopedData");
        if (hme) {
            DWORD ccnt = 99, cl = sizeof ccnt, rcnt = 99, rl = sizeof rcnt;
            CHECK(CryptMsgGetParam(hme, CMSG_CERT_COUNT_PARAM, 0, &ccnt, &cl) && ccnt == 1,
                  "EnvelopedData CMSG_CERT_COUNT_PARAM expected 1, got %lu", (unsigned long)ccnt);
            CHECK(CryptMsgGetParam(hme, CMSG_CRL_COUNT_PARAM, 0, &rcnt, &rl) && rcnt == 1,
                  "EnvelopedData CMSG_CRL_COUNT_PARAM expected 1, got %lu", (unsigned long)rcnt);
            DWORD csz = 0, rsz = 0, bl = 0;
            CHECK(CryptMsgGetParam(hme, CMSG_CERT_PARAM, 0, NULL, &csz) && csz == cert_val->cbCertEncoded,
                  "EnvelopedData CMSG_CERT_PARAM(0) size");
            if (csz == cert_val->cbCertEncoded) {
                BYTE *got = (BYTE *)malloc(csz);
                CHECK(CryptMsgGetParam(hme, CMSG_CERT_PARAM, 0, got, &csz) &&
                      memcmp(got, cert_val->pbCertEncoded, cert_val->cbCertEncoded) == 0,
                      "EnvelopedData CMSG_CERT_PARAM(0) matches real 0x30 cert");
                free(got);
            }
            CHECK(CryptMsgGetParam(hme, CMSG_CRL_PARAM, 0, NULL, &rsz) && rsz == real_crl.len,
                  "EnvelopedData CMSG_CRL_PARAM(0) size");
            if (rsz == real_crl.len) {
                BYTE *got = (BYTE *)malloc(rsz);
                CHECK(CryptMsgGetParam(hme, CMSG_CRL_PARAM, 0, got, &rsz) &&
                      memcmp(got, real_crl.data, real_crl.len) == 0,
                      "EnvelopedData CMSG_CRL_PARAM(0) matches real 0x30 CRL");
                free(got);
            }
            SetLastError(0);
            CHECK(!CryptMsgGetParam(hme, CMSG_CERT_PARAM, 1, NULL, &bl) && GetLastError() == (DWORD)CRYPT_E_INVALID_INDEX,
                  "EnvelopedData CMSG_CERT_PARAM(1) fails CRYPT_E_INVALID_INDEX");
            SetLastError(0);
            CHECK(!CryptMsgGetParam(hme, CMSG_CRL_PARAM, 1, NULL, &bl) && GetLastError() == (DWORD)CRYPT_E_INVALID_INDEX,
                  "EnvelopedData CMSG_CRL_PARAM(1) fails CRYPT_E_INVALID_INDEX");
            CryptMsgClose(hme);
        }
        buf_free(&env_der);
    }

    /* Cleanup temp files, Root CA, certs, and key containers */
    DeleteFileW(pe_exp);
    DeleteFileW(pe_cms3);
    DeleteFileW(cat_raw);
    DeleteFileW(cat_cms3);
    DeleteFileW(payload_path);
    buf_free(&cms3_tst_tok);
    buf_free(&real_crl);
    if (added_root) CertDeleteCertificateFromStore(added_root);
    if (hRootStore) CertCloseStore(hRootStore, 0);
    if (cert_root) CertFreeCertificateContext(cert_root);
    if (cert_exp)  CertFreeCertificateContext(cert_exp);
    if (cert_val)  CertFreeCertificateContext(cert_val);
    if (cert_tsa)  CertFreeCertificateContext(cert_tsa);
    if (p_root) CryptReleaseContext(p_root, 0);
    if (p_exp)  CryptReleaseContext(p_exp, 0);
    if (p_val)  CryptReleaseContext(p_val, 0);
    if (p_tsa)  CryptReleaseContext(p_tsa, 0);
    CryptAcquireContextW(&p_root, c_root, NULL, PROV_RSA_AES, CRYPT_DELETEKEYSET);
    CryptAcquireContextW(&p_exp,  c_exp,  NULL, PROV_RSA_AES, CRYPT_DELETEKEYSET);
    CryptAcquireContextW(&p_val,  c_val,  NULL, PROV_RSA_AES, CRYPT_DELETEKEYSET);
    CryptAcquireContextW(&p_tsa,  c_tsa,  NULL, PROV_RSA_AES, CRYPT_DELETEKEYSET);

    if (g_fails) {
        fprintf(stderr, "TEST_WWM_CMS_V3_1440 FAILED (%d/%d)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_WWM_CMS_V3_1440 OK (%d checks)\n", g_checks);
    return 0;
}
