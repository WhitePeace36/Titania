/*
 * Regression test for Hunt-18 Slice 5 H18E-12: remaining Crypto artificial cap removals.
 *
 * Covers all 7 files:
 *   1. src/crypt_cert.cpp  : cr::name_eq_canon > 1 MiB, CertIsRDNAttrsInCertificateName > 32768 WCHARs
 *   2. src/crypt_asn1.cpp  : gather_octets > 16 MiB, CryptFormatObject > 4 MiB, CertStrToNameW > 64 KiB
 *   3. src/crypt_chain.cpp : CertFindChainInStore > 4 MiB total issuer bytes & > 4096 issuers,
 *                            CertVerifyCertificateChainPolicy guest snapshot > 16 MiB
 *   4. src/crypt_sip.cpp   : MSSIP_ADDINFO_BLOB > 256 MiB (CreateIndirectData, GetSignedDataMsg, PutSignedDataMsg)
 *   5. src/cryptnet.cpp    : CryptRetrieveObjectByUrlW file:// > 16 MiB default & > 64 MiB aux max,
 *                            CertVerifyRevocation OCSP HTTP response > 1 MiB
 *   6. src/cryptui.cpp     : CryptUIWizDigitalSign CRYPTUI_WIZ_DS_BLOB > 64 MiB & cCertStore > 256
 *   7. src/crypto_ssl.inc  : SslHashHandshake, SslEncryptPacket, SslDecryptPacket > 16 MiB (GCM & CBC),
 *                            SslExportKeyingMaterial cb_randoms > 64 KiB
 */
#define _WIN32_WINNT 0x0A00
#define CERT_REVOCATION_PARA_HAS_EXTRA_FIELDS
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <wincrypt.h>
#include <mssip.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- Minimal DER helpers ---- */
static size_t der_len_bytes(size_t n)
{
    if (n < 0x80) return 1;
    if (n < 0x100) return 2;
    if (n < 0x10000) return 3;
    if (n < 0x1000000) return 4;
    return 5;
}

static size_t der_put_tag_len(BYTE *dst, BYTE tag, size_t len)
{
    size_t pos = 0;
    dst[pos++] = tag;
    if (len < 0x80) {
        dst[pos++] = (BYTE)len;
    } else if (len < 0x100) {
        dst[pos++] = 0x81;
        dst[pos++] = (BYTE)len;
    } else if (len < 0x10000) {
        dst[pos++] = 0x82;
        dst[pos++] = (BYTE)(len >> 8);
        dst[pos++] = (BYTE)len;
    } else if (len < 0x1000000) {
        dst[pos++] = 0x83;
        dst[pos++] = (BYTE)(len >> 16);
        dst[pos++] = (BYTE)(len >> 8);
        dst[pos++] = (BYTE)len;
    } else {
        dst[pos++] = 0x84;
        dst[pos++] = (BYTE)(len >> 24);
        dst[pos++] = (BYTE)(len >> 16);
        dst[pos++] = (BYTE)(len >> 8);
        dst[pos++] = (BYTE)len;
    }
    return pos;
}

/* Build DER X509_NAME: SEQUENCE { SET { SEQUENCE { OID 2.5.4.3, <str_tag> <val> } } } */
static BYTE *build_cn_name(BYTE str_tag, BYTE fill_ch, size_t val_len, DWORD *out_len)
{
    static const BYTE cn_oid[] = { 0x06, 0x03, 0x55, 0x04, 0x03 };
    size_t val_tlv = 1 + der_len_bytes(val_len) + val_len;
    size_t atv_body = sizeof(cn_oid) + val_tlv;
    size_t atv_tlv = 1 + der_len_bytes(atv_body) + atv_body;
    size_t rdn_tlv = 1 + der_len_bytes(atv_tlv) + atv_tlv;
    size_t total = 1 + der_len_bytes(rdn_tlv) + rdn_tlv;
    BYTE *buf = (BYTE *)VirtualAlloc(NULL, total, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!buf) return NULL;
    size_t p = 0;
    p += der_put_tag_len(buf + p, 0x30, rdn_tlv);
    p += der_put_tag_len(buf + p, 0x31, atv_tlv);
    p += der_put_tag_len(buf + p, 0x30, atv_body);
    memcpy(buf + p, cn_oid, sizeof(cn_oid)); p += sizeof(cn_oid);
    p += der_put_tag_len(buf + p, str_tag, val_len);
    memset(buf + p, fill_ch, val_len);
    p += val_len;
    *out_len = (DWORD)p;
    return buf;
}

/* ================================================================== 1. crypt_cert.cpp */
static void test_crypt_cert_caps(void)
{
    const size_t val_len = (1u << 20) + 16384u; /* > 1 MiB */
    DWORD len_a = 0, len_b = 0, len_c = 0;
    /* PrintableString "AAAA..." vs UTF8String "aaaa...": byte-exact fails, canonical MUST match */
    BYTE *a = build_cn_name(0x13 /* PrintableString */, 'A', val_len, &len_a);
    BYTE *b = build_cn_name(0x0C /* UTF8String */, 'a', val_len, &len_b);
    BYTE *c = build_cn_name(0x0C /* UTF8String */, 'b', val_len, &len_c);
    CHECK(a && b && c, "alloc >1 MiB X509_NAME buffers");
    if (a && b && c) {
        static BYTE ser[2] = { 0x01, 0x02 };
        CERT_INFO cia, cib, cic;
        memset(&cia, 0, sizeof(cia));
        memset(&cib, 0, sizeof(cib));
        memset(&cic, 0, sizeof(cic));
        cia.SerialNumber.cbData = sizeof(ser); cia.SerialNumber.pbData = ser;
        cib.SerialNumber.cbData = sizeof(ser); cib.SerialNumber.pbData = ser;
        cic.SerialNumber.cbData = sizeof(ser); cic.SerialNumber.pbData = ser;
        cia.Issuer.cbData = len_a; cia.Issuer.pbData = a;
        cib.Issuer.cbData = len_b; cib.Issuer.pbData = b;
        cic.Issuer.cbData = len_c; cic.Issuer.pbData = c;
        CHECK(CertCompareCertificate(X509_ASN_ENCODING, &cia, &cib),
              "crypt_cert: canonical compare >1 MiB PrintableString vs UTF8String failed");
        CHECK(!CertCompareCertificate(X509_ASN_ENCODING, &cia, &cic),
              "crypt_cert: canonical compare >1 MiB different names unexpectedly matched");
    }
    if (a) VirtualFree(a, 0, MEM_RELEASE);
    if (b) VirtualFree(b, 0, MEM_RELEASE);
    if (c) VirtualFree(c, 0, MEM_RELEASE);

    /* CertIsRDNAttrsInCertificateName with > 32768 WCHAR NUL-terminated value */
    const size_t wlen = 40000;
    DWORD len_w = 0;
    BYTE *nw = build_cn_name(0x0C, 'Z', wlen, &len_w);
    WCHAR *wstr = (WCHAR *)malloc((wlen + 1) * sizeof(WCHAR));
    CHECK(nw && wstr, "alloc 40000-char RDN test");
    if (nw && wstr) {
        for (size_t i = 0; i < wlen; i++) wstr[i] = L'z';
        wstr[wlen] = 0;
        CERT_NAME_BLOB bnw = { len_w, nw };
        CERT_RDN_ATTR attr;
        memset(&attr, 0, sizeof(attr));
        attr.pszObjId = (LPSTR)"2.5.4.3";
        attr.dwValueType = 0;
        attr.Value.cbData = 0; /* NUL-terminated WCHAR */
        attr.Value.pbData = (BYTE *)wstr;
        CERT_RDN rdn = { 1, &attr };
        CHECK(CertIsRDNAttrsInCertificateName(X509_ASN_ENCODING,
                CERT_UNICODE_IS_RDN_ATTRS_FLAG | CERT_CASE_INSENSITIVE_IS_RDN_ATTRS_FLAG,
                &bnw, &rdn),
              "crypt_cert: CertIsRDNAttrsInCertificateName >32768 WCHARs failed gle=%lu", GetLastError());
    }
    if (nw) VirtualFree(nw, 0, MEM_RELEASE);
    free(wstr);
}

/* ================================================================== 2. crypt_asn1.cpp */
static void test_crypt_asn1_caps(void)
{
    /* 2a. gather_octets > 16 MiB (17 x 1 MiB BER constructed OCTET STRING) */
    const size_t seg_sz = 1u << 20;
    const size_t nsegs = 17;
    const size_t seg_tlv = 1 + der_len_bytes(seg_sz) + seg_sz;
    const size_t ber_len = 2 + nsegs * seg_tlv + 2;
    BYTE *ber = (BYTE *)VirtualAlloc(NULL, ber_len, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ber != NULL, "alloc 17 MiB BER buffer");
    if (ber) {
        size_t p = 0;
        ber[p++] = 0x24; /* constructed OCTET STRING */
        ber[p++] = 0x80; /* indefinite length */
        for (size_t i = 0; i < nsegs; i++) {
            p += der_put_tag_len(ber + p, 0x04, seg_sz);
            ber[p] = (BYTE)(0xA0 + i);
            ber[p + seg_sz - 1] = (BYTE)(0x50 + i);
            p += seg_sz;
        }
        ber[p++] = 0x00;
        ber[p++] = 0x00;
        CRYPT_DATA_BLOB *decoded = NULL;
        DWORD dec_cb = 0;
        BOOL ok = CryptDecodeObjectEx(X509_ASN_ENCODING, X509_OCTET_STRING,
                                      ber, (DWORD)p, CRYPT_DECODE_ALLOC_FLAG,
                                      NULL, &decoded, &dec_cb);
        CHECK(ok && decoded != NULL && decoded->cbData == (DWORD)(nsegs * seg_sz),
              "crypt_asn1: gather_octets 17 MiB failed ok=%d cb=%lu gle=0x%lx",
              (int)ok, decoded ? (unsigned long)decoded->cbData : 0ul, (unsigned long)GetLastError());
        if (decoded) {
            CHECK(decoded->pbData[0] == 0xA0 &&
                  decoded->pbData[8 * seg_sz] == 0xA8 &&
                  decoded->pbData[17 * seg_sz - 1] == (BYTE)(0x50 + 16),
                  "crypt_asn1: gather_octets 17 MiB payload sentinel mismatch");
            LocalFree(decoded);
        }
        VirtualFree(ber, 0, MEM_RELEASE);
    }

    /* 2b. CryptFormatObject raw hex > 4 MiB */
    {
        const DWORD fmt_len = (5u << 20);
        BYTE *raw = (BYTE *)VirtualAlloc(NULL, fmt_len, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(raw != NULL, "alloc 5 MiB raw buffer for CryptFormatObject");
        if (raw) {
            raw[0] = 0xAB;
            raw[fmt_len - 1] = 0xCD;
            DWORD out_cb = 0;
            BOOL ok = CryptFormatObject(X509_ASN_ENCODING, 0, 0, NULL,
                                        "1.2.3.4.5.6.7.8.9.99", raw, fmt_len, NULL, &out_cb);
            CHECK(ok && out_cb >= fmt_len * 2,
                  "crypt_asn1: CryptFormatObject 5 MiB size query failed ok=%d out_cb=%lu gle=0x%lx",
                  (int)ok, (unsigned long)out_cb, (unsigned long)GetLastError());
            VirtualFree(raw, 0, MEM_RELEASE);
        }
    }

    /* 2c. CertStrToNameW > 65536 WCHARs */
    {
        const size_t cn_len = 70000;
        WCHAR *x500 = (WCHAR *)malloc((cn_len + 8) * sizeof(WCHAR));
        CHECK(x500 != NULL, "alloc 70000-char X500 string");
        if (x500) {
            x500[0] = L'C'; x500[1] = L'N'; x500[2] = L'=';
            for (size_t i = 0; i < cn_len; i++) x500[3 + i] = L'Q';
            x500[3 + cn_len] = 0;
            DWORD der_cb = 0;
            BOOL ok = CertStrToNameW(X509_ASN_ENCODING, x500, CERT_X500_NAME_STR,
                                     NULL, NULL, &der_cb, NULL);
            CHECK(ok && der_cb > cn_len,
                  "crypt_asn1: CertStrToNameW >65536 WCHARs failed ok=%d der_cb=%lu gle=0x%lx",
                  (int)ok, (unsigned long)der_cb, (unsigned long)GetLastError());
            free(x500);
        }

        /* 2d. CertStrToNameA > 65536 chars + error position mapping */
        char *x500a = (char *)malloc(cn_len + 32);
        CHECK(x500a != NULL, "alloc 70000-char ANSI X500 string");
        if (x500a) {
            memcpy(x500a, "CN=", 3);
            memset(x500a + 3, 'R', cn_len);
            x500a[3 + cn_len] = 0;
            DWORD der_cb = 0;
            BOOL ok = CertStrToNameA(X509_ASN_ENCODING, x500a, CERT_X500_NAME_STR,
                                     NULL, NULL, &der_cb, NULL);
            CHECK(ok && der_cb > cn_len,
                  "crypt_asn1: CertStrToNameA >65536 chars failed ok=%d der_cb=%lu gle=0x%lx",
                  (int)ok, (unsigned long)der_cb, (unsigned long)GetLastError());
            /* Syntax error past 65536 chars maps err pointer back into x500a */
            memcpy(x500a + 3 + cn_len, ",BADKEY=1", 10);
            const char *err_p = NULL;
            der_cb = 0;
            ok = CertStrToNameA(X509_ASN_ENCODING, x500a, CERT_X500_NAME_STR,
                                NULL, NULL, &der_cb, &err_p);
            CHECK(!ok && err_p >= x500a + 3 + cn_len,
                  "crypt_asn1: CertStrToNameA >65536 err mapping failed ok=%d off=%td",
                  (int)ok, err_p ? (ptrdiff_t)(err_p - x500a) : (ptrdiff_t)-1);
            free(x500a);
        }
    }
}

/* Helper: generate a self-signed certificate with a persistent RSA key (caller frees cert & key) */
static PCCERT_CONTEXT make_self_signed_cert(const WCHAR *cn, const WCHAR *container, HCRYPTPROV *out_prov)
{
    HCRYPTPROV prov = 0;
    HCRYPTKEY key = 0;
    CryptAcquireContextW(&prov, container, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_DELETEKEYSET);
    if (!CryptAcquireContextW(&prov, container, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_NEWKEYSET))
        return NULL;
    if (!CryptGenKey(prov, AT_SIGNATURE, (1024u << 16) | CRYPT_EXPORTABLE, &key)) {
        CryptReleaseContext(prov, 0);
        return NULL;
    }
    CryptDestroyKey(key);

    DWORD name_cb = 0;
    if (!CertStrToNameW(X509_ASN_ENCODING, cn, CERT_X500_NAME_STR, NULL, NULL, &name_cb, NULL)) {
        CryptReleaseContext(prov, 0);
        return NULL;
    }
    BYTE *name_der = (BYTE *)malloc(name_cb);
    if (!name_der || !CertStrToNameW(X509_ASN_ENCODING, cn, CERT_X500_NAME_STR, NULL, name_der, &name_cb, NULL)) {
        free(name_der);
        CryptReleaseContext(prov, 0);
        return NULL;
    }
    CERT_NAME_BLOB subj = { name_cb, name_der };
    CRYPT_KEY_PROV_INFO kpi;
    memset(&kpi, 0, sizeof(kpi));
    kpi.pwszContainerName = (LPWSTR)container;
    kpi.pwszProvName = (LPWSTR)MS_ENH_RSA_AES_PROV_W;
    kpi.dwProvType = PROV_RSA_AES;
    kpi.dwKeySpec = AT_SIGNATURE;

    CRYPT_ALGORITHM_IDENTIFIER sig_alg;
    memset(&sig_alg, 0, sizeof(sig_alg));
    sig_alg.pszObjId = (LPSTR)szOID_RSA_SHA256RSA;

    PCCERT_CONTEXT cert = CertCreateSelfSignCertificate(prov, &subj, 0, &kpi, &sig_alg, NULL, NULL, NULL);
    free(name_der);
    if (!cert) {
        CryptReleaseContext(prov, 0);
        return NULL;
    }
    if (out_prov) *out_prov = prov;
    else CryptReleaseContext(prov, 0);
    return cert;
}

/* ================================================================== 3. crypt_chain.cpp */
static void test_crypt_chain_caps(PCCERT_CONTEXT cert)
{
    HCERTSTORE ms = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    CHECK(ms != NULL, "CertOpenStore(MEMORY)");
    if (!ms) return;
    CHECK(CertAddCertificateContextToStore(ms, cert, CERT_STORE_ADD_ALWAYS, NULL), "AddCert to memory store");

    /* 3a. CertFindChainInStore > 4 MiB total issuer bytes */
    {
        const DWORD chunk_sz = (1u << 20) + 65536u;
        BYTE *pad = (BYTE *)VirtualAlloc(NULL, chunk_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(pad != NULL, "alloc 1.06 MiB issuer pad");
        if (pad) {
            CERT_NAME_BLOB issuers[5];
            for (int i = 0; i < 4; i++) {
                issuers[i].cbData = chunk_sz;
                issuers[i].pbData = pad;
            }
            issuers[4] = cert->pCertInfo->Issuer;
            CERT_CHAIN_FIND_BY_ISSUER_PARA fp;
            memset(&fp, 0, sizeof(fp));
            fp.cbSize = sizeof(fp);
            fp.cIssuer = 5;
            fp.rgIssuer = issuers;
            PCCERT_CHAIN_CONTEXT ch = CertFindChainInStore(ms, X509_ASN_ENCODING,
                    CERT_CHAIN_FIND_BY_ISSUER_NO_KEY_FLAG, CERT_CHAIN_FIND_BY_ISSUER, &fp, NULL);
            CHECK(ch != NULL,
                  "crypt_chain: CertFindChainInStore >4 MiB issuer list failed gle=0x%lx",
                  (unsigned long)GetLastError());
            if (ch) CertFreeCertificateChain(ch);
            VirtualFree(pad, 0, MEM_RELEASE);
        }
    }

    /* 3b. CertFindChainInStore > 4096 issuers */
    {
        const DWORD count = 4100;
        CERT_NAME_BLOB *issuers = (CERT_NAME_BLOB *)calloc(count, sizeof(CERT_NAME_BLOB));
        static BYTE dummy_iss[4] = { 0x30, 0x02, 0x05, 0x00 };
        CHECK(issuers != NULL, "alloc 4100 issuers");
        if (issuers) {
            for (DWORD i = 0; i < count - 1; i++) {
                issuers[i].cbData = sizeof(dummy_iss);
                issuers[i].pbData = dummy_iss;
            }
            issuers[count - 1] = cert->pCertInfo->Issuer;
            CERT_CHAIN_FIND_BY_ISSUER_PARA fp;
            memset(&fp, 0, sizeof(fp));
            fp.cbSize = sizeof(fp);
            fp.cIssuer = count;
            fp.rgIssuer = issuers;
            PCCERT_CHAIN_CONTEXT ch = CertFindChainInStore(ms, X509_ASN_ENCODING,
                    CERT_CHAIN_FIND_BY_ISSUER_NO_KEY_FLAG, CERT_CHAIN_FIND_BY_ISSUER, &fp, NULL);
            CHECK(ch != NULL,
                  "crypt_chain: CertFindChainInStore 4100 issuers failed gle=0x%lx",
                  (unsigned long)GetLastError());
            if (ch) CertFreeCertificateChain(ch);
            free(issuers);
        }
    }

    /* 3c. CertVerifyCertificateChainPolicy guest snapshot > 16 MiB (MAX_SNAP_BYTES) */
    {
        const DWORD big_sz = 17u << 20;
        BYTE *big_der = (BYTE *)VirtualAlloc(NULL, big_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(big_der != NULL, "alloc 17 MiB guest cert blob");
        if (big_der) {
            big_der[0] = 0x30;
            big_der[big_sz - 1] = 0x01;
            CERT_INFO ci;
            memset(&ci, 0, sizeof(ci));
            ci.Subject = cert->pCertInfo->Subject;
            CERT_CONTEXT gcert;
            memset(&gcert, 0, sizeof(gcert));
            gcert.dwCertEncodingType = X509_ASN_ENCODING;
            gcert.pbCertEncoded = big_der;
            gcert.cbCertEncoded = big_sz;
            gcert.pCertInfo = &ci;
            CERT_CHAIN_ELEMENT elem;
            memset(&elem, 0, sizeof(elem));
            elem.cbSize = sizeof(elem);
            elem.pCertContext = &gcert;
            PCERT_CHAIN_ELEMENT elem_ptr = &elem;
            CERT_SIMPLE_CHAIN sc;
            memset(&sc, 0, sizeof(sc));
            sc.cbSize = sizeof(sc);
            sc.cElement = 1;
            sc.rgpElement = &elem_ptr;
            PCERT_SIMPLE_CHAIN sc_ptr = &sc;
            CERT_CHAIN_CONTEXT gch;
            memset(&gch, 0, sizeof(gch));
            gch.cbSize = sizeof(gch);
            gch.cChain = 1;
            gch.rgpChain = &sc_ptr;

            CERT_CHAIN_POLICY_PARA pp;
            memset(&pp, 0, sizeof(pp));
            pp.cbSize = sizeof(pp);
            CERT_CHAIN_POLICY_STATUS ps;
            memset(&ps, 0, sizeof(ps));
            ps.cbSize = sizeof(ps);
            BOOL ok = CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_BASE, &gch, &pp, &ps);
            CHECK(ok && ps.dwError == 0,
                  "crypt_chain: CertVerifyCertificateChainPolicy >16 MiB snap failed ok=%d err=0x%lx gle=0x%lx",
                  (int)ok, (unsigned long)ps.dwError, (unsigned long)GetLastError());
            VirtualFree(big_der, 0, MEM_RELEASE);
        }
    }

    /* 3d. CertVerifyCertificateChainPolicy(SSL) pwszServerName > 4096 WCHARs -> CERT_E_CN_NO_MATCH (not E_INVALIDARG) */
    {
        CERT_CHAIN_PARA cpara;
        memset(&cpara, 0, sizeof(cpara));
        cpara.cbSize = sizeof(cpara);
        PCCERT_CHAIN_CONTEXT ch = NULL;
        if (CertGetCertificateChain(NULL, cert, NULL, ms, &cpara, 0, NULL, &ch) && ch) {
            WCHAR *long_host = (WCHAR *)malloc(5001 * sizeof(WCHAR));
            if (long_host) {
                for (int i = 0; i < 5000; i++) long_host[i] = L'h';
                long_host[5000] = 0;
                SSL_EXTRA_CERT_CHAIN_POLICY_PARA sslp;
                memset(&sslp, 0, sizeof(sslp));
                sslp.cbSize = sizeof(sslp);
                sslp.dwAuthType = AUTHTYPE_SERVER;
                sslp.fdwChecks = 0x00000100u /* SECURITY_FLAG_IGNORE_UNKNOWN_CA */;
                sslp.pwszServerName = long_host;
                CERT_CHAIN_POLICY_PARA pp;
                memset(&pp, 0, sizeof(pp));
                pp.cbSize = sizeof(pp);
                pp.pvExtraPolicyPara = &sslp;
                CERT_CHAIN_POLICY_STATUS ps;
                memset(&ps, 0, sizeof(ps));
                ps.cbSize = sizeof(ps);
                BOOL ok = CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_SSL, ch, &pp, &ps);
                CHECK(ok && ps.dwError == (DWORD)CERT_E_CN_NO_MATCH,
                      "crypt_chain: SSL policy >4096-char pwszServerName failed ok=%d err=0x%lx gle=0x%lx",
                      (int)ok, (unsigned long)ps.dwError, (unsigned long)GetLastError());
                free(long_host);
            }
            CertFreeCertificateChain(ch);
        }
    }

    /* 3e. CertFindCertificateInStore NAME_STR_A / NAME_STR_W with >32768-char needle (fallible TryBuf, no false match) */
    {
        const size_t nlen = 40000;
        char *na = (char *)malloc(nlen + 1);
        WCHAR *nw = (WCHAR *)malloc((nlen + 1) * sizeof(WCHAR));
        if (na && nw) {
            memset(na, 'Z', nlen); na[nlen] = 0;
            for (size_t i = 0; i < nlen; i++) nw[i] = L'Z';
            nw[nlen] = 0;
            PCCERT_CONTEXT fa = CertFindCertificateInStore(ms, X509_ASN_ENCODING, 0, CERT_FIND_SUBJECT_STR_A, na, NULL);
            PCCERT_CONTEXT fw = CertFindCertificateInStore(ms, X509_ASN_ENCODING, 0, CERT_FIND_SUBJECT_STR_W, nw, NULL);
            PCCERT_CONTEXT ok_a = CertFindCertificateInStore(ms, X509_ASN_ENCODING, 0, CERT_FIND_SUBJECT_STR_A, "titaniah18crycap", NULL);
            PCCERT_CONTEXT ok_w = CertFindCertificateInStore(ms, X509_ASN_ENCODING, 0, CERT_FIND_SUBJECT_STR_W, L"TITANIAH18CRYCAP", NULL);
            CHECK(fa == NULL && fw == NULL && ok_a != NULL && ok_w != NULL,
                  "crypt_cert: CertFindCertificateInStore STR_A/W >32768 failed fa=%p fw=%p ok_a=%p ok_w=%p",
                  (void *)fa, (void *)fw, (void *)ok_a, (void *)ok_w);
            if (fa) CertFreeCertificateContext(fa);
            if (fw) CertFreeCertificateContext(fw);
            if (ok_a) CertFreeCertificateContext(ok_a);
            if (ok_w) CertFreeCertificateContext(ok_w);
        }
        free(na);
        free(nw);
    }

    CertCloseStore(ms, 0);
}

/* ================================================================== 4. crypt_sip.cpp */
static void test_crypt_sip_caps(void)
{
    static const GUID guid_flat = { 0xDE351A42, 0x8E59, 0x11D0, { 0x8C, 0x47, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE } };
    static const GUID guid_cat  = { 0xDE351A43, 0x8E59, 0x11D0, { 0x8C, 0x47, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE } };
    const DWORD big_sz = 260u * 1024u * 1024u; /* > 256 MiB MAX_SIP_BLOB_BYTES */
    BYTE *big_buf = (BYTE *)VirtualAlloc(NULL, big_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(big_buf != NULL, "VirtualAlloc 260 MiB for crypt_sip");
    if (!big_buf) return;
    big_buf[0] = 0x30;
    big_buf[big_sz - 1] = 0x5A;

    /* 4a. CryptSIPGetSignedDataMsg size query on 260 MiB MSSIP_ADDINFO_BLOB */
    {
        MS_ADDINFO_BLOB blob;
        memset(&blob, 0, sizeof(blob));
        blob.cbStruct = sizeof(blob);
        blob.cbMemSignedMsg = big_sz;
        blob.pbMemSignedMsg = big_buf;

        SIP_SUBJECTINFO si;
        memset(&si, 0, sizeof(si));
        si.cbSize = sizeof(si);
        si.pgSubjectType = (GUID *)&guid_flat;
        si.dwUnionChoice = MSSIP_ADDINFO_BLOB;
        si.psBlob = &blob;

        DWORD enc = 0, cb_msg = 0;
        BOOL ok = CryptSIPGetSignedDataMsg(&si, &enc, 0, &cb_msg, NULL);
        CHECK(ok && cb_msg == big_sz,
              "crypt_sip: CryptSIPGetSignedDataMsg 260 MiB blob failed ok=%d cb=%lu gle=0x%lx",
              (int)ok, (unsigned long)cb_msg, (unsigned long)GetLastError());
    }

    /* 4b. CryptSIPCreateIndirectData on 260 MiB MSSIP_ADDINFO_BLOB */
    {
        MS_ADDINFO_BLOB blob;
        memset(&blob, 0, sizeof(blob));
        blob.cbStruct = sizeof(blob);
        blob.cbMemObject = big_sz;
        blob.pbMemObject = big_buf;

        SIP_SUBJECTINFO si;
        memset(&si, 0, sizeof(si));
        si.cbSize = sizeof(si);
        si.pgSubjectType = (GUID *)&guid_flat;
        si.dwUnionChoice = MSSIP_ADDINFO_BLOB;
        si.psBlob = &blob;
        si.DigestAlgorithm.pszObjId = (LPSTR)"2.16.840.1.101.3.4.2.1"; /* SHA-256 */

        DWORD cb_ind = 0;
        BOOL ok = CryptSIPCreateIndirectData(&si, &cb_ind, NULL);
        CHECK(ok && cb_ind > 0,
              "crypt_sip: CryptSIPCreateIndirectData 260 MiB blob failed ok=%d cb=%lu gle=0x%lx",
              (int)ok, (unsigned long)cb_ind, (unsigned long)GetLastError());
    }

    /* 4c. CryptSIPPutSignedDataMsg with 260 MiB cbSignedDataMsg on temp CAT file */
    {
        WCHAR tdir[MAX_PATH], cat_path[MAX_PATH];
        GetTempPathW(MAX_PATH, tdir);
        _snwprintf(cat_path, MAX_PATH, L"%ls\\h18_crycap_%lu.cat", tdir, (unsigned long)GetCurrentProcessId());
        HANDLE hf = CreateFileW(cat_path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW temp cat");
        if (hf != INVALID_HANDLE_VALUE) {
            SIP_SUBJECTINFO si;
            memset(&si, 0, sizeof(si));
            si.cbSize = sizeof(si);
            si.pgSubjectType = (GUID *)&guid_cat;
            si.hFile = hf;

            DWORD idx = 99;
            BOOL ok = CryptSIPPutSignedDataMsg(&si, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, &idx, big_sz, big_buf);
            LARGE_INTEGER fsz;
            fsz.QuadPart = 0;
            GetFileSizeEx(hf, &fsz);
            CHECK(ok && idx == 0 && fsz.QuadPart == (LONGLONG)big_sz,
                  "crypt_sip: CryptSIPPutSignedDataMsg 260 MiB failed ok=%d idx=%lu fsz=%lld gle=0x%lx",
                  (int)ok, (unsigned long)idx, (long long)fsz.QuadPart, (unsigned long)GetLastError());
            CloseHandle(hf);
            DeleteFileW(cat_path);
        }
    }

    /* 4d. CryptSIPAddProvider with >1024-WCHAR DLL path (no 260/1024 cap) */
    {
        static const GUID guid_custom = { 0x18181440, 0x1234, 0x5678, { 0x9A, 0xBC, 0xDE, 0xF0, 0x11, 0x22, 0x33, 0x44 } };
        const size_t plen = 1200;
        WCHAR *long_dll = (WCHAR *)malloc((plen + 16) * sizeof(WCHAR));
        if (long_dll) {
            wcscpy(long_dll, L"C:\\");
            size_t p = 3;
            while (p + 8 < plen) { memcpy(long_dll + p, L"dir1234\\", 8 * sizeof(WCHAR)); p += 8; }
            wcscpy(long_dll + p, L"sip.dll");
            SIP_ADD_NEWPROVIDER prov;
            memset(&prov, 0, sizeof(prov));
            prov.cbStruct = sizeof(prov);
            prov.pgSubject = (GUID *)&guid_custom;
            prov.pwszDLLFileName = long_dll;
            prov.pwszGetFuncName = (WCHAR *)L"SipGet";
            prov.pwszPutFuncName = (WCHAR *)L"SipPut";
            prov.pwszCreateFuncName = (WCHAR *)L"SipCreate";
            prov.pwszVerifyFuncName = (WCHAR *)L"SipVerify";
            prov.pwszRemoveFuncName = (WCHAR *)L"SipRemove";
            BOOL add_ok = CryptSIPAddProvider(&prov);
            CHECK(add_ok, "crypt_sip: CryptSIPAddProvider >1024-WCHAR DLL path failed gle=0x%lx",
                  (unsigned long)GetLastError());
            if (add_ok) CryptSIPRemoveProvider((GUID *)&guid_custom);
            free(long_dll);
        }
    }

    VirtualFree(big_buf, 0, MEM_RELEASE);
}

/* ================================================================== 5. cryptnet.cpp */
typedef struct {
    DWORD cbSize;
    FILETIME *pLastSyncTime;
    DWORD dwMaxUrlRetrievalByteCount;
    void *pPreFetchInfo;
    void *pFlushInfo;
    void **ppResponseInfo;
    LPWSTR pwszCacheFileNamePrefix;
    FILETIME *pftCacheResync;
    BOOL fProxyCacheRetrieval;
    DWORD dwHttpStatusCode;
} MY_AUX_INFO;

typedef BOOL (WINAPI *pfn_CryptRetrieveObjectByUrlW)(
    LPCWSTR, LPCSTR, DWORD, DWORD, LPVOID *, HCRYPTASYNC, void *, LPVOID, MY_AUX_INFO *);

/* Minimal loopback HTTP server serving a > 1 MiB valid OCSP response */
struct ocsp_srv_arg {
    SOCKET listen_sock;
    const BYTE *resp;
    size_t resp_len;
    volatile LONG hits;
};

static DWORD WINAPI ocsp_srv_thread(void *pv)
{
    struct ocsp_srv_arg *a = (struct ocsp_srv_arg *)pv;
    SOCKET cs = accept(a->listen_sock, NULL, NULL);
    if (cs == INVALID_SOCKET) return 0;
    InterlockedIncrement(&a->hits);
    /* Drain request headers + body briefly */
    char req[4096];
    DWORD tv = 500;
    setsockopt(cs, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof(tv));
    recv(cs, req, sizeof(req), 0);

    char hdr[256];
    int hlen = snprintf(hdr, sizeof(hdr),
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: application/ocsp-response\r\n"
        "Content-Length: %zu\r\n"
        "Connection: close\r\n\r\n", a->resp_len);
    send(cs, hdr, hlen, 0);
    size_t off = 0;
    while (off < a->resp_len) {
        size_t chunk = a->resp_len - off;
        if (chunk > 65536) chunk = 65536;
        int s = send(cs, (const char *)(a->resp + off), (int)chunk, 0);
        if (s <= 0) break;
        off += (size_t)s;
    }
    shutdown(cs, SD_SEND);
    closesocket(cs);
    return 0;
}

/* Build a valid DER OCSPResponse (GOOD, signed by ca_prov/ca_cert) padded to > 1 MiB via a non-critical responseExtension */
static BYTE *build_large_ocsp_response(HCRYPTPROV ca_prov, PCCERT_CONTEXT ca_cert,
                                       const BYTE *leaf_serial_be, size_t serial_len,
                                       size_t *out_len)
{
    /* Compute SHA-1(issuerName DER) and SHA-1(issuerKey BIT STRING content) */
    BYTE name_sha1[20], key_sha1[20];
    DWORD hlen = 20;
    HCRYPTHASH hh = 0;
    if (!CryptCreateHash(ca_prov, CALG_SHA1, 0, 0, &hh)) return NULL;
    CryptHashData(hh, ca_cert->pCertInfo->Subject.pbData, ca_cert->pCertInfo->Subject.cbData, 0);
    CryptGetHashParam(hh, HP_HASHVAL, name_sha1, &hlen, 0);
    CryptDestroyHash(hh);

    hlen = 20;
    if (!CryptCreateHash(ca_prov, CALG_SHA1, 0, 0, &hh)) return NULL;
    CryptHashData(hh, ca_cert->pCertInfo->SubjectPublicKeyInfo.PublicKey.pbData,
                  ca_cert->pCertInfo->SubjectPublicKeyInfo.PublicKey.cbData, 0);
    CryptGetHashParam(hh, HP_HASHVAL, key_sha1, &hlen, 0);
    CryptDestroyHash(hh);

    /* CertID ::= SEQUENCE { hashAlgorithm(SHA1), issuerNameHash(20), issuerKeyHash(20), serialNumber } */
    static const BYTE sha1_alg[] = { 0x30, 0x09, 0x06, 0x05, 0x2B, 0x0E, 0x03, 0x02, 0x1A, 0x05, 0x00 };
    BYTE cert_id[256];
    size_t cid_body = sizeof(sha1_alg) + 22 + 22 + 2 + serial_len;
    size_t p = 0;
    p += der_put_tag_len(cert_id + p, 0x30, cid_body);
    memcpy(cert_id + p, sha1_alg, sizeof(sha1_alg)); p += sizeof(sha1_alg);
    cert_id[p++] = 0x04; cert_id[p++] = 20; memcpy(cert_id + p, name_sha1, 20); p += 20;
    cert_id[p++] = 0x04; cert_id[p++] = 20; memcpy(cert_id + p, key_sha1, 20); p += 20;
    cert_id[p++] = 0x02; cert_id[p++] = (BYTE)serial_len; memcpy(cert_id + p, leaf_serial_be, serial_len); p += serial_len;
    size_t cid_len = p;

    /* SingleResponse ::= SEQUENCE { certID, certStatus [0] IMPLICIT NULL (80 00), thisUpdate GeneralizedTime, [0] EXPLICIT nextUpdate } */
    SYSTEMTIME st_now;
    GetSystemTime(&st_now);
    char this_upd[16], next_upd[16];
    snprintf(this_upd, sizeof(this_upd), "%04u%02u%02u%02u%02u%02uZ",
             st_now.wYear - 1, st_now.wMonth, st_now.wDay, st_now.wHour, st_now.wMinute, st_now.wSecond);
    snprintf(next_upd, sizeof(next_upd), "%04u%02u%02u%02u%02u%02uZ",
             st_now.wYear + 1, st_now.wMonth, st_now.wDay, st_now.wHour, st_now.wMinute, st_now.wSecond);

    BYTE single[512];
    size_t next_tlv_len = 2 + 15;
    size_t next_ctx_len = 2 + next_tlv_len;
    size_t sr_body = cid_len + 2 + (2 + 15) + next_ctx_len;
    p = 0;
    p += der_put_tag_len(single + p, 0x30, sr_body);
    memcpy(single + p, cert_id, cid_len); p += cid_len;
    single[p++] = 0x80; single[p++] = 0x00; /* good */
    single[p++] = 0x18; single[p++] = 15; memcpy(single + p, this_upd, 15); p += 15;
    single[p++] = 0xA0; single[p++] = (BYTE)next_tlv_len;
    single[p++] = 0x18; single[p++] = 15; memcpy(single + p, next_upd, 15); p += 15;
    size_t single_len = p;

    /* ResponseData ::= SEQUENCE { responderID [1] EXPLICIT Name, producedAt GeneralizedTime, responses SEQUENCE OF SingleResponse, [1] EXPLICIT Extensions } */
    /* Add a > 1 MiB non-critical extension (OID 1.2.3.4.5.6.99) to make OCSPResponse > 1 MiB */
    const size_t pad_len = (1u << 20) + 65536u;
    static const BYTE pad_oid[] = { 0x06, 0x06, 0x2A, 0x03, 0x04, 0x05, 0x06, 0x63 };
    size_t ext_val_tlv = 1 + der_len_bytes(pad_len) + pad_len;
    size_t ext_body = sizeof(pad_oid) + ext_val_tlv;
    size_t ext_tlv = 1 + der_len_bytes(ext_body) + ext_body;
    size_t exts_seq = 1 + der_len_bytes(ext_tlv) + ext_tlv;
    size_t exts_ctx = 1 + der_len_bytes(exts_seq) + exts_seq;

    size_t resp_id_len = 1 + der_len_bytes(ca_cert->pCertInfo->Subject.cbData) + ca_cert->pCertInfo->Subject.cbData;
    size_t resps_seq = 1 + der_len_bytes(single_len) + single_len;
    size_t rd_body = resp_id_len + (2 + 15) + resps_seq + exts_ctx;
    size_t rd_tlv = 1 + der_len_bytes(rd_body) + rd_body;

    BYTE *rd = (BYTE *)VirtualAlloc(NULL, rd_tlv, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!rd) return NULL;
    p = 0;
    p += der_put_tag_len(rd + p, 0x30, rd_body);
    p += der_put_tag_len(rd + p, 0xA1, ca_cert->pCertInfo->Subject.cbData);
    memcpy(rd + p, ca_cert->pCertInfo->Subject.pbData, ca_cert->pCertInfo->Subject.cbData);
    p += ca_cert->pCertInfo->Subject.cbData;
    rd[p++] = 0x18; rd[p++] = 15; memcpy(rd + p, this_upd, 15); p += 15;
    p += der_put_tag_len(rd + p, 0x30, single_len);
    memcpy(rd + p, single, single_len); p += single_len;
    p += der_put_tag_len(rd + p, 0xA1, exts_seq);
    p += der_put_tag_len(rd + p, 0x30, ext_tlv);
    p += der_put_tag_len(rd + p, 0x30, ext_body);
    memcpy(rd + p, pad_oid, sizeof(pad_oid)); p += sizeof(pad_oid);
    p += der_put_tag_len(rd + p, 0x04, pad_len);
    memset(rd + p, 0x42, pad_len); p += pad_len;

    /* Sign tbsResponseData with SHA-256 + RSA */
    BYTE sig_le[512], sig_be[512];
    DWORD sig_len = sizeof(sig_le);
    if (!CryptCreateHash(ca_prov, CALG_SHA_256, 0, 0, &hh)) { VirtualFree(rd, 0, MEM_RELEASE); return NULL; }
    CryptHashData(hh, rd, (DWORD)p, 0);
    BOOL sok = CryptSignHashW(hh, AT_SIGNATURE, NULL, 0, sig_le, &sig_len);
    CryptDestroyHash(hh);
    if (!sok || sig_len == 0) { VirtualFree(rd, 0, MEM_RELEASE); return NULL; }
    for (DWORD i = 0; i < sig_len; i++) sig_be[i] = sig_le[sig_len - 1 - i];

    /* BasicOCSPResponse ::= SEQUENCE { tbsResponseData, sha256WithRSAEncryption, BIT STRING signature } */
    static const BYTE sha256_rsa[] = { 0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B, 0x05, 0x00 };
    static const BYTE ocsp_basic_oid[] = { 0x06, 0x09, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01 };
    size_t sig_bs = 1 + der_len_bytes(1 + sig_len) + 1 + sig_len;
    size_t basic_body = p + sizeof(sha256_rsa) + sig_bs;
    size_t basic_tlv = 1 + der_len_bytes(basic_body) + basic_body;
    size_t oct_basic = 1 + der_len_bytes(basic_tlv) + basic_tlv;
    size_t rbytes_body = sizeof(ocsp_basic_oid) + oct_basic;
    size_t rbytes_tlv = 1 + der_len_bytes(rbytes_body) + rbytes_body;
    size_t ctx0_tlv = 1 + der_len_bytes(rbytes_tlv) + rbytes_tlv;
    size_t ocsp_body = 3 + ctx0_tlv; /* ENUMERATED 0 (0A 01 00) + [0] ResponseBytes */
    size_t total = 1 + der_len_bytes(ocsp_body) + ocsp_body;

    BYTE *out = (BYTE *)VirtualAlloc(NULL, total, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!out) { VirtualFree(rd, 0, MEM_RELEASE); return NULL; }
    size_t q = 0;
    q += der_put_tag_len(out + q, 0x30, ocsp_body);
    out[q++] = 0x0A; out[q++] = 0x01; out[q++] = 0x00; /* successful */
    q += der_put_tag_len(out + q, 0xA0, rbytes_tlv);
    q += der_put_tag_len(out + q, 0x30, rbytes_body);
    memcpy(out + q, ocsp_basic_oid, sizeof(ocsp_basic_oid)); q += sizeof(ocsp_basic_oid);
    q += der_put_tag_len(out + q, 0x04, basic_tlv);
    q += der_put_tag_len(out + q, 0x30, basic_body);
    memcpy(out + q, rd, p); q += p;
    memcpy(out + q, sha256_rsa, sizeof(sha256_rsa)); q += sizeof(sha256_rsa);
    q += der_put_tag_len(out + q, 0x03, 1 + sig_len);
    out[q++] = 0x00;
    memcpy(out + q, sig_be, sig_len); q += sig_len;

    VirtualFree(rd, 0, MEM_RELEASE);
    *out_len = q;
    return out;
}

static void test_cryptnet_caps(HCRYPTPROV ca_prov, PCCERT_CONTEXT ca_cert)
{
    HMODULE hcn = LoadLibraryA("cryptnet.dll");
    CHECK(hcn != NULL, "LoadLibraryA(cryptnet.dll)");
    if (!hcn) return;
    pfn_CryptRetrieveObjectByUrlW pRetr = (pfn_CryptRetrieveObjectByUrlW)(void *)GetProcAddress(hcn, "CryptRetrieveObjectByUrlW");
    CHECK(pRetr != NULL, "GetProcAddress(CryptRetrieveObjectByUrlW)");

    /* 5a. file:// retrieval > 16 MiB default & > 64 MiB MAX_RETRIEVAL_BYTES */
    if (pRetr) {
        WCHAR tdir[MAX_PATH], fpath[MAX_PATH], furl[MAX_PATH + 32];
        GetTempPathW(MAX_PATH, tdir);
        _snwprintf(fpath, MAX_PATH, L"%ls\\h18_crycap_%lu.bin", tdir, (unsigned long)GetCurrentProcessId());
        const DWORD sz65 = 65u * 1024u * 1024u;
        HANDLE hf = CreateFileW(fpath, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW 65 MiB sparse file");
        if (hf != INVALID_HANDLE_VALUE) {
            BYTE hdr[4] = { 0xDE, 0xAD, 0xBE, 0xEF }, tail[4] = { 0xCA, 0xFE, 0xBA, 0xBE };
            DWORD wr = 0;
            WriteFile(hf, hdr, 4, &wr, NULL);
            LARGE_INTEGER pos;
            pos.QuadPart = (LONGLONG)(sz65 - 4);
            SetFilePointerEx(hf, pos, NULL, FILE_BEGIN);
            WriteFile(hf, tail, 4, &wr, NULL);
            CloseHandle(hf);

            /* Build file:///C:/... URL */
            WCHAR slash_path[MAX_PATH];
            size_t fl = wcslen(fpath);
            for (size_t i = 0; i <= fl; i++) slash_path[i] = (fpath[i] == L'\\') ? L'/' : fpath[i];
            _snwprintf(furl, MAX_PATH + 32, L"file:///%ls", slash_path);

            /* Default (no pAuxInfo -> previously capped at 16 MiB DEFAULT_MAX_BYTES) */
            CRYPT_BLOB_ARRAY *ba = NULL;
            BOOL ok = pRetr(furl, NULL, CRYPT_DONT_CACHE_RESULT, 0, (LPVOID *)&ba, NULL, NULL, NULL, NULL);
            CHECK(ok && ba && ba->cBlob == 1 && ba->rgBlob[0].cbData == sz65 &&
                  ba->rgBlob[0].pbData[0] == 0xDE && ba->rgBlob[0].pbData[sz65 - 1] == 0xBE,
                  "cryptnet: CryptRetrieveObjectByUrlW 65 MiB default failed ok=%d cb=%lu gle=0x%lx",
                  (int)ok, (ba && ba->cBlob) ? (unsigned long)ba->rgBlob[0].cbData : 0ul, (unsigned long)GetLastError());
            if (ba) LocalFree(ba);

            /* Explicit dwMaxUrlRetrievalByteCount = 70 MiB (previously clamped to 64 MiB MAX_RETRIEVAL_BYTES) */
            MY_AUX_INFO aux;
            memset(&aux, 0, sizeof(aux));
            aux.cbSize = sizeof(aux);
            aux.dwMaxUrlRetrievalByteCount = 70u * 1024u * 1024u;
            ba = NULL;
            ok = pRetr(furl, NULL, CRYPT_DONT_CACHE_RESULT, 0, (LPVOID *)&ba, NULL, NULL, NULL, &aux);
            CHECK(ok && ba && ba->cBlob == 1 && ba->rgBlob[0].cbData == sz65,
                  "cryptnet: CryptRetrieveObjectByUrlW 65 MiB with aux 70 MiB failed ok=%d gle=0x%lx",
                  (int)ok, (unsigned long)GetLastError());
            if (ba) LocalFree(ba);

            /* Explicit caller limit 1024 MUST still be honored */
            aux.dwMaxUrlRetrievalByteCount = 1024;
            ba = NULL;
            ok = pRetr(furl, NULL, CRYPT_DONT_CACHE_RESULT, 0, (LPVOID *)&ba, NULL, NULL, NULL, &aux);
            CHECK(!ok && ba == NULL,
                  "cryptnet: CryptRetrieveObjectByUrlW explicit caller max 1024 unexpectedly succeeded");
            if (ba) LocalFree(ba);

            /* CryptRetrieveObjectByUrlA snapshot path */
            typedef BOOL (WINAPI *pfn_RetrA)(LPCSTR, LPCSTR, DWORD, DWORD, LPVOID *, HANDLE, void *, void *, void *);
            pfn_RetrA pRetrA = (pfn_RetrA)(void *)GetProcAddress(hcn, "CryptRetrieveObjectByUrlA");
            if (pRetrA) {
                char furl_a[MAX_PATH + 32];
                WideCharToMultiByte(CP_ACP, 0, furl, -1, furl_a, sizeof(furl_a), NULL, NULL);
                ba = NULL;
                ok = pRetrA(furl_a, NULL, CRYPT_DONT_CACHE_RESULT, 0, (LPVOID *)&ba, NULL, NULL, NULL, NULL);
                CHECK(ok && ba && ba->cBlob == 1 && ba->rgBlob[0].cbData == sz65,
                      "cryptnet: CryptRetrieveObjectByUrlA 65 MiB failed ok=%d gle=0x%lx",
                      (int)ok, (unsigned long)GetLastError());
                if (ba) LocalFree(ba);
            }

            DeleteFileW(fpath);
        }
    }

    /* 5b. OCSP HTTP response > 1 MiB (MAX_OCSP) */
    {
        WSADATA wsa;
        if (WSAStartup(MAKEWORD(2, 2), &wsa) == 0) {
            SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            struct sockaddr_in sin;
            memset(&sin, 0, sizeof(sin));
            sin.sin_family = AF_INET;
            sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            sin.sin_port = 0;
            int slen = sizeof(sin);
            if (ls != INVALID_SOCKET && bind(ls, (struct sockaddr *)&sin, sizeof(sin)) == 0 &&
                listen(ls, 4) == 0 && getsockname(ls, (struct sockaddr *)&sin, &slen) == 0) {
                unsigned port = (unsigned)ntohs(sin.sin_port);

                /* Build a leaf cert signed by ca_cert with AIA OCSP = http://127.0.0.1:<port>/ocsp */
                WCHAR ocsp_url[128];
                _snwprintf(ocsp_url, 128, L"http://127.0.0.1:%u/ocsp", port);
                CERT_ACCESS_DESCRIPTION ad;
                memset(&ad, 0, sizeof(ad));
                ad.pszAccessMethod = (LPSTR)szOID_PKIX_OCSP;
                ad.AccessLocation.dwAltNameChoice = CERT_ALT_NAME_URL;
                ad.AccessLocation.pwszURL = ocsp_url;
                CERT_AUTHORITY_INFO_ACCESS aia = { 1, &ad };
                BYTE *aia_der = NULL;
                DWORD aia_cb = 0;
                CHECK(CryptEncodeObjectEx(X509_ASN_ENCODING, X509_AUTHORITY_INFO_ACCESS, &aia,
                                          CRYPT_ENCODE_ALLOC_FLAG, NULL, &aia_der, &aia_cb),
                      "encode AIA OCSP ext");

                BYTE leaf_serial_le[4] = { 0x34, 0x12, 0x00, 0x00 }; /* BE: 0x12 0x34 */
                BYTE leaf_serial_be[2] = { 0x12, 0x34 };
                CERT_EXTENSION ext;
                memset(&ext, 0, sizeof(ext));
                ext.pszObjId = (LPSTR)szOID_AUTHORITY_INFO_ACCESS;
                ext.Value.cbData = aia_cb;
                ext.Value.pbData = aia_der;

                CERT_INFO lci;
                memset(&lci, 0, sizeof(lci));
                lci.dwVersion = CERT_V3;
                lci.SerialNumber.cbData = 2;
                lci.SerialNumber.pbData = leaf_serial_le;
                lci.SignatureAlgorithm.pszObjId = (LPSTR)szOID_RSA_SHA256RSA;
                lci.Issuer = ca_cert->pCertInfo->Subject;
                lci.Subject = ca_cert->pCertInfo->Subject;
                lci.NotBefore = ca_cert->pCertInfo->NotBefore;
                lci.NotAfter = ca_cert->pCertInfo->NotAfter;
                lci.SubjectPublicKeyInfo = ca_cert->pCertInfo->SubjectPublicKeyInfo;
                lci.cExtension = 1;
                lci.rgExtension = &ext;

                BYTE *leaf_der = NULL;
                DWORD leaf_cb = 0;
                CRYPT_ALGORITHM_IDENTIFIER sa;
                memset(&sa, 0, sizeof(sa));
                sa.pszObjId = (LPSTR)szOID_RSA_SHA256RSA;
                BOOL enc_ok = CryptSignAndEncodeCertificate(ca_prov, AT_SIGNATURE, X509_ASN_ENCODING,
                                                            X509_CERT_TO_BE_SIGNED, &lci, &sa, NULL, NULL, &leaf_cb);
                if (enc_ok) {
                    leaf_der = (BYTE *)malloc(leaf_cb);
                    enc_ok = leaf_der && CryptSignAndEncodeCertificate(ca_prov, AT_SIGNATURE, X509_ASN_ENCODING,
                                                                       X509_CERT_TO_BE_SIGNED, &lci, &sa, NULL, leaf_der, &leaf_cb);
                }
                PCCERT_CONTEXT leaf = enc_ok ? CertCreateCertificateContext(X509_ASN_ENCODING, leaf_der, leaf_cb) : NULL;
                CHECK(leaf != NULL, "create leaf cert with AIA OCSP");

                size_t resp_len = 0;
                BYTE *resp = leaf ? build_large_ocsp_response(ca_prov, ca_cert, leaf_serial_be, sizeof(leaf_serial_be), &resp_len) : NULL;
                CHECK(resp != NULL && resp_len > (1u << 20), "build >1 MiB OCSP response len=%zu", resp_len);

                if (leaf && resp) {
                    struct ocsp_srv_arg srv = { ls, resp, resp_len, 0 };
                    HANDLE th = CreateThread(NULL, 0, ocsp_srv_thread, &srv, 0, NULL);
                    CERT_REVOCATION_PARA rp;
                    memset(&rp, 0, sizeof(rp));
                    rp.cbSize = sizeof(rp);
                    rp.pIssuerCert = ca_cert;
                    rp.dwUrlRetrievalTimeout = 5000;
                    CERT_REVOCATION_STATUS rs;
                    memset(&rs, 0, sizeof(rs));
                    rs.cbSize = sizeof(rs);
                    PVOID ctxs[1] = { (PVOID)leaf };
                    BOOL rok = CertVerifyRevocation(X509_ASN_ENCODING, CERT_CONTEXT_REVOCATION_TYPE,
                                                    1, ctxs, 0, &rp, &rs);
                    if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
                    CHECK(rok && rs.dwError == 0 && srv.hits >= 1,
                          "cryptnet: OCSP >1 MiB CertVerifyRevocation failed ok=%d dwErr=0x%lx hits=%ld",
                          (int)rok, (unsigned long)rs.dwError, (long)srv.hits);
                }
                if (resp) VirtualFree(resp, 0, MEM_RELEASE);
                if (leaf) CertFreeCertificateContext(leaf);
                free(leaf_der);
                if (aia_der) LocalFree(aia_der);
            }
            if (ls != INVALID_SOCKET) closesocket(ls);
            WSACleanup();
        }
    }
    FreeLibrary(hcn);
}

/* ================================================================== 6. cryptui.cpp */
typedef struct {
    DWORD dwSize;
    GUID *pGuidSubject;
    DWORD cbBlob;
    BYTE *pbBlob;
    LPCWSTR pwszDisplayName;
} MY_DS_BLOB_INFO;

typedef struct {
    DWORD dwSize;
    DWORD cCertStore;
    HCERTSTORE *rghCertStore;
    void *pFilterCallback;
    void *pvCallbackData;
} MY_DS_STORE_INFO;

typedef struct {
    DWORD dwSize;
    DWORD dwSubjectChoice;
    union {
        LPCWSTR pwszFileName;
        MY_DS_BLOB_INFO *pSignBlobInfo;
    };
    DWORD dwSigningCertChoice;
    union {
        PCCERT_CONTEXT pSigningCertContext;
        void *pSigningCertPVKInfo;
        MY_DS_STORE_INFO *pSigningCertStore;
    };
    LPCWSTR pwszTimestampURL;
    DWORD dwAdditionalCertChoice;
    void *pSignExtInfo;
} MY_DS_INFO;

typedef struct {
    DWORD dwSize;
    DWORD cbBlob;
    BYTE *pbBlob;
} MY_DS_CTX;

typedef BOOL (WINAPI *pfn_CryptUIWizDigitalSign)(DWORD, HWND, LPCWSTR, const MY_DS_INFO *, MY_DS_CTX **);
typedef BOOL (WINAPI *pfn_CryptUIWizFreeDigitalSignContext)(MY_DS_CTX *);

struct cryptui_small_stack_arg {
    pfn_CryptUIWizDigitalSign pSign;
    pfn_CryptUIWizFreeDigitalSignContext pFree;
    PCCERT_CONTEXT cert;
    const WCHAR *file_path;
    int blob_ok;
    int file_ok;
};

static DWORD WINAPI cryptui_small_stack_thread(LPVOID param)
{
    struct cryptui_small_stack_arg *a = (struct cryptui_small_stack_arg *)param;
    BYTE msg[32] = "sib-stk64k-1-small-stack-test!!";
    MY_DS_BLOB_INFO bi;
    memset(&bi, 0, sizeof(bi));
    bi.dwSize = sizeof(bi);
    bi.cbBlob = sizeof(msg);
    bi.pbBlob = msg;
    MY_DS_INFO di;
    memset(&di, 0, sizeof(di));
    di.dwSize = sizeof(di);
    di.dwSubjectChoice = 2;
    di.pSignBlobInfo = &bi;
    di.dwSigningCertChoice = 1;
    di.pSigningCertContext = a->cert;
    MY_DS_CTX *ctx = NULL;
    if (a->pSign(1, NULL, NULL, &di, &ctx) && ctx && ctx->cbBlob > 0) {
        a->blob_ok = 1;
        a->pFree(ctx);
    }

    memset(&di, 0, sizeof(di));
    di.dwSize = sizeof(di);
    di.dwSubjectChoice = 1; /* CRYPTUI_WIZ_DIGITAL_SIGN_FILE */
    di.pwszFileName = a->file_path;
    di.dwSigningCertChoice = 1;
    di.pSigningCertContext = a->cert;
    ctx = NULL;
    if (a->pSign(1, NULL, NULL, &di, &ctx) && ctx && ctx->cbBlob > 0) {
        a->file_ok = 1;
        a->pFree(ctx);
    }
    return 0;
}

static void test_cryptui_caps(PCCERT_CONTEXT cert)
{
    HMODULE hui = LoadLibraryA("cryptui.dll");
    CHECK(hui != NULL, "LoadLibraryA(cryptui.dll)");
    if (!hui) return;
    pfn_CryptUIWizDigitalSign pSign = (pfn_CryptUIWizDigitalSign)(void *)GetProcAddress(hui, "CryptUIWizDigitalSign");
    pfn_CryptUIWizFreeDigitalSignContext pFree = (pfn_CryptUIWizFreeDigitalSignContext)(void *)GetProcAddress(hui, "CryptUIWizFreeDigitalSignContext");
    CHECK(pSign && pFree, "GetProcAddress CryptUIWizDigitalSign/Free");
    if (!pSign || !pFree) { FreeLibrary(hui); return; }

    /* 6a. CRYPTUI_WIZ_DS_BLOB > 64 MiB (65 MiB) */
    {
        const DWORD sz65 = 65u * 1024u * 1024u;
        BYTE *blob = (BYTE *)VirtualAlloc(NULL, sz65, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(blob != NULL, "VirtualAlloc 65 MiB for CryptUIWizDigitalSign");
        if (blob) {
            blob[0] = 0x11;
            blob[sz65 - 1] = 0x22;
            MY_DS_BLOB_INFO bi;
            memset(&bi, 0, sizeof(bi));
            bi.dwSize = sizeof(bi);
            bi.cbBlob = sz65;
            bi.pbBlob = blob;

            MY_DS_INFO di;
            memset(&di, 0, sizeof(di));
            di.dwSize = sizeof(di);
            di.dwSubjectChoice = 2; /* CRYPTUI_WIZ_DIGITAL_SIGN_BLOB */
            di.pSignBlobInfo = &bi;
            di.dwSigningCertChoice = 1; /* CRYPTUI_WIZ_DIGITAL_SIGN_CERT */
            di.pSigningCertContext = cert;

            MY_DS_CTX *ctx = NULL;
            BOOL ok = pSign(1 /* CRYPTUI_WIZ_NO_UI */, NULL, NULL, &di, &ctx);
            CHECK(ok && ctx != NULL && ctx->cbBlob > 0 && ctx->pbBlob != NULL,
                  "cryptui: CryptUIWizDigitalSign 65 MiB blob failed ok=%d gle=0x%lx",
                  (int)ok, (unsigned long)GetLastError());
            if (ctx) pFree(ctx);
            VirtualFree(blob, 0, MEM_RELEASE);
        }
    }

    /* 6b. CRYPTUI_WIZ_DS_STORE with cCertStore = 300 (> 256 old cap) */
    {
        HCERTSTORE ms = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
        if (ms) {
            CertAddCertificateContextToStore(ms, cert, CERT_STORE_ADD_ALWAYS, NULL);
            HCERTSTORE stores[300];
            memset(stores, 0, sizeof(stores));
            stores[299] = ms;
            BYTE small_msg[16] = "hello-300-store";
            MY_DS_BLOB_INFO bi;
            memset(&bi, 0, sizeof(bi));
            bi.dwSize = sizeof(bi);
            bi.cbBlob = sizeof(small_msg);
            bi.pbBlob = small_msg;
            MY_DS_STORE_INFO si;
            memset(&si, 0, sizeof(si));
            si.dwSize = sizeof(si);
            si.cCertStore = 300;
            si.rghCertStore = stores;
            MY_DS_INFO di;
            memset(&di, 0, sizeof(di));
            di.dwSize = sizeof(di);
            di.dwSubjectChoice = 2;
            di.pSignBlobInfo = &bi;
            di.dwSigningCertChoice = 2; /* CRYPTUI_WIZ_DIGITAL_SIGN_STORE */
            di.pSigningCertStore = &si;
            MY_DS_CTX *ctx = NULL;
            BOOL ok = pSign(1, NULL, NULL, &di, &ctx);
            CHECK(ok && ctx != NULL && ctx->cbBlob > 0,
                  "cryptui: CryptUIWizDigitalSign cCertStore=300 failed ok=%d gle=0x%lx",
                  (int)ok, (unsigned long)GetLastError());
            if (ctx) pFree(ctx);
            CertCloseStore(ms, 0);
        }
    }

    /* 6c. SIB-STK64K-1: CryptUIWizDigitalSign (blob + file) on a 4 KiB-commit thread */
    {
        WCHAR tdir[MAX_PATH], sfpath[MAX_PATH];
        GetTempPathW(MAX_PATH, tdir);
        _snwprintf(sfpath, MAX_PATH, L"%ls\\h18_stk64k_%lu.bin", tdir, (unsigned long)GetCurrentProcessId());
        HANDLE hf = CreateFileW(sfpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            BYTE payload[64] = "small-stack-file-sign-payload";
            DWORD wr = 0;
            WriteFile(hf, payload, sizeof(payload), &wr, NULL);
            CloseHandle(hf);

            struct cryptui_small_stack_arg arg;
            memset(&arg, 0, sizeof(arg));
            arg.pSign = pSign;
            arg.pFree = pFree;
            arg.cert = cert;
            arg.file_path = sfpath;
            HANDLE th = CreateThread(NULL, 4096, cryptui_small_stack_thread, &arg, 0, NULL);
            CHECK(th != NULL, "CreateThread(4096) for SIB-STK64K-1");
            if (th) {
                DWORD wrc = WaitForSingleObject(th, 15000);
                CloseHandle(th);
                CHECK(wrc == WAIT_OBJECT_0 && arg.blob_ok && arg.file_ok,
                      "SIB-STK64K-1: CryptUIWizDigitalSign on 4 KiB-commit thread failed wrc=%lu blob=%d file=%d",
                      (unsigned long)wrc, arg.blob_ok, arg.file_ok);
            }
            DeleteFileW(sfpath);
        }
    }

    FreeLibrary(hui);
}

/* ================================================================== 7. crypto_ssl.inc */
typedef LONG (WINAPI *pfn_SslOpenProvider)(ULONG_PTR *, LPCWSTR, DWORD);
typedef LONG (WINAPI *pfn_SslFreeObject)(ULONG_PTR, DWORD);
typedef LONG (WINAPI *pfn_SslCreateHandshakeHash)(ULONG_PTR, ULONG_PTR *, DWORD, DWORD, DWORD);
typedef LONG (WINAPI *pfn_SslHashHandshake)(ULONG_PTR, ULONG_PTR, BYTE *, DWORD, DWORD);
typedef LONG (WINAPI *pfn_SslComputeSessionHash)(ULONG_PTR, ULONG_PTR, DWORD, BYTE *, DWORD, DWORD *, DWORD);
typedef LONG (WINAPI *pfn_SslGeneratePreMasterKey)(ULONG_PTR, ULONG_PTR *, DWORD, DWORD, BYTE *, DWORD, BYTE *, DWORD, DWORD *, DWORD);
typedef LONG (WINAPI *pfn_SslGenerateMasterKey)(ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR *, DWORD, DWORD, void *, BYTE *, DWORD, DWORD *, DWORD);
typedef LONG (WINAPI *pfn_SslGenerateSessionKeys)(ULONG_PTR, ULONG_PTR, ULONG_PTR *, ULONG_PTR *, void *, DWORD);
typedef LONG (WINAPI *pfn_SslEncryptPacket)(ULONG_PTR, ULONG_PTR, BYTE *, DWORD, BYTE *, DWORD, DWORD *, ULONGLONG, DWORD, DWORD);
typedef LONG (WINAPI *pfn_SslDecryptPacket)(ULONG_PTR, ULONG_PTR, BYTE *, DWORD, BYTE *, DWORD, DWORD *, ULONGLONG, DWORD);
typedef LONG (WINAPI *pfn_SslExportKeyingMaterial)(ULONG_PTR, ULONG_PTR, char *, BYTE *, DWORD, BYTE *, WORD, BYTE *, DWORD, DWORD);
typedef LONG (WINAPI *pfn_SslComputeFinishedHash)(ULONG_PTR, ULONG_PTR, ULONG_PTR, BYTE *, DWORD, DWORD);
typedef LONG (WINAPI *pfn_SslComputeEapKeyBlock)(ULONG_PTR, ULONG_PTR, BYTE *, DWORD, BYTE *, DWORD, DWORD *, DWORD);
typedef LONG (WINAPI *pfn_SslCombineKeys)(ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR *, DWORD);

static void test_crypto_ssl_caps(void)
{
    HMODULE hnc = LoadLibraryA("ncrypt.dll");
    CHECK(hnc != NULL, "LoadLibraryA(ncrypt.dll)");
    if (!hnc) return;

    pfn_SslOpenProvider pOpen = (pfn_SslOpenProvider)(void *)GetProcAddress(hnc, "SslOpenProvider");
    pfn_SslFreeObject pFree = (pfn_SslFreeObject)(void *)GetProcAddress(hnc, "SslFreeObject");
    pfn_SslCreateHandshakeHash pCrHash = (pfn_SslCreateHandshakeHash)(void *)GetProcAddress(hnc, "SslCreateHandshakeHash");
    pfn_SslHashHandshake pHash = (pfn_SslHashHandshake)(void *)GetProcAddress(hnc, "SslHashHandshake");
    pfn_SslComputeSessionHash pComp = (pfn_SslComputeSessionHash)(void *)GetProcAddress(hnc, "SslComputeSessionHash");
    pfn_SslGeneratePreMasterKey pPmk = (pfn_SslGeneratePreMasterKey)(void *)GetProcAddress(hnc, "SslGeneratePreMasterKey");
    pfn_SslGenerateMasterKey pMk = (pfn_SslGenerateMasterKey)(void *)GetProcAddress(hnc, "SslGenerateMasterKey");
    pfn_SslGenerateSessionKeys pSk = (pfn_SslGenerateSessionKeys)(void *)GetProcAddress(hnc, "SslGenerateSessionKeys");
    pfn_SslEncryptPacket pEnc = (pfn_SslEncryptPacket)(void *)GetProcAddress(hnc, "SslEncryptPacket");
    pfn_SslDecryptPacket pDec = (pfn_SslDecryptPacket)(void *)GetProcAddress(hnc, "SslDecryptPacket");
    pfn_SslExportKeyingMaterial pExp = (pfn_SslExportKeyingMaterial)(void *)GetProcAddress(hnc, "SslExportKeyingMaterial");
    pfn_SslComputeFinishedHash pFin = (pfn_SslComputeFinishedHash)(void *)GetProcAddress(hnc, "SslComputeFinishedHash");
    pfn_SslComputeEapKeyBlock pEap = (pfn_SslComputeEapKeyBlock)(void *)GetProcAddress(hnc, "SslComputeEapKeyBlock");
    pfn_SslCombineKeys pComb = (pfn_SslCombineKeys)(void *)GetProcAddress(hnc, "SslCombineKeys");
    CHECK(pOpen && pFree && pCrHash && pHash && pComp && pPmk && pMk && pSk && pEnc && pDec && pExp && pFin && pEap && pComb,
          "resolve Ssl* exports from ncrypt.dll");
    if (!pOpen || !pFree || !pCrHash || !pHash || !pComp || !pPmk || !pMk || !pSk || !pEnc || !pDec || !pExp || !pFin || !pEap || !pComb) {
        FreeLibrary(hnc);
        return;
    }

    ULONG_PTR prov = 0;
    CHECK(pOpen(&prov, NULL, 0) == 0 && prov != 0, "SslOpenProvider");
    if (!prov) { FreeLibrary(hnc); return; }

    const DWORD sz17 = 17u * 1024u * 1024u; /* > 16 MiB 0x1000000u */
    BYTE *plain = (BYTE *)VirtualAlloc(NULL, sz17, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    BYTE *cipher = (BYTE *)VirtualAlloc(NULL, sz17 + 64, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    BYTE *roundtrip = (BYTE *)VirtualAlloc(NULL, sz17 + 64, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(plain && cipher && roundtrip, "alloc 17 MiB SSL buffers");
    if (plain && cipher && roundtrip) {
        plain[0] = 0x37;
        plain[sz17 / 2] = 0x91;
        plain[sz17 - 1] = 0xE4;

        /* 7a. SslHashHandshake > 16 MiB (compare single 17 MiB call vs two chunked calls) */
        ULONG_PTR h1 = 0, h2 = 0;
        if (pCrHash(prov, &h1, 0x0303, 0xC02F, 0) == 0 && pCrHash(prov, &h2, 0x0303, 0xC02F, 0) == 0) {
            LONG rc1 = pHash(prov, h1, plain, sz17, 0);
            LONG rc2a = pHash(prov, h2, plain, 8u << 20, 0);
            LONG rc2b = pHash(prov, h2, plain + (8u << 20), sz17 - (8u << 20), 0);
            BYTE d1[64], d2[64];
            DWORD l1 = 0, l2 = 0;
            LONG c1 = pComp(prov, h1, 0x0303, d1, sizeof(d1), &l1, 0);
            LONG c2 = pComp(prov, h2, 0x0303, d2, sizeof(d2), &l2, 0);
            CHECK(rc1 == 0 && rc2a == 0 && rc2b == 0 && c1 == 0 && c2 == 0 && l1 == l2 && l1 > 0 && memcmp(d1, d2, l1) == 0,
                  "crypto_ssl: SslHashHandshake 17 MiB failed rc1=0x%lx c1=0x%lx l1=%lu l2=%lu",
                  (unsigned long)rc1, (unsigned long)c1, (unsigned long)l1, (unsigned long)l2);
            pFree(h1, 0);
            pFree(h2, 0);
        }

        /* 7b. SslEncryptPacket & SslDecryptPacket > 16 MiB (GCM suite 0xC02F + CBC suite 0x002F) */
        static const DWORD suites[2] = { 0xC02Fu /* AES-128-GCM */, 0x002Fu /* AES-128-CBC */ };
        for (int si = 0; si < 2; si++) {
            ULONG_PTR pmk = 0, mk = 0, rkey = 0, wkey = 0;
            DWORD cb_out = 0;
            LONG st = pPmk(prov, &pmk, 0x0303, suites[si], NULL, 0, NULL, 0, &cb_out, 0);
            CHECK(st == 0 && pmk, "SslGeneratePreMasterKey suite=0x%lx st=0x%lx", (unsigned long)suites[si], (unsigned long)st);
            if (pmk) {
                st = pMk(prov, 0, pmk, &mk, 0x0303, suites[si], NULL, NULL, 0, &cb_out, 0);
                CHECK(st == 0 && mk, "SslGenerateMasterKey suite=0x%lx st=0x%lx", (unsigned long)suites[si], (unsigned long)st);
                if (mk) {
                    /* Also test SslExportKeyingMaterial with cb_randoms > 65536 on suite 0 */
                    if (si == 0) {
                        const DWORD rnd_sz = 70000;
                        BYTE *rnd = (BYTE *)calloc(1, rnd_sz);
                        BYTE ekm[32];
                        LONG est = pExp(prov, mk, (char *)"EXPERIMENTAL-h18", rnd, rnd_sz, NULL, 0, ekm, sizeof(ekm), 0);
                        CHECK(est == 0, "crypto_ssl: SslExportKeyingMaterial cb_randoms=70000 failed st=0x%lx", (unsigned long)est);
                        free(rnd);
                    }

                    st = pSk(prov, mk, &rkey, &wkey, NULL, 0);
                    CHECK(st == 0 && rkey && wkey, "SslGenerateSessionKeys suite=0x%lx st=0x%lx", (unsigned long)suites[si], (unsigned long)st);
                    if (rkey && wkey) {
                        DWORD enc_len = 0, dec_len = 0;
                        /* Encrypt with wkey, decrypt with wkey (same key material on both ends of a self-test) */
                        LONG erc = pEnc(prov, wkey, plain, sz17, cipher, sz17 + 64, &enc_len, 1ull, 23u, 0);
                        CHECK(erc == 0 && enc_len > sz17,
                              "crypto_ssl: SslEncryptPacket 17 MiB suite=0x%lx failed rc=0x%lx len=%lu",
                              (unsigned long)suites[si], (unsigned long)erc, (unsigned long)enc_len);
                        if (erc == 0) {
                            LONG drc = pDec(prov, wkey, cipher, enc_len, roundtrip, sz17 + 64, &dec_len, 1ull, 23u);
                            CHECK(drc == 0 && dec_len == sz17 &&
                                  roundtrip[0] == 0x37 && roundtrip[sz17 / 2] == 0x91 && roundtrip[sz17 - 1] == 0xE4,
                                  "crypto_ssl: SslDecryptPacket 17 MiB suite=0x%lx failed rc=0x%lx dec_len=%lu",
                                  (unsigned long)suites[si], (unsigned long)drc, (unsigned long)dec_len);
                        }
                        pFree(rkey, 0);
                        pFree(wkey, 0);
                    }
                    pFree(mk, 0);
                }
                pFree(pmk, 0);
            }
        }
    }
    /* 7c. SslGeneratePreMasterKey (both 48B small and 5000B big_secret) must feed real secret
     * into SslExportKeyingMaterial, SslComputeEapKeyBlock, SslComputeFinishedHash, SslCombineKeys */
    {
        BYTE s1[48], s2[48], big1[5000], big2[5000];
        memset(s1, 0x11, sizeof(s1));
        memset(s2, 0x22, sizeof(s2));
        memset(big1, 0x33, sizeof(big1));
        memset(big2, 0x44, sizeof(big2));
        ULONG_PTR p1 = 0, p2 = 0, pb1 = 0, pb2 = 0, hhs = 0;
        DWORD cb_r = 0;
        CHECK(pPmk(prov, &p1, 0x0303, 0xC02F, s1, sizeof(s1), NULL, 0, &cb_r, 0) == 0 && p1 &&
              pPmk(prov, &p2, 0x0303, 0xC02F, s2, sizeof(s2), NULL, 0, &cb_r, 0) == 0 && p2 &&
              pPmk(prov, &pb1, 0x0303, 0xC02F, big1, sizeof(big1), NULL, 0, &cb_r, 0) == 0 && pb1 &&
              pPmk(prov, &pb2, 0x0303, 0xC02F, big2, sizeof(big2), NULL, 0, &cb_r, 0) == 0 && pb2,
              "crypto_ssl: SslGeneratePreMasterKey small+big_secret");
        if (p1 && p2 && pb1 && pb2 && pCrHash(prov, &hhs, 0x0303, 0xC02F, 0) == 0) {
            BYTE rnd[64]; memset(rnd, 0x55, sizeof(rnd));
            BYTE e1[32], e2[32], eb1[32], eb2[32];
            BYTE k1[128], k2[128], kb1[128], kb2[128];
            BYTE f1[12], f2[12], fb1[12], fb2[12];
            DWORD eap_n = 0;
            CHECK(pExp(prov, p1, (char *)"test", rnd, sizeof(rnd), NULL, 0, e1, sizeof(e1), 0) == 0 &&
                  pExp(prov, p2, (char *)"test", rnd, sizeof(rnd), NULL, 0, e2, sizeof(e2), 0) == 0 &&
                  memcmp(e1, e2, sizeof(e1)) != 0,
                  "crypto_ssl: SslExportKeyingMaterial ignores 48B PMK secret");
            CHECK(pExp(prov, pb1, (char *)"test", rnd, sizeof(rnd), NULL, 0, eb1, sizeof(eb1), 0) == 0 &&
                  pExp(prov, pb2, (char *)"test", rnd, sizeof(rnd), NULL, 0, eb2, sizeof(eb2), 0) == 0 &&
                  memcmp(eb1, eb2, sizeof(eb1)) != 0,
                  "crypto_ssl: SslExportKeyingMaterial ignores 5000B big_secret");
            CHECK(pEap(prov, pb1, rnd, sizeof(rnd), k1, sizeof(k1), &eap_n, 0) == 0 &&
                  pEap(prov, pb2, rnd, sizeof(rnd), k2, sizeof(k2), &eap_n, 0) == 0 &&
                  memcmp(k1, k2, sizeof(k1)) != 0 &&
                  pEap(prov, p1, rnd, sizeof(rnd), kb1, sizeof(kb1), &eap_n, 0) == 0 &&
                  pEap(prov, p2, rnd, sizeof(rnd), kb2, sizeof(kb2), &eap_n, 0) == 0 &&
                  memcmp(kb1, kb2, sizeof(kb1)) != 0,
                  "crypto_ssl: SslComputeEapKeyBlock ignores PMK secret");
            CHECK(pFin(prov, p1, hhs, f1, sizeof(f1), 0) == 0 &&
                  pFin(prov, p2, hhs, f2, sizeof(f2), 0) == 0 &&
                  memcmp(f1, f2, sizeof(f1)) != 0 &&
                  pFin(prov, pb1, hhs, fb1, sizeof(fb1), 0) == 0 &&
                  pFin(prov, pb2, hhs, fb2, sizeof(fb2), 0) == 0 &&
                  memcmp(fb1, fb2, sizeof(fb1)) != 0,
                  "crypto_ssl: SslComputeFinishedHash ignores PMK secret");
            /* Verify crypto.cpp SslCombineKeys sees 48B PMK secret (k->secret populated) */
            ULONG_PTR c1 = 0, c2 = 0;
            BYTE ce1[32], ce2[32];
            CHECK(pComb(prov, p1, p1, &c1, 0) == 0 && c1 &&
                  pComb(prov, p2, p2, &c2, 0) == 0 && c2 &&
                  pExp(prov, c1, (char *)"comb", rnd, sizeof(rnd), NULL, 0, ce1, sizeof(ce1), 0) == 0 &&
                  pExp(prov, c2, (char *)"comb", rnd, sizeof(rnd), NULL, 0, ce2, sizeof(ce2), 0) == 0 &&
                  memcmp(ce1, ce2, sizeof(ce1)) != 0,
                  "crypto_ssl: SslCombineKeys(crypto.cpp) got empty secret from 48B PMK");
            if (c1) pFree(c1, 0);
            if (c2) pFree(c2, 0);
            pFree(hhs, 0);
        }
        if (p1) pFree(p1, 0);
        if (p2) pFree(p2, 0);
        if (pb1) pFree(pb1, 0);
        if (pb2) pFree(pb2, 0);
    }

    if (plain) VirtualFree(plain, 0, MEM_RELEASE);
    if (cipher) VirtualFree(cipher, 0, MEM_RELEASE);
    if (roundtrip) VirtualFree(roundtrip, 0, MEM_RELEASE);
    pFree(prov, 0);
    FreeLibrary(hnc);
}

int main(void)
{
    test_crypt_cert_caps();
    test_crypt_asn1_caps();

    HCRYPTPROV prov = 0;
    const WCHAR *cont = L"titania-h18-crycap-1440";
    PCCERT_CONTEXT cert = make_self_signed_cert(L"CN=TitaniaH18CryCap", cont, &prov);
    CHECK(cert != NULL, "make_self_signed_cert");
    if (cert) {
        test_crypt_chain_caps(cert);
        test_cryptnet_caps(prov, cert);
        test_cryptui_caps(cert);
        CertFreeCertificateContext(cert);
    }
    if (prov) {
        CryptReleaseContext(prov, 0);
        HCRYPTPROV dummy = 0;
        CryptAcquireContextW(&dummy, cont, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_DELETEKEYSET);
    }

    test_crypt_sip_caps();
    test_crypto_ssl_caps();

    if (g_fail) {
        fprintf(stderr, "TEST_H18_CRYCAP_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H18_CRYCAP_1440 OK\n");
    return 0;
}
