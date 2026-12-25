/* Wave 910: crypt32 + wintrust + bcrypt + rsaenh Wine conformance Win11 26100 parity,
 * Matrix OK->EXC zero-kill, Name Constraints (2.5.29.30), and AION 2 3-element cross-signed chain fixes. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <mscat.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL line %d: " fmt " (gle=%#lx)\n", __LINE__, ##__VA_ARGS__, GetLastError()); } \
} while (0)

/* Amazon Root CA 3 (compiled into authroot_certs.h, valid 2015-2040, active):
 * Subject DER (PrintableString): C=US, O=Amazon, CN=Amazon Root CA 3 */
static const BYTE k_amazon3_subj[] = {
    0x30, 0x39, 0x31, 0x0b, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x06, 0x13, 0x02, 0x55, 0x53,
    0x31, 0x0f, 0x30, 0x0d, 0x06, 0x03, 0x55, 0x04, 0x0a, 0x13, 0x06, 0x41, 0x6d, 0x61, 0x7a,
    0x6f, 0x6e, 0x31, 0x19, 0x30, 0x17, 0x06, 0x03, 0x55, 0x04, 0x03, 0x13, 0x10, 0x41, 0x6d,
    0x61, 0x7a, 0x6f, 0x6e, 0x20, 0x52, 0x6f, 0x6f, 0x74, 0x20, 0x43, 0x41, 0x20, 0x33
};
static const BYTE k_amazon3_ski[20] = {
    0xab, 0xb6, 0xdb, 0xd7, 0x06, 0x9e, 0x37, 0xac, 0x30, 0x86,
    0x07, 0x91, 0x70, 0xc7, 0x9c, 0xc4, 0x19, 0xb1, 0x78, 0xc0
};

static BOOL make_name(const WCHAR *str, BYTE *buf, DWORD *len)
{
    return CertStrToNameW(X509_ASN_ENCODING, str, CERT_X500_NAME_STR, NULL, buf, len, NULL);
}

static PCCERT_CONTEXT make_cert(HCRYPTPROV prov, DWORD keyspec, PCERT_PUBLIC_KEY_INFO pub,
                                const BYTE *issuer_der, DWORD issuer_len,
                                const BYTE *subj_der, DWORD subj_len,
                                const BYTE *serial, DWORD serial_len,
                                CERT_EXTENSION *exts, DWORD n_exts)
{
    CERT_INFO ci;
    memset(&ci, 0, sizeof ci);
    ci.dwVersion = CERT_V3;
    ci.SerialNumber.cbData = serial_len;
    ci.SerialNumber.pbData = (BYTE *)serial;
    ci.SignatureAlgorithm.pszObjId = (LPSTR)szOID_RSA_SHA256RSA;
    ci.Issuer.cbData = issuer_len;
    ci.Issuer.pbData = (BYTE *)issuer_der;
    ci.Subject.cbData = subj_len;
    ci.Subject.pbData = (BYTE *)subj_der;
    SYSTEMTIME s1 = { 2020, 1, 0, 1, 0, 0, 0, 0 }, s2 = { 2035, 1, 0, 1, 0, 0, 0, 0 };
    SystemTimeToFileTime(&s1, &ci.NotBefore);
    SystemTimeToFileTime(&s2, &ci.NotAfter);
    ci.SubjectPublicKeyInfo = *pub;
    ci.cExtension = n_exts;
    ci.rgExtension = exts;

    BYTE der[4096];
    DWORD dlen = sizeof der;
    if (!CryptSignAndEncodeCertificate(prov, keyspec, X509_ASN_ENCODING, X509_CERT_TO_BE_SIGNED,
                                       &ci, &ci.SignatureAlgorithm, NULL, der, &dlen))
        return NULL;
    return CertCreateCertificateContext(X509_ASN_ENCODING, der, dlen);
}

static void test_matrix_guards(void)
{
    void *bad = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    CHECK(bad != NULL, "VirtualAlloc PAGE_NOACCESS");
    if (!bad) return;
    BYTE tiny[4] = { 0x30, 0x02, 0x05, 0x00 };
    DWORD sz = 0;

    /* Bad store/context handles and unmapped pointers must fail cleanly without AV */
    CHECK(!CertAddEncodedCertificateToStore((HCERTSTORE)bad, X509_ASN_ENCODING, tiny, sizeof tiny, CERT_STORE_ADD_NEW, NULL),
          "CertAddEncodedCertificateToStore bad store");
    CHECK(!CertAddCertificateContextToStore((HCERTSTORE)bad, (PCCERT_CONTEXT)bad, CERT_STORE_ADD_NEW, NULL),
          "CertAddCertificateContextToStore bad args");
    CHECK(!CertAddEncodedCRLToStore((HCERTSTORE)bad, X509_ASN_ENCODING, tiny, sizeof tiny, CERT_STORE_ADD_NEW, NULL),
          "CertAddEncodedCRLToStore bad store");
    CHECK(!CertAddEncodedCTLToStore((HCERTSTORE)bad, X509_ASN_ENCODING, tiny, sizeof tiny, CERT_STORE_ADD_NEW, NULL),
          "CertAddEncodedCTLToStore bad store");
    CHECK(!CertSetCertificateContextProperty((PCCERT_CONTEXT)bad, CERT_FRIENDLY_NAME_PROP_ID, 0, NULL),
          "CertSetCertificateContextProperty bad ctx");
    CHECK(!CertSetCRLContextProperty((PCCRL_CONTEXT)bad, CERT_FRIENDLY_NAME_PROP_ID, 0, NULL),
          "CertSetCRLContextProperty bad ctx");
    CHECK(!CertSetCTLContextProperty((PCCTL_CONTEXT)bad, CERT_FRIENDLY_NAME_PROP_ID, 0, NULL),
          "CertSetCTLContextProperty bad ctx");
    CHECK(!CertSaveStore((HCERTSTORE)bad, X509_ASN_ENCODING, CERT_STORE_SAVE_AS_STORE, CERT_STORE_SAVE_TO_MEMORY, bad, 0),
          "CertSaveStore bad args");

    /* CertComparePublicKeyInfo with enc=0 must not dereference bogus Algorithm OID */
    CERT_PUBLIC_KEY_INFO pk1, pk2;
    memset(&pk1, 0, sizeof pk1);
    memset(&pk2, 0, sizeof pk2);
    pk1.Algorithm.pszObjId = (LPSTR)bad;
    pk2.Algorithm.pszObjId = (LPSTR)bad;
    pk1.PublicKey.pbData = tiny; pk1.PublicKey.cbData = 4;
    pk2.PublicKey.pbData = tiny; pk2.PublicKey.cbData = 4;
    CHECK(CertComparePublicKeyInfo(0, &pk1, &pk2), "CertComparePublicKeyInfo(0) raw compare");
    CHECK(!CertComparePublicKeyInfo(X509_ASN_ENCODING, (PCERT_PUBLIC_KEY_INFO)bad, &pk2),
          "CertComparePublicKeyInfo bad ptr");

    /* CertGetEnhancedKeyUsage / CertGetNameString / CertFindChainInStore / CryptGetMessageCertificates / CryptQueryObject */
    sz = 0;
    CHECK(!CertGetEnhancedKeyUsage(NULL, 0, NULL, &sz) && GetLastError() == ERROR_INVALID_PARAMETER,
          "CertGetEnhancedKeyUsage(NULL) -> ERROR_INVALID_PARAMETER");
    CHECK(!CertGetEnhancedKeyUsage((PCCERT_CONTEXT)bad, 0, NULL, &sz),
          "CertGetEnhancedKeyUsage(bad)");
    CHECK(CertGetNameStringA((PCCERT_CONTEXT)bad, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL, NULL, 0) <= 1,
          "CertGetNameStringA(bad)");
    CHECK(CertGetNameStringW((PCCERT_CONTEXT)bad, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL, NULL, 0) <= 1,
          "CertGetNameStringW(bad)");
    CHECK(!CertFindChainInStore((HCERTSTORE)bad, X509_ASN_ENCODING, 0, CERT_CHAIN_FIND_BY_ISSUER, bad, (PCCERT_CHAIN_CONTEXT)bad),
          "CertFindChainInStore(bad)");
    CHECK(!CryptGetMessageCertificates(X509_ASN_ENCODING, 0, 0, (const BYTE *)bad, 16),
          "CryptGetMessageCertificates(bad)");
    CHECK(!CryptQueryObject(CERT_QUERY_OBJECT_FILE, bad, CERT_QUERY_CONTENT_FLAG_ALL, CERT_QUERY_FORMAT_FLAG_ALL,
                            0, (DWORD *)bad, (DWORD *)bad, (DWORD *)bad, NULL, NULL, NULL),
          "CryptQueryObject(bad)");

    /* #8: NULL pbData with nonzero cbData in CertCompareIntegerBlob & unmapped tbs in CryptSignCertificate(0, SHA256) */
    CRYPT_INTEGER_BLOB b_null = { 4, NULL }, b_ok = { 1, tiny };
    CHECK(!CertCompareIntegerBlob(&b_null, &b_ok) && !CertCompareIntegerBlob(&b_ok, &b_null),
          "CertCompareIntegerBlob NULL pbData");
    CRYPT_ALGORITHM_IDENTIFIER sha256_alg = { (LPSTR)szOID_NIST_sha256, { 0, NULL } };
    sz = 64;
    BYTE sigbuf[64];
    CHECK(!CryptSignCertificate(0, 0, X509_ASN_ENCODING, (const BYTE *)bad, 16, &sha256_alg, NULL, sigbuf, &sz),
          "CryptSignCertificate(0, plain hash, unmapped tbs)");

    /* wintrust catalog probes */
    HMODULE wt = LoadLibraryA("wintrust.dll");
    CHECK(wt != NULL, "load wintrust.dll");
    if (wt) {
        typedef BOOL (WINAPI *rm_t)(HCATADMIN, WCHAR *, DWORD);
        typedef CRYPTCATATTRIBUTE *(WINAPI *putcat_t)(HANDLE, LPWSTR, DWORD, DWORD, BYTE *);
        rm_t p_rm = (rm_t)GetProcAddress(wt, "CryptCATAdminRemoveCatalog");
        putcat_t p_pc = (putcat_t)GetProcAddress(wt, "CryptCATPutCatAttrInfo");
        if (p_rm) CHECK(!p_rm(NULL, (WCHAR *)bad, 0), "CryptCATAdminRemoveCatalog bad ptr");
        if (p_pc) CHECK(!p_pc(NULL, (LPWSTR)bad, 0, 0, NULL), "CryptCATPutCatAttrInfo bad ptr");
    }
    VirtualFree(bad, 0, MEM_RELEASE);
}

static void test_encode_and_store_parity(void)
{
    /* 1. CERT_RDN_UTF8_STRING preserves embedded/trailing NUL */
    static const WCHAR wval[] = { 'a', 0, 'b' };
    CERT_RDN_ATTR attr = { (LPSTR)szOID_COMMON_NAME, CERT_RDN_UTF8_STRING, { sizeof wval, (BYTE *)wval } };
    CERT_RDN rdn = { 1, &attr };
    CERT_NAME_INFO ni = { 1, &rdn };
    BYTE *enc = NULL; DWORD elen = 0;
    CHECK(CryptEncodeObjectEx(X509_ASN_ENCODING, X509_UNICODE_NAME, &ni, CRYPT_ENCODE_ALLOC_FLAG, NULL, &enc, &elen) && enc,
          "encode UTF8String with embedded NUL");
    if (enc) {
        /* DER should end with 0x0c 0x03 'a' 0x00 'b' */
        CHECK(elen >= 5 && enc[elen - 5] == 0x0c && enc[elen - 4] == 3 && enc[elen - 3] == 'a' && enc[elen - 2] == 0 && enc[elen - 1] == 'b',
              "UTF8String preserved embedded NUL");
        LocalFree(enc);
    }

    /* 2. X509_ALTERNATE_NAME rejects bogus choice, ediPartyName, and embedded NUL in dNSName */
    static const BYTE alt_nul[] = { 0x30, 0x09, 0x82, 0x07, 'a', '.', 'c', 0, 'o', 'm', 'x' };
    static const BYTE alt_edi[] = { 0x30, 0x02, 0xa5, 0x00 };
    static const BYTE alt_bad[] = { 0x30, 0x02, 0x89, 0x00 };
    void *dec = NULL; DWORD dlen = 0;
    CHECK(!CryptDecodeObjectEx(X509_ASN_ENCODING, X509_ALTERNATE_NAME, alt_nul, sizeof alt_nul, CRYPT_DECODE_ALLOC_FLAG, NULL, &dec, &dlen)
          && GetLastError() == (DWORD)CRYPT_E_ASN1_BADTAG, "alt_name embedded NUL -> BADTAG");
    CHECK(!CryptDecodeObjectEx(X509_ASN_ENCODING, X509_ALTERNATE_NAME, alt_edi, sizeof alt_edi, CRYPT_DECODE_ALLOC_FLAG, NULL, &dec, &dlen)
          && GetLastError() == (DWORD)CRYPT_E_ASN1_BADTAG, "alt_name ediPartyName -> BADTAG");
    CHECK(!CryptDecodeObjectEx(X509_ASN_ENCODING, X509_ALTERNATE_NAME, alt_bad, sizeof alt_bad, CRYPT_DECODE_ALLOC_FLAG, NULL, &dec, &dlen)
          && GetLastError() == (DWORD)CRYPT_E_ASN1_CORRUPT, "alt_name choice>9 -> CORRUPT");

    /* 3. RSA_CSP_PUBLICKEYBLOB bad bType -> E_INVALIDARG */
    BYTE badblob[20];
    memset(badblob, 0, sizeof badblob);
    badblob[0] = 0x77;
    dlen = 0;
    CHECK(!CryptEncodeObjectEx(X509_ASN_ENCODING, RSA_CSP_PUBLICKEYBLOB, badblob, 0, NULL, NULL, &dlen)
          && GetLastError() == (DWORD)E_INVALIDARG, "RSA_CSP_PUBLICKEYBLOB bad bType -> E_INVALIDARG");

    /* 4. CertCompareIntegerBlob signed two's complement */
    BYTE p128[] = { 0x80, 0x00 }, n128[] = { 0x80 };
    CRYPT_INTEGER_BLOB b_p128 = { 2, p128 }, b_n128 = { 1, n128 };
    CHECK(!CertCompareIntegerBlob(&b_p128, &b_n128), "signed +128 != -128");
    BYTE neg1a[] = { 0xff }, neg1b[] = { 0xff, 0xff };
    CRYPT_INTEGER_BLOB b_n1a = { 1, neg1a }, b_n1b = { 2, neg1b };
    CHECK(CertCompareIntegerBlob(&b_n1a, &b_n1b), "signed -1 == -1");

    /* 5. Empty PFX export, small buffer -> ERROR_SUCCESS, NULL store -> ERROR_INVALID_PARAMETER, CryptQueryObject PFX */
    HCERTSTORE mem = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    CHECK(mem != NULL, "open mem store");
    CRYPT_DATA_BLOB pfx = { 0, NULL };
    CHECK(PFXExportCertStoreEx(mem, &pfx, L"pw", NULL, 0) && pfx.cbData > 0, "PFXExportCertStoreEx empty store size");
    DWORD need = pfx.cbData;
    pfx.pbData = (BYTE *)malloc(need);
    pfx.cbData = 4;
    SetLastError(0xdeadbeef);
    CHECK(!PFXExportCertStoreEx(mem, &pfx, L"pw", NULL, 0) && GetLastError() == ERROR_SUCCESS && pfx.cbData == need,
          "PFXExportCertStoreEx small buf -> FALSE + ERROR_SUCCESS");
    CHECK(PFXExportCertStoreEx(mem, &pfx, L"pw", NULL, 0), "PFXExportCertStoreEx empty store export");
    DWORD q_enc = 0, q_ct = 0, q_ft = 0;
    CHECK(CryptQueryObject(CERT_QUERY_OBJECT_BLOB, &pfx, CERT_QUERY_CONTENT_FLAG_ALL, CERT_QUERY_FORMAT_FLAG_ALL,
                           0, &q_enc, &q_ct, &q_ft, NULL, NULL, NULL) && q_ct == CERT_QUERY_CONTENT_PFX,
          "CryptQueryObject detects CERT_QUERY_CONTENT_PFX (got %lu)", q_ct);
    free(pfx.pbData);
    CHECK(!PFXExportCertStoreEx(NULL, &pfx, L"pw", NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
          "PFXExportCertStoreEx(NULL) -> ERROR_INVALID_PARAMETER");

    /* 6. LIFO store order + CertCloseStore(world) -> E_UNEXPECTED + CERT_SIGN_HASH_CNG_ALG_PROP_ID */
    BYTE nb1[128], nb2[128]; DWORD nl1 = sizeof nb1, nl2 = sizeof nb2;
    CHECK(make_name(L"CN=W910 First", nb1, &nl1) && make_name(L"CN=W910 Second", nb2, &nl2), "make names");
    CERT_NAME_BLOB sn1 = { nl1, nb1 }, sn2 = { nl2, nb2 };
    PCCERT_CONTEXT c1 = CertCreateSelfSignCertificate(0, &sn1, 0, NULL, NULL, NULL, NULL, NULL);
    PCCERT_CONTEXT c2 = CertCreateSelfSignCertificate(0, &sn2, 0, NULL, NULL, NULL, NULL, NULL);
    CHECK(c1 && c2, "create 2 self-signed certs");
    if (c1 && c2) {
        CHECK(!CertCloseStore(c1->hCertStore, 0) && GetLastError() == (DWORD)E_UNEXPECTED,
              "CertCloseStore(standalone world) -> E_UNEXPECTED");
        WCHAR alg[64] = { 0 }; DWORD alen = sizeof alg;
        CHECK(CertGetCertificateContextProperty(c1, CERT_SIGN_HASH_CNG_ALG_PROP_ID, alg, &alen) && wcsstr(alg, L"RSA/"),
              "CERT_SIGN_HASH_CNG_ALG_PROP_ID = %ls", alg);
        CHECK(CertAddCertificateContextToStore(mem, c1, CERT_STORE_ADD_ALWAYS, NULL), "add c1");
        CHECK(CertAddCertificateContextToStore(mem, c2, CERT_STORE_ADD_ALWAYS, NULL), "add c2");
        PCCERT_CONTEXT first = CertEnumCertificatesInStore(mem, NULL);
        CHECK(first && first->cbCertEncoded == c2->cbCertEncoded && !memcmp(first->pbCertEncoded, c2->pbCertEncoded, c2->cbCertEncoded),
              "CertEnumCertificatesInStore is LIFO (newest first)");
        if (first) CertFreeCertificateContext(first);

        /* #5: Read-only system/collection store must NEVER be mutated by ADD_REPLACE or ADD_USE_EXISTING */
        HCERTSTORE ro_root = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, CERT_SYSTEM_STORE_LOCAL_MACHINE | CERT_STORE_READONLY_FLAG, L"Root");
        CHECK(ro_root != NULL, "open readonly Root");
        if (ro_root) {
            PCCERT_CONTEXT r0 = CertEnumCertificatesInStore(ro_root, NULL);
            CHECK(r0 != NULL, "Root has cert");
            if (r0) {
                CHECK(!CertAddCertificateContextToStore(ro_root, r0, CERT_STORE_ADD_REPLACE_EXISTING, NULL) &&
                      GetLastError() == (DWORD)E_ACCESSDENIED, "readonly Root refuses ADD_REPLACE_EXISTING");
                CHECK(!CertAddCertificateContextToStore(ro_root, r0, CERT_STORE_ADD_USE_EXISTING, NULL) &&
                      GetLastError() == (DWORD)E_ACCESSDENIED, "readonly Root refuses ADD_USE_EXISTING");
                /* Collection wrapping read-only Root without add-enabled sibling must also refuse ADD_REPLACE and not mutate on ADD_USE_EXISTING */
                HCERTSTORE coll = CertOpenStore(CERT_STORE_PROV_COLLECTION, 0, 0, 0, NULL);
                CHECK(coll != NULL, "open collection");
                if (coll) {
                    CertAddStoreToCollection(coll, ro_root, 0, 10);
                    CHECK(!CertAddCertificateContextToStore(coll, r0, CERT_STORE_ADD_REPLACE_EXISTING, NULL) &&
                          GetLastError() == (DWORD)E_ACCESSDENIED, "collection refuses ADD_REPLACE into readonly Root sibling");
                    PCCERT_CONTEXT r0_copy = CertCreateCertificateContext(X509_ASN_ENCODING, r0->pbCertEncoded, r0->cbCertEncoded);
                    if (r0_copy) {
                        CRYPT_DATA_BLOB fn = { 8, (BYTE *)L"Mut" };
                        CertSetCertificateContextProperty(r0_copy, CERT_FRIENDLY_NAME_PROP_ID, 0, &fn);
                        CertAddCertificateContextToStore(coll, r0_copy, CERT_STORE_ADD_USE_EXISTING, NULL);
                        DWORD fl = 0;
                        CHECK(!CertGetCertificateContextProperty(r0, CERT_FRIENDLY_NAME_PROP_ID, NULL, &fl),
                              "ADD_USE_EXISTING did not mutate readonly Root sibling");
                        CertFreeCertificateContext(r0_copy);
                    }
                    CertCloseStore(coll, 0);
                }
                CertFreeCertificateContext(r0);
            }
            CertCloseStore(ro_root, 0);
        }
    }
    if (c1) CertFreeCertificateContext(c1);
    if (c2) CertFreeCertificateContext(c2);
    CertCloseStore(mem, 0);
}

static void test_aion2_cross_signed_and_nc(void)
{
    HCRYPTPROV prov = 0, prov2 = 0;
    HCRYPTKEY key = 0, key2 = 0;
    CHECK(CryptAcquireContextW(&prov, L"W910ChainTest", MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_NEWKEYSET) ||
          CryptAcquireContextW(&prov, L"W910ChainTest", MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, 0),
          "acquire test keyset");
    CHECK(CryptGenKey(prov, AT_SIGNATURE, (2048 << 16) | CRYPT_EXPORTABLE, &key), "gen 2048-bit RSA key");
    CHECK(CryptAcquireContextW(&prov2, L"W910ChainTest2", MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_NEWKEYSET) ||
          CryptAcquireContextW(&prov2, L"W910ChainTest2", MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, 0),
          "acquire test keyset 2");
    CHECK(CryptGenKey(prov2, AT_SIGNATURE, (2048 << 16) | CRYPT_EXPORTABLE, &key2), "gen 2048-bit RSA key 2");
    BYTE pubbuf[1024]; DWORD publen = sizeof pubbuf;
    CHECK(CryptExportPublicKeyInfo(prov, AT_SIGNATURE, X509_ASN_ENCODING, (PCERT_PUBLIC_KEY_INFO)pubbuf, &publen),
          "export pubkey info");
    PCERT_PUBLIC_KEY_INFO pub = (PCERT_PUBLIC_KEY_INFO)pubbuf;

    BYTE s_leaf[128], s_ca[128], s_unk[128];
    DWORD l_leaf = sizeof s_leaf, l_ca = sizeof s_ca, l_unk = sizeof s_unk;
    CHECK(make_name(L"CN=W910 Game Presence Leaf", s_leaf, &l_leaf), "leaf name");
    CHECK(make_name(L"CN=W910 Issuing CA", s_ca, &l_ca), "ca name");
    CHECK(make_name(L"CN=W910 Unknown External Cross Root", s_unk, &l_unk), "unk root name");

    /* BasicConstraints CA:TRUE */
    CERT_BASIC_CONSTRAINTS2_INFO bc = { TRUE, FALSE, 0 };
    BYTE bc_der[32]; DWORD bc_len = sizeof bc_der;
    CHECK(CryptEncodeObject(X509_ASN_ENCODING, X509_BASIC_CONSTRAINTS2, &bc, bc_der, &bc_len), "encode BC");

    /* SKI matching Amazon Root CA 3 */
    CRYPT_DATA_BLOB ski_b = { sizeof k_amazon3_ski, (BYTE *)k_amazon3_ski };
    BYTE ski_der[32]; DWORD ski_len = sizeof ski_der;
    CHECK(CryptEncodeObject(X509_ASN_ENCODING, X509_OCTET_STRING, &ski_b, ski_der, &ski_len), "encode SKI");

    /* AKI with BOTH a mismatched AuthorityCertSerialNumber (0xdead) AND Amazon Root CA 3's real KeyId!
     * Exercises Fix #3 (serial -> KeyId fallback) + Fix #1 (reverse scan for compiled-in authroot) + Fix #2 (self-signed scoring bonus). */
    BYTE bogus_serial[] = { 0xde, 0xad };
    CERT_AUTHORITY_KEY_ID2_INFO aki;
    memset(&aki, 0, sizeof aki);
    aki.KeyId.cbData = sizeof k_amazon3_ski;
    aki.KeyId.pbData = (BYTE *)k_amazon3_ski;
    aki.AuthorityCertSerialNumber.cbData = sizeof bogus_serial;
    aki.AuthorityCertSerialNumber.pbData = bogus_serial;
    BYTE aki_der[64]; DWORD aki_len = sizeof aki_der;
    CHECK(CryptEncodeObject(X509_ASN_ENCODING, X509_AUTHORITY_KEY_ID2, &aki, aki_der, &aki_len), "encode AKI");

    BYTE ser1[] = { 1 }, ser2[] = { 2 }, ser3[] = { 3 };
    CERT_EXTENSION ca_exts[2] = {
        { (LPSTR)szOID_BASIC_CONSTRAINTS2, TRUE, { bc_len, bc_der } },
        { (LPSTR)szOID_AUTHORITY_KEY_IDENTIFIER2, FALSE, { aki_len, aki_der } },
    };
    CERT_EXTENSION cross_exts[2] = {
        { (LPSTR)szOID_BASIC_CONSTRAINTS2, TRUE, { bc_len, bc_der } },
        { (LPSTR)szOID_SUBJECT_KEY_IDENTIFIER, FALSE, { ski_len, ski_der } },
    };

    /* Test A: exact DER Issuer == Amazon Root CA 3, embedded cross-signed [2] whose issuer is unknown.
     * Sign c_ca with prov2 so neither c_cross nor Amazon Root CA 3 gets an artificial sig_ok advantage
     * (mirroring real life where both share the root's public key and have equal sig_ok). */
    PCCERT_CONTEXT c_leaf = make_cert(prov, AT_SIGNATURE, pub, s_ca, l_ca, s_leaf, l_leaf, ser1, 1, NULL, 0);
    PCCERT_CONTEXT c_ca   = make_cert(prov2, AT_SIGNATURE, pub, k_amazon3_subj, sizeof k_amazon3_subj, s_ca, l_ca, ser2, 1, ca_exts, 2);
    PCCERT_CONTEXT c_cross = make_cert(prov, AT_SIGNATURE, pub, s_unk, l_unk, k_amazon3_subj, sizeof k_amazon3_subj, ser3, 1, cross_exts, 2);
    CHECK(c_leaf && c_ca && c_cross, "built 3-cert cross-signed chain A");

    HCERTSTORE extra = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    CertAddCertificateContextToStore(extra, c_leaf, CERT_STORE_ADD_ALWAYS, NULL);
    CertAddCertificateContextToStore(extra, c_ca, CERT_STORE_ADD_ALWAYS, NULL);
    CertAddCertificateContextToStore(extra, c_cross, CERT_STORE_ADD_ALWAYS, NULL);

    /* Also verify CertGetCertificateChain(..., hAdditionalStore=NULL) does NOT search leaf->hCertStore */
    PCCERT_CONTEXT leaf_in_store = CertFindCertificateInStore(extra, X509_ASN_ENCODING, 0, CERT_FIND_EXISTING, c_leaf, NULL);
    CERT_CHAIN_PARA cp;
    memset(&cp, 0, sizeof cp);
    cp.cbSize = sizeof cp;
    PCCERT_CHAIN_CONTEXT ch = NULL;
    CHECK(leaf_in_store && CertGetCertificateChain(NULL, leaf_in_store, NULL, NULL, &cp, CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL, NULL, &ch) && ch,
          "no-store chain built");
    if (ch) {
        CHECK(ch->rgpChain[0]->cElement == 1 &&
              (ch->TrustStatus.dwErrorStatus & CERT_TRUST_IS_PARTIAL_CHAIN) &&
              !(ch->rgpChain[0]->rgpElement[0]->TrustStatus.dwErrorStatus & CERT_TRUST_IS_PARTIAL_CHAIN),
              "hAdditionalStore=NULL does not search leaf->hCertStore; T_PARTIAL is chain-level only");
        CertFreeCertificateChain(ch);
    }
    if (leaf_in_store) CertFreeCertificateContext(leaf_in_store);

    /* Now build with extra store: MUST short-circuit to compiled-in self-signed Amazon Root CA 3! */
    ch = NULL;
    CHECK(CertGetCertificateChain(NULL, c_leaf, NULL, extra, &cp, CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL, NULL, &ch) && ch,
          "cross-signed chain A built");
    if (ch) {
        DWORD cerr = ch->TrustStatus.dwErrorStatus;
        DWORD n = ch->rgpChain[0]->cElement;
        DWORD top_info = ch->rgpChain[0]->rgpElement[n - 1]->TrustStatus.dwInfoStatus;
        CHECK(n == 3 && !(cerr & CERT_TRUST_IS_PARTIAL_CHAIN) && (top_info & CERT_TRUST_IS_SELF_SIGNED),
              "AION2 cross-signed chain A resolved to self-signed authroot (n=%lu err=%#lx top_info=%#lx)", n, cerr, top_info);
        CertFreeCertificateChain(ch);
    }
    CertCloseStore(extra, 0);
    CertFreeCertificateContext(c_ca);

    /* Test B: canonical UTF8String Issuer (raw MD5 differs from authroot_entry.name_md5; exercises Fix #4!) */
    BYTE amazon3_utf8[sizeof k_amazon3_subj];
    memcpy(amazon3_utf8, k_amazon3_subj, sizeof k_amazon3_subj);
    amazon3_utf8[41] = 0x0c; /* PRINTABLESTRING (0x13) -> UTF8STRING (0x0c) for CN */
    c_ca = make_cert(prov2, AT_SIGNATURE, pub, amazon3_utf8, sizeof amazon3_utf8, s_ca, l_ca, ser2, 1, ca_exts, 2);
    CHECK(c_ca != NULL, "built UTF8String-issuer CA cert B");
    extra = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    CertAddCertificateContextToStore(extra, c_leaf, CERT_STORE_ADD_ALWAYS, NULL);
    CertAddCertificateContextToStore(extra, c_ca, CERT_STORE_ADD_ALWAYS, NULL);
    CertAddCertificateContextToStore(extra, c_cross, CERT_STORE_ADD_ALWAYS, NULL);
    ch = NULL;
    CHECK(CertGetCertificateChain(NULL, c_leaf, NULL, extra, &cp, CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL, NULL, &ch) && ch,
          "cross-signed chain B built");
    if (ch) {
        DWORD cerr = ch->TrustStatus.dwErrorStatus;
        DWORD n = ch->rgpChain[0]->cElement;
        DWORD top_info = ch->rgpChain[0]->rgpElement[n - 1]->TrustStatus.dwInfoStatus;
        CHECK(n == 3 && !(cerr & CERT_TRUST_IS_PARTIAL_CHAIN) && (top_info & CERT_TRUST_IS_SELF_SIGNED),
              "AION2 canonical-UTF8 cross-signed chain B resolved to self-signed authroot (n=%lu err=%#lx top_info=%#lx)", n, cerr, top_info);
        CertFreeCertificateChain(ch);
    }
    CertCloseStore(extra, 0);
    CertFreeCertificateContext(c_leaf);
    CertFreeCertificateContext(c_ca);
    CertFreeCertificateContext(c_cross);

    /* Test C: Name Constraints (2.5.29.30, critical) with legacy SAN OID 2.5.29.7, URL user:pass@host (#6), and policy fail-closed (#1) */
    /* Permitted: DNS:example.org + URI:example.org => 30 20 a0 1e (30 0d 82 0b "example.org") (30 0d 86 0b "example.org") */
    static const BYTE nc_der[] = {
        0x30, 0x20, 0xa0, 0x1e,
        0x30, 0x0d, 0x82, 0x0b, 'e','x','a','m','p','l','e','.','o','r','g',
        0x30, 0x0d, 0x86, 0x0b, 'e','x','a','m','p','l','e','.','o','r','g'
    };
    CERT_EXTENSION root_nc_exts[2] = {
        { (LPSTR)szOID_BASIC_CONSTRAINTS2, TRUE, { bc_len, bc_der } },
        { (LPSTR)szOID_NAME_CONSTRAINTS, TRUE, { sizeof nc_der, (BYTE *)nc_der } },
    };
    PCCERT_CONTEXT nc_root = make_cert(prov, AT_SIGNATURE, pub, s_ca, l_ca, s_ca, l_ca, ser1, 1, root_nc_exts, 2);
    static const BYTE san_ok[]  = { 0x30, 0x11, 0x82, 0x0f, 's','u','b','.','e','x','a','m','p','l','e','.','o','r','g' };
    static const BYTE san_bad[] = { 0x30, 0x09, 0x82, 0x07, 'b','a','d','.','c','o','m' };
    static const BYTE san_nul[] = { 0x30, 0x12, 0x82, 0x10, 'e','x','a','m','p','l','e','.','o','r','g',0,'e','v','i','l' };
    /* #6: URI with user:pass@evil.com must extract host=evil.com, NOT user */
    static const BYTE san_url[] = { 0x30, 0x22, 0x86, 0x20,
        'h','t','t','p','s',':','/','/','u','s','e','r',':','p','a','s','s','@','e','v','i','l','.','c','o','m','/','p','a','t','h','1' };
    CERT_EXTENSION ext_ok  = { (LPSTR)szOID_SUBJECT_ALT_NAME, FALSE, { sizeof san_ok,  (BYTE *)san_ok  } };
    CERT_EXTENSION ext_bad = { (LPSTR)szOID_SUBJECT_ALT_NAME, FALSE, { sizeof san_bad, (BYTE *)san_bad } };
    CERT_EXTENSION ext_nul = { (LPSTR)szOID_SUBJECT_ALT_NAME, FALSE, { sizeof san_nul, (BYTE *)san_nul } };
    CERT_EXTENSION ext_url = { (LPSTR)szOID_SUBJECT_ALT_NAME2, FALSE, { sizeof san_url, (BYTE *)san_url } };
    PCCERT_CONTEXT l_ok  = make_cert(prov, AT_SIGNATURE, pub, s_ca, l_ca, s_leaf, l_leaf, ser2, 1, &ext_ok, 1);
    PCCERT_CONTEXT l_bad = make_cert(prov, AT_SIGNATURE, pub, s_ca, l_ca, s_leaf, l_leaf, ser2, 1, &ext_bad, 1);
    PCCERT_CONTEXT l_nul = make_cert(prov, AT_SIGNATURE, pub, s_ca, l_ca, s_leaf, l_leaf, ser2, 1, &ext_nul, 1);
    PCCERT_CONTEXT l_url = make_cert(prov, AT_SIGNATURE, pub, s_ca, l_ca, s_leaf, l_leaf, ser2, 1, &ext_url, 1);
    CHECK(nc_root && l_ok && l_bad && l_nul && l_url, "built NameConstraints test certs");

    HCERTSTORE ncs = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    CertAddCertificateContextToStore(ncs, nc_root, CERT_STORE_ADD_ALWAYS, NULL);
    CERT_CHAIN_POLICY_PARA pp = { sizeof pp, CERT_CHAIN_POLICY_ALLOW_UNKNOWN_CA_FLAG, NULL };
    CERT_CHAIN_POLICY_STATUS ps = { sizeof ps, 0, 0, 0, NULL };

    ch = NULL;
    CHECK(CertGetCertificateChain(NULL, l_ok, NULL, ncs, &cp, 0, NULL, &ch) && ch, "NC ok chain");
    if (ch) {
        CHECK(!(ch->TrustStatus.dwErrorStatus & (CERT_TRUST_HAS_NOT_PERMITTED_NAME_CONSTRAINT | CERT_TRUST_HAS_NOT_SUPPORTED_CRITICAL_EXT)) &&
              (ch->TrustStatus.dwInfoStatus & CERT_TRUST_HAS_VALID_NAME_CONSTRAINTS),
              "NC permitted sub.example.org valid (err=%#lx info=%#lx)", ch->TrustStatus.dwErrorStatus, ch->TrustStatus.dwInfoStatus);
        memset(&ps, 0, sizeof ps); ps.cbSize = sizeof ps;
        CHECK(CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_BASE, ch, &pp, &ps) && ps.dwError == 0,
              "NC ok passes BASE policy (dwError=%#lx)", ps.dwError);
        CertFreeCertificateChain(ch);
    }
    ch = NULL;
    CHECK(CertGetCertificateChain(NULL, l_bad, NULL, ncs, &cp, 0, NULL, &ch) && ch, "NC bad chain");
    if (ch) {
        CHECK((ch->TrustStatus.dwErrorStatus & CERT_TRUST_HAS_NOT_PERMITTED_NAME_CONSTRAINT) &&
              !(ch->TrustStatus.dwInfoStatus & CERT_TRUST_HAS_VALID_NAME_CONSTRAINTS),
              "NC disallowed bad.com flagged NOT_PERMITTED (err=%#lx)", ch->TrustStatus.dwErrorStatus);
        memset(&ps, 0, sizeof ps); ps.cbSize = sizeof ps;
        CHECK(CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_BASE, ch, &pp, &ps) && ps.dwError == (DWORD)CERT_E_INVALID_NAME,
              "NC bad fails BASE policy with CERT_E_INVALID_NAME (dwError=%#lx)", ps.dwError);
        CertFreeCertificateChain(ch);
    }
    ch = NULL;
    CHECK(CertGetCertificateChain(NULL, l_nul, NULL, ncs, &cp, 0, NULL, &ch) && ch, "NC embedded NUL chain");
    if (ch) {
        CHECK((ch->TrustStatus.dwErrorStatus & (CERT_TRUST_INVALID_NAME_CONSTRAINTS | CERT_TRUST_INVALID_EXTENSION)) ==
              (CERT_TRUST_INVALID_NAME_CONSTRAINTS | CERT_TRUST_INVALID_EXTENSION),
              "NC embedded NUL flagged INVALID_NAME_CONSTRAINTS|INVALID_EXTENSION (err=%#lx)", ch->TrustStatus.dwErrorStatus);
        memset(&ps, 0, sizeof ps); ps.cbSize = sizeof ps;
        CHECK(CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_BASE, ch, &pp, &ps) && ps.dwError == (DWORD)CERT_E_INVALID_NAME,
              "NC embedded NUL fails BASE policy with CERT_E_INVALID_NAME (dwError=%#lx)", ps.dwError);
        CertFreeCertificateChain(ch);
    }
    ch = NULL;
    CHECK(CertGetCertificateChain(NULL, l_url, NULL, ncs, &cp, 0, NULL, &ch) && ch, "NC URL user:pass@evil.com chain");
    if (ch) {
        CHECK((ch->TrustStatus.dwErrorStatus & CERT_TRUST_HAS_NOT_PERMITTED_NAME_CONSTRAINT) != 0,
              "NC URL user:pass@evil.com flagged NOT_PERMITTED (err=%#lx)", ch->TrustStatus.dwErrorStatus);
        memset(&ps, 0, sizeof ps); ps.cbSize = sizeof ps;
        CHECK(CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_BASE, ch, &pp, &ps) && ps.dwError == (DWORD)CERT_E_INVALID_NAME,
              "NC URL user:pass@evil.com fails BASE policy with CERT_E_INVALID_NAME (dwError=%#lx)", ps.dwError);
        CertFreeCertificateChain(ch);
    }

    /* #2: Cert with Subject CN=good.test + undecodable NUL-injected SAN must NOT fall back to Subject CN */
    BYTE s_good[128]; DWORD l_good = sizeof s_good;
    CHECK(make_name(L"CN=good.test", s_good, &l_good), "make CN=good.test");
    CERT_EXTENSION ext_nul2 = { (LPSTR)szOID_SUBJECT_ALT_NAME2, FALSE, { sizeof san_nul, (BYTE *)san_nul } };
    PCCERT_CONTEXT l_cn_san = make_cert(prov, AT_SIGNATURE, pub, s_good, l_good, s_good, l_good, ser3, 1, &ext_nul2, 1);
    CHECK(l_cn_san != NULL, "built CN=good.test + NUL-SAN cert");
    if (l_cn_san) {
        ch = NULL;
        CHECK(CertGetCertificateChain(NULL, l_cn_san, NULL, NULL, &cp, 0, NULL, &ch) && ch, "CN+NUL-SAN chain");
        if (ch) {
            SSL_EXTRA_CERT_CHAIN_POLICY_PARA ssl = { { sizeof ssl }, AUTHTYPE_SERVER, 0x100 /* SECURITY_FLAG_IGNORE_UNKNOWN_CA */, (WCHAR *)L"good.test" };
            CERT_CHAIN_POLICY_PARA sp = { sizeof sp, CERT_CHAIN_POLICY_ALLOW_UNKNOWN_CA_FLAG, &ssl };
            memset(&ps, 0, sizeof ps); ps.cbSize = sizeof ps;
            CHECK(CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_SSL, ch, &sp, &ps) && ps.dwError == (DWORD)CERT_E_CN_NO_MATCH,
                  "NUL-injected SAN does NOT fall back to Subject CN=good.test (dwError=%#lx)", ps.dwError);
            CertFreeCertificateChain(ch);
        }
        CertFreeCertificateContext(l_cn_san);
    }

    CertCloseStore(ncs, 0);
    CertFreeCertificateContext(nc_root);
    CertFreeCertificateContext(l_ok);
    CertFreeCertificateContext(l_bad);
    CertFreeCertificateContext(l_nul);
    CertFreeCertificateContext(l_url);
    CryptDestroyKey(key);
    CryptDestroyKey(key2);
    CryptReleaseContext(prov, 0);
    CryptReleaseContext(prov2, 0);
    CryptAcquireContextW(&prov, L"W910ChainTest", MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_DELETEKEYSET);
    CryptAcquireContextW(&prov2, L"W910ChainTest2", MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_DELETEKEYSET);
}

int main(void)
{
    test_matrix_guards();
    test_encode_and_store_parity();
    test_aion2_cross_signed_and_nc();
    printf("wave_910: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) {
        printf("WAVE_910 OK\n");
        return 0;
    }
    return 1;
}
