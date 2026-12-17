/* Wave 1025: regression tests for Deep Audits #27 (crypt32/crypto/security/credman) and #28 (oleclip/shell_ext):
 *   CryptGet/EnumKeyIdentifierProperty for CERT_KEY_PROV_INFO_PROP_ID (a real CRYPT_KEY_PROV_INFO, not the stored
 *   blob; Enum's pvArg), handle properties never persisted; RtlEncryptMemory/RtlDecryptMemory (block mode: no
 *   C1^C2 == P1^P2, 8/16/24/32-byte round trips under flags 0/1/2/4); chain building with many same-name
 *   certificates (key-identifier match first; issuer and CRL caps per store); streamed indefinite-length
 *   CryptMsgUpdate in small pieces and split long-form headers; concurrent CryptMsgGetParam(COMPUTED_HASH); GeneralizedTime year 0000; AllocateAndInitializeSid / SetTokenInformation
 *   (TokenOwner); CredWrite CRED_PRESERVE_CREDENTIAL_BLOB; OLE clipboard CF_METAFILEPICT ownership (flush, get,
 *   release, empty); DragQueryFile/DragQueryPoint.
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <objidl.h>
#include <ole2.h>
#include <shellapi.h>
#include <shlobj.h>
#include <wincrypt.h>
#include <wincred.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, GetLastError()); \
        g_fail++; \
    } \
} while (0)

/* ------------------------------------------------------------------ key identifier properties */
static int g_enum_hits;
static BOOL WINAPI enum_cb(const CRYPT_HASH_BLOB *id, DWORD flags, void *reserved, void *arg, DWORD n, DWORD *ids, void **data, DWORD *cb)
{
    CHECK(arg == (void *)&g_enum_hits, "Enum: pvArg is the caller's");
    for (DWORD i = 0; i < n; i++) {
        if (ids[i] != CERT_KEY_PROV_INFO_PROP_ID) continue;
        const CRYPT_KEY_PROV_INFO *k = (const CRYPT_KEY_PROV_INFO *)data[i];
        CHECK(cb[i] >= sizeof *k, "Enum: size %lu", (unsigned long)cb[i]);
        CHECK(k->pwszContainerName && !wcscmp(k->pwszContainerName, L"Cont1025"), "Enum: container name");
        CHECK(k->pwszProvName && !wcscmp(k->pwszProvName, L"Prov1025"), "Enum: provider name");
        CHECK(k->dwKeySpec == AT_SIGNATURE && k->cProvParam == 1, "Enum: key spec / params");
        g_enum_hits++;
    }
    return TRUE;
}

static void test_keyid_props(void)
{
    BYTE kid_bytes[8] = { 0x10, 0x25, 0x27, 0x28, 1, 2, 3, 4 };
    CRYPT_HASH_BLOB kid = { sizeof kid_bytes, kid_bytes };
    BYTE pdata[3] = { 7, 8, 9 };
    CRYPT_KEY_PROV_PARAM pp = { 42, pdata, sizeof pdata, 0 };
    CRYPT_KEY_PROV_INFO kpi = { (LPWSTR)L"Cont1025", (LPWSTR)L"Prov1025", PROV_RSA_AES, 0, 1, &pp, AT_SIGNATURE };
    CHECK(CryptSetKeyIdentifierProperty(&kid, CERT_KEY_PROV_INFO_PROP_ID, 0, NULL, NULL, &kpi), "Set KEY_PROV_INFO");

    DWORD cb = 0;
    CHECK(CryptGetKeyIdentifierProperty(&kid, CERT_KEY_PROV_INFO_PROP_ID, 0, NULL, NULL, NULL, &cb) &&
          cb >= sizeof(CRYPT_KEY_PROV_INFO), "Get size %lu", (unsigned long)cb);
    DWORD small = sizeof(CRYPT_KEY_PROV_INFO);
    BYTE tiny[sizeof(CRYPT_KEY_PROV_INFO)];
    SetLastError(0);
    CHECK(!CryptGetKeyIdentifierProperty(&kid, CERT_KEY_PROV_INFO_PROP_ID, 0, NULL, NULL, tiny, &small) &&
          GetLastError() == ERROR_MORE_DATA && small == cb, "Get small buffer: ERROR_MORE_DATA and the size");
    BYTE *buf = (BYTE *)calloc(1, cb ? cb : 1);
    if (buf && CryptGetKeyIdentifierProperty(&kid, CERT_KEY_PROV_INFO_PROP_ID, 0, NULL, NULL, buf, &cb)) {
        const CRYPT_KEY_PROV_INFO *k = (const CRYPT_KEY_PROV_INFO *)buf;
        /* the pointers point into the caller's buffer (bug: the stored blob came back, dwProvType read as a pointer) */
        CHECK((BYTE *)k->pwszContainerName >= buf && (BYTE *)k->pwszContainerName < buf + cb &&
              !wcscmp(k->pwszContainerName, L"Cont1025"), "Get: container name");
        CHECK((BYTE *)k->pwszProvName >= buf && (BYTE *)k->pwszProvName < buf + cb &&
              !wcscmp(k->pwszProvName, L"Prov1025"), "Get: provider name");
        CHECK(k->dwProvType == PROV_RSA_AES && k->dwKeySpec == AT_SIGNATURE, "Get: type / key spec");
        CHECK(k->cProvParam == 1 && k->rgProvParam && k->rgProvParam[0].dwParam == 42 && k->rgProvParam[0].cbData == 3 &&
              !memcmp(k->rgProvParam[0].pbData, pdata, 3), "Get: rgProvParam kept");
    } else CHECK(0, "Get KEY_PROV_INFO");
    free(buf);

    g_enum_hits = 0;
    CHECK(CryptEnumKeyIdentifierProperties(&kid, CERT_KEY_PROV_INFO_PROP_ID, 0, NULL, NULL, &g_enum_hits, enum_cb), "Enum");
    CHECK(g_enum_hits == 1, "Enum: one KEY_PROV_INFO (%d)", g_enum_hits);

    /* a handle property is process-local: kept, never written to the registry */
    HCRYPTPROV fake = (HCRYPTPROV)0x1234;
    CHECK(CryptSetKeyIdentifierProperty(&kid, CERT_KEY_PROV_HANDLE_PROP_ID, 0, NULL, NULL, &fake), "Set KEY_PROV_HANDLE");
    HKEY hk = NULL;
    const WCHAR *path = L"Software\\Microsoft\\SystemCertificates\\Keys\\1025272801020304";
    CHECK(RegOpenKeyExW(HKEY_CURRENT_USER, path, 0, KEY_READ, &hk) == ERROR_SUCCESS, "Keys\\<id> exists");
    if (hk) {
        CHECK(RegQueryValueExW(hk, L"Prop_1", NULL, NULL, NULL, NULL) == ERROR_FILE_NOT_FOUND, "Prop_1 not persisted");
        CHECK(RegQueryValueExW(hk, L"Prop_2", NULL, NULL, NULL, NULL) == ERROR_SUCCESS, "Prop_2 persisted");
        RegCloseKey(hk);
    }
    CryptSetKeyIdentifierProperty(&kid, CERT_KEY_PROV_HANDLE_PROP_ID, 0, NULL, NULL, NULL);
    CryptSetKeyIdentifierProperty(&kid, CERT_KEY_PROV_INFO_PROP_ID, 0, NULL, NULL, NULL);
    SetLastError(0);
    cb = 0;
    CHECK(!CryptGetKeyIdentifierProperty(&kid, CERT_KEY_PROV_INFO_PROP_ID, 0, NULL, NULL, NULL, &cb) &&
          GetLastError() == (DWORD)CRYPT_E_NOT_FOUND, "Get after delete: CRYPT_E_NOT_FOUND");
    RegDeleteKeyW(HKEY_CURRENT_USER, path);
}

/* ------------------------------------------------------------------ RtlEncryptMemory */
typedef LONG (WINAPI *sf_t)(void *, ULONG, ULONG);
static void test_rtl_memory(void)
{
    HMODULE adv = LoadLibraryA("advapi32.dll");
    sf_t enc = (sf_t)GetProcAddress(adv, "SystemFunction040"), dec = (sf_t)GetProcAddress(adv, "SystemFunction041");
    CHECK(enc && dec, "SystemFunction040/041");
    if (!enc || !dec) return;
    static const ULONG flags[] = { 0, 1, 2, 4 }, lens[] = { 8, 16, 24, 32 };
    for (int f = 0; f < 4; f++)
        for (int l = 0; l < 4; l++) {
            BYTE p[32], b[32];
            for (int i = 0; i < 32; i++) p[i] = (BYTE)(i * 7 + l);
            memcpy(b, p, sizeof b);
            CHECK(enc(b, lens[l], flags[f]) == 0, "encrypt %lu bytes flag %lu", (unsigned long)lens[l], (unsigned long)flags[f]);
            CHECK(memcmp(b, p, lens[l]) != 0, "encrypted %lu bytes flag %lu", (unsigned long)lens[l], (unsigned long)flags[f]);
            CHECK(dec(b, lens[l], flags[f]) == 0 && !memcmp(b, p, lens[l]), "round trip %lu bytes flag %lu",
                  (unsigned long)lens[l], (unsigned long)flags[f]);
        }
    /* a block mode: two plaintexts never give C1 ^ C2 == P1 ^ P2 (bug: a fixed CFB keystream) */
    for (int f = 0; f < 4; f++)
        for (int l = 0; l < 2; l++) {
            ULONG n = l ? 16 : 8;
            BYTE p1[16], p2[16], c1[16], c2[16];
            memcpy(p1, "password-one-123", 16); memcpy(p2, "hunter2-and-more", 16);
            memcpy(c1, p1, 16); memcpy(c2, p2, 16);
            CHECK(enc(c1, n, flags[f]) == 0 && enc(c2, n, flags[f]) == 0, "encrypt pair");
            int same = 1;
            for (ULONG i = 0; i < n; i++) if ((c1[i] ^ c2[i]) != (p1[i] ^ p2[i])) same = 0;
            CHECK(!same, "C1^C2 != P1^P2 (%lu bytes, flag %lu)", (unsigned long)n, (unsigned long)flags[f]);
        }
    BYTE b[16] = { 0 };
    CHECK(enc(b, 12, 0) == (LONG)0xC000000D, "12 bytes: STATUS_INVALID_PARAMETER");
    CHECK(enc(b, 16, 8) == (LONG)0xC000000D, "flag 8: STATUS_INVALID_PARAMETER");
}

/* ------------------------------------------------------------------ certificates */
static BOOL make_name(const WCHAR *str, BYTE *buf, DWORD *len)
{
    return CertStrToNameW(X509_ASN_ENCODING, str, CERT_X500_NAME_STR, NULL, buf, len, NULL);
}
static PCCERT_CONTEXT make_cert(HCRYPTPROV prov, PCERT_PUBLIC_KEY_INFO pub, const BYTE *iss, DWORD iss_len,
                                const BYTE *subj, DWORD subj_len, BYTE serial, CERT_EXTENSION *exts, DWORD n_exts)
{
    CERT_INFO ci;
    memset(&ci, 0, sizeof ci);
    ci.dwVersion = CERT_V3;
    BYTE ser[2] = { serial, 0x25 };
    ci.SerialNumber.cbData = 2; ci.SerialNumber.pbData = ser;
    ci.SignatureAlgorithm.pszObjId = (LPSTR)szOID_RSA_SHA256RSA;
    ci.Issuer.cbData = iss_len; ci.Issuer.pbData = (BYTE *)iss;
    ci.Subject.cbData = subj_len; ci.Subject.pbData = (BYTE *)subj;
    SYSTEMTIME s1 = { 2020, 1, 0, 1, 0, 0, 0, 0 }, s2 = { 2040, 1, 0, 1, 0, 0, 0, 0 };
    SystemTimeToFileTime(&s1, &ci.NotBefore);
    SystemTimeToFileTime(&s2, &ci.NotAfter);
    ci.SubjectPublicKeyInfo = *pub;
    ci.cExtension = n_exts; ci.rgExtension = exts;
    BYTE der[4096];
    DWORD n = sizeof der;
    if (!CryptSignAndEncodeCertificate(prov, AT_SIGNATURE, X509_ASN_ENCODING, X509_CERT_TO_BE_SIGNED, &ci,
                                       &ci.SignatureAlgorithm, NULL, der, &n))
        return NULL;
    return CertCreateCertificateContext(X509_ASN_ENCODING, der, n);
}
static HCRYPTPROV g_prov1, g_prov2;
static BYTE g_pub1[1024], g_pub2[1024];
static BOOL keys(void)
{
    HCRYPTKEY k;
    DWORD n1 = sizeof g_pub1, n2 = sizeof g_pub2;
    return CryptAcquireContextW(&g_prov1, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT) &&
           CryptGenKey(g_prov1, AT_SIGNATURE, 1024u << 16, &k) && CryptDestroyKey(k) &&
           CryptAcquireContextW(&g_prov2, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT) &&
           CryptGenKey(g_prov2, AT_SIGNATURE, 1024u << 16, &k) && CryptDestroyKey(k) &&
           CryptExportPublicKeyInfo(g_prov1, AT_SIGNATURE, X509_ASN_ENCODING, (PCERT_PUBLIC_KEY_INFO)g_pub1, &n1) &&
           CryptExportPublicKeyInfo(g_prov2, AT_SIGNATURE, X509_ASN_ENCODING, (PCERT_PUBLIC_KEY_INFO)g_pub2, &n2);
}

/* many certificates with the issuer's name: the one the authority key identifier names is found (candidates are
 * capped per step, key-identifier matches first) */
static void test_chain_decoys(void)
{
    BYTE ca[256], leaf_name[256];
    DWORD ca_len = sizeof ca, leaf_len = sizeof leaf_name;
    CHECK(make_name(L"CN=Audit1025 CA", ca, &ca_len) && make_name(L"CN=Audit1025 Leaf", leaf_name, &leaf_len), "names");
    PCCERT_CONTEXT issuer = make_cert(g_prov1, (PCERT_PUBLIC_KEY_INFO)g_pub1, ca, ca_len, ca, ca_len, 1, NULL, 0);
    CHECK(issuer != NULL, "issuer");
    if (!issuer) return;
    BYTE keyid[64];
    DWORD kl = sizeof keyid;
    CHECK(CertGetCertificateContextProperty(issuer, CERT_KEY_IDENTIFIER_PROP_ID, keyid, &kl), "issuer key id");
    CERT_AUTHORITY_KEY_ID2_INFO aki;
    memset(&aki, 0, sizeof aki);
    aki.KeyId.cbData = kl; aki.KeyId.pbData = keyid;
    BYTE akid[256];
    DWORD akl = sizeof akid;
    CHECK(CryptEncodeObject(X509_ASN_ENCODING, X509_AUTHORITY_KEY_ID2, &aki, akid, &akl), "encode AKI");
    CERT_EXTENSION ext = { (LPSTR)szOID_AUTHORITY_KEY_IDENTIFIER2, FALSE, { akl, akid } };
    PCCERT_CONTEXT leaf = make_cert(g_prov1, (PCERT_PUBLIC_KEY_INFO)g_pub2, ca, ca_len, leaf_name, leaf_len, 0x77, &ext, 1);
    HCERTSTORE store = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    CHECK(leaf && store, "leaf / store");
    if (!leaf || !store) { CertFreeCertificateContext(issuer); return; }
    for (int i = 0; i < 40; i++) {   /* same name, another key: added before the real issuer */
        PCCERT_CONTEXT d = make_cert(g_prov2, (PCERT_PUBLIC_KEY_INFO)g_pub2, ca, ca_len, ca, ca_len, (BYTE)(2 + i), NULL, 0);
        CHECK(d && CertAddCertificateContextToStore(store, d, CERT_STORE_ADD_ALWAYS, NULL), "decoy %d", i);
        if (d) CertFreeCertificateContext(d);
    }
    CHECK(CertAddCertificateContextToStore(store, issuer, CERT_STORE_ADD_ALWAYS, NULL), "add issuer");
    CERT_CHAIN_PARA para;
    memset(&para, 0, sizeof para);
    para.cbSize = sizeof para;
    PCCERT_CHAIN_CONTEXT chain = NULL;
    CHECK(CertGetCertificateChain(NULL, leaf, NULL, store, &para, CERT_CHAIN_DISABLE_AUTH_ROOT_AUTO_UPDATE, NULL, &chain) && chain,
          "CertGetCertificateChain");
    if (chain) {
        PCERT_SIMPLE_CHAIN s = chain->rgpChain[0];
        CHECK(s->cElement == 2 && CertCompareCertificate(X509_ASN_ENCODING, s->rgpElement[1]->pCertContext->pCertInfo, issuer->pCertInfo),
              "the AKI-named issuer (%lu elements)", (unsigned long)s->cElement);
        CHECK(!(s->rgpElement[0]->TrustStatus.dwErrorStatus & CERT_TRUST_IS_NOT_SIGNATURE_VALID), "leaf signature valid");
        CertFreeCertificateChain(chain);
    }
    CertCloseStore(store, 0);
    CertFreeCertificateContext(leaf);
    CertFreeCertificateContext(issuer);
}

static BOOL add_crl(HCERTSTORE store, HCRYPTPROV prov, const BYTE *iss, DWORD iss_len, const CRYPT_INTEGER_BLOB *revoked, WORD sec)
{
    CRL_INFO ci;
    memset(&ci, 0, sizeof ci);
    ci.dwVersion = CRL_V2;
    ci.SignatureAlgorithm.pszObjId = (LPSTR)szOID_RSA_SHA256RSA;
    ci.Issuer.cbData = iss_len; ci.Issuer.pbData = (BYTE *)iss;
    SYSTEMTIME s1 = { 2021, 1, 0, 1, 0, 0, sec, 0 }, s2 = { 2040, 1, 0, 1, 0, 0, 0, 0 };
    SystemTimeToFileTime(&s1, &ci.ThisUpdate);
    SystemTimeToFileTime(&s2, &ci.NextUpdate);
    CRL_ENTRY e;
    memset(&e, 0, sizeof e);
    if (revoked) { e.SerialNumber = *revoked; e.RevocationDate = ci.ThisUpdate; ci.cCRLEntry = 1; ci.rgCRLEntry = &e; }
    BYTE der[2048];
    DWORD n = sizeof der;
    return CryptSignAndEncodeCertificate(prov, AT_SIGNATURE, X509_ASN_ENCODING, X509_CERT_CRL_TO_BE_SIGNED, &ci,
                                         &ci.SignatureAlgorithm, NULL, der, &n) &&
           CertAddEncodedCRLToStore(store, X509_ASN_ENCODING, der, n, CERT_STORE_ADD_ALWAYS, NULL);
}

/* the caps are per store: decoys in the caller's store hide neither the issuer in the root store (no AKI: name
 * matches only) nor the CA's real CRL in a later store (junk CRLs with the CA's name and a bad signature) */
static void test_per_store_caps(void)
{
    BYTE ca[256], leaf_name[256];
    DWORD ca_len = sizeof ca, leaf_len = sizeof leaf_name;
    CHECK(make_name(L"CN=Audit1025 Store CA", ca, &ca_len) && make_name(L"CN=Audit1025 Store Leaf", leaf_name, &leaf_len), "names");
    PCCERT_CONTEXT issuer = make_cert(g_prov1, (PCERT_PUBLIC_KEY_INFO)g_pub1, ca, ca_len, ca, ca_len, 1, NULL, 0);
    PCCERT_CONTEXT leaf = make_cert(g_prov1, (PCERT_PUBLIC_KEY_INFO)g_pub2, ca, ca_len, leaf_name, leaf_len, 0x78, NULL, 0);
    HCERTSTORE decoys = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL), root = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    CHECK(issuer && leaf && decoys && root, "certs / stores");
    if (!issuer || !leaf || !decoys || !root) goto out;
    for (int i = 0; i < 20; i++) {
        PCCERT_CONTEXT d = make_cert(g_prov2, (PCERT_PUBLIC_KEY_INFO)g_pub2, ca, ca_len, ca, ca_len, (BYTE)(2 + i), NULL, 0);
        CHECK(d && CertAddCertificateContextToStore(decoys, d, CERT_STORE_ADD_ALWAYS, NULL), "decoy %d", i);
        if (d) CertFreeCertificateContext(d);
        CHECK(add_crl(decoys, g_prov2, ca, ca_len, NULL, (WORD)i), "junk CRL %d", i);
    }
    CHECK(CertAddCertificateContextToStore(root, issuer, CERT_STORE_ADD_ALWAYS, NULL), "add root");
    CERT_CHAIN_ENGINE_CONFIG cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.cbSize = sizeof cfg;
    cfg.hExclusiveRoot = root;
    HCERTCHAINENGINE eng = NULL;
    CHECK(CertCreateCertificateChainEngine(&cfg, &eng), "engine");
    CERT_CHAIN_PARA para;
    memset(&para, 0, sizeof para);
    para.cbSize = sizeof para;
    PCCERT_CHAIN_CONTEXT chain = NULL;
    CHECK(eng && CertGetCertificateChain(eng, leaf, NULL, decoys, &para, 0, NULL, &chain) && chain, "chain over 20 decoys");
    if (chain) {
        PCERT_SIMPLE_CHAIN s = chain->rgpChain[0];
        CHECK(s->cElement == 2 && CertCompareCertificate(X509_ASN_ENCODING, s->rgpElement[1]->pCertContext->pCertInfo, issuer->pCertInfo),
              "the root-store issuer past 20 name decoys (%lu elements)", (unsigned long)s->cElement);
        CertFreeCertificateChain(chain);
    }
    if (eng) CertFreeCertificateChainEngine(eng);
    CHECK(add_crl(root, g_prov1, ca, ca_len, &leaf->pCertInfo->SerialNumber, 0), "real CRL");
    CERT_REVOCATION_PARA rp;
    memset(&rp, 0, sizeof rp);
    rp.cbSize = sizeof rp;
    rp.pIssuerCert = issuer;
    rp.cCertStore = 1; rp.rgCertStore = &root;
    rp.hCrlStore = decoys;   /* searched first */
    CERT_REVOCATION_STATUS st;
    memset(&st, 0, sizeof st);
    st.cbSize = sizeof st;
    void *ctx = (void *)leaf;
    BOOL ok = CertVerifyRevocation(X509_ASN_ENCODING, CERT_CONTEXT_REVOCATION_TYPE, 1, &ctx, 0, &rp, &st);
    CHECK(!ok && st.dwError == (DWORD)CRYPT_E_REVOKED, "revoked past 20 junk CRLs (ok %d, error 0x%lx)", ok, (unsigned long)st.dwError);
out:
    if (decoys) CertCloseStore(decoys, 0);
    if (root) CertCloseStore(root, 0);
    if (leaf) CertFreeCertificateContext(leaf);
    if (issuer) CertFreeCertificateContext(issuer);
}

/* ------------------------------------------------------------------ CryptMsg */
static size_t put(BYTE *o, const void *d, size_t n) { memcpy(o, d, n); return n; }
static BOOL WINAPI stream_out(const void *arg, BYTE *d, DWORD n, BOOL final) { return TRUE; }

/* a degenerate SignedData, indefinite lengths throughout (certificates too), fed a few bytes at a time */
static void test_cmsg_indefinite(PCCERT_CONTEXT cert)
{
    enum { NCERT = 60 };
    size_t cap = 64 + NCERT * (cert->cbCertEncoded + 4);
    BYTE *m = (BYTE *)malloc(cap);
    if (!m) return;
    static const BYTE oid_signed[] = { 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02 };
    static const BYTE head_sd[] = { 0x02, 0x01, 0x01, 0x31, 0x00, 0x30, 0x0B, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01 };
    static const BYTE indef_seq[] = { 0x30, 0x80 }, indef_a0[] = { 0xA0, 0x80 }, eoc[] = { 0, 0 }, empty_set[] = { 0x31, 0x00 };
    size_t n = 0;
    n += put(m + n, indef_seq, 2); n += put(m + n, oid_signed, sizeof oid_signed);
    n += put(m + n, indef_a0, 2); n += put(m + n, indef_seq, 2); n += put(m + n, head_sd, sizeof head_sd);
    n += put(m + n, indef_a0, 2);
    for (int i = 0; i < NCERT; i++) n += put(m + n, cert->pbCertEncoded, cert->cbCertEncoded);
    n += put(m + n, eoc, 2);
    n += put(m + n, empty_set, 2);
    n += put(m + n, eoc, 2); n += put(m + n, eoc, 2); n += put(m + n, eoc, 2);
    for (int streamed = 0; streamed < 2; streamed++) {
        CMSG_STREAM_INFO si = { CMSG_INDEFINITE_LENGTH, (PFN_CMSG_STREAM_OUTPUT)stream_out, NULL };
        HCRYPTMSG h = CryptMsgOpenToDecode(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, 0, 0, NULL, streamed ? &si : NULL);
        CHECK(h != NULL, "OpenToDecode");
        if (!h) continue;
        BOOL ok = TRUE;
        if (streamed) {
            for (size_t at = 0; ok && at < n; at += 7) {
                size_t k = n - at < 7 ? n - at : 7;
                ok = CryptMsgUpdate(h, m + at, (DWORD)k, at + k == n);
            }
        } else {
            ok = CryptMsgUpdate(h, m, (DWORD)n, TRUE);
        }
        CHECK(ok, "Update (streamed %d)", streamed);
        DWORD count = 0, cl = sizeof count;
        CHECK(CryptMsgGetParam(h, CMSG_CERT_COUNT_PARAM, 0, &count, &cl) && count == NCERT, "cert count %lu (streamed %d)",
              (unsigned long)count, streamed);
        BYTE *c = (BYTE *)malloc(cert->cbCertEncoded);
        cl = cert->cbCertEncoded;
        CHECK(c && CryptMsgGetParam(h, CMSG_CERT_PARAM, NCERT - 1, c, &cl) && cl == cert->cbCertEncoded &&
              !memcmp(c, cert->pbCertEncoded, cl), "last cert intact (streamed %d)", streamed);
        free(c);
        CryptMsgClose(h);
    }
    /* an update ending inside a certificate's long-form header (30 | 82 LL LL, 30 82 | LL LL, 30 82 LL | LL), at the
     * first certificate and at the second (resumed scan), waits for the rest instead of failing CORRUPT */
    size_t certs_at = 2 + sizeof oid_signed + 2 + 2 + sizeof head_sd + 2;
    CHECK(m[certs_at] == 0x30 && m[certs_at + 1] == 0x82, "long-form certificate header");
    for (int second = 0; second < 2; second++)
        for (size_t cut = 1; cut <= 3; cut++) {
            size_t at = certs_at + (second ? cert->cbCertEncoded : 0) + cut;
            CMSG_STREAM_INFO si = { CMSG_INDEFINITE_LENGTH, (PFN_CMSG_STREAM_OUTPUT)stream_out, NULL };
            HCRYPTMSG h = CryptMsgOpenToDecode(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, 0, 0, NULL, &si);
            CHECK(h != NULL, "OpenToDecode");
            if (!h) continue;
            BOOL ok = CryptMsgUpdate(h, m, (DWORD)at, FALSE);
            CHECK(ok, "update up to a split header (cert %d, cut %u)", second, (unsigned)cut);
            ok = ok && CryptMsgUpdate(h, m + at, (DWORD)(n - at), TRUE);
            CHECK(ok, "rest after a split header (cert %d, cut %u)", second, (unsigned)cut);
            DWORD count = 0, cl = sizeof count;
            CHECK(ok && CryptMsgGetParam(h, CMSG_CERT_COUNT_PARAM, 0, &count, &cl) && count == NCERT,
                  "cert count %lu after a split header", (unsigned long)count);
            CryptMsgClose(h);
        }
    /* a broken end-of-contents (00 01) inside the certificate set still fails */
    size_t bad = n - 10;   /* the set's EOC: before 31 00 and three EOCs */
    CHECK(m[bad] == 0 && m[bad + 1] == 0, "layout");
    m[bad + 1] = 1;
    CMSG_STREAM_INFO si_bad = { CMSG_INDEFINITE_LENGTH, (PFN_CMSG_STREAM_OUTPUT)stream_out, NULL };
    HCRYPTMSG h = CryptMsgOpenToDecode(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, 0, 0, NULL, &si_bad);
    BOOL ok = TRUE;
    for (size_t at = 0; h && ok && at < n; at += 7) {
        size_t k = n - at < 7 ? n - at : 7;
        ok = CryptMsgUpdate(h, m + at, (DWORD)k, at + k == n);
    }
    CHECK(h && !ok, "broken EOC fails");
    if (h) CryptMsgClose(h);
    free(m);
}

struct gp_arg { HCRYPTMSG h; HANDLE go; BYTE out[64]; DWORD len; };
static DWORD WINAPI gp_thread(void *p)
{
    struct gp_arg *a = (struct gp_arg *)p;
    WaitForSingleObject(a->go, INFINITE);
    a->len = sizeof a->out;
    if (!CryptMsgGetParam(a->h, CMSG_COMPUTED_HASH_PARAM, 0, a->out, &a->len)) a->len = 0;
    return 0;
}
/* CryptMsgGetParam from several threads at once: the signer's digest is finished once, under the message's lock */
static void test_cmsg_concurrent(PCCERT_CONTEXT cert)
{
    CMSG_SIGNER_ENCODE_INFO s;
    memset(&s, 0, sizeof s);
    s.cbSize = sizeof s; s.pCertInfo = cert->pCertInfo; s.hCryptProv = g_prov1; s.dwKeySpec = AT_SIGNATURE;
    s.HashAlgorithm.pszObjId = (LPSTR)szOID_NIST_sha256;
    CMSG_SIGNED_ENCODE_INFO si;
    memset(&si, 0, sizeof si);
    si.cbSize = sizeof si; si.cSigners = 1; si.rgSigners = &s;
    HCRYPTMSG e = CryptMsgOpenToEncode(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, CMSG_SIGNED, &si, NULL, NULL);
    static const BYTE content[] = "audit 27 concurrent CryptMsgGetParam";
    BYTE enc[4096];
    DWORD el = sizeof enc;
    CHECK(e && CryptMsgUpdate(e, content, sizeof content, TRUE) && CryptMsgGetParam(e, CMSG_CONTENT_PARAM, 0, enc, &el), "encode signed");
    if (e) CryptMsgClose(e);
    BYTE want[32];
    DWORD wl = sizeof want;
    CHECK(CryptHashCertificate2(L"SHA256", 0, NULL, content, sizeof content, want, &wl), "sha256");
    for (int round = 0; round < 40; round++) {
        HCRYPTMSG h = CryptMsgOpenToDecode(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, 0, 0, NULL, NULL);
        if (!h || !CryptMsgUpdate(h, enc, el, TRUE)) { CHECK(0, "decode signed"); if (h) CryptMsgClose(h); return; }
        struct gp_arg a[4];
        HANDLE t[4], go = CreateEventW(NULL, TRUE, FALSE, NULL);
        for (int i = 0; i < 4; i++) { a[i].h = h; a[i].go = go; t[i] = CreateThread(NULL, 0, gp_thread, &a[i], 0, NULL); }
        SetEvent(go);
        WaitForMultipleObjects(4, t, TRUE, INFINITE);
        for (int i = 0; i < 4; i++) {
            CHECK(a[i].len == 32 && !memcmp(a[i].out, want, 32), "round %d thread %d: the content's SHA-256", round, i);
            CloseHandle(t[i]);
        }
        CloseHandle(go);
        CryptMsgClose(h);
    }
}

/* ------------------------------------------------------------------ ASN.1 time */
static void test_asn1_year0(void)
{
    static const BYTE y0[] = { 0x18, 0x0F, '0', '0', '0', '0', '0', '1', '0', '1', '0', '0', '0', '0', '0', '0', 'Z' };
    static const BYTE y1600[] = { 0x18, 0x0F, '1', '6', '0', '0', '1', '2', '3', '1', '2', '3', '5', '9', '5', '9', 'Z' };
    static const BYTE y1601[] = { 0x18, 0x0F, '1', '6', '0', '1', '0', '1', '0', '1', '0', '0', '0', '0', '0', '0', 'Z' };
    FILETIME ft;
    DWORD n = sizeof ft;
    SetLastError(0);
    CHECK(!CryptDecodeObject(X509_ASN_ENCODING, X509_CHOICE_OF_TIME, y0, sizeof y0, 0, &ft, &n) &&
          GetLastError() == (DWORD)CRYPT_E_BAD_ENCODE, "year 0000: CRYPT_E_BAD_ENCODE (Win11 26100)");
    n = sizeof ft;
    SetLastError(0);
    CHECK(!CryptDecodeObject(X509_ASN_ENCODING, X509_CHOICE_OF_TIME, y1600, sizeof y1600, 0, &ft, &n) &&
          GetLastError() == (DWORD)CRYPT_E_BAD_ENCODE, "year 1600: CRYPT_E_BAD_ENCODE");
    n = sizeof ft;
    CHECK(CryptDecodeObject(X509_ASN_ENCODING, X509_CHOICE_OF_TIME, y1601, sizeof y1601, 0, &ft, &n) &&
          ft.dwLowDateTime == 0 && ft.dwHighDateTime == 0, "1601-01-01: FILETIME 0");
}

/* ------------------------------------------------------------------ security / credman */
static void test_security(void)
{
    SID_IDENTIFIER_AUTHORITY nt = SECURITY_NT_AUTHORITY;
    PSID sid = NULL;
    CHECK(AllocateAndInitializeSid(&nt, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &sid) &&
          sid && IsValidSid(sid), "AllocateAndInitializeSid");
    if (sid) FreeSid(sid);
    sid = NULL;
    SetLastError(0);
    CHECK(!AllocateAndInitializeSid(&nt, 9, 0, 0, 0, 0, 0, 0, 0, 0, &sid) && GetLastError() == ERROR_INVALID_SID,
          "9 sub-authorities: ERROR_INVALID_SID");

    HANDLE tok = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_ADJUST_DEFAULT, &tok), "OpenProcessToken");
    if (!tok) return;
    BYTE ub[256];
    DWORD n = sizeof ub;
    if (GetTokenInformation(tok, TokenUser, ub, n, &n)) {
        TOKEN_OWNER o = { ((TOKEN_USER *)ub)->User.Sid };
        CHECK(SetTokenInformation(tok, TokenOwner, &o, sizeof o), "TokenOwner = the user");
        SID_IDENTIFIER_AUTHORITY world = SECURITY_WORLD_SID_AUTHORITY;
        PSID everyone = NULL;
        AllocateAndInitializeSid(&world, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &everyone);
        o.Owner = everyone;
        SetLastError(0);
        CHECK(!SetTokenInformation(tok, TokenOwner, &o, sizeof o) && GetLastError() == ERROR_INVALID_OWNER, "TokenOwner = Everyone");
        FreeSid(everyone);
    } else CHECK(0, "TokenUser");
    CloseHandle(tok);
}

static void test_cred_preserve(void)
{
    CREDENTIALW c;
    memset(&c, 0, sizeof c);
    c.Type = CRED_TYPE_GENERIC; c.TargetName = (LPWSTR)L"titania-wave-1025"; c.Persist = CRED_PERSIST_LOCAL_MACHINE;
    c.UserName = (LPWSTR)L"user1025";
    c.CredentialBlob = (BYTE *)"first-secret"; c.CredentialBlobSize = 12;
    CHECK(CredWriteW(&c, 0), "CredWrite");
    c.CredentialBlob = (BYTE *)"other"; c.CredentialBlobSize = 5;
    c.Comment = (LPWSTR)L"updated";
    CHECK(CredWriteW(&c, CRED_PRESERVE_CREDENTIAL_BLOB), "CredWrite PRESERVE");
    PCREDENTIALW r = NULL;
    CHECK(CredReadW(L"titania-wave-1025", CRED_TYPE_GENERIC, 0, &r) && r, "CredRead");
    if (r) {
        CHECK(r->CredentialBlobSize == 12 && !memcmp(r->CredentialBlob, "first-secret", 12), "the stored blob kept");
        CHECK(r->Comment && !wcscmp(r->Comment, L"updated"), "the rest updated");
        CredFree(r);
    }
    CredDeleteW(L"titania-wave-1025", CRED_TYPE_GENERIC, 0);
}

/* ------------------------------------------------------------------ OLE clipboard: CF_METAFILEPICT */
static HMETAFILE g_mf;
static HGLOBAL new_mfpict(void)
{
    HGLOBAL g = GlobalAlloc(GMEM_MOVEABLE, sizeof(METAFILEPICT));
    METAFILEPICT *p = g ? (METAFILEPICT *)GlobalLock(g) : NULL;
    if (!p) { if (g) GlobalFree(g); return NULL; }
    p->mm = MM_ANISOTROPIC; p->xExt = 100; p->yExt = 100; p->hMF = CopyMetaFileW(g_mf, NULL);
    GlobalUnlock(g);
    return g;
}
typedef struct { IDataObject iface; LONG refs; } mfobj;
static HRESULT WINAPI mf_qi(IDataObject *t, REFIID riid, void **out)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDataObject)) { *out = t; IDataObject_AddRef(t); return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mf_addref(IDataObject *t) { return InterlockedIncrement(&((mfobj *)t)->refs); }
static ULONG WINAPI mf_release(IDataObject *t) { return InterlockedDecrement(&((mfobj *)t)->refs); }
static HRESULT WINAPI mf_getdata(IDataObject *t, FORMATETC *f, STGMEDIUM *m)
{
    if (f->cfFormat != CF_METAFILEPICT || !(f->tymed & TYMED_MFPICT)) return DV_E_FORMATETC;
    m->tymed = TYMED_MFPICT; m->hMetaFilePict = new_mfpict(); m->pUnkForRelease = NULL;
    return m->hMetaFilePict ? S_OK : E_OUTOFMEMORY;
}
static HRESULT WINAPI mf_getdatahere(IDataObject *t, FORMATETC *f, STGMEDIUM *m) { return E_NOTIMPL; }
static HRESULT WINAPI mf_querygetdata(IDataObject *t, FORMATETC *f)
{
    return f->cfFormat == CF_METAFILEPICT && (f->tymed & TYMED_MFPICT) ? S_OK : DV_E_FORMATETC;
}
static HRESULT WINAPI mf_canon(IDataObject *t, FORMATETC *in, FORMATETC *out) { return E_NOTIMPL; }
static HRESULT WINAPI mf_setdata(IDataObject *t, FORMATETC *f, STGMEDIUM *m, BOOL rel) { return E_NOTIMPL; }
static HRESULT WINAPI mf_enum(IDataObject *t, DWORD dir, IEnumFORMATETC **out)
{
    static FORMATETC fe = { CF_METAFILEPICT, NULL, DVASPECT_CONTENT, -1, TYMED_MFPICT };
    if (dir != DATADIR_GET) return E_NOTIMPL;
    return SHCreateStdEnumFmtEtc(1, &fe, out);
}
static HRESULT WINAPI mf_dadvise(IDataObject *t, FORMATETC *f, DWORD a, IAdviseSink *s, DWORD *c) { return OLE_E_ADVISENOTSUPPORTED; }
static HRESULT WINAPI mf_dunadvise(IDataObject *t, DWORD c) { return OLE_E_ADVISENOTSUPPORTED; }
static HRESULT WINAPI mf_enumadvise(IDataObject *t, IEnumSTATDATA **e) { return OLE_E_ADVISENOTSUPPORTED; }
static IDataObjectVtbl mf_vtbl = { mf_qi, mf_addref, mf_release, mf_getdata, mf_getdatahere, mf_querygetdata, mf_canon,
                                   mf_setdata, mf_enum, mf_dadvise, mf_dunadvise, mf_enumadvise };

/* the clipboard's CF_METAFILEPICT still has a live metafile */
static BOOL clip_mf_alive(void)
{
    BOOL ok = FALSE;
    if (!OpenClipboard(NULL)) return FALSE;
    HANDLE h = GetClipboardData(CF_METAFILEPICT);
    METAFILEPICT *p = h ? (METAFILEPICT *)GlobalLock(h) : NULL;
    if (p) { ok = p->hMF && GetMetaFileBitsEx(p->hMF, 0, NULL) > 0; GlobalUnlock(h); }
    CloseClipboard();
    return ok;
}
static void test_ole_mfpict(void)
{
    HDC dc = CreateMetaFileW(NULL);
    Rectangle(dc, 0, 0, 10, 10);
    g_mf = CloseMetaFile(dc);
    CHECK(g_mf != NULL, "metafile");
    if (!g_mf) return;
    mfobj obj = { { &mf_vtbl }, 1 };
    CHECK(OleSetClipboard(&obj.iface) == S_OK, "OleSetClipboard");
    CHECK(OleFlushClipboard() == S_OK, "OleFlushClipboard");
    /* bug: the rendered block shared the source's metafile, which ReleaseStgMedium then deleted */
    CHECK(clip_mf_alive(), "rendered CF_METAFILEPICT keeps its metafile");

    IDataObject *d = NULL;
    CHECK(OleGetClipboard(&d) == S_OK && d, "OleGetClipboard");
    if (d) {
        FORMATETC f = { CF_METAFILEPICT, NULL, DVASPECT_CONTENT, -1, TYMED_MFPICT };
        STGMEDIUM m;
        memset(&m, 0, sizeof m);
        HRESULT hr = IDataObject_GetData(d, &f, &m);
        CHECK(hr == S_OK && m.tymed == TYMED_MFPICT && m.hMetaFilePict, "GetData(CF_METAFILEPICT): %#lx", (unsigned long)hr);
        if (hr == S_OK) {
            METAFILEPICT *p = (METAFILEPICT *)GlobalLock(m.hMetaFilePict);
            CHECK(p && p->hMF && GetMetaFileBitsEx(p->hMF, 0, NULL) > 0, "the copy's metafile");
            if (p) GlobalUnlock(m.hMetaFilePict);
            ReleaseStgMedium(&m);
            /* bug: the caller's release deleted the clipboard's own metafile */
            CHECK(clip_mf_alive(), "after ReleaseStgMedium the clipboard's metafile lives");
        }
        IDataObject_Release(d);
    }
    CHECK(OpenClipboard(NULL) && EmptyClipboard(), "EmptyClipboard");
    CloseClipboard();
    CHECK(GetMetaFileBitsEx(g_mf, 0, NULL) > 0, "the source metafile untouched");
    DeleteMetaFile(g_mf);
}

/* ------------------------------------------------------------------ DragQueryFile */
static void test_dragquery(void)
{
    enum { N = 4000 };
    size_t chars = 0;
    WCHAR tmp[64];
    for (int i = 0; i < N; i++) chars += (size_t)swprintf(tmp, 64, L"C:\\dir\\file%d.txt", i) + 1;
    HGLOBAL g = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, sizeof(DROPFILES) + (chars + 1) * sizeof(WCHAR));
    DROPFILES *df = g ? (DROPFILES *)GlobalLock(g) : NULL;
    CHECK(df != NULL, "HDROP");
    if (!df) return;
    df->pFiles = sizeof(DROPFILES); df->pt.x = 12; df->pt.y = 34; df->fNC = FALSE; df->fWide = TRUE;
    WCHAR *w = (WCHAR *)(df + 1);
    for (int i = 0; i < N; i++) w += swprintf(w, 64, L"C:\\dir\\file%d.txt", i) + 1;
    GlobalUnlock(g);
    HDROP h = (HDROP)g;
    CHECK(DragQueryFileW(h, 0xFFFFFFFF, NULL, 0) == N, "count");
    CHECK(DragQueryFileA(h, 0xFFFFFFFF, NULL, 0) == N, "count (A)");
    int bad = 0;
    for (int i = 0; i < N; i++) {
        WCHAR want[64], got[64];
        UINT n = (UINT)swprintf(want, 64, L"C:\\dir\\file%d.txt", i);
        if (DragQueryFileW(h, i, NULL, 0) != n || DragQueryFileW(h, i, got, 64) != n || wcscmp(got, want)) bad++;
    }
    CHECK(!bad, "every file (%d wrong)", bad);
    char a[64];
    CHECK(DragQueryFileA(h, 1, a, sizeof a) == 16 && !strcmp(a, "C:\\dir\\file1.txt"), "A copy");
    WCHAR t[4];
    CHECK(DragQueryFileW(h, 2, t, 4) == 3 && !wcscmp(t, L"C:\\"), "truncated copy");
    CHECK(DragQueryFileW(h, N, t, 4) == 0, "past the end: 0");
    POINT pt = { 0, 0 };
    CHECK(DragQueryPoint(h, &pt) && pt.x == 12 && pt.y == 34, "DragQueryPoint");
    DragFinish(h);
}

int main(void)
{
    OleInitialize(NULL);
    test_keyid_props();
    test_rtl_memory();
    test_asn1_year0();
    test_security();
    test_cred_preserve();
    if (keys()) {
        test_chain_decoys();
        test_per_store_caps();
        BYTE nm[256];
        DWORD nl = sizeof nm;
        make_name(L"CN=Audit1025 Signer", nm, &nl);
        PCCERT_CONTEXT c = make_cert(g_prov1, (PCERT_PUBLIC_KEY_INFO)g_pub1, nm, nl, nm, nl, 0x42, NULL, 0);
        CHECK(c != NULL, "signer cert");
        if (c) { test_cmsg_indefinite(c); test_cmsg_concurrent(c); CertFreeCertificateContext(c); }
    } else CHECK(0, "RSA keys");
    test_ole_mfpict();
    test_dragquery();
    OleUninitialize();
    if (g_fail) { printf("WAVE_1025 FAILED (%d)\n", g_fail); return 1; }
    printf("WAVE_1025 OK\n");
    return 0;
}
