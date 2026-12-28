/*
 * P1 Stubs Wave 3 (Crypto/Cert/Auth) regression test:
 *  1. bcryptprimitives!MSCryptConvertRsaPrivateBlobToFullRsaBlob
 *  2. crypt32!CryptVerifyCertificateSignatureEx (CRYPT_VERIFY_CERT_SIGN_ISSUER_CHAIN)
 *  3. wintrust!CryptSIPGetSealedDigest (built-in PE/flat + custom SIP)
 *  4. crypt32!CertOpenStore (CERT_SYSTEM_STORE_RELOCATE_FLAG)
 *  5. cryptnet!CertDllVerifyCTLUsage & I_CryptConvertIriToAsciiOrUnicodeWithFlags
 *  6. bcrypt explicit non-named ECC curves & wrapped key blob import/export
 *  7. ncrypt wrapped import/export, NCryptNotifyChangeKey, GetKeyStorageInterface,
 *     GetSChannelInterface, and Platform Crypto Provider
 *  8. Win11 24H2 ML-KEM (BCrypt/NCrypt Encapsulate/Decapsulate, ML-KEM-512/768/1024)
 *  9. credui!SspiUnmarshalCredUIContext, SspiUpdateCredentials, SspiGetCredUIContext
 */
#define _WIN32_WINNT 0x0A00
#define NTDDI_VERSION 0x0A000000
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>
#include <mssip.h>
#include <bcrypt.h>
#include <ncrypt.h>
#define SECURITY_WIN32
#include <sspi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#ifndef BCRYPT_ECDSA_ALGORITHM
#define BCRYPT_ECDSA_ALGORITHM L"ECDSA"
#endif
#ifndef BCRYPT_ECDH_ALGORITHM
#define BCRYPT_ECDH_ALGORITHM L"ECDH"
#endif
#ifndef BCRYPT_KDF_RAW_SECRET
#define BCRYPT_KDF_RAW_SECRET L"TRUNCATE"
#endif

#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS ((NTSTATUS)0x00000000L)
#endif
#ifndef STATUS_INVALID_PARAMETER
#define STATUS_INVALID_PARAMETER ((NTSTATUS)0xC000000DL)
#endif
#ifndef STATUS_BUFFER_TOO_SMALL
#define STATUS_BUFFER_TOO_SMALL ((NTSTATUS)0xC0000023L)
#endif
#ifndef STATUS_NOT_SUPPORTED
#define STATUS_NOT_SUPPORTED ((NTSTATUS)0xC00000BBL)
#endif
#ifndef STATUS_INVALID_SIGNATURE
#define STATUS_INVALID_SIGNATURE ((NTSTATUS)0xC000A000L)
#endif
#ifndef STATUS_INVALID_HANDLE
#define STATUS_INVALID_HANDLE ((NTSTATUS)0xC0000008L)
#endif
#ifndef NTE_BAD_DATA
#define NTE_BAD_DATA ((LONG)0x80090005L)
#endif
#ifndef NTE_INVALID_HANDLE
#define NTE_INVALID_HANDLE ((LONG)0x80090026L)
#endif
#ifndef NTE_INVALID_PARAMETER
#define NTE_INVALID_PARAMETER ((LONG)0x80090027L)
#endif
#ifndef NTE_BUFFER_TOO_SMALL
#define NTE_BUFFER_TOO_SMALL ((LONG)0x80090028L)
#endif
#ifndef NTE_NOT_SUPPORTED
#define NTE_NOT_SUPPORTED ((LONG)0x80090029L)
#endif
#ifndef NTE_NOT_FOUND
#define NTE_NOT_FOUND ((LONG)0x80090011L)
#endif
#ifndef NTE_DEVICE_NOT_READY
#define NTE_DEVICE_NOT_READY ((LONG)0x80090030L)
#endif
#ifndef CRYPT_VERIFY_CERT_SIGN_ISSUER_CHAIN
#define CRYPT_VERIFY_CERT_SIGN_ISSUER_CHAIN 3
#endif
#ifndef BCRYPT_ECC_FULLKEY_BLOB_V1
#define BCRYPT_ECC_FULLKEY_BLOB_V1 1
#endif
#ifndef BCRYPT_ECC_PRIME_SHORT_WEIERSTRASS_CURVE
#define BCRYPT_ECC_PRIME_SHORT_WEIERSTRASS_CURVE 1
#endif
#ifndef BCRYPT_ECDSA_PUBLIC_GENERIC_MAGIC
#define BCRYPT_ECDSA_PUBLIC_GENERIC_MAGIC 0x50444345
#define BCRYPT_ECDSA_PRIVATE_GENERIC_MAGIC 0x56444345
#define BCRYPT_ECDH_PUBLIC_GENERIC_MAGIC 0x504B4345
#define BCRYPT_ECDH_PRIVATE_GENERIC_MAGIC 0x564B4345
#endif

static int fails = 0;

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: %s\n", __LINE__, (msg)); \
        fails++; \
    } \
} while (0)

static void unhex(const char *s, BYTE *out)
{
    for (size_t i = 0; s[i] && s[i + 1]; i += 2) {
        unsigned v = 0;
        for (int k = 0; k < 2; k++) {
            char c = s[i + k];
            v <<= 4;
            if (c >= '0' && c <= '9') v |= (unsigned)(c - '0');
            else if (c >= 'a' && c <= 'f') v |= (unsigned)(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') v |= (unsigned)(c - 'A' + 10);
        }
        out[i / 2] = (BYTE)v;
    }
}

/* ============================================================================
 * 1. bcryptprimitives!MSCryptConvertRsaPrivateBlobToFullRsaBlob
 * ============================================================================ */
static void test_bcryptprimitives_rsa_full(void)
{
    HMODULE m = LoadLibraryA("bcryptprimitives.dll");
    CHECK(m != NULL, "1: load bcryptprimitives.dll");
    if (!m) return;
    typedef NTSTATUS (WINAPI *conv_fn_t)(const void *, ULONG, void *, ULONG, ULONG *);
    conv_fn_t pConv = (conv_fn_t)(void *)GetProcAddress(m, "MSCryptConvertRsaPrivateBlobToFullRsaBlob");
    CHECK(pConv != NULL, "1: GetProcAddress MSCryptConvertRsaPrivateBlobToFullRsaBlob");
    if (!pConv) return;

    BCRYPT_KEY_HANDLE k = NULL, k2 = NULL;
    CHECK(BCryptGenerateKeyPair(BCRYPT_RSA_ALG_HANDLE, &k, 1024, 0) == STATUS_SUCCESS &&
          BCryptFinalizeKeyPair(k, 0) == STATUS_SUCCESS, "1: generate RSA-1024");
    if (!k) return;

    BYTE priv[2048], full_ref[2048], full_out[2048];
    ULONG cb_priv = 0, cb_full = 0, cb_res = 0;
    CHECK(BCryptExportKey(k, NULL, BCRYPT_RSAPRIVATE_BLOB, priv, sizeof priv, &cb_priv, 0) == STATUS_SUCCESS,
          "1: export RSAPRIVATEBLOB");
    CHECK(BCryptExportKey(k, NULL, BCRYPT_RSAFULLPRIVATE_BLOB, full_ref, sizeof full_ref, &cb_full, 0) == STATUS_SUCCESS,
          "1: export RSAFULLPRIVATEBLOB");

    /* Size query */
    CHECK(pConv(priv, cb_priv, NULL, 0, &cb_res) == STATUS_SUCCESS && cb_res == cb_full,
          "1: MSCryptConvert size query");
    /* Buffer too small */
    cb_res = 0;
    CHECK(pConv(priv, cb_priv, full_out, cb_full - 1, &cb_res) == STATUS_BUFFER_TOO_SMALL && cb_res == cb_full,
          "1: MSCryptConvert buffer too small");
    /* Full conversion */
    memset(full_out, 0, sizeof full_out);
    cb_res = 0;
    CHECK(pConv(priv, cb_priv, full_out, sizeof full_out, &cb_res) == STATUS_SUCCESS && cb_res == cb_full,
          "1: MSCryptConvert full conversion");
    CHECK(memcmp(full_out, full_ref, cb_full) == 0, "1: converted full blob matches BCryptExportKey");

    /* Re-import converted full blob and verify sign/verify */
    CHECK(BCryptImportKeyPair(BCRYPT_RSA_ALG_HANDLE, NULL, BCRYPT_RSAFULLPRIVATE_BLOB, &k2, full_out, cb_res, 0) == STATUS_SUCCESS,
          "1: import converted RSAFULLPRIVATEBLOB");
    if (k2) {
        BYTE hash[32] = { 0x11, 0x22, 0x33 }, sig[256];
        ULONG sl = 0;
        BCRYPT_PKCS1_PADDING_INFO pi = { BCRYPT_SHA256_ALGORITHM };
        CHECK(BCryptSignHash(k2, &pi, hash, sizeof hash, sig, sizeof sig, &sl, BCRYPT_PAD_PKCS1) == STATUS_SUCCESS &&
              BCryptVerifySignature(k, &pi, hash, sizeof hash, sig, sl, BCRYPT_PAD_PKCS1) == STATUS_SUCCESS,
              "1: sign with converted key verifies with original key");
        BCryptDestroyKey(k2);
    }

    /* NULL input -> NTE_BAD_DATA without touching *res_len (Win11 26100 S139-RP-08) */
    ULONG keep_res = 99;
    CHECK(pConv(NULL, 0, NULL, 0, &keep_res) == (NTSTATUS)NTE_BAD_DATA && keep_res == 99,
          "1: NULL input -> NTE_BAD_DATA and leaves *res_len untouched");
    /* Corrupted prime (p*q != n) -> STATUS_INVALID_PARAMETER (Win11 26100 p8s2 L450 mut_rsa2 seed 5) */
    priv[cb_priv - 1] ^= 0xFF;
    CHECK(pConv(priv, cb_priv, full_out, sizeof full_out, &cb_res) == STATUS_INVALID_PARAMETER,
          "1: corrupted prime -> STATUS_INVALID_PARAMETER");
    /* NULL res_len -> STATUS_INVALID_PARAMETER */
    priv[cb_priv - 1] ^= 0xFF;
    CHECK(pConv(priv, cb_priv, full_out, sizeof full_out, NULL) == STATUS_INVALID_PARAMETER,
          "1: NULL res_len -> STATUS_INVALID_PARAMETER");

    BCryptDestroyKey(k);
}

/* ============================================================================
 * 2. crypt32!CryptVerifyCertificateSignatureEx (ISSUER_CHAIN)
 * ============================================================================ */
static void test_crypt_cert_issuer_chain(void)
{
    BYTE subj_der[128];
    DWORD subj_len = sizeof subj_der;
    CHECK(CertStrToNameW(X509_ASN_ENCODING, L"CN=IssuerChainTest1440", CERT_X500_NAME_STR, NULL,
                         subj_der, &subj_len, NULL), "2: CertStrToNameW");
    CERT_NAME_BLOB subj = { subj_len, subj_der };
    PCCERT_CONTEXT cert = CertCreateSelfSignCertificate(0, &subj, 0, NULL, NULL, NULL, NULL, NULL);
    CHECK(cert != NULL, "2: CertCreateSelfSignCertificate");
    if (!cert) return;

    CERT_CHAIN_PARA cp = { sizeof cp };
    PCCERT_CHAIN_CONTEXT chain = NULL;
    CHECK(CertGetCertificateChain(NULL, cert, NULL, NULL, &cp, 0, NULL, &chain) && chain != NULL,
          "2: CertGetCertificateChain");
    if (chain) {
        CHECK(CryptVerifyCertificateSignatureEx(0, X509_ASN_ENCODING,
                                                CRYPT_VERIFY_CERT_SIGN_SUBJECT_CERT, (void *)cert,
                                                CRYPT_VERIFY_CERT_SIGN_ISSUER_CHAIN, (void *)chain,
                                                0, NULL),
              "2: CryptVerifyCertificateSignatureEx ISSUER_CHAIN valid");

        /* Tampered cert blob fails with NTE_BAD_SIGNATURE */
        BYTE *copy = (BYTE *)malloc(cert->cbCertEncoded);
        if (copy) {
            memcpy(copy, cert->pbCertEncoded, cert->cbCertEncoded);
            copy[cert->cbCertEncoded - 1] ^= 0x01;
            CRYPT_DATA_BLOB tb = { cert->cbCertEncoded, copy };
            SetLastError(0);
            BOOL ok = CryptVerifyCertificateSignatureEx(0, X509_ASN_ENCODING,
                                                        CRYPT_VERIFY_CERT_SIGN_SUBJECT_BLOB, &tb,
                                                        CRYPT_VERIFY_CERT_SIGN_ISSUER_CHAIN, (void *)chain,
                                                        0, NULL);
            CHECK(!ok && GetLastError() == (DWORD)NTE_BAD_SIGNATURE, "2: tampered subject blob -> NTE_BAD_SIGNATURE");
            free(copy);
        }
        CertFreeCertificateChain(chain);
    }

    /* Empty / invalid chain -> E_INVALIDARG */
    CERT_CHAIN_CONTEXT empty_ch;
    memset(&empty_ch, 0, sizeof empty_ch);
    empty_ch.cbSize = sizeof empty_ch;
    SetLastError(0);
    CHECK(!CryptVerifyCertificateSignatureEx(0, X509_ASN_ENCODING,
                                             CRYPT_VERIFY_CERT_SIGN_SUBJECT_CERT, (void *)cert,
                                             CRYPT_VERIFY_CERT_SIGN_ISSUER_CHAIN, &empty_ch,
                                             0, NULL) && GetLastError() == (DWORD)E_INVALIDARG,
          "2: empty chain -> E_INVALIDARG");

    CertFreeCertificateContext(cert);
}

/* ============================================================================
 * 3. wintrust!CryptSIPGetSealedDigest
 * ============================================================================ */
static void test_crypt_sip_sealed_digest(void)
{
    HMODULE wt = LoadLibraryA("wintrust.dll");
    CHECK(wt != NULL, "3: load wintrust.dll");
    if (!wt) return;
    typedef BOOL (WINAPI *sealed_fn_t)(SIP_SUBJECTINFO *, const BYTE *, DWORD, BYTE *, DWORD *);
    sealed_fn_t pSealed = (sealed_fn_t)(void *)GetProcAddress(wt, "CryptSIPGetSealedDigest");
    CHECK(pSealed != NULL, "3: GetProcAddress CryptSIPGetSealedDigest");
    if (!pSealed) return;

    /* Win11 26100 (p8s2 steps 6-8): flat SIP does not support sealing -> FALSE, GLE=632 (ERROR_NOINTERFACE), cb untouched */
    static const GUID guid_flat = { 0xDE351A42, 0x8E59, 0x11D0, { 0x8C, 0x47, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE } };
    static const GUID guid_pe   = { 0xC689AAB8, 0x8E78, 0x11D0, { 0x8C, 0x47, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE } };
    BYTE payload[64];
    for (int i = 0; i < 64; i++) payload[i] = (BYTE)(i + 1);
    MS_ADDINFO_BLOB blob;
    memset(&blob, 0, sizeof blob);
    blob.cbStruct = sizeof blob;
    blob.cbMemObject = sizeof payload;
    blob.pbMemObject = payload;

    SIP_SUBJECTINFO si_flat;
    memset(&si_flat, 0, sizeof si_flat);
    si_flat.cbSize = sizeof si_flat;
    si_flat.pgSubjectType = (GUID *)&guid_flat;
    si_flat.DigestAlgorithm.pszObjId = (LPSTR)szOID_NIST_sha256;
    si_flat.dwUnionChoice = MSSIP_ADDINFO_BLOB;
    si_flat.psBlob = &blob;

    BYTE sig1[16] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
    BYTE sig2[16] = { 9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 11, 12, 13, 14, 15, 16 };
    BYTE d1[64], d2[64], d3[64];
    DWORD cb = 0;

    SetLastError(0);
    CHECK(!pSealed(&si_flat, sig1, sizeof sig1, NULL, &cb) && GetLastError() == 632 /* ERROR_NOINTERFACE */ && cb == 0,
          "3: CryptSIPGetSealedDigest flat SIP -> ERROR_NOINTERFACE (632)");

    /* Positive sealed-digest coverage via PE SIP on this test binary */
    WCHAR exe_path[MAX_PATH];
    CHECK(GetModuleFileNameW(NULL, exe_path, MAX_PATH) > 0, "3: GetModuleFileNameW");
    SIP_SUBJECTINFO si;
    memset(&si, 0, sizeof si);
    si.cbSize = sizeof si;
    si.pgSubjectType = (GUID *)&guid_pe;
    si.pwsFileName = exe_path;
    si.DigestAlgorithm.pszObjId = (LPSTR)szOID_NIST_sha256;

    /* Size query */
    cb = 0;
    CHECK(pSealed(&si, sig1, sizeof sig1, NULL, &cb) && cb == 32,
          "3: CryptSIPGetSealedDigest size query (SHA-256 = 32)");
    /* Buffer too small */
    cb = 16;
    SetLastError(0);
    CHECK(!pSealed(&si, sig1, sizeof sig1, d1, &cb) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && cb == 32,
          "3: CryptSIPGetSealedDigest insufficient buffer");
    /* Full query + determinism */
    cb = sizeof d1;
    CHECK(pSealed(&si, sig1, sizeof sig1, d1, &cb) && cb == 32, "3: CryptSIPGetSealedDigest compute d1");
    cb = sizeof d2;
    CHECK(pSealed(&si, sig1, sizeof sig1, d2, &cb) && cb == 32 && memcmp(d1, d2, 32) == 0,
          "3: CryptSIPGetSealedDigest deterministic");
    /* Different sealing signature changes digest */
    cb = sizeof d3;
    CHECK(pSealed(&si, sig2, sizeof sig2, d3, &cb) && cb == 32 && memcmp(d1, d3, 32) != 0,
          "3: CryptSIPGetSealedDigest reflects pSig");
    /* Bad subject info fails cleanly */
    cb = sizeof d1;
    CHECK(!pSealed(NULL, sig1, sizeof sig1, d1, &cb) && GetLastError() == ERROR_INVALID_PARAMETER,
          "3: CryptSIPGetSealedDigest NULL subject -> ERROR_INVALID_PARAMETER");
}

/* ============================================================================
 * 4. crypt32!CertOpenStore (CERT_SYSTEM_STORE_RELOCATE_FLAG)
 * ============================================================================ */
static void test_crypt32_relocate_flag(void)
{
    HKEY hBase = NULL;
    LONG rc = RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaTestReloc1440",
                              0, NULL, 0, KEY_ALL_ACCESS, NULL, &hBase, NULL);
    CHECK(rc == ERROR_SUCCESS && hBase != NULL, "4: create temp registry base key");
    if (!hBase) return;

    /* Create a test cert to store */
    BYTE subj_der[128];
    DWORD subj_len = sizeof subj_der;
    CertStrToNameW(X509_ASN_ENCODING, L"CN=RelocCert1440", CERT_X500_NAME_STR, NULL, subj_der, &subj_len, NULL);
    CERT_NAME_BLOB subj = { subj_len, subj_der };
    PCCERT_CONTEXT cert = CertCreateSelfSignCertificate(0, &subj, 0, NULL, NULL, NULL, NULL, NULL);
    CHECK(cert != NULL, "4: create self-sign cert for relocated store");

    CERT_SYSTEM_STORE_RELOCATE_PARA rp;
    rp.hKeyBase = hBase;
    rp.pwszSystemStore = L"RelocStore";

    /* SYSTEM_REGISTRY_W with RELOCATE_FLAG */
    HCERTSTORE hs = CertOpenStore(CERT_STORE_PROV_SYSTEM_REGISTRY_W, 0, 0,
                                  CERT_SYSTEM_STORE_CURRENT_USER | CERT_SYSTEM_STORE_RELOCATE_FLAG, &rp);
    CHECK(hs != NULL, "4: CertOpenStore(SYSTEM_REGISTRY_W, RELOCATE_FLAG)");
    if (hs && cert) {
        CHECK(CertAddCertificateContextToStore(hs, cert, CERT_STORE_ADD_REPLACE_EXISTING, NULL),
              "4: add cert to relocated store");
        CertCloseStore(hs, 0);

        /* Reopen read-only + existing and verify persistence */
        HCERTSTORE hs2 = CertOpenStore(CERT_STORE_PROV_SYSTEM_REGISTRY_W, 0, 0,
                                       CERT_SYSTEM_STORE_CURRENT_USER | CERT_SYSTEM_STORE_RELOCATE_FLAG |
                                       CERT_STORE_OPEN_EXISTING_FLAG | CERT_STORE_READONLY_FLAG, &rp);
        CHECK(hs2 != NULL, "4: reopen relocated store RO+EXISTING");
        if (hs2) {
            PCCERT_CONTEXT found = CertFindCertificateInStore(hs2, X509_ASN_ENCODING, 0,
                                                              CERT_FIND_EXISTING, cert, NULL);
            CHECK(found != NULL, "4: cert persisted in relocated store");
            if (found) CertFreeCertificateContext(found);
            CertCloseStore(hs2, 0);
        }

        /* SYSTEM_W + CURRENT_USER | RELOCATE_FLAG with opened hKeyBase succeeds (Win11 26100 S139-RP-09) */
        HCERTSTORE hsys_ro = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0,
                                           CERT_SYSTEM_STORE_CURRENT_USER | CERT_SYSTEM_STORE_RELOCATE_FLAG |
                                           CERT_STORE_READONLY_FLAG, &rp);
        CHECK(hsys_ro != NULL, "4: CertOpenStore(SYSTEM_W, CURRENT_USER | RELOCATE_FLAG | READONLY)");
        if (hsys_ro) CertCloseStore(hsys_ro, 0);

        /* NULL pvPara with RELOCATE_FLAG -> E_INVALIDARG (Win11 26100 S139-RP-09) */
        SetLastError(0);
        CHECK(!CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0,
                             CERT_SYSTEM_STORE_CURRENT_USER | CERT_SYSTEM_STORE_RELOCATE_FLAG |
                             CERT_STORE_READONLY_FLAG, NULL) &&
              GetLastError() == (DWORD)E_INVALIDARG,
              "4: SYSTEM_W + RELOCATE_FLAG + NULL para -> E_INVALIDARG");

        /* Group Policy SYSTEM_W with RELOCATE_FLAG */
        HCERTSTORE hgp = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0,
                                       CERT_SYSTEM_STORE_CURRENT_USER_GROUP_POLICY | CERT_SYSTEM_STORE_RELOCATE_FLAG, &rp);
        CHECK(hgp != NULL, "4: CertOpenStore(SYSTEM_W, CU_GROUP_POLICY | RELOCATE_FLAG)");
        if (hgp) CertCloseStore(hgp, 0);

        /* Delete relocated store */
        SetLastError(0);
        CHECK(!CertOpenStore(CERT_STORE_PROV_SYSTEM_REGISTRY_W, 0, 0,
                             CERT_SYSTEM_STORE_CURRENT_USER | CERT_SYSTEM_STORE_RELOCATE_FLAG | CERT_STORE_DELETE_FLAG, &rp) &&
              GetLastError() == 0, "4: delete relocated store");
    }

    /* Win11 26100 parity: SYSTEM_W + CURRENT_USER | RELOCATE_FLAG remains ERROR_FILE_NOT_FOUND */
    CERT_SYSTEM_STORE_RELOCATE_PARA rp_cu = { { HKEY_CURRENT_USER }, { L"MY" } };
    SetLastError(0);
    CHECK(!CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0,
                         CERT_SYSTEM_STORE_CURRENT_USER | CERT_SYSTEM_STORE_RELOCATE_FLAG, &rp_cu) &&
          GetLastError() == ERROR_FILE_NOT_FOUND,
          "4: SYSTEM_W + CURRENT_USER | RELOCATE_FLAG -> ERROR_FILE_NOT_FOUND");

    if (cert) CertFreeCertificateContext(cert);
    RegCloseKey(hBase);
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\TitaniaTestReloc1440");
}

/* ============================================================================
 * 5. cryptnet!CertDllVerifyCTLUsage & I_CryptConvertIriToAsciiOrUnicodeWithFlags
 * ============================================================================ */
static void test_cryptnet_ctl_and_iri(void)
{
    HMODULE cnet = LoadLibraryA("cryptnet.dll");
    CHECK(cnet != NULL, "5: load cryptnet.dll");
    if (!cnet) return;

    typedef BOOL (WINAPI *verify_ctl_t)(DWORD, DWORD, void *, const CTL_USAGE *, DWORD,
                                        CTL_VERIFY_USAGE_PARA *, CTL_VERIFY_USAGE_STATUS *);
    typedef BOOL (WINAPI *iri_fl_t)(DWORD, LPCWSTR, DWORD *, LPWSTR);
    verify_ctl_t pVerifyCTL = (verify_ctl_t)(void *)GetProcAddress(cnet, "CertDllVerifyCTLUsage");
    iri_fl_t pIri = (iri_fl_t)(void *)GetProcAddress(cnet, "I_CryptConvertIriToAsciiOrUnicodeWithFlags");
    CHECK(pVerifyCTL != NULL && pIri != NULL, "5: cryptnet exports");

    /* 5a. CertDllVerifyCTLUsage */
    if (pVerifyCTL) {
        BYTE subj_der[128];
        DWORD subj_len = sizeof subj_der;
        CertStrToNameW(X509_ASN_ENCODING, L"CN=CTLSigner1440", CERT_X500_NAME_STR, NULL, subj_der, &subj_len, NULL);
        CERT_NAME_BLOB subj = { subj_len, subj_der };
        PCCERT_CONTEXT signer = CertCreateSelfSignCertificate(0, &subj, 0, NULL, NULL, NULL, NULL, NULL);
        CHECK(signer != NULL, "5a: create CTL signer cert");
        if (signer) {
            BYTE hash[20];
            DWORD hlen = sizeof hash;
            CHECK(CertGetCertificateContextProperty(signer, CERT_SHA1_HASH_PROP_ID, hash, &hlen) && hlen == 20,
                  "5a: get cert SHA1 hash");

            LPSTR oid = (LPSTR)"1.3.6.1.5.5.7.3.1";
            CTL_ENTRY entry;
            memset(&entry, 0, sizeof entry);
            entry.SubjectIdentifier.cbData = hlen;
            entry.SubjectIdentifier.pbData = hash;

            CTL_INFO ctl_info;
            memset(&ctl_info, 0, sizeof ctl_info);
            ctl_info.dwVersion = CTL_V1;
            ctl_info.SubjectUsage.cUsageIdentifier = 1;
            ctl_info.SubjectUsage.rgpszUsageIdentifier = &oid;
            ctl_info.SubjectAlgorithm.pszObjId = (LPSTR)szOID_OIWSEC_sha1;
            ctl_info.cCTLEntry = 1;
            ctl_info.rgCTLEntry = &entry;

            HCRYPTPROV_OR_NCRYPT_KEY_HANDLE hKey = 0;
            DWORD keySpec = 0;
            BOOL freeKey = FALSE;
            CHECK(CryptAcquireCertificatePrivateKey(signer, 0, NULL, &hKey, &keySpec, &freeKey),
                  "5a: acquire signer private key");

            CMSG_SIGNER_ENCODE_INFO si;
            memset(&si, 0, sizeof si);
            si.cbSize = sizeof si;
            si.pCertInfo = signer->pCertInfo;
            si.hCryptProv = hKey;
            si.dwKeySpec = keySpec;
            si.HashAlgorithm.pszObjId = (LPSTR)szOID_NIST_sha256;

            CERT_BLOB cert_blob = { signer->cbCertEncoded, signer->pbCertEncoded };
            CMSG_SIGNED_ENCODE_INFO signed_info;
            memset(&signed_info, 0, sizeof signed_info);
            signed_info.cbSize = sizeof signed_info;
            signed_info.cSigners = 1;
            signed_info.rgSigners = &si;
            signed_info.cCertEncoded = 1;
            signed_info.rgCertEncoded = &cert_blob;

            DWORD cbCtl = 0;
            CHECK(CryptMsgEncodeAndSignCTL(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, &ctl_info, &signed_info, 0, NULL, &cbCtl) && cbCtl > 0,
                  "5a: CryptMsgEncodeAndSignCTL size");
            BYTE *ctl_buf = cbCtl ? (BYTE *)malloc(cbCtl) : NULL;
            if (ctl_buf && CryptMsgEncodeAndSignCTL(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, &ctl_info, &signed_info, 0, ctl_buf, &cbCtl)) {
                HCERTSTORE mem = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
                CHECK(mem && CertAddEncodedCTLToStore(mem, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, ctl_buf, cbCtl, CERT_STORE_ADD_ALWAYS, NULL),
                      "5a: add CTL to memory store");
                CHECK(CertAddCertificateContextToStore(mem, signer, CERT_STORE_ADD_ALWAYS, NULL),
                      "5a: add signer cert to memory store");

                CTL_USAGE want = { 1, &oid };
                CTL_VERIFY_USAGE_PARA para;
                memset(&para, 0, sizeof para);
                para.cbSize = sizeof para;
                para.cCtlStore = 1;
                para.rghCtlStore = &mem;
                para.cSignerStore = 1;
                para.rghSignerStore = &mem;

                PCCTL_CONTEXT out_ctl = NULL;
                PCCERT_CONTEXT out_signer = NULL;
                CTL_VERIFY_USAGE_STATUS st;
                memset(&st, 0, sizeof st);
                st.cbSize = sizeof st;
                st.ppCtl = &out_ctl;
                st.ppSigner = &out_signer;

                CHECK(pVerifyCTL(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, CTL_CERT_SUBJECT_TYPE,
                                 (void *)signer, &want, CERT_VERIFY_NO_TIME_CHECK_FLAG, &para, &st) &&
                      st.dwError == 0 && out_ctl != NULL,
                      "5a: CertDllVerifyCTLUsage matches subject + usage OID");
                if (out_ctl) CertFreeCTLContext(out_ctl);
                if (out_signer) CertFreeCertificateContext(out_signer);

                /* Non-matching OID fails */
                LPSTR bad_oid = (LPSTR)"1.3.6.1.5.5.7.3.99";
                CTL_USAGE bad_want = { 1, &bad_oid };
                memset(&st, 0, sizeof st);
                st.cbSize = sizeof st;
                CHECK(!pVerifyCTL(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, CTL_CERT_SUBJECT_TYPE,
                                  (void *)signer, &bad_want, CERT_VERIFY_NO_TIME_CHECK_FLAG, &para, &st) &&
                      st.dwError != 0,
                      "5a: CertDllVerifyCTLUsage rejects unmatched OID");
                if (mem) CertCloseStore(mem, 0);
            }
            free(ctl_buf);
            if (freeKey && hKey) CryptReleaseContext(hKey, 0);
            CertFreeCertificateContext(signer);
        }
    }

    /* 5b. I_CryptConvertIriToAsciiOrUnicodeWithFlags (Win11 26100 4-arg ABI, S141-RP-01) */
    if (pIri) {
        WCHAR buf[128];
        DWORD cch = 0;
        const WCHAR host_uni[] = L"m\u00fcnchen.de";
        const WCHAR host_asc[] = L"xn--mnchen-3ya.de";
        const WCHAR url_in[]   = L"https://example.com/a";

        /* dwFlags=0: verbatim copy + NTE_BUFFER_TOO_SMALL size query */
        SetLastError(0);
        CHECK(!pIri(0, url_in, &cch, NULL) && GetLastError() == 0x80090028u && cch == 22,
              "5b: WithFlags(0) size query -> NTE_BUFFER_TOO_SMALL");
        cch = 128;
        CHECK(pIri(0, url_in, &cch, buf) && wcscmp(buf, url_in) == 0,
              "5b: WithFlags(0) verbatim copy");

        /* Win11 26100 (S147-RP-01): dwFlags=0x02000000 rejects non-ASCII hosts & URLs with ERROR_INVALID_NAME */
        cch = 128;
        SetLastError(0);
        CHECK(!pIri(0x02000000u, host_uni, &cch, buf) && GetLastError() == ERROR_INVALID_NAME && cch == 128,
              "5b: WithFlags(0x02000000) bare Unicode host -> ERROR_INVALID_NAME");
        cch = 128;
        SetLastError(0);
        CHECK(!pIri(0x02000000u, L"https://m\u00fcnchen.de/a", &cch, buf) && GetLastError() == ERROR_INVALID_NAME,
              "5b: WithFlags(0x02000000) URL -> ERROR_INVALID_NAME");

        /* Win11 26100 (S147-RP-01): dwFlags=0x00020000 leaves bare xn-- host unchanged */
        cch = 128;
        CHECK(pIri(0x00020000u, host_asc, &cch, buf) && wcscmp(buf, host_asc) == 0,
              "5b: WithFlags(0x00020000) bare Punycode kept verbatim");
    }
}

/* ============================================================================
 * 6. bcrypt explicit non-named ECC curves & wrapped key blob import/export
 * ============================================================================ */
static void test_cng_explicit_ecc_and_wrapped_blobs(void)
{
    /* 6a. Explicit non-named prime short-Weierstrass curve (P-256 with G' = 2*G, d = 5) */
    static const char p256_p[]  = "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff";
    static const char p256_a[]  = "ffffffff00000001000000000000000000000000fffffffffffffffffffffffc";
    static const char p256_b[]  = "5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b";
    static const char p256_n[]  = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551";
    static const char g2x[]     = "7cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978";
    static const char g2y[]     = "07775510db8ed040293d9ac69f7430dbba7dade63ce982299e04b79d227873d1";
    static const char qx[]      = "cef66d6b2a3a993e591214d1ea223fb545ca6c471c48306e4c36069404c5723f";
    static const char qy[]      = "878662a229aaae906e123cdd9d3b4c10590ded29fe751eeeca34bbaa44af0773";

    BYTE blob[512], pub_blob[512];
    memset(blob, 0, sizeof blob);
    BCRYPT_ECCFULLKEY_BLOB *hdr = (BCRYPT_ECCFULLKEY_BLOB *)blob;
    hdr->dwMagic = BCRYPT_ECDSA_PRIVATE_GENERIC_MAGIC;
    hdr->dwVersion = BCRYPT_ECC_FULLKEY_BLOB_V1;
    hdr->dwCurveType = BCRYPT_ECC_PRIME_SHORT_WEIERSTRASS_CURVE;
    hdr->cbFieldLength = 32;
    hdr->cbSubgroupOrder = 32;
    hdr->cbCofactor = 1;
    hdr->cbSeed = 0;
    BYTE *p = blob + sizeof *hdr;
    unhex(p256_p, p);
    unhex(p256_a, p + 32);
    unhex(p256_b, p + 64);
    unhex(g2x, p + 96);
    unhex(g2y, p + 128);
    unhex(p256_n, p + 160);
    p[192] = 1;
    unhex(qx, p + 193);
    unhex(qy, p + 225);
    memset(p + 257, 0, 32);
    p[257 + 31] = 5;
    ULONG cb_priv = sizeof *hdr + 289;

    BCRYPT_ALG_HANDLE alg = NULL;
    BCRYPT_KEY_HANDLE k = NULL, kpub = NULL;
    CHECK(BCryptOpenAlgorithmProvider(&alg, BCRYPT_ECDSA_ALGORITHM, NULL, 0) == STATUS_SUCCESS,
          "6a: open generic ECDSA");
    if (alg) {
        CHECK(BCryptImportKeyPair(alg, NULL, BCRYPT_ECCFULLPRIVATE_BLOB, &k, blob, cb_priv, 0) == STATUS_SUCCESS,
              "6a: import non-named explicit ECC private key");
        if (k) {
            ULONG cb_pub = 0, cb_sig = 0;
            BYTE hash[32] = { 0x55 }, sig[128];
            CHECK(BCryptExportKey(k, NULL, BCRYPT_ECCFULLPUBLIC_BLOB, pub_blob, sizeof pub_blob, &cb_pub, 0) == STATUS_SUCCESS,
                  "6a: export non-named ECCFULLPUBLICBLOB");
            CHECK(BCryptImportKeyPair(alg, NULL, BCRYPT_ECCFULLPUBLIC_BLOB, &kpub, pub_blob, cb_pub, 0) == STATUS_SUCCESS,
                  "6a: import non-named ECCFULLPUBLICBLOB");
            CHECK(BCryptSignHash(k, NULL, hash, sizeof hash, sig, sizeof sig, &cb_sig, 0) == STATUS_SUCCESS && cb_sig == 64,
                  "6a: sign with non-named explicit ECC key");
            if (kpub) {
                CHECK(BCryptVerifySignature(kpub, NULL, hash, sizeof hash, sig, cb_sig, 0) == STATUS_SUCCESS,
                      "6a: verify signature on non-named explicit ECC key");
                sig[0] ^= 0xFF;
                CHECK(BCryptVerifySignature(kpub, NULL, hash, sizeof hash, sig, cb_sig, 0) == STATUS_INVALID_SIGNATURE,
                      "6a: tampered sig fails on non-named explicit ECC key");
                BCryptDestroyKey(kpub);
            }
            BCryptDestroyKey(k);
        }
        BCryptCloseAlgorithmProvider(alg, 0);
    }

    /* 6b. ECDH on non-named explicit curve */
    BCRYPT_ALG_HANDLE dh_alg = NULL;
    CHECK(BCryptOpenAlgorithmProvider(&dh_alg, BCRYPT_ECDH_ALGORITHM, NULL, 0) == STATUS_SUCCESS,
          "6b: open generic ECDH");
    if (dh_alg) {
        hdr->dwMagic = BCRYPT_ECDH_PRIVATE_GENERIC_MAGIC;
        BCRYPT_KEY_HANDLE k1 = NULL, k2 = NULL;
        CHECK(BCryptImportKeyPair(dh_alg, NULL, BCRYPT_ECCFULLPRIVATE_BLOB, &k1, blob, cb_priv, 0) == STATUS_SUCCESS,
              "6b: import non-named ECDH key 1");
        /* Second key with d=7 and matching Q2 = 7*(2G) for genuine explicit-curve ECDH round-trip */
        static const char q7x[] = "54e77a001c3862b97a76647f4336df3cf126acbe7a069c5e5709277324d2920b";
        static const char q7y[] = "f599f1bb29f4317542121f8c05a2e7c37171ea77735090081ba7c82f60d0b375";
        BYTE blob2[512];
        memcpy(blob2, blob, cb_priv);
        for (int i = 0; i < 32; i++) {
            unsigned v = 0;
            sscanf(q7x + i * 2, "%2x", &v);
            blob2[sizeof(*hdr) + 193 + i] = (BYTE)v;
            sscanf(q7y + i * 2, "%2x", &v);
            blob2[sizeof(*hdr) + 225 + i] = (BYTE)v;
        }
        blob2[cb_priv - 1] = 7;
        CHECK(BCryptImportKeyPair(dh_alg, NULL, BCRYPT_ECCFULLPRIVATE_BLOB, &k2, blob2, cb_priv, 0) == STATUS_SUCCESS,
              "6b: import non-named ECDH key 2");
        if (k1 && k2) {
            BCRYPT_SECRET_HANDLE s1 = NULL, s2 = NULL;
            BYTE z1[64], z2[64];
            ULONG l1 = 0, l2 = 0;
            CHECK(BCryptSecretAgreement(k1, k2, &s1, 0) == STATUS_SUCCESS &&
                  BCryptSecretAgreement(k2, k1, &s2, 0) == STATUS_SUCCESS,
                  "6b: ECDH secret agreement on non-named curve");
            if (s1 && s2) {
                CHECK(BCryptDeriveKey(s1, BCRYPT_KDF_RAW_SECRET, NULL, z1, sizeof z1, &l1, 0) == STATUS_SUCCESS &&
                      BCryptDeriveKey(s2, BCRYPT_KDF_RAW_SECRET, NULL, z2, sizeof z2, &l2, 0) == STATUS_SUCCESS &&
                      l1 == 32 && l2 == 32 && memcmp(z1, z2, 32) == 0,
                      "6b: ECDH derived secrets match on non-named curve");
                BCryptDestroySecret(s1);
                BCryptDestroySecret(s2);
            }
        }
        /* Win11 26100 (p8s2 L40 ecc_explicit_ecdh): BCRYPT_NO_KEY_VALIDATION keeps a supplied non-zero Q */
        {
            BYTE blob_mis[512];
            memcpy(blob_mis, blob, cb_priv);
            blob_mis[cb_priv - 1] = 7; /* d=7, Q=5*(2G) */
            BCRYPT_KEY_HANDLE kmis = NULL;
            CHECK(BCryptImportKeyPair(dh_alg, NULL, BCRYPT_ECCFULLPRIVATE_BLOB, &kmis, blob_mis, cb_priv, BCRYPT_NO_KEY_VALIDATION) == STATUS_SUCCESS && kmis,
                  "6b: import mismatched Q with NO_KEY_VALIDATION");
            if (k1 && kmis) {
                BCRYPT_SECRET_HANDLE sm1 = NULL, sm2 = NULL;
                BYTE zm1[64], zm2[64]; ULONG lm1 = 0, lm2 = 0;
                CHECK(BCryptSecretAgreement(k1, kmis, &sm1, 0) == STATUS_SUCCESS &&
                      BCryptSecretAgreement(kmis, k1, &sm2, 0) == STATUS_SUCCESS &&
                      BCryptDeriveKey(sm1, BCRYPT_KDF_RAW_SECRET, NULL, zm1, sizeof zm1, &lm1, 0) == STATUS_SUCCESS &&
                      BCryptDeriveKey(sm2, BCRYPT_KDF_RAW_SECRET, NULL, zm2, sizeof zm2, &lm2, 0) == STATUS_SUCCESS &&
                      lm1 == 32 && lm2 == 32 && memcmp(zm1, zm2, 32) != 0,
                      "6b: NO_KEY_VALIDATION keeps non-zero Q so 5*Q2 != 7*Q1 (Win11 26100)");
                if (sm1) BCryptDestroySecret(sm1);
                if (sm2) BCryptDestroySecret(sm2);
                BCryptDestroyKey(kmis);
            }
        }
        if (k1) BCryptDestroyKey(k1);
        if (k2) BCryptDestroyKey(k2);
        BCryptCloseAlgorithmProvider(dh_alg, 0);
    }

    /* 6c. Wrapped asymmetric & symmetric key blob import/export (hExportKey/hImportKey non-NULL) */
    BYTE kek_bytes[32], wrong_kek_bytes[32], sym_bytes[16];
    for (int i = 0; i < 32; i++) { kek_bytes[i] = (BYTE)(0xA0 + i); wrong_kek_bytes[i] = (BYTE)(0x50 + i); }
    for (int i = 0; i < 16; i++) sym_bytes[i] = (BYTE)(0x10 + i);

    BCRYPT_KEY_HANDLE kek = NULL, wrong_kek = NULL, rsa = NULL, rsa2 = NULL, sym = NULL, sym2 = NULL;
    CHECK(BCryptGenerateSymmetricKey(BCRYPT_AES_CBC_ALG_HANDLE, &kek, NULL, 0, kek_bytes, sizeof kek_bytes, 0) == STATUS_SUCCESS,
          "6c: create AES-256 KEK");
    CHECK(BCryptGenerateSymmetricKey(BCRYPT_AES_CBC_ALG_HANDLE, &wrong_kek, NULL, 0, wrong_kek_bytes, sizeof wrong_kek_bytes, 0) == STATUS_SUCCESS,
          "6c: create wrong AES-256 KEK");
    CHECK(BCryptGenerateKeyPair(BCRYPT_RSA_ALG_HANDLE, &rsa, 1024, 0) == STATUS_SUCCESS &&
          BCryptFinalizeKeyPair(rsa, 0) == STATUS_SUCCESS, "6c: generate RSA key for wrapping");
    if (kek && wrong_kek && rsa) {
        BYTE plain[2048], wrapped[2048];
        ULONG cb_plain = 0, cb_wrap = 0;
        CHECK(BCryptExportKey(rsa, NULL, BCRYPT_RSAPRIVATE_BLOB, plain, sizeof plain, &cb_plain, 0) == STATUS_SUCCESS,
              "6c: export plaintext RSA blob");
        /* Win11 26100 (p8s2 bc_wrap_exp x16): asymmetric BCryptExportKey/ImportKeyPair reject symmetric KEK with STATUS_NOT_SUPPORTED */
        CHECK(BCryptExportKey(rsa, kek, BCRYPT_RSAPRIVATE_BLOB, NULL, 0, &cb_wrap, 0) == STATUS_NOT_SUPPORTED,
              "6c: wrapped RSA export size query -> STATUS_NOT_SUPPORTED");
        CHECK(BCryptExportKey(rsa, kek, BCRYPT_RSAPRIVATE_BLOB, wrapped, sizeof wrapped, &cb_wrap, 0) == STATUS_NOT_SUPPORTED,
              "6c: wrapped RSA export -> STATUS_NOT_SUPPORTED");
        CHECK(BCryptImportKeyPair(BCRYPT_RSA_ALG_HANDLE, kek, BCRYPT_RSAPRIVATE_BLOB, &rsa2, plain, cb_plain, 0) == STATUS_NOT_SUPPORTED &&
              rsa2 == NULL, "6c: wrapped RSA import -> STATUS_NOT_SUPPORTED");
    }
    /* Wrapped KeyDataBlob + symmetric KEK */
    if (kek && BCryptGenerateSymmetricKey(BCRYPT_AES_CBC_ALG_HANDLE, &sym, NULL, 0, sym_bytes, sizeof sym_bytes, 0) == STATUS_SUCCESS) {
        BYTE wkd[256]; ULONG cb_wkd = 0;
        CHECK(BCryptExportKey(sym, kek, BCRYPT_KEY_DATA_BLOB, wkd, sizeof wkd, &cb_wkd, 0) == STATUS_SUCCESS && cb_wkd > 0,
              "6c: export wrapped KeyDataBlob");
        CHECK(BCryptImportKey(BCRYPT_AES_CBC_ALG_HANDLE, kek, BCRYPT_KEY_DATA_BLOB, &sym2, NULL, 0, wkd, cb_wkd, 0) == STATUS_SUCCESS,
              "6c: import wrapped KeyDataBlob");
        if (sym2) BCryptDestroyKey(sym2);
        BCryptDestroyKey(sym);
    }
    {
        BCRYPT_ALG_HANDLE des_alg = NULL;
        BCRYPT_KEY_HANDLE ecb_kek = NULL, rsa_ecb = NULL;
        BYTE des_key[24];
        for (int i = 0; i < 24; i++) des_key[i] = (BYTE)(0x31 + i);
        if (rsa && BCryptOpenAlgorithmProvider(&des_alg, BCRYPT_3DES_ALGORITHM, NULL, 0) == STATUS_SUCCESS) {
            CHECK(BCryptSetProperty(des_alg, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_ECB,
                                    sizeof BCRYPT_CHAIN_MODE_ECB, 0) == STATUS_SUCCESS &&
                  BCryptGenerateSymmetricKey(des_alg, &ecb_kek, NULL, 0, des_key, sizeof des_key, 0) == STATUS_SUCCESS,
                  "6c: create 3DES ECB KEK");
            if (ecb_kek) {
                BYTE wbuf[2048]; ULONG cbw = 0;
                CHECK(BCryptExportKey(rsa, ecb_kek, BCRYPT_RSAPRIVATE_BLOB, wbuf, sizeof wbuf, &cbw, 0) == STATUS_NOT_SUPPORTED &&
                      BCryptImportKeyPair(BCRYPT_RSA_ALG_HANDLE, ecb_kek, BCRYPT_RSAPRIVATE_BLOB, &rsa_ecb, wbuf, 32, 0) == STATUS_NOT_SUPPORTED,
                      "6c: 3DES ECB KEK wrap on RSAPRIVATEBLOB -> STATUS_NOT_SUPPORTED (Win11 26100)");
                if (rsa_ecb) BCryptDestroyKey(rsa_ecb);
                BCryptDestroyKey(ecb_kek);
            }
            BCryptCloseAlgorithmProvider(des_alg, 0);
        }
    }
    /* Review #1: NCryptImportKey on explicit non-named ECC curve returns NTE_NOT_SUPPORTED (no crash) */
    {
        HMODULE nc = LoadLibraryA("ncrypt.dll");
        typedef SECURITY_STATUS (WINAPI *op_t)(NCRYPT_PROV_HANDLE *, LPCWSTR, DWORD);
        typedef SECURITY_STATUS (WINAPI *imp_t)(NCRYPT_PROV_HANDLE, NCRYPT_KEY_HANDLE, LPCWSTR, void *, NCRYPT_KEY_HANDLE *, PBYTE, DWORD, DWORD);
        typedef SECURITY_STATUS (WINAPI *fr_t)(NCRYPT_HANDLE);
        op_t pOp = nc ? (op_t)(void *)GetProcAddress(nc, "NCryptOpenStorageProvider") : NULL;
        imp_t pIm = nc ? (imp_t)(void *)GetProcAddress(nc, "NCryptImportKey") : NULL;
        fr_t pFr = nc ? (fr_t)(void *)GetProcAddress(nc, "NCryptFreeObject") : NULL;
        NCRYPT_PROV_HANDLE ksp = 0;
        NCRYPT_KEY_HANDLE bad_nk = 0;
        if (pOp && pIm && pFr && pOp(&ksp, MS_KEY_STORAGE_PROVIDER, 0) == ERROR_SUCCESS && ksp) {
            CHECK(pIm(ksp, 0, BCRYPT_ECCFULLPRIVATE_BLOB, NULL, &bad_nk, blob, cb_priv, 0) == NTE_NOT_SUPPORTED &&
                  bad_nk == 0, "6a/7: NCryptImportKey non-named ECC returns NTE_NOT_SUPPORTED safely");
            if (bad_nk) pFr(bad_nk);
            pFr(ksp);
        }
    }
    if (rsa) BCryptDestroyKey(rsa);
    if (kek) BCryptDestroyKey(kek);
    if (wrong_kek) BCryptDestroyKey(wrong_kek);
}

/* ============================================================================
 * 7. ncrypt wrapped import/export, NCryptNotifyChangeKey, GetKeyStorageInterface,
 *    GetSChannelInterface, PCP
 * ============================================================================ */
typedef struct _TT_KSP_TABLE {
    BCRYPT_INTERFACE_VERSION Version;
    SECURITY_STATUS (WINAPI *OpenProvider)(NCRYPT_PROV_HANDLE *, LPCWSTR, DWORD);
    SECURITY_STATUS (WINAPI *OpenKey)(NCRYPT_PROV_HANDLE, NCRYPT_KEY_HANDLE *, LPCWSTR, DWORD, DWORD);
    SECURITY_STATUS (WINAPI *CreatePersistedKey)(NCRYPT_PROV_HANDLE, NCRYPT_KEY_HANDLE *, LPCWSTR, LPCWSTR, DWORD, DWORD);
    void *GetProviderProperty;
    void *GetKeyProperty;
    void *SetProviderProperty;
    void *SetKeyProperty;
    void *FinalizeKey;
    void *DeleteKey;
    SECURITY_STATUS (WINAPI *FreeProvider)(NCRYPT_PROV_HANDLE);
    SECURITY_STATUS (WINAPI *FreeKey)(NCRYPT_PROV_HANDLE, NCRYPT_KEY_HANDLE);
    SECURITY_STATUS (WINAPI *FreeBuffer)(PVOID);
} TT_KSP_TABLE;

typedef struct _TT_SSL_TABLE {
    BCRYPT_INTERFACE_VERSION Version;
    SECURITY_STATUS (WINAPI *OpenProvider)(NCRYPT_PROV_HANDLE *, LPCWSTR, DWORD);
    SECURITY_STATUS (WINAPI *FreeObject)(NCRYPT_HANDLE, DWORD);
} TT_SSL_TABLE;

static void test_ncrypt_wrapped_notify_ifaces_pcp(void)
{
    HMODULE nc = LoadLibraryA("ncrypt.dll");
    CHECK(nc != NULL, "7: load ncrypt.dll");
    if (!nc) return;

    typedef SECURITY_STATUS (WINAPI *nc_open_prov_t)(NCRYPT_PROV_HANDLE *, LPCWSTR, DWORD);
    typedef SECURITY_STATUS (WINAPI *nc_free_obj_t)(NCRYPT_HANDLE);
    typedef SECURITY_STATUS (WINAPI *nc_create_key_t)(NCRYPT_PROV_HANDLE, NCRYPT_KEY_HANDLE *, LPCWSTR, LPCWSTR, DWORD, DWORD);
    typedef SECURITY_STATUS (WINAPI *nc_open_key_t)(NCRYPT_PROV_HANDLE, NCRYPT_KEY_HANDLE *, LPCWSTR, DWORD, DWORD);
    typedef SECURITY_STATUS (WINAPI *nc_delete_key_t)(NCRYPT_KEY_HANDLE, DWORD);
    typedef SECURITY_STATUS (WINAPI *nc_finalize_t)(NCRYPT_KEY_HANDLE, DWORD);
    typedef SECURITY_STATUS (WINAPI *nc_set_prop_t)(NCRYPT_HANDLE, LPCWSTR, PBYTE, DWORD, DWORD);
    typedef SECURITY_STATUS (WINAPI *nc_get_prop_t)(NCRYPT_HANDLE, LPCWSTR, PBYTE, DWORD, DWORD *, DWORD);
    typedef SECURITY_STATUS (WINAPI *nc_export_t)(NCRYPT_KEY_HANDLE, NCRYPT_KEY_HANDLE, LPCWSTR, NCryptBufferDesc *, PBYTE, DWORD, DWORD *, DWORD);
    typedef SECURITY_STATUS (WINAPI *nc_import_t)(NCRYPT_PROV_HANDLE, NCRYPT_KEY_HANDLE, LPCWSTR, NCryptBufferDesc *, NCRYPT_KEY_HANDLE *, PBYTE, DWORD, DWORD);
    typedef SECURITY_STATUS (WINAPI *nc_sign_t)(NCRYPT_KEY_HANDLE, void *, PBYTE, DWORD, PBYTE, DWORD, DWORD *, DWORD);
    typedef SECURITY_STATUS (WINAPI *nc_verify_t)(NCRYPT_KEY_HANDLE, void *, PBYTE, DWORD, PBYTE, DWORD, DWORD);
    typedef SECURITY_STATUS (WINAPI *nc_notify_t)(NCRYPT_PROV_HANDLE, HANDLE *, DWORD);

    nc_open_prov_t pOpenProv = (nc_open_prov_t)(void *)GetProcAddress(nc, "NCryptOpenStorageProvider");
    nc_free_obj_t pFreeObj = (nc_free_obj_t)(void *)GetProcAddress(nc, "NCryptFreeObject");
    nc_create_key_t pCreateKey = (nc_create_key_t)(void *)GetProcAddress(nc, "NCryptCreatePersistedKey");
    nc_open_key_t pOpenKey = (nc_open_key_t)(void *)GetProcAddress(nc, "NCryptOpenKey");
    nc_delete_key_t pDeleteKey = (nc_delete_key_t)(void *)GetProcAddress(nc, "NCryptDeleteKey");
    nc_finalize_t pFinalize = (nc_finalize_t)(void *)GetProcAddress(nc, "NCryptFinalizeKey");
    nc_set_prop_t pSetProp = (nc_set_prop_t)(void *)GetProcAddress(nc, "NCryptSetProperty");
    nc_get_prop_t pGetProp = (nc_get_prop_t)(void *)GetProcAddress(nc, "NCryptGetProperty");
    nc_export_t pExport = (nc_export_t)(void *)GetProcAddress(nc, "NCryptExportKey");
    nc_import_t pImport = (nc_import_t)(void *)GetProcAddress(nc, "NCryptImportKey");
    nc_sign_t pSign = (nc_sign_t)(void *)GetProcAddress(nc, "NCryptSignHash");
    nc_verify_t pVerify = (nc_verify_t)(void *)GetProcAddress(nc, "NCryptVerifySignature");
    nc_notify_t pNotify = (nc_notify_t)(void *)GetProcAddress(nc, "NCryptNotifyChangeKey");
    CHECK(pOpenProv && pFreeObj && pCreateKey && pOpenKey && pDeleteKey && pFinalize &&
          pSetProp && pGetProp && pExport && pImport && pSign && pVerify && pNotify, "7: ncrypt exports");
    if (!pOpenProv || !pFreeObj || !pCreateKey || !pOpenKey || !pDeleteKey || !pFinalize ||
        !pSetProp || !pGetProp || !pExport || !pImport || !pSign || !pVerify || !pNotify) return;

    NCRYPT_PROV_HANDLE ksp = 0;
    CHECK(pOpenProv(&ksp, MS_KEY_STORAGE_PROVIDER, 0) == ERROR_SUCCESS && ksp != 0,
          "7: open KSP");
    if (!ksp) return;

    /* 7a. Wrapped NCryptExportKey / NCryptImportKey with RSA wrapping key */
    NCRYPT_KEY_HANDLE wrap_k = 0, wrong_wrap_k = 0, tgt = 0, tgt2 = 0;
    CHECK(pCreateKey(ksp, &wrap_k, BCRYPT_RSA_ALGORITHM, NULL, 0, 0) == ERROR_SUCCESS &&
          pFinalize(wrap_k, 0) == ERROR_SUCCESS, "7a: create RSA wrapping key");
    CHECK(pCreateKey(ksp, &wrong_wrap_k, BCRYPT_RSA_ALGORITHM, NULL, 0, 0) == ERROR_SUCCESS &&
          pFinalize(wrong_wrap_k, 0) == ERROR_SUCCESS, "7a: create wrong RSA wrapping key");
    CHECK(pCreateKey(ksp, &tgt, BCRYPT_ECDSA_P256_ALGORITHM, NULL, 0, 0) == ERROR_SUCCESS,
          "7a: create target ECDSA key");
    if (tgt && wrap_k && wrong_wrap_k) {
        DWORD policy = NCRYPT_ALLOW_EXPORT_FLAG; /* encrypted export only, NOT plaintext */
        CHECK(pSetProp(tgt, NCRYPT_EXPORT_POLICY_PROPERTY, (BYTE *)&policy, sizeof policy, 0) == ERROR_SUCCESS,
              "7a: set NCRYPT_ALLOW_EXPORT_FLAG");
        CHECK(pFinalize(tgt, 0) == ERROR_SUCCESS, "7a: finalize target key");

        BYTE wrapped[2048];
        DWORD cb_w = 0;
        CHECK(pExport(tgt, 0, BCRYPT_ECCPRIVATE_BLOB, NULL, wrapped, sizeof wrapped, &cb_w, 0) == NTE_NOT_SUPPORTED,
              "7a: plaintext export blocked without PLAINTEXT_EXPORT_FLAG");
        /* Win11 26100 (p8s2 nc_wrap_exp x17): NCryptExportKey/ImportKey reject hExportKey/hImportKey on ECCPRIVATEBLOB with NTE_NOT_SUPPORTED */
        CHECK(pExport(tgt, wrap_k, BCRYPT_ECCPRIVATE_BLOB, NULL, NULL, 0, &cb_w, 0) == NTE_NOT_SUPPORTED,
              "7a: wrapped NCryptExportKey on ECCPRIVATEBLOB -> NTE_NOT_SUPPORTED");
        CHECK(pExport(tgt, wrap_k, BCRYPT_ECCPRIVATE_BLOB, NULL, wrapped, sizeof wrapped, &cb_w, 0) == NTE_NOT_SUPPORTED,
              "7a: wrapped NCryptExportKey fill on ECCPRIVATEBLOB -> NTE_NOT_SUPPORTED");
        CHECK(pImport(ksp, wrap_k, BCRYPT_ECCPRIVATE_BLOB, NULL, &tgt2, wrapped, 64, 0) == NTE_NOT_SUPPORTED &&
              tgt2 == 0, "7a: wrapped NCryptImportKey on ECCPRIVATEBLOB -> NTE_NOT_SUPPORTED");
    }
    if (tgt) pFreeObj(tgt);
    if (wrap_k) pFreeObj(wrap_k);
    if (wrong_wrap_k) pFreeObj(wrong_wrap_k);

    /* 7b. NCryptNotifyChangeKey (incl. re-arm without leaking handle, review #5) */
    HANDLE hEv = NULL;
    CHECK(pNotify(ksp, &hEv, NCRYPT_REGISTER_NOTIFY_FLAG) == ERROR_SUCCESS && hEv != NULL,
          "7b: NCryptNotifyChangeKey register");
    if (hEv) {
        HANDLE hEvOrig = hEv;
        CHECK(pNotify(ksp, &hEv, NCRYPT_REGISTER_NOTIFY_FLAG) == ERROR_SUCCESS && hEv == hEvOrig,
              "7b: NCryptNotifyChangeKey re-arm keeps existing event handle");
        NCRYPT_KEY_HANDLE nk = 0;
        if (pOpenKey(ksp, &nk, L"TitaniaNotifyKey1440", 0, 0) == ERROR_SUCCESS) pDeleteKey(nk, 0);
        nk = 0;
        CHECK(pCreateKey(ksp, &nk, BCRYPT_ECDSA_P256_ALGORITHM, L"TitaniaNotifyKey1440", 0, NCRYPT_OVERWRITE_KEY_FLAG) == ERROR_SUCCESS &&
              pFinalize(nk, 0) == ERROR_SUCCESS, "7b: persist key to trigger inotify");
        CHECK(WaitForSingleObject(hEv, 2000) == WAIT_OBJECT_0, "7b: NCryptNotifyChangeKey event signaled");
        if (nk) pDeleteKey(nk, 0);
        CHECK(pNotify(ksp, &hEv, NCRYPT_UNREGISTER_NOTIFY_FLAG) == ERROR_SUCCESS,
              "7b: NCryptNotifyChangeKey unregister");
    }

    /* 7e. NCryptEnumAlgorithms(0x80 = NCRYPT_KEY_ENCAPSULATION_OPERATION) (review #4) */
    {
        typedef struct { LPWSTR pszName; DWORD dwClass, dwAlgOperations, dwFlags; } TT_NC_ALG;
        typedef SECURITY_STATUS (WINAPI *enum_alg_t)(NCRYPT_PROV_HANDLE, DWORD, DWORD *, TT_NC_ALG **, DWORD);
        typedef SECURITY_STATUS (WINAPI *free_buf_t)(PVOID);
        enum_alg_t pEnumAlg = (enum_alg_t)(void *)GetProcAddress(nc, "NCryptEnumAlgorithms");
        free_buf_t pFreeBuf = (free_buf_t)(void *)GetProcAddress(nc, "NCryptFreeBuffer");
        if (pEnumAlg && pFreeBuf) {
            DWORD cnt = 0; TT_NC_ALG *algs = NULL;
            /* Win11 26100 (p8s2 L31 mlkem_nc_enum): KSP enumerates 2 KEM algorithms (ML-KEM + Composite-ML-KEM) */
            CHECK(pEnumAlg(ksp, 0x80, &cnt, &algs, 0) == ERROR_SUCCESS && cnt == 2 && algs &&
                  wcscmp(algs[0].pszName, L"ML-KEM") == 0 && algs[0].dwAlgOperations == 0x80 &&
                  wcscmp(algs[1].pszName, L"Composite-ML-KEM") == 0 && algs[1].dwAlgOperations == 0x80,
                  "7e: NCryptEnumAlgorithms(0x80) returns 2 KEM algs with op 0x80");
            if (algs) pFreeBuf(algs);
        }
    }

    /* 7c. GetKeyStorageInterface & GetSChannelInterface on ncrypt.dll -> 0x8007007F (Win11 26100 S148-RP-20) */
    typedef SECURITY_STATUS (WINAPI *get_iface_t)(LPCWSTR, void **, DWORD);
    get_iface_t pGetKsp = (get_iface_t)(void *)GetProcAddress(nc, "GetKeyStorageInterface");
    get_iface_t pGetSsl = (get_iface_t)(void *)GetProcAddress(nc, "GetSChannelInterface");
    CHECK(pGetKsp != NULL && pGetSsl != NULL, "7c: GetKeyStorageInterface/GetSChannelInterface exports");
    if (pGetKsp) {
        TT_KSP_TABLE *kt = (TT_KSP_TABLE *)(uintptr_t)1;
        CHECK(pGetKsp(MS_KEY_STORAGE_PROVIDER, (void **)&kt, 0) == (SECURITY_STATUS)0x8007007Fu && kt == NULL,
              "7c: GetKeyStorageInterface(KSP) -> 0x8007007F");
        void *bad = (void *)(uintptr_t)1;
        CHECK(pGetKsp(L"NoSuchProvider1440", &bad, 0) == (SECURITY_STATUS)0x8007007Fu && bad == NULL,
              "7c: GetKeyStorageInterface(unknown) -> 0x8007007F");
        CHECK(pGetKsp(MS_KEY_STORAGE_PROVIDER, NULL, 0) == (SECURITY_STATUS)0x8007007Fu,
              "7c: GetKeyStorageInterface(NULL out) -> 0x8007007F");
    }
    if (pGetSsl) {
        TT_SSL_TABLE *st = (TT_SSL_TABLE *)(uintptr_t)1;
        CHECK(pGetSsl(L"Microsoft SSL Protocol Provider", (void **)&st, 0) == (SECURITY_STATUS)0x8007007Fu && st == NULL,
              "7c: GetSChannelInterface -> 0x8007007F");
        void *bad = (void *)(uintptr_t)1;
        CHECK(pGetSsl(L"NoSuchSslProvider1440", &bad, 0) == (SECURITY_STATUS)0x8007007Fu && bad == NULL,
              "7c: GetSChannelInterface(unknown) -> 0x8007007F");
    }

    /* 7d. PCP provider sanity */
    NCRYPT_PROV_HANDLE pcp = 0;
    CHECK(pOpenProv(&pcp, MS_PLATFORM_CRYPTO_PROVIDER, 0) == ERROR_SUCCESS && pcp != 0,
          "7d: open PCP");
    if (pcp) {
        BYTE tmp[64]; DWORD cb = 0;
        SECURITY_STATUS pcp_st = pGetProp(pcp, L"PCP_TPM_VERSION", tmp, sizeof tmp, &cb, 0);
        CHECK(pcp_st == ERROR_SUCCESS || pcp_st == NTE_DEVICE_NOT_READY || pcp_st == NTE_NOT_SUPPORTED,
              "7d: PCP_TPM_VERSION clean status");
        pFreeObj(pcp);
    }

    pFreeObj(ksp);
}

/* ============================================================================
 * 8. Win11 24H2 ML-KEM (BCrypt/NCrypt Encapsulate/Decapsulate)
 * ============================================================================ */
typedef struct _TT_MLKEM_KEY_BLOB {
    ULONG dwMagic;
    ULONG cbParameterSet;
    ULONG cbKey;
} TT_MLKEM_KEY_BLOB;

static void test_mlkem_bcrypt_and_ncrypt(void)
{
    HMODULE bc = LoadLibraryA("bcrypt.dll");
    HMODULE nc = LoadLibraryA("ncrypt.dll");
    CHECK(bc != NULL && nc != NULL, "8: load bcrypt & ncrypt");
    if (!bc || !nc) return;

    typedef NTSTATUS (WINAPI *bc_enc_t)(BCRYPT_KEY_HANDLE, PUCHAR, ULONG, PULONG, PUCHAR, ULONG, PULONG, ULONG);
    typedef NTSTATUS (WINAPI *bc_dec_t)(BCRYPT_KEY_HANDLE, PUCHAR, ULONG, PUCHAR, ULONG, PULONG, ULONG);
    typedef SECURITY_STATUS (WINAPI *nc_enc_t)(NCRYPT_KEY_HANDLE, PBYTE, DWORD, PDWORD, PBYTE, DWORD, PDWORD, DWORD);
    typedef SECURITY_STATUS (WINAPI *nc_dec_t)(NCRYPT_KEY_HANDLE, PBYTE, DWORD, PBYTE, DWORD, PDWORD, DWORD);

    bc_enc_t pBcEnc = (bc_enc_t)(void *)GetProcAddress(bc, "BCryptEncapsulate");
    bc_dec_t pBcDec = (bc_dec_t)(void *)GetProcAddress(bc, "BCryptDecapsulate");
    nc_enc_t pNcEnc = (nc_enc_t)(void *)GetProcAddress(nc, "NCryptEncapsulate");
    nc_dec_t pNcDec = (nc_dec_t)(void *)GetProcAddress(nc, "NCryptDecapsulate");
    CHECK(pBcEnc && pBcDec && pNcEnc && pNcDec, "8: ML-KEM exports present");
    if (!pBcEnc || !pBcDec || !pNcEnc || !pNcDec) return;

    BCRYPT_ALG_HANDLE alg = NULL;
    CHECK(BCryptOpenAlgorithmProvider(&alg, L"ML-KEM", NULL, 0) == STATUS_SUCCESS && alg != NULL,
          "8: BCryptOpenAlgorithmProvider(ML-KEM)");
    if (!alg) return;

    static const struct { const WCHAR *ps; ULONG ek, dk, ct; } sets[3] = {
        { L"512",  800,  1632, 768  },
        { L"768",  1184, 2400, 1088 },
        { L"1024", 1568, 3168, 1568 },
    };

    for (int i = 0; i < 3; i++) {
        BCRYPT_KEY_HANDLE k = NULL, kpub = NULL, kseed = NULL, kpriv = NULL;
        ULONG pslen = (ULONG)((wcslen(sets[i].ps) + 1) * sizeof(WCHAR));
        CHECK(BCryptGenerateKeyPair(alg, &k, 0, 0) == STATUS_SUCCESS && k != NULL, "8: ML-KEM GenerateKeyPair");
        if (!k) continue;
        /* Finalize before setting ParameterSetName fails with STATUS_INVALID_HANDLE (Win11 26100 p8s2 L9/L16/L23) */
        CHECK(BCryptFinalizeKeyPair(k, 0) == STATUS_INVALID_HANDLE, "8: ML-KEM Finalize without ParameterSetName -> STATUS_INVALID_HANDLE");
        /* Review #3: BCryptSetProperty flags!=0 rejected; SignatureLength & Sign/Verify on ML-KEM -> STATUS_NOT_SUPPORTED */
        CHECK(BCryptSetProperty(k, L"ParameterSetName", (PUCHAR)sets[i].ps, pslen, 1) == STATUS_INVALID_PARAMETER,
              "8: ML-KEM SetProperty non-zero flags -> STATUS_INVALID_PARAMETER");
        CHECK(BCryptSetProperty(k, L"ParameterSetName", (PUCHAR)sets[i].ps, pslen, 0) == STATUS_SUCCESS,
              "8: ML-KEM SetProperty ParameterSetName");
        CHECK(BCryptFinalizeKeyPair(k, 0) == STATUS_SUCCESS, "8: ML-KEM FinalizeKeyPair");

        WCHAR got_ps[32] = { 0 };
        ULONG got_cb = 0;
        CHECK(BCryptGetProperty(k, L"ParameterSetName", (PUCHAR)got_ps, sizeof got_ps, &got_cb, 0) == STATUS_SUCCESS &&
              wcscmp(got_ps, sets[i].ps) == 0, "8: ML-KEM GetProperty ParameterSetName");
        DWORD dummy_sl = 0;
        CHECK(BCryptGetProperty(k, L"SignatureLength", (PUCHAR)&dummy_sl, sizeof dummy_sl, &got_cb, 0) == STATUS_NOT_SUPPORTED,
              "8: ML-KEM GetProperty SignatureLength -> STATUS_NOT_SUPPORTED");
        BYTE dh[32] = { 1 }, dsig[64] = { 0 }; ULONG dsl = 0;
        CHECK(BCryptSignHash(k, NULL, dh, sizeof dh, NULL, 0, &dsl, 0) == STATUS_NOT_SUPPORTED,
              "8: ML-KEM BCryptSignHash -> STATUS_NOT_SUPPORTED");
        CHECK(BCryptVerifySignature(k, NULL, dh, sizeof dh, dsig, sizeof dsig, 0) == STATUS_NOT_SUPPORTED,
              "8: ML-KEM BCryptVerifySignature -> STATUS_NOT_SUPPORTED");

        /* Export public, seed, and private blobs */
        BYTE pub_b[4096], seed_b[256], priv_b[4096];
        ULONG cb_pub = 0, cb_seed = 0, cb_priv = 0;
        CHECK(BCryptExportKey(k, NULL, L"MLKEMPUBLICBLOB", pub_b, sizeof pub_b, &cb_pub, 0) == STATUS_SUCCESS &&
              cb_pub == sizeof(TT_MLKEM_KEY_BLOB) + pslen + sets[i].ek &&
              ((TT_MLKEM_KEY_BLOB *)pub_b)->dwMagic == 0x504B4C4Du, "8: ML-KEM export public blob");
        CHECK(BCryptExportKey(k, NULL, L"MLKEMPRIVATESEEDBLOB", seed_b, sizeof seed_b, &cb_seed, 0) == STATUS_SUCCESS &&
              cb_seed == sizeof(TT_MLKEM_KEY_BLOB) + pslen + 64 &&
              ((TT_MLKEM_KEY_BLOB *)seed_b)->dwMagic == 0x534B4C4Du, "8: ML-KEM export seed blob");
        CHECK(BCryptExportKey(k, NULL, L"MLKEMPRIVATEBLOB", priv_b, sizeof priv_b, &cb_priv, 0) == STATUS_SUCCESS &&
              cb_priv == sizeof(TT_MLKEM_KEY_BLOB) + pslen + sets[i].dk &&
              ((TT_MLKEM_KEY_BLOB *)priv_b)->dwMagic == 0x524B4C4Du, "8: ML-KEM export private blob");

        /* Import public blob -> Encapsulate */
        CHECK(BCryptImportKeyPair(alg, NULL, L"MLKEMPUBLICBLOB", &kpub, pub_b, cb_pub, 0) == STATUS_SUCCESS,
              "8: ML-KEM import public blob");
        BYTE ss1[32], ss2[32], ss3[32], ss4[32], ss_bad[32], ct[2048];
        ULONG cb_ss = 0, cb_ct = 0;

        /* Size query */
        CHECK(pBcEnc(kpub, NULL, 0, &cb_ss, NULL, 0, &cb_ct, 0) == STATUS_SUCCESS &&
              cb_ss == 32 && cb_ct == sets[i].ct, "8: BCryptEncapsulate size query");
        /* Buffer too small */
        CHECK(pBcEnc(kpub, ss1, 16, &cb_ss, ct, sets[i].ct, &cb_ct, 0) == STATUS_BUFFER_TOO_SMALL &&
              cb_ss == 32 && cb_ct == sets[i].ct, "8: BCryptEncapsulate buffer too small");
        /* Oversized ciphertext buffer rejected with STATUS_INVALID_BUFFER_SIZE (Win11 26100 p8s2 L15/L22/L29) */
        CHECK(pBcEnc(kpub, ss1, sizeof ss1, &cb_ss, ct, sizeof ct, &cb_ct, 0) == (NTSTATUS)0xC0000206u && cb_ct == 0,
              "8: BCryptEncapsulate oversized ct -> STATUS_INVALID_BUFFER_SIZE");
        /* Encapsulate with exact buffer sizes */
        CHECK(pBcEnc(kpub, ss1, sizeof ss1, &cb_ss, ct, sets[i].ct, &cb_ct, 0) == STATUS_SUCCESS &&
              cb_ss == 32 && cb_ct == sets[i].ct, "8: BCryptEncapsulate");
        /* Decapsulate on public-only key fails */
        CHECK(pBcDec(kpub, ct, cb_ct, ss2, sizeof ss2, &cb_ss, 0) != STATUS_SUCCESS,
              "8: BCryptDecapsulate on public-only key fails");
        /* Decapsulate on original private key */
        CHECK(pBcDec(k, ct, cb_ct, ss2, sizeof ss2, &cb_ss, 0) == STATUS_SUCCESS &&
              cb_ss == 32 && memcmp(ss1, ss2, 32) == 0, "8: BCryptDecapsulate matches encapsulated secret");

        /* Import seed blob & private blob and decapsulate */
        CHECK(BCryptImportKeyPair(alg, NULL, L"MLKEMPRIVATESEEDBLOB", &kseed, seed_b, cb_seed, 0) == STATUS_SUCCESS &&
              pBcDec(kseed, ct, cb_ct, ss3, sizeof ss3, &cb_ss, 0) == STATUS_SUCCESS &&
              memcmp(ss1, ss3, 32) == 0, "8: ML-KEM seed round-trip decapsulate matches");
        CHECK(BCryptImportKeyPair(alg, NULL, L"MLKEMPRIVATEBLOB", &kpriv, priv_b, cb_priv, 0) == STATUS_SUCCESS &&
              pBcDec(kpriv, ct, cb_ct, ss4, sizeof ss4, &cb_ss, 0) == STATUS_SUCCESS &&
              memcmp(ss1, ss4, 32) == 0, "8: ML-KEM private blob round-trip decapsulate matches");

        /* Implicit rejection on tampered ciphertext (FIPS 203) */
        ct[0] ^= 0xFF;
        CHECK(pBcDec(k, ct, cb_ct, ss_bad, sizeof ss_bad, &cb_ss, 0) == STATUS_SUCCESS &&
              cb_ss == 32 && memcmp(ss1, ss_bad, 32) != 0, "8: ML-KEM tampered ct implicit rejection");

        if (kpub) BCryptDestroyKey(kpub);
        if (kseed) BCryptDestroyKey(kseed);
        if (kpriv) BCryptDestroyKey(kpriv);
        BCryptDestroyKey(k);
    }
    BCryptCloseAlgorithmProvider(alg, 0);

    /* Review #2: ncrypt.dll forwarded BCryptOpenAlgorithmProvider/SetProperty/GetProperty work for ML-KEM */
    {
        typedef NTSTATUS (WINAPI *bopen_t)(BCRYPT_ALG_HANDLE *, LPCWSTR, LPCWSTR, ULONG);
        typedef NTSTATUS (WINAPI *bset_t)(BCRYPT_HANDLE, LPCWSTR, PUCHAR, ULONG, ULONG);
        typedef NTSTATUS (WINAPI *bget_t)(BCRYPT_HANDLE, LPCWSTR, PUCHAR, ULONG, ULONG *, ULONG);
        bopen_t pNcBcOpen = (bopen_t)(void *)GetProcAddress(nc, "BCryptOpenAlgorithmProvider");
        bset_t pNcBcSet = (bset_t)(void *)GetProcAddress(nc, "BCryptSetProperty");
        bget_t pNcBcGet = (bget_t)(void *)GetProcAddress(nc, "BCryptGetProperty");
        BCRYPT_ALG_HANDLE nalg = NULL; BCRYPT_KEY_HANDLE nk2 = NULL;
        if (pNcBcOpen && pNcBcSet && pNcBcGet &&
            pNcBcOpen(&nalg, L"ML-KEM", NULL, 0) == STATUS_SUCCESS && nalg) {
            DWORD ssl = 0; ULONG rcb = 0;
            CHECK(BCryptGenerateKeyPair(nalg, &nk2, 0, 0) == STATUS_SUCCESS &&
                  pNcBcSet(nk2, L"ParameterSetName", (PUCHAR)L"768", sizeof L"768", 0) == STATUS_SUCCESS &&
                  BCryptFinalizeKeyPair(nk2, 0) == STATUS_SUCCESS &&
                  pNcBcGet(nk2, L"SharedSecretLength", (PUCHAR)&ssl, sizeof ssl, &rcb, 0) == STATUS_SUCCESS &&
                  ssl == 32, "8: ncrypt.dll forwarded BCrypt* ML-KEM works");
            if (nk2) BCryptDestroyKey(nk2);
            BCryptCloseAlgorithmProvider(nalg, 0);
        }
    }

    /* NCrypt ML-KEM-768 end-to-end */
    typedef SECURITY_STATUS (WINAPI *nc_open_prov_t)(NCRYPT_PROV_HANDLE *, LPCWSTR, DWORD);
    typedef SECURITY_STATUS (WINAPI *nc_free_obj_t)(NCRYPT_HANDLE);
    typedef SECURITY_STATUS (WINAPI *nc_is_alg_t)(NCRYPT_PROV_HANDLE, LPCWSTR, DWORD);
    typedef SECURITY_STATUS (WINAPI *nc_create_key_t)(NCRYPT_PROV_HANDLE, NCRYPT_KEY_HANDLE *, LPCWSTR, LPCWSTR, DWORD, DWORD);
    typedef SECURITY_STATUS (WINAPI *nc_set_prop_t)(NCRYPT_HANDLE, LPCWSTR, PBYTE, DWORD, DWORD);
    typedef SECURITY_STATUS (WINAPI *nc_finalize_t)(NCRYPT_KEY_HANDLE, DWORD);
    nc_open_prov_t pOpenProv = (nc_open_prov_t)(void *)GetProcAddress(nc, "NCryptOpenStorageProvider");
    nc_free_obj_t pFreeObj = (nc_free_obj_t)(void *)GetProcAddress(nc, "NCryptFreeObject");
    nc_is_alg_t pIsAlg = (nc_is_alg_t)(void *)GetProcAddress(nc, "NCryptIsAlgSupported");
    nc_create_key_t pCreateKey = (nc_create_key_t)(void *)GetProcAddress(nc, "NCryptCreatePersistedKey");
    nc_set_prop_t pSetProp = (nc_set_prop_t)(void *)GetProcAddress(nc, "NCryptSetProperty");
    nc_finalize_t pFinalize = (nc_finalize_t)(void *)GetProcAddress(nc, "NCryptFinalizeKey");

    NCRYPT_PROV_HANDLE ksp = 0;
    NCRYPT_KEY_HANDLE nk = 0;
    if (pOpenProv && pFreeObj && pIsAlg && pCreateKey && pSetProp && pFinalize &&
        pOpenProv(&ksp, MS_KEY_STORAGE_PROVIDER, 0) == ERROR_SUCCESS && ksp) {
        CHECK(pIsAlg(ksp, L"ML-KEM", 0) == ERROR_SUCCESS, "8: NCryptIsAlgSupported(ML-KEM)");
        CHECK(pCreateKey(ksp, &nk, L"ML-KEM", NULL, 0, 0) == ERROR_SUCCESS && nk != 0,
              "8: NCryptCreatePersistedKey(ML-KEM)");
        if (nk) {
            CHECK(pSetProp(nk, L"ParameterSetName", (BYTE *)L"768", sizeof L"768", 0) == ERROR_SUCCESS &&
                  pFinalize(nk, 0) == ERROR_SUCCESS, "8: NCrypt ML-KEM-768 finalize");
            BYTE ss1[32], ss2[32], ct[1088];
            DWORD cb_ss = 0, cb_ct = 0;
            CHECK(pNcEnc(nk, ss1, sizeof ss1, &cb_ss, ct, sizeof ct, &cb_ct, 0) == ERROR_SUCCESS &&
                  cb_ss == 32 && cb_ct == 1088, "8: NCryptEncapsulate ML-KEM-768");
            CHECK(pNcDec(nk, ct, cb_ct, ss2, sizeof ss2, &cb_ss, 0) == ERROR_SUCCESS &&
                  cb_ss == 32 && memcmp(ss1, ss2, 32) == 0, "8: NCryptDecapsulate ML-KEM-768 matches");
            pFreeObj(nk);
        }
        pFreeObj(ksp);
    }
}

/* ============================================================================
 * 9. credui!SspiUnmarshalCredUIContext, SspiUpdateCredentials, SspiGetCredUIContext
 * ============================================================================ */
typedef struct _TT_UNICODE_STRING {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} TT_UNICODE_STRING;

typedef struct _TT_BYTE_VECTOR {
    ULONG  ByteArrayOffset;
    USHORT ByteArrayLength;
} TT_BYTE_VECTOR;

typedef struct _TT_CREDUI_CONTEXT_VECTOR {
    ULONG  CredUIContextArrayOffset;
    USHORT CredUIContextCount;
} TT_CREDUI_CONTEXT_VECTOR;

typedef struct _TT_CREDUIWIN_MARSHALED_CONTEXT {
    GUID   StructureType;
    USHORT cbHeaderLength;
    LUID   LogonId;
    GUID   MarshaledDataType;
    ULONG  MarshaledDataOffset;
    USHORT MarshaledDataLength;
} TT_CREDUIWIN_MARSHALED_CONTEXT;

typedef struct _TT_CREDUI_CONTEXT {
    USHORT             cbHeaderLength;
    HANDLE             CredUIContextHandle;
    PVOID              UIInfo;
    ULONG              dwAuthError;
    PVOID              pInputAuthIdentity;
    TT_UNICODE_STRING *TargetName;
} TT_CREDUI_CONTEXT;

static void test_credui_sspi_context(void)
{
    HMODULE cr = LoadLibraryA("credui.dll");
    CHECK(cr != NULL, "9: load credui.dll");
    if (!cr) return;

    typedef SECURITY_STATUS (WINAPI *unmarshal_t)(PUCHAR, ULONG, TT_CREDUI_CONTEXT **);
    typedef SECURITY_STATUS (WINAPI *update_t)(HANDLE, GUID *, ULONG, PUCHAR);
    typedef SECURITY_STATUS (WINAPI *get_t)(HANDLE, GUID *, LUID *, TT_CREDUI_CONTEXT_VECTOR **, HANDLE *);

    unmarshal_t pUnmarshal = (unmarshal_t)(void *)GetProcAddress(cr, "SspiUnmarshalCredUIContext");
    update_t pUpdate = (update_t)(void *)GetProcAddress(cr, "SspiUpdateCredentials");
    get_t pGet = (get_t)(void *)GetProcAddress(cr, "SspiGetCredUIContext");
    CHECK(pUnmarshal && pUpdate && pGet, "9: credui SSPI exports present");
    if (!pUnmarshal || !pUpdate || !pGet) return;

    static const GUID struct_type_sspipfc = { 0x3c3e93d9, 0xd96b, 0x49b5, { 0x94, 0xa7, 0x45, 0x85, 0x92, 0x08, 0x83, 0x37 } };
    static const GUID cred_type_password = { 0x28bfc32f, 0x10f6, 0x4738, { 0x98, 0xd1, 0x1a, 0xc0, 0x61, 0xdf, 0x71, 0x6a } };
    static const GUID cred_type_unknown  = { 0x11111111, 0x2222, 0x3333, { 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb } };

    /* Build a marshaled CREDUIWIN_MARSHALED_CONTEXT carrying credential bytes */
    const WCHAR target[] = L"server.example.test";
    const BYTE payload[] = "user1440:secret1440";
    BYTE marshaled[256];
    memset(marshaled, 0, sizeof marshaled);
    TT_CREDUIWIN_MARSHALED_CONTEXT *mc = (TT_CREDUIWIN_MARSHALED_CONTEXT *)marshaled;
    mc->StructureType = cred_type_password;
    mc->cbHeaderLength = sizeof *mc;
    mc->MarshaledDataType = cred_type_password;
    mc->MarshaledDataOffset = sizeof *mc;
    mc->MarshaledDataLength = (USHORT)sizeof payload;
    memcpy(marshaled + sizeof *mc, payload, sizeof payload);

    TT_CREDUI_CONTEXT *ctx = NULL;
    /* Win11 26100: unrecognized StructureType (e.g. SEC_WINNT_AUTH_DATA_TYPE_PASSWORD) -> SEC_E_INVALID_TOKEN */
    CHECK(pUnmarshal(marshaled, (ULONG)(sizeof *mc + sizeof payload), &ctx) == (SECURITY_STATUS)0x80090308 && ctx == NULL,
          "9: SspiUnmarshalCredUIContext rejects non-SSPIPFC StructureType");
    mc->StructureType = struct_type_sspipfc;
    CHECK(pUnmarshal(marshaled, (ULONG)(sizeof *mc + sizeof payload), &ctx) == SEC_E_OK && ctx != NULL,
          "9: SspiUnmarshalCredUIContext succeeds");
    if (ctx) {
        CHECK(ctx->cbHeaderLength == sizeof(TT_CREDUI_CONTEXT) && ctx->CredUIContextHandle != NULL,
              "9: unmarshaled SEC_WINNT_CREDUI_CONTEXT valid");

        const BYTE updated[] = "user1440:newpass1440";
        CHECK(pUpdate(ctx->CredUIContextHandle, (GUID *)&cred_type_password, (ULONG)sizeof updated, (PUCHAR)updated) == SEC_E_OK,
              "9: SspiUpdateCredentials succeeds");

        TT_CREDUI_CONTEXT_VECTOR *vec = NULL;
        HANDLE tok = NULL;
        CHECK(pGet(ctx->CredUIContextHandle, (GUID *)&cred_type_password, NULL, &vec, &tok) == SEC_E_OK &&
              vec != NULL && vec->CredUIContextCount >= 1,
              "9: SspiGetCredUIContext returns context vector");
        if (vec) {
            TT_BYTE_VECTOR *bv = (TT_BYTE_VECTOR *)((BYTE *)vec + vec->CredUIContextArrayOffset);
            CHECK(bv->ByteArrayLength == sizeof updated &&
                  memcmp((BYTE *)vec + bv->ByteArrayOffset, updated, sizeof updated) == 0,
                  "9: SspiGetCredUIContext reflects SspiUpdateCredentials payload");
            LocalFree(vec);
        }
        if (tok) CloseHandle(tok);

        /* Unknown CredType -> SEC_E_SECPKG_NOT_FOUND; unwritable TokenHandle -> SEC_E_INVALID_HANDLE (review #6) */
        vec = NULL;
        CHECK(pGet(ctx->CredUIContextHandle, (GUID *)&cred_type_unknown, NULL, &vec, NULL) == SEC_E_SECPKG_NOT_FOUND,
              "9: SspiGetCredUIContext unknown CredType -> SEC_E_SECPKG_NOT_FOUND");
        CHECK(pGet(ctx->CredUIContextHandle, (GUID *)&cred_type_password, NULL, &vec, (HANDLE *)(ULONG_PTR)0x1) == SEC_E_INVALID_HANDLE,
              "9: SspiGetCredUIContext unwritable TokenHandle -> SEC_E_INVALID_HANDLE");
        LocalFree(ctx);
    }

    /* Flat SEC_WINNT_CREDUI_CONTEXT with TargetName */
    struct {
        TT_CREDUI_CONTEXT hdr;
        TT_UNICODE_STRING us;
        WCHAR name[32];
    } flat;
    memset(&flat, 0, sizeof flat);
    flat.hdr.cbHeaderLength = sizeof(TT_CREDUI_CONTEXT);
    flat.hdr.dwAuthError = ERROR_LOGON_FAILURE;
    flat.us.Length = (USHORT)(wcslen(target) * sizeof(WCHAR));
    flat.us.MaximumLength = (USHORT)((wcslen(target) + 1) * sizeof(WCHAR));
    flat.us.Buffer = flat.name;
    wcscpy(flat.name, target);
    flat.hdr.TargetName = &flat.us;

    TT_CREDUI_CONTEXT *ctx2 = NULL;
    CHECK(pUnmarshal((PUCHAR)&flat, (ULONG)sizeof flat, &ctx2) == SEC_E_OK && ctx2 != NULL,
          "9: SspiUnmarshalCredUIContext flat SEC_WINNT_CREDUI_CONTEXT");
    if (ctx2) {
        CHECK(ctx2->dwAuthError == ERROR_LOGON_FAILURE && ctx2->TargetName != NULL &&
              ctx2->TargetName->Buffer != NULL && wcscmp(ctx2->TargetName->Buffer, target) == 0,
              "9: flat unmarshal preserves dwAuthError and TargetName");
        LocalFree(ctx2);
    }

    /* Error cases (Win11 26100 S139-RP-11 + review #6) */
    CHECK(pUnmarshal(NULL, 0, &ctx) == (SECURITY_STATUS)0x80090308, "9: SspiUnmarshalCredUIContext NULL -> SEC_E_INVALID_TOKEN");
    CHECK(pUnmarshal((PUCHAR)&flat, (ULONG)sizeof flat, NULL) == (SECURITY_STATUS)0x80090308,
          "9: SspiUnmarshalCredUIContext NULL out -> SEC_E_INVALID_TOKEN");
    flat.us.Length = 0xFFFE;
    CHECK(pUnmarshal((PUCHAR)&flat, (ULONG)sizeof flat, &ctx2) == (SECURITY_STATUS)0x80090308,
          "9: SspiUnmarshalCredUIContext TargetName Length=0xFFFE rejected");
    CHECK(pUpdate(NULL, (GUID *)&cred_type_password, (ULONG)sizeof payload, (PUCHAR)payload) == (SECURITY_STATUS)0x80090361,
          "9: SspiUpdateCredentials NULL handle -> SEC_E_INVALID_PARAMETER");
    TT_CREDUI_CONTEXT_VECTOR *v2 = NULL;
    CHECK(pGet((HANDLE)(ULONG_PTR)0x12345678, (GUID *)&cred_type_password, NULL, &v2, NULL) == SEC_E_INVALID_HANDLE,
          "9: SspiGetCredUIContext invalid handle -> SEC_E_INVALID_HANDLE");
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    test_bcryptprimitives_rsa_full();
    test_crypt_cert_issuer_chain();
    test_crypt_sip_sealed_digest();
    test_crypt32_relocate_flag();
    test_cryptnet_ctl_and_iri();
    test_cng_explicit_ecc_and_wrapped_blobs();
    test_ncrypt_wrapped_notify_ifaces_pcp();
    test_mlkem_bcrypt_and_ncrypt();
    test_credui_sspi_context();
    if (fails) {
        fprintf(stderr, "TEST_STUBS_P1_W3_1440 FAILED (%d)\n", fails);
        return 1;
    }
    printf("TEST_STUBS_P1_W3_1440 OK\n");
    return 0;
}
