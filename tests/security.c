/* advapi32 security + crypto: token information, SIDs, privileges, CryptoAPI and CNG against
 * published test vectors, crypt32 stores/chains on the host CA bundle, base64, DPAPI. */
#include <stdio.h>
#include <string.h>
#include <windows.h>
#include <sddl.h>
#include <aclapi.h>
#include <ntsecapi.h>
#include <wchar.h>
#include <wincrypt.h>
#include <bcrypt.h>
#include <dpapi.h>
#include <shlobj.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
static int hexeq(const BYTE *b, DWORD n, const char *hex) { char buf[256] = { 0 }; for (DWORD i = 0; i < n && i < 120; i++) sprintf(buf + 2 * i, "%02x", b[i]); if (strcmp(buf, hex)) { printf("  got %s\n  want %s\n", buf, hex); return 0; } return 1; }

/* ---- CryptoAPI session keys. Bug: CryptDeriveKey/CryptEncrypt/CryptDecrypt failed with
 * NTE_NOT_SUPPORTED; 4Classic's TClient derives an RC4 key from an MD5 hash
 * (PROV_RSA_FULL, CALG_RC4, CRYPT_EXPORTABLE) to encrypt its packets, logged
 * "[Crypt] CryptDeriveKey: (null)" and the server dropped the connection ("network error").
 * Expected values: Python's hashlib + a reference RC4, `openssl enc` for DES/AES. */
static const BYTE capi_msg[] = "hello, 4classic server!";   /* 23 bytes */
static HCRYPTKEY derive(HCRYPTPROV p, ALG_ID hash, ALG_ID alg, DWORD flags)
{
    HCRYPTHASH h; HCRYPTKEY k = 0;
    if (!CryptCreateHash(p, hash, 0, 0, &h)) return 0;
    if (CryptHashData(h, (const BYTE *)"4Story secret", 13, 0)) { if (!CryptDeriveKey(p, alg, h, flags, &k)) k = 0; }
    CryptDestroyHash(h);
    return k;
}
static void test_capi_sym(void)
{
    HCRYPTPROV full, base, aesp; HCRYPTKEY k, k2; BYTE buf[128]; DWORD len, dw;
    CHECK(CryptAcquireContextA(&full, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT));
    CHECK(CryptAcquireContextA(&base, NULL, MS_DEF_PROV_A, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT));
    CHECK(CryptAcquireContextA(&aesp, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT));

    /* RC4 from MD5, exactly TClient's sequence: 128-bit key = the hash */
    CHECK((k = derive(full, CALG_MD5, CALG_RC4, CRYPT_EXPORTABLE)) != 0);
    memcpy(buf, capi_msg, 23); len = 23;
    CHECK(CryptEncrypt(k, 0, TRUE, 0, buf, &len, sizeof buf) && len == 23 && hexeq(buf, 23, "7f7f55276887b266b6f147e67b0a4fbd8f7d8534f32791"));
    CHECK(CryptDecrypt(k, 0, TRUE, 0, buf, &len) && len == 23 && !memcmp(buf, capi_msg, 23));   /* Final reset the key stream */
    dw = 0; len = 4;
    CHECK(CryptGetKeyParam(k, KP_KEYLEN, (BYTE *)&dw, &len, 0) && dw == 128);
    CHECK(CryptGetKeyParam(k, KP_ALGID, (BYTE *)&dw, &len, 0) && dw == CALG_RC4);
    len = sizeof buf;
    CHECK(CryptExportKey(k, 0, PLAINTEXTKEYBLOB, 0, buf, &len) && len == 12 + 16 && buf[0] == PLAINTEXTKEYBLOB &&
          *(DWORD *)(buf + 4) == CALG_RC4 && *(DWORD *)(buf + 8) == 16 && hexeq(buf + 12, 16, "02c313ee4a9518a3175c863d39609dfc"));
    /* a non-final call continues the key stream */
    memcpy(buf, capi_msg, 23); len = 10;
    CHECK(CryptEncrypt(k, 0, FALSE, 0, buf, &len, sizeof buf) && len == 10);
    len = 13;
    CHECK(CryptEncrypt(k, 0, TRUE, 0, buf + 10, &len, sizeof buf - 10) && hexeq(buf, 23, "7f7f55276887b266b6f147e67b0a4fbd8f7d8534f32791"));
    CryptDestroyKey(k);
    /* not exportable without CRYPT_EXPORTABLE */
    CHECK((k = derive(full, CALG_MD5, CALG_RC4, 0)) != 0);
    len = sizeof buf;
    CHECK(!CryptExportKey(k, 0, PLAINTEXTKEYBLOB, 0, buf, &len) && GetLastError() == (DWORD)NTE_BAD_KEY_STATE);
    CryptDestroyKey(k);
    /* 40-bit RC4: 11 bytes of zero salt (the base provider's default), none with CRYPT_NO_SALT */
    CHECK((k = derive(base, CALG_MD5, CALG_RC4, 0)) != 0);
    memcpy(buf, capi_msg, 23); len = 23;
    CHECK(CryptEncrypt(k, 0, TRUE, 0, buf, &len, sizeof buf) && hexeq(buf, 23, "7eb85772b170fd102c897f672a4fcba90597c156abc2f7"));
    CryptDestroyKey(k);
    CHECK((k = derive(full, CALG_MD5, CALG_RC4, (40 << 16) | CRYPT_NO_SALT)) != 0);
    memcpy(buf, capi_msg, 23); len = 23;
    CHECK(CryptEncrypt(k, 0, TRUE, 0, buf, &len, sizeof buf) && hexeq(buf, 23, "3bf227bdec9bdffa87c6c373f4e745ad961551927942c7"));
    CryptDestroyKey(k);

    /* 3DES from MD5 (16 < 24 bytes: the 0x36/0x5C extension), CBC with a zero IV and PKCS#5 padding */
    CHECK((k = derive(full, CALG_MD5, CALG_3DES, 0)) != 0);
    memcpy(buf, capi_msg, 23); len = 23;
    CHECK(!CryptEncrypt(k, 0, TRUE, 0, buf, &len, 23) && GetLastError() == ERROR_MORE_DATA && len == 24);
    len = 23;
    CHECK(CryptEncrypt(k, 0, TRUE, 0, NULL, &len, 0) && len == 24);
    len = 23;
    CHECK(CryptEncrypt(k, 0, TRUE, 0, buf, &len, sizeof buf) && len == 24 && hexeq(buf, 24, "7191aaf237f749af7439785984326df0c6f29aa894d1f708"));
    CHECK(CryptDecrypt(k, 0, TRUE, 0, buf, &len) && len == 23 && !memcmp(buf, capi_msg, 23));
    len = 7;
    CHECK(!CryptEncrypt(k, 0, FALSE, 0, buf, &len, sizeof buf) && GetLastError() == (DWORD)NTE_BAD_DATA);   /* non-final: whole blocks */
    CryptDestroyKey(k);
    /* AES-256 from SHA-1 (extension), exported key and CBC result; CBC chained over two calls */
    CHECK((k = derive(aesp, CALG_SHA1, CALG_AES_256, CRYPT_EXPORTABLE)) != 0);
    len = sizeof buf;
    CHECK(CryptExportKey(k, 0, PLAINTEXTKEYBLOB, 0, buf, &len) && len == 44 && hexeq(buf + 12, 32, "ab851940a839a8652b78619a0dcb47dfffbda3f9191408894fac97a8ba7c242d"));
    memcpy(buf, capi_msg, 23); len = 16;
    CHECK(CryptEncrypt(k, 0, FALSE, 0, buf, &len, sizeof buf) && len == 16);
    len = 7;
    CHECK(CryptEncrypt(k, 0, TRUE, 0, buf + 16, &len, sizeof buf - 16) && len == 16 &&
          hexeq(buf, 32, "944deccb4b4389b5f462bacd5f6aaa7758505da3fad40d52b4c8914682efaa6f"));
    buf[31] ^= 0x55; len = 32;
    CHECK(!CryptDecrypt(k, 0, TRUE, 0, buf, &len) && GetLastError() == (DWORD)NTE_BAD_DATA);   /* broken padding */
    CryptDestroyKey(k);
    /* AES-128 from SHA-1 (the hash is long enough), ECB mode via KP_MODE */
    CHECK((k = derive(aesp, CALG_SHA1, CALG_AES_128, 0)) != 0);
    dw = CRYPT_MODE_ECB;
    CHECK(CryptSetKeyParam(k, KP_MODE, (BYTE *)&dw, 0));
    memcpy(buf, capi_msg, 23); len = 23;
    CHECK(CryptEncrypt(k, 0, TRUE, 0, buf, &len, sizeof buf) && len == 32 && hexeq(buf, 32, "4a8b75d1ce27187485ee7816ecfcba7ad9b75bea0d06934cc4e43b112c57903e"));
    len = 4;
    CHECK(CryptGetKeyParam(k, KP_BLOCKLEN, (BYTE *)&dw, &len, 0) && dw == 128);
    CryptDestroyKey(k);
    /* imported plaintext key and a generated one round-trip */
    struct { BLOBHEADER hdr; DWORD len; BYTE key[16]; } kb = { { PLAINTEXTKEYBLOB, CUR_BLOB_VERSION, 0, CALG_AES_128 }, 16, { 0 } };
    memcpy(kb.key, "\x4e\x63\xc2\xfe\xc0\xe7\x20\x36\x47\x1a\xfb\x56\x6c\x7a\x22\x71", 16);
    CHECK(CryptImportKey(aesp, (BYTE *)&kb, sizeof kb, 0, 0, &k));
    dw = CRYPT_MODE_ECB; CHECK(CryptSetKeyParam(k, KP_MODE, (BYTE *)&dw, 0));
    memcpy(buf, capi_msg, 23); len = 23;
    CHECK(CryptEncrypt(k, 0, TRUE, 0, buf, &len, sizeof buf) && hexeq(buf, 32, "4a8b75d1ce27187485ee7816ecfcba7ad9b75bea0d06934cc4e43b112c57903e"));
    CryptDestroyKey(k);
    kb.len = 15;
    CHECK(!CryptImportKey(aesp, (BYTE *)&kb, sizeof kb - 1, 0, 0, &k) && GetLastError() == (DWORD)NTE_BAD_DATA);
    CHECK(CryptGenKey(full, CALG_RC4, CRYPT_EXPORTABLE, &k2));
    memcpy(buf, capi_msg, 23); len = 23;
    CHECK(CryptEncrypt(k2, 0, TRUE, 0, buf, &len, sizeof buf) && memcmp(buf, capi_msg, 23) && CryptDecrypt(k2, 0, TRUE, 0, buf, &len) && !memcmp(buf, capi_msg, 23));
    CryptDestroyKey(k2);
    /* failures: a hash algorithm as cipher, a bad key length */
    CHECK(derive(full, CALG_MD5, CALG_MD5, 0) == 0 && GetLastError() == (DWORD)NTE_BAD_ALGID);
    CHECK(derive(full, CALG_MD5, CALG_RC4, (1024 << 16)) == 0 && GetLastError() == (DWORD)NTE_BAD_FLAGS);
    CryptReleaseContext(aesp, 0); CryptReleaseContext(base, 0); CryptReleaseContext(full, 0);
}

int main(void)
{
    /* ---- token ---- */
    HANDLE tok; DWORD len;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok));
    BYTE buf[4096];
    CHECK(GetTokenInformation(tok, TokenUser, buf, sizeof buf, &len));
    PSID user = ((TOKEN_USER *)buf)->User.Sid;
    CHECK(IsValidSid(user) && *GetSidSubAuthorityCount(user) == 5 && *GetSidSubAuthority(user, 0) == 21 && *GetSidSubAuthority(user, 4) == 1000);
    LPWSTR ss = NULL; PSID back = NULL;
    CHECK(ConvertSidToStringSidW(user, &ss) && !wcsncmp(ss, L"S-1-5-21-", 9));
    CHECK(ConvertStringSidToSidW(ss, &back) && EqualSid(back, user));
    LocalFree(ss); LocalFree(back);
    CHECK(!GetTokenInformation(tok, TokenUser, buf, 8, &len) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && len > 8);
    CHECK(GetTokenInformation(tok, TokenGroups, buf, sizeof buf, &len) && ((TOKEN_GROUPS *)buf)->GroupCount >= 5);
    /* elevated administrator by default (like Proton); TITANIA_UAC=1: UAC's filtered token */
    char uacv[8] = ""; BOOL uac = GetEnvironmentVariableA("TITANIA_UAC", uacv, sizeof uacv) && strcmp(uacv, "0");
    TOKEN_ELEVATION el; CHECK(GetTokenInformation(tok, TokenElevation, &el, sizeof el, &len) && el.TokenIsElevated == !uac);
    TOKEN_ELEVATION_TYPE et; CHECK(GetTokenInformation(tok, TokenElevationType, &et, sizeof et, &len) && et == (uac ? TokenElevationTypeLimited : TokenElevationTypeFull));
    CHECK(GetTokenInformation(tok, TokenIntegrityLevel, buf, sizeof buf, &len));
    PSID il = ((TOKEN_MANDATORY_LABEL *)buf)->Label.Sid;
    CHECK(*GetSidSubAuthority(il, 0) == (uac ? SECURITY_MANDATORY_MEDIUM_RID : SECURITY_MANDATORY_HIGH_RID));
    CHECK(IsUserAnAdmin() == !uac);
    SID_IDENTIFIER_AUTHORITY world = SECURITY_WORLD_SID_AUTHORITY; PSID everyone; BOOL member = FALSE;
    CHECK(AllocateAndInitializeSid(&world, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &everyone));
    CHECK(CheckTokenMembership(NULL, everyone, &member) && member);
    CHECK(IsWellKnownSid(everyone, WinWorldSid));
    FreeSid(everyone);
    BYTE adm[SECURITY_MAX_SID_SIZE]; DWORD admlen = sizeof adm;
    CHECK(CreateWellKnownSid(WinBuiltinAdministratorsSid, NULL, adm, &admlen) && CheckTokenMembership(NULL, adm, &member) && member == !uac);
    WCHAR name[64], dom[64]; DWORD nl = 64, dl = 64; SID_NAME_USE use;
    CHECK(LookupAccountSidW(NULL, adm, name, &nl, dom, &dl, &use) && !wcscmp(name, L"Administrators") && !wcscmp(dom, L"BUILTIN"));
    /* privileges: a standard user can toggle SeShutdownPrivilege; SeDebugPrivilege needs elevation */
    TOKEN_PRIVILEGES tp = { 1 };
    CHECK(LookupPrivilegeValueW(NULL, L"SeShutdownPrivilege", &tp.Privileges[0].Luid) && tp.Privileges[0].Luid.LowPart == 19);
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    CHECK(AdjustTokenPrivileges(tok, FALSE, &tp, 0, NULL, NULL) && GetLastError() == ERROR_SUCCESS);
    CHECK(LookupPrivilegeValueW(NULL, L"SeDebugPrivilege", &tp.Privileges[0].Luid));
    CHECK(AdjustTokenPrivileges(tok, FALSE, &tp, 0, NULL, NULL) && GetLastError() == (uac ? ERROR_NOT_ALL_ASSIGNED : ERROR_SUCCESS));
    CloseHandle(tok);
    HANDLE tt = NULL; CHECK(!OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &tt) && GetLastError() == ERROR_NO_TOKEN);

    /* ---- CryptoAPI hashes and HMAC ---- */
    HCRYPTPROV prov; HCRYPTHASH h; BYTE out[64]; DWORD ol;
    CHECK(CryptAcquireContextW(&prov, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT));
    struct { ALG_ID id; const char *hex; } v[] = { { CALG_MD5, "900150983cd24fb0d6963f7d28e17f72" }, { CALG_SHA1, "a9993e364706816aba3e25717850c26c9cd0d89d" },
                                                  { CALG_SHA_256, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" } };
    for (int i = 0; i < 3; i++) {
        ol = sizeof out;
        CHECK(CryptCreateHash(prov, v[i].id, 0, 0, &h) && CryptHashData(h, (const BYTE *)"abc", 3, 0) && CryptGetHashParam(h, HP_HASHVAL, out, &ol, 0) && hexeq(out, ol, v[i].hex));
        CryptDestroyHash(h);
    }
    struct { BLOBHEADER hdr; DWORD len; BYTE key[4]; } kb = { { PLAINTEXTKEYBLOB, CUR_BLOB_VERSION, 0, CALG_RC2 }, 4, { 'J', 'e', 'f', 'e' } };
    HCRYPTKEY key; HMAC_INFO hi = { CALG_SHA_256 };
    CHECK(CryptImportKey(prov, (BYTE *)&kb, sizeof kb, 0, CRYPT_IPSEC_HMAC_KEY, &key));
    ol = sizeof out;
    CHECK(CryptCreateHash(prov, CALG_HMAC, key, 0, &h) && CryptSetHashParam(h, HP_HMAC_INFO, (BYTE *)&hi, 0) &&
          CryptHashData(h, (const BYTE *)"what do ya want for nothing?", 28, 0) && CryptGetHashParam(h, HP_HASHVAL, out, &ol, 0) &&
          hexeq(out, ol, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"));
    CryptDestroyHash(h); CryptDestroyKey(key);
    CHECK(CryptGenRandom(prov, 16, out));
    CryptReleaseContext(prov, 0);

    /* ---- CNG ---- */
    BCRYPT_ALG_HANDLE alg; BCRYPT_HASH_HANDLE bh; DWORD dlen, res;
    CHECK(BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, NULL, 0) == 0);
    CHECK(BCryptGetProperty(alg, BCRYPT_HASH_LENGTH, (PUCHAR)&dlen, 4, &res, 0) == 0 && dlen == 32);
    CHECK(BCryptCreateHash(alg, &bh, NULL, 0, NULL, 0, 0) == 0 && BCryptHashData(bh, (PUCHAR)"abc", 3, 0) == 0 &&
          BCryptFinishHash(bh, out, 32, 0) == 0 && hexeq(out, 32, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
    BCryptDestroyHash(bh); BCryptCloseAlgorithmProvider(alg, 0);
    CHECK(BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, NULL, BCRYPT_ALG_HANDLE_HMAC_FLAG) == 0);
    CHECK(BCryptHash(alg, (PUCHAR)"Jefe", 4, (PUCHAR)"what do ya want for nothing?", 28, out, 32) == 0 &&
          hexeq(out, 32, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"));
    BCryptCloseAlgorithmProvider(alg, 0);
    CHECK(BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA1_ALGORITHM, NULL, BCRYPT_ALG_HANDLE_HMAC_FLAG) == 0);
    CHECK(BCryptDeriveKeyPBKDF2(alg, (PUCHAR)"password", 8, (PUCHAR)"salt", 4, 1, out, 20, 0) == 0 && hexeq(out, 20, "0c60c80f961f0e71f3a9b524af6012062fe037a6"));
    BCryptCloseAlgorithmProvider(alg, 0);
    /* AES: FIPS-197 vector in ECB, then a GCM round trip with tamper detection */
    BCRYPT_KEY_HANDLE k;
    BYTE aeskey[16], pt[16], ct[48], back2[48];
    for (int i = 0; i < 16; i++) { aeskey[i] = (BYTE)i; pt[i] = (BYTE)(i * 0x11); }
    CHECK(BCryptOpenAlgorithmProvider(&alg, BCRYPT_AES_ALGORITHM, NULL, 0) == 0);
    CHECK(BCryptSetProperty(alg, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_ECB, sizeof BCRYPT_CHAIN_MODE_ECB, 0) == 0);
    CHECK(BCryptGenerateSymmetricKey(alg, &k, NULL, 0, aeskey, 16, 0) == 0);
    CHECK(BCryptEncrypt(k, pt, 16, NULL, NULL, 0, ct, 16, &res, 0) == 0 && res == 16 && hexeq(ct, 16, "69c4e0d86a7b0430d8cdb78070b4c55a"));
    BCryptDestroyKey(k);
    CHECK(BCryptSetProperty(alg, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_GCM, sizeof BCRYPT_CHAIN_MODE_GCM, 0) == 0);
    CHECK(BCryptGenerateSymmetricKey(alg, &k, NULL, 0, aeskey, 16, 0) == 0);
    BYTE nonce[12] = { 1, 2, 3 }, tag[16];
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO ai; BCRYPT_INIT_AUTH_MODE_INFO(ai);
    ai.pbNonce = nonce; ai.cbNonce = 12; ai.pbTag = tag; ai.cbTag = 16; ai.pbAuthData = (PUCHAR)"hdr"; ai.cbAuthData = 3;
    CHECK(BCryptEncrypt(k, (PUCHAR)"secret message!!", 16, &ai, NULL, 0, ct, sizeof ct, &res, 0) == 0 && res == 16);
    CHECK(BCryptDecrypt(k, ct, 16, &ai, NULL, 0, back2, sizeof back2, &res, 0) == 0 && res == 16 && !memcmp(back2, "secret message!!", 16));
    ct[0] ^= 1;
    CHECK(BCryptDecrypt(k, ct, 16, &ai, NULL, 0, back2, sizeof back2, &res, 0) == (NTSTATUS)0xC000A002);   /* STATUS_AUTH_TAG_MISMATCH */
    BCryptDestroyKey(k); BCryptCloseAlgorithmProvider(alg, 0);
    test_capi_sym();

    /* ---- crypt32: system ROOT store, properties, names, chains ---- */
    HCERTSTORE root = CertOpenSystemStoreW(0, L"ROOT");
    CHECK(root != NULL);
    int count = 0, chain_ok = 0; PCCERT_CONTEXT c = NULL, first = NULL;
    while ((c = CertEnumCertificatesInStore(root, c))) { if (!first) first = CertDuplicateCertificateContext(c); count++; }
    printf("ROOT store: %d certificates\n", count);
    CHECK(count > 0 && first);
    /* the same store twice in a collection: every certificate once (else CertEnum cycles forever) */
    {
        HCERTSTORE coll = CertOpenStore(CERT_STORE_PROV_COLLECTION, 0, 0, 0, NULL);
        HCERTSTORE root2 = CertOpenSystemStoreW(0, L"ROOT");
        CHECK(coll && CertAddStoreToCollection(coll, root, 0, 0) && CertAddStoreToCollection(coll, root2, 0, 0));
        int n2 = 0; PCCERT_CONTEXT e = NULL;
        while ((e = CertEnumCertificatesInStore(coll, e)) && n2 <= count) n2++;
        if (e) CertFreeCertificateContext(e);
        CHECK(n2 == count);
        HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
        CHECK(CertControlStore(root, 0, CERT_STORE_CTRL_NOTIFY_CHANGE, &ev) && CertControlStore(root, 0, CERT_STORE_CTRL_RESYNC, &ev));
        CHECK(!CertControlStore(root, 0, 99, NULL));
        CloseHandle(ev); CertCloseStore(root2, 0); CertCloseStore(coll, 0);
    }
    if (first) {
        BYTE sha1[20]; DWORD sl = sizeof sha1;
        CHECK(CertGetCertificateContextProperty(first, CERT_SHA1_HASH_PROP_ID, sha1, &sl) && sl == 20);
        CRYPT_HASH_BLOB hb = { 20, sha1 };
        PCCERT_CONTEXT f = CertFindCertificateInStore(root, X509_ASN_ENCODING, 0, CERT_FIND_SHA1_HASH, &hb, NULL);
        CHECK(f && f->cbCertEncoded == first->cbCertEncoded); CertFreeCertificateContext(f);
        WCHAR cn[256]; CHECK(CertGetNameStringW(first, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL, cn, 256) > 1);
        CHECK(first->pCertInfo->dwVersion == CERT_V3 && first->pCertInfo->SubjectPublicKeyInfo.Algorithm.pszObjId && first->pCertInfo->cExtension > 0);
        CHECK(CertVerifyTimeValidity(NULL, first->pCertInfo) == 0);
        CERT_CHAIN_PARA cp = { sizeof cp }; PCCERT_CHAIN_CONTEXT chain = NULL;
        CHECK(CertGetCertificateChain(NULL, first, NULL, NULL, &cp, 0, NULL, &chain) && chain);
        if (chain) {
            CERT_CHAIN_POLICY_PARA pp = { sizeof pp }; CERT_CHAIN_POLICY_STATUS ps = { sizeof ps };
            chain_ok = CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_BASE, chain, &pp, &ps) && ps.dwError == 0;
            CertFreeCertificateChain(chain);
        }
        CHECK(chain_ok);
        /* a memory store and base64 of the DER */
        HCERTSTORE mem = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
        CHECK(CertAddEncodedCertificateToStore(mem, X509_ASN_ENCODING, first->pbCertEncoded, first->cbCertEncoded, CERT_STORE_ADD_NEW, NULL));
        CHECK(!CertAddEncodedCertificateToStore(mem, X509_ASN_ENCODING, first->pbCertEncoded, first->cbCertEncoded, CERT_STORE_ADD_NEW, NULL));
        DWORD b64len = 0; CHECK(CryptBinaryToStringA(first->pbCertEncoded, first->cbCertEncoded, CRYPT_STRING_BASE64HEADER, NULL, &b64len));
        char *pem = malloc(b64len); BYTE *der = malloc(first->cbCertEncoded); DWORD derlen = first->cbCertEncoded;
        CHECK(CryptBinaryToStringA(first->pbCertEncoded, first->cbCertEncoded, CRYPT_STRING_BASE64HEADER, pem, &b64len) && !strncmp(pem, "-----BEGIN CERTIFICATE-----", 27));
        CHECK(CryptStringToBinaryA(pem, 0, CRYPT_STRING_BASE64HEADER, der, &derlen, NULL, NULL) && derlen == first->cbCertEncoded && !memcmp(der, first->pbCertEncoded, derlen));
        free(pem); free(der);
        CertCloseStore(mem, 0);
        CertFreeCertificateContext(first);
    }
    CertCloseStore(root, 0);
    DWORD sl2 = 64; char s64[64];
    CHECK(CryptBinaryToStringA((const BYTE *)"hello", 5, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, s64, &sl2) && !strcmp(s64, "aGVsbG8="));

    /* ---- DPAPI ---- */
    DATA_BLOB in = { 6, (BYTE *)"cookie" }, ent = { 4, (BYTE *)"salt" }, enc, dec; LPWSTR desc = NULL;
    CHECK(CryptProtectData(&in, L"Titania test", &ent, NULL, NULL, 0, &enc));
    CHECK(CryptUnprotectData(&enc, &desc, &ent, NULL, NULL, 0, &dec) && dec.cbData == 6 && !memcmp(dec.pbData, "cookie", 6) && !wcscmp(desc, L"Titania test"));
    LocalFree(dec.pbData); LocalFree(desc);
    DATA_BLOB wrong = { 4, (BYTE *)"SALT" };
    CHECK(!CryptUnprotectData(&enc, NULL, &wrong, NULL, NULL, 0, &dec));
    LocalFree(enc.pbData);

    /* ---- aclapi: explicit access entries, merged ACLs, built descriptors, AccessCheck ---- */
    {
        HANDLE tok; CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &tok));
        BYTE ub[256]; DWORD ul; CHECK(GetTokenInformation(tok, TokenUser, ub, sizeof ub, &ul));
        PSID me = ((TOKEN_USER *)ub)->User.Sid;
        BYTE eb[SECURITY_MAX_SID_SIZE]; DWORD el = sizeof eb; CHECK(CreateWellKnownSid(WinWorldSid, NULL, eb, &el));
        PSID everyone = (PSID)eb;

        EXPLICIT_ACCESS_W ea[2];
        BuildExplicitAccessWithNameW(&ea[0], (LPWSTR)L"CURRENT_USER", GENERIC_ALL, SET_ACCESS, SUB_CONTAINERS_AND_OBJECTS_INHERIT);
        CHECK(ea[0].Trustee.TrusteeForm == TRUSTEE_IS_NAME && ea[0].grfInheritance == 3);
        ea[1] = ea[0]; ea[1].grfAccessMode = DENY_ACCESS; ea[1].grfAccessPermissions = FILE_WRITE_DATA;
        BuildTrusteeWithSidW(&ea[1].Trustee, everyone);
        PACL acl = NULL;
        CHECK(SetEntriesInAclW(2, ea, NULL, &acl) == ERROR_SUCCESS && acl && acl->AceCount == 2);
        ACE_HEADER *h0 = NULL, *h1 = NULL;
        CHECK(GetAce(acl, 0, (void **)&h0) && h0->AceType == ACCESS_DENIED_ACE_TYPE);        /* denies come first */
        CHECK(GetAce(acl, 1, (void **)&h1) && h1->AceType == ACCESS_ALLOWED_ACE_TYPE && h1->AceFlags == 3 &&
              EqualSid((PSID)&((ACCESS_ALLOWED_ACE *)h1)->SidStart, me));
        /* SET for the user replaces its existing grant; REVOKE for Everyone drops the deny */
        EXPLICIT_ACCESS_W upd[2];
        BuildExplicitAccessWithNameW(&upd[0], (LPWSTR)L"CURRENT_USER", FILE_GENERIC_READ, SET_ACCESS, NO_INHERITANCE);
        upd[1] = upd[0]; upd[1].grfAccessMode = REVOKE_ACCESS; BuildTrusteeWithSidW(&upd[1].Trustee, everyone);
        PACL acl2 = NULL;
        CHECK(SetEntriesInAclW(2, upd, acl, &acl2) == ERROR_SUCCESS && acl2 && acl2->AceCount == 1);
        CHECK(GetAce(acl2, 0, (void **)&h0) && ((ACCESS_ALLOWED_ACE *)h0)->Mask == FILE_GENERIC_READ);
        BuildExplicitAccessWithNameW(&upd[0], (LPWSTR)L"NoSuchAccount\\nobody", GENERIC_READ, GRANT_ACCESS, 0);
        PACL bad = NULL;
        CHECK(SetEntriesInAclW(1, upd, NULL, &bad) == ERROR_NONE_MAPPED && !bad);

        /* a self-relative descriptor: DACL and owner read back through the getters */
        TRUSTEE_W owner; BuildTrusteeWithSidW(&owner, me);
        PSECURITY_DESCRIPTOR sd = NULL; ULONG sdlen = 0;
        CHECK(BuildSecurityDescriptorW(&owner, NULL, 2, ea, 0, NULL, NULL, &sdlen, &sd) == ERROR_SUCCESS && sd && sdlen > 20);
        SECURITY_DESCRIPTOR_CONTROL ctl; DWORD rev;
        CHECK(GetSecurityDescriptorControl(sd, &ctl, &rev) && (ctl & SE_SELF_RELATIVE) && (ctl & SE_DACL_PRESENT) && rev == 1);
        CHECK(GetSecurityDescriptorLength(sd) == sdlen);
        BOOL present, defaulted; PACL d = NULL; PSID o = NULL;
        CHECK(GetSecurityDescriptorDacl(sd, &present, &d, &defaulted) && present && d && d->AceCount == 2);
        CHECK(GetSecurityDescriptorOwner(sd, &o, &defaulted) && o && EqualSid(o, me));

        /* AccessCheck: the user is granted GENERIC_ALL, Everyone (which includes the user) denied FILE_WRITE_DATA */
        HANDLE imp; CHECK(DuplicateToken(tok, SecurityImpersonation, &imp));
        GENERIC_MAPPING map = { FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_GENERIC_EXECUTE, FILE_ALL_ACCESS };
        PRIVILEGE_SET ps; DWORD pslen = sizeof ps, granted = 0; BOOL ok = FALSE;
        CHECK(AccessCheck(sd, imp, FILE_READ_DATA, &map, &ps, &pslen, &granted, &ok) && ok && granted == FILE_READ_DATA);
        CHECK(AccessCheck(sd, imp, FILE_WRITE_DATA, &map, &ps, &pslen, &granted, &ok) && !ok && granted == 0);
        CHECK(AccessCheck(sd, imp, MAXIMUM_ALLOWED, &map, &ps, &pslen, &granted, &ok) && ok && !(granted & FILE_WRITE_DATA) && (granted & FILE_READ_DATA));
        DWORD mask = GENERIC_READ; MapGenericMask(&mask, &map);
        CHECK(mask == FILE_GENERIC_READ);
        CloseHandle(imp);
        LocalFree(sd); LocalFree(acl); LocalFree(acl2);

        HANDLE rt = NULL;
        CHECK(CreateRestrictedToken(tok, DISABLE_MAX_PRIVILEGE, 0, NULL, 0, NULL, 0, NULL, &rt) && rt);
        CloseHandle(rt); CloseHandle(tok);

        /* the standard services programs look for: present and readable, nothing installable */
        SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
        CHECK(scm != NULL);
        CHECK(OpenServiceW(scm, L"TitaniaNoSuchService", SERVICE_QUERY_STATUS) == NULL && GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST);
        SC_HANDLE svc = OpenServiceW(scm, L"SecLogon", SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG);
        CHECK(svc != NULL);
        SERVICE_STATUS ss; CHECK(QueryServiceStatus(svc, &ss) && ss.dwCurrentState == SERVICE_RUNNING && ss.dwServiceType == SERVICE_WIN32_SHARE_PROCESS);
        SERVICE_STATUS_PROCESS sp; DWORD spn = 0;
        CHECK(QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, (BYTE *)&sp, sizeof sp, &spn) && sp.dwProcessId != 0);
        DWORD cneed = 0;
        CHECK(!QueryServiceConfigW(svc, NULL, 0, &cneed) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && cneed > sizeof(QUERY_SERVICE_CONFIGW));
        QUERY_SERVICE_CONFIGW *qc = (QUERY_SERVICE_CONFIGW *)malloc(cneed);
        CHECK(QueryServiceConfigW(svc, qc, cneed, &cneed) && qc->dwStartType == SERVICE_DEMAND_START && !wcscmp(qc->lpDisplayName, L"Secondary Logon") && wcsstr(qc->lpBinaryPathName, L"svchost.exe"));
        free(qc);
        CHECK(!StartServiceW(svc, 0, NULL) && GetLastError() == ERROR_SERVICE_ALREADY_RUNNING);
        CHECK(CloseServiceHandle(svc));
        WCHAR dn[64]; DWORD dnl = 64;
        CHECK(GetServiceDisplayNameW(scm, L"winmgmt", dn, &dnl) && !wcscmp(dn, L"Windows Management Instrumentation"));
        DWORD en = 0, ec = 0;
        CHECK(!EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL, NULL, 0, &en, &ec, NULL, NULL) && GetLastError() == ERROR_MORE_DATA && en > 0);
        BYTE *enb = (BYTE *)malloc(en);
        CHECK(EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL, enb, en, &en, &ec, NULL, NULL) && ec >= 10);
        free(enb);
        /* installing a service needs an elevated administrator */
        SC_HANDLE old = OpenServiceW(scm, L"TitaniaSecurityTestSvc", DELETE);
        if (old) { DeleteService(old); CloseServiceHandle(old); }
        SC_HANDLE ns = CreateServiceW(scm, L"TitaniaSecurityTestSvc", L"x", SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, 0,
                                      L"C:\\x.exe", NULL, NULL, NULL, NULL, NULL);
        if (uac) CHECK(ns == NULL && GetLastError() == ERROR_ACCESS_DENIED);
        else { CHECK(ns != NULL); if (ns) { CHECK(DeleteService(ns)); CloseServiceHandle(ns); } }
        CHECK(CloseServiceHandle(scm));
        CHECK(LsaNtStatusToWinError((NTSTATUS)0xC0000022) == ERROR_ACCESS_DENIED);

        /* window stations and desktops, as sandboxes create them */
        HWINSTA ws = GetProcessWindowStation(); WCHAR nm[64]; DWORD need = 0;
        CHECK(ws && GetUserObjectInformationW(ws, UOI_NAME, nm, sizeof nm, &need) && !wcscmp(nm, L"WinSta0") && need == 16);
        CHECK(GetUserObjectInformationW(GetThreadDesktop(GetCurrentThreadId()), UOI_TYPE, nm, sizeof nm, &need) && !wcscmp(nm, L"Desktop"));
        CHECK(!GetUserObjectInformationW(ws, UOI_NAME, nm, 4, &need) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && need == 16);
        HWINSTA alt = CreateWindowStationW(L"Service-0x0-1234$", 0, WINSTA_ALL_ACCESS, NULL);
        CHECK(alt && alt != ws && OpenWindowStationW(L"service-0x0-1234$", FALSE, WINSTA_ALL_ACCESS) == alt);
        CHECK(SetProcessWindowStation(alt) && GetProcessWindowStation() == alt);
        HDESK dk = CreateDesktopW(L"sbox_alternate_desktop", NULL, NULL, 0, GENERIC_ALL, NULL);
        CHECK(dk && GetUserObjectInformationW(dk, UOI_NAME, nm, sizeof nm, &need) && !wcscmp(nm, L"sbox_alternate_desktop"));
        CHECK(SetProcessWindowStation(ws) && CloseDesktop(dk) && CloseWindowStation(alt));
        CHECK(OpenDesktopW(L"NoSuchDesktop", 0, FALSE, GENERIC_ALL) == NULL && GetLastError() == ERROR_FILE_NOT_FOUND);
    }

    /* GetFileSecurity: size query, then an owner the process user holds */
    {
        WCHAR self[MAX_PATH]; GetModuleFileNameW(NULL, self, MAX_PATH);
        DWORD need = 0;
        CHECK(!GetFileSecurityW(self, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, NULL, 0, &need) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && need > 20);
        PSECURITY_DESCRIPTOR fsd = malloc(need);
        CHECK(GetFileSecurityW(self, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, fsd, need, &need));
        PSID fowner = NULL; BOOL fdef = FALSE;
        CHECK(GetSecurityDescriptorOwner(fsd, &fowner, &fdef) && fowner && IsValidSid(fowner));
        free(fsd);
        CHECK(!GetFileSecurityW(L"C:\\no\\such\\file", OWNER_SECURITY_INFORMATION, NULL, 0, &need) && GetLastError() == ERROR_FILE_NOT_FOUND);
    }
    /* DecryptFile / FileEncryptionStatus: nothing is EFS-encrypted. Bug: DecryptFileW was an unimplemented
     * stub, which WiX Burn (the VC++ redistributable) calls on every file it caches */
    {
        WCHAR self[MAX_PATH]; char selfa[MAX_PATH], dira[MAX_PATH];
        GetModuleFileNameW(NULL, self, MAX_PATH); GetModuleFileNameA(NULL, selfa, MAX_PATH);
        strcpy(dira, selfa); *strrchr(dira, '\\') = 0;
        SetLastError(0xdead);
        CHECK(DecryptFileW(self, 0) && GetLastError() == 0xdead);
        CHECK(DecryptFileA(selfa, 0) && DecryptFileA(dira, 0));   /* directories too */
        CHECK(!DecryptFileW(L"C:\\no\\such\\file.dll", 0) && GetLastError() == ERROR_FILE_NOT_FOUND);
        CHECK(!DecryptFileA("C:\\windows\\nosuchdir\\x", 0) && (GetLastError() == ERROR_FILE_NOT_FOUND || GetLastError() == ERROR_PATH_NOT_FOUND));
        CHECK(!DecryptFileW(NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER);
        DWORD es = 0xdead;
        CHECK(FileEncryptionStatusW(self, &es) && es == FILE_SYSTEM_NOT_SUPPORT);
        es = 0xdead;
        CHECK(FileEncryptionStatusA(dira, &es) && es == FILE_SYSTEM_NOT_SUPPORT);
        CHECK(!FileEncryptionStatusW(L"C:\\no\\such\\file.dll", &es) && GetLastError() == ERROR_FILE_NOT_FOUND);
        CHECK(!FileEncryptionStatusW(self, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    }
    /* AddAce: MicrosoftEdgeUpdate.exe (WebView2 bootstrapper) delay-loads it and died with 0xC06D007F
     * while it was missing */
    {
        BYTE ab[256], src[256]; ACL *a = (ACL *)ab, *s = (ACL *)src;
        PSID everyone = NULL, system = NULL;
        SID_IDENTIFIER_AUTHORITY world = SECURITY_WORLD_SID_AUTHORITY, nt = SECURITY_NT_AUTHORITY;
        CHECK(AllocateAndInitializeSid(&world, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &everyone));
        CHECK(AllocateAndInitializeSid(&nt, 1, SECURITY_LOCAL_SYSTEM_RID, 0, 0, 0, 0, 0, 0, 0, &system));
        /* two ACEs built in a scratch ACL, then copied as a list */
        CHECK(InitializeAcl(s, sizeof src, ACL_REVISION));
        CHECK(AddAccessAllowedAce(s, ACL_REVISION, GENERIC_READ, everyone));
        CHECK(AddAccessDeniedAce(s, ACL_REVISION, GENERIC_WRITE, system));
        void *first = NULL, *second = NULL;
        CHECK(GetAce(s, 0, &first) && GetAce(s, 1, &second));
        DWORD list_len = ((ACE_HEADER *)first)->AceSize + ((ACE_HEADER *)second)->AceSize;
        CHECK(InitializeAcl(a, sizeof ab, ACL_REVISION));
        CHECK(AddAccessAllowedAce(a, ACL_REVISION, GENERIC_ALL, system));
        CHECK(AddAce(a, ACL_REVISION, 0, first, list_len) && a->AceCount == 3);   /* inserted before the existing one */
        ACCESS_ALLOWED_ACE *e = NULL;
        CHECK(GetAce(a, 0, (void **)&e) && e->Header.AceType == ACCESS_ALLOWED_ACE_TYPE && e->Mask == GENERIC_READ && EqualSid(&e->SidStart, everyone));
        CHECK(GetAce(a, 1, (void **)&e) && e->Header.AceType == ACCESS_DENIED_ACE_TYPE && e->Mask == GENERIC_WRITE);
        CHECK(GetAce(a, 2, (void **)&e) && e->Header.AceType == ACCESS_ALLOWED_ACE_TYPE && e->Mask == GENERIC_ALL && EqualSid(&e->SidStart, system));
        CHECK(AddAce(a, ACL_REVISION, MAXDWORD, first, ((ACE_HEADER *)first)->AceSize) && a->AceCount == 4);   /* MAXDWORD: appended */
        CHECK(GetAce(a, 3, (void **)&e) && e->Mask == GENERIC_READ);
        CHECK(AddAce(a, ACL_REVISION_DS, MAXDWORD, NULL, 0) == FALSE && GetLastError() == ERROR_INVALID_PARAMETER);
        CHECK(AddAce(a, ACL_REVISION_DS, MAXDWORD, first, 0) && a->AceCount == 4 && a->AclRevision == ACL_REVISION_DS);   /* revision raised */
        /* no room */
        BYTE small[sizeof(ACL) + 8]; ACL *sm = (ACL *)small;
        CHECK(InitializeAcl(sm, sizeof small, ACL_REVISION));
        SetLastError(0xdeadbeef);
        CHECK(!AddAce(sm, ACL_REVISION, 0, first, list_len) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && sm->AceCount == 0);
        /* a list whose sizes do not add up */
        SetLastError(0xdeadbeef);
        CHECK(!AddAce(a, ACL_REVISION, 0, first, list_len - 1) && GetLastError() == ERROR_INVALID_PARAMETER && a->AceCount == 4);
        /* an object ACE (type 5) needs ACL_REVISION_DS */
        BYTE obj[sizeof(ACCESS_ALLOWED_OBJECT_ACE) + 16] = { 0 };
        ((ACE_HEADER *)obj)->AceType = ACCESS_ALLOWED_OBJECT_ACE_TYPE; ((ACE_HEADER *)obj)->AceSize = sizeof obj;
        SetLastError(0xdeadbeef);
        CHECK(!AddAce(sm, ACL_REVISION, 0, obj, sizeof obj) && GetLastError() == ERROR_INVALID_PARAMETER);
        /* GetAclInformation (delay-loaded by MicrosoftEdgeUpdate.exe, too) */
        ACL_SIZE_INFORMATION si; ACL_REVISION_INFORMATION ri;
        CHECK(GetAclInformation(s, &si, sizeof si, AclSizeInformation) && si.AceCount == 2 &&
              si.AclBytesInUse == sizeof(ACL) + list_len && si.AclBytesFree == sizeof src - si.AclBytesInUse);
        CHECK(GetAclInformation(a, &ri, sizeof ri, AclRevisionInformation) && ri.AclRevision == ACL_REVISION_DS);
        SetLastError(0xdeadbeef);
        CHECK(!GetAclInformation(s, &si, 8, AclSizeInformation) && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
        SetLastError(0xdeadbeef);
        CHECK(!GetAclInformation(s, &si, sizeof si, (ACL_INFORMATION_CLASS)7) && GetLastError() == ERROR_INVALID_PARAMETER);
        /* MakeAbsoluteSD: size query, then the split parts of a self-relative descriptor */
        SECURITY_DESCRIPTOR asd; BYTE rel[512]; DWORD rl = sizeof rel;
        CHECK(InitializeSecurityDescriptor(&asd, SECURITY_DESCRIPTOR_REVISION) && SetSecurityDescriptorOwner(&asd, system, FALSE) &&
              SetSecurityDescriptorDacl(&asd, TRUE, s, FALSE) && MakeSelfRelativeSD(&asd, rel, &rl));
        SECURITY_DESCRIPTOR out; BYTE od[256], os[64], og[64], osa[64];
        DWORD ol = 0, odl = 0, osl = 0, ogl = 0, osal = 0;
        SetLastError(0xdeadbeef);
        CHECK(!MakeAbsoluteSD(rel, NULL, &ol, NULL, &odl, NULL, &osal, NULL, &osl, NULL, &ogl) && GetLastError() == ERROR_INSUFFICIENT_BUFFER &&
              ol == sizeof(SECURITY_DESCRIPTOR) && odl == ((ACL *)s)->AclSize && osl == GetLengthSid(system) && ogl == 0 && osal == 0);
        CHECK(MakeAbsoluteSD(rel, &out, &ol, (PACL)od, &odl, (PACL)osa, &osal, os, &osl, og, &ogl));
        PSID o2 = NULL; BOOL d2, p2; PACL dl2 = NULL;
        CHECK(GetSecurityDescriptorOwner(&out, &o2, &d2) && o2 == (PSID)os && EqualSid(o2, system));
        CHECK(GetSecurityDescriptorDacl(&out, &p2, &dl2, &d2) && p2 && dl2 == (PACL)od && dl2->AceCount == 2);
        CHECK(!(out.Control & SE_SELF_RELATIVE));
        SetLastError(0xdeadbeef);   /* an absolute descriptor as input */
        CHECK(!MakeAbsoluteSD(&asd, &out, &ol, (PACL)od, &odl, (PACL)osa, &osal, os, &osl, og, &ogl) && GetLastError() == ERROR_BAD_DESCRIPTOR_FORMAT);
        FreeSid(everyone); FreeSid(system);
    }
    /* GetNamedSecurityInfo on a registry key: Administrators own it, a DACL with SYSTEM/Administrators
     * full control and Users read (MicrosoftEdgeUpdate.exe rolled back on the user owner + NULL DACL) */
    {
        PSID owner = NULL, group = NULL; PACL dacl = NULL; PSECURITY_DESCRIPTOR ksd = NULL;
        CHECK(GetNamedSecurityInfoW(L"MACHINE\\SOFTWARE", SE_REGISTRY_KEY, OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                                    &owner, &group, &dacl, NULL, &ksd) == ERROR_SUCCESS && ksd);
        CHECK(owner && IsWellKnownSid(owner, WinBuiltinAdministratorsSid) && group && IsWellKnownSid(group, WinLocalSystemSid));
        CHECK(dacl && IsValidAcl(dacl) && dacl->AceCount == 3);
        ACCESS_ALLOWED_ACE *e = NULL;
        CHECK(GetAce(dacl, 0, (void **)&e) && e->Header.AceType == ACCESS_ALLOWED_ACE_TYPE && e->Mask == KEY_ALL_ACCESS && IsWellKnownSid(&e->SidStart, WinLocalSystemSid));
        CHECK(GetAce(dacl, 2, (void **)&e) && e->Mask == KEY_READ && IsWellKnownSid(&e->SidStart, WinBuiltinUsersSid));
        CHECK(IsValidSecurityDescriptor(ksd) && GetSecurityDescriptorLength(ksd) > 20);
        LocalFree(ksd);
    }
    /* Bug: without ppSecurityDescriptor the registry branch freed the descriptor its returned owner and
     * DACL point into (native keeps it: the caller gets valid SIDs and ACLs and the memory leaks) */
    {
        PSID owner = NULL; PACL dacl = NULL; void *reuse[16];
        CHECK(GetNamedSecurityInfoW(L"MACHINE\\SOFTWARE", SE_REGISTRY_KEY, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                                    &owner, NULL, &dacl, NULL, NULL) == ERROR_SUCCESS);
        for (int i = 0; i < 16; i++) { reuse[i] = LocalAlloc(LMEM_FIXED, 120); memset(reuse[i], 0xcc, 120); }   /* would take the freed block */
        CHECK(owner && IsValidSid(owner) && IsWellKnownSid(owner, WinBuiltinAdministratorsSid));
        CHECK(dacl && IsValidAcl(dacl) && dacl->AceCount == 3);
        for (int i = 0; i < 16; i++) LocalFree(reuse[i]);
    }
    if (!fails) printf("SECURITY OK\n");
    return fails;
}
