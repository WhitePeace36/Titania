/*
 * wave_960.c — Deep Codebase Audit #4 P0/P1 Crypto / Schannel / ActCtx hardening tests:
 *  1. BCrypt* bogus handle (>= 0x10000) validation via live handle set (no host SIGSEGV)
 *  2. BCrypt* RSA verify cbsig cap, streaming CCM AAD (> 0xFF00), and guest pointer probing
 *  3. CryptMsg* bogus handle rejection, duplicate/close lifetime, and concurrent CryptMsgClose stress
 *  4. HCERTCHAINENGINE bogus handle rejection and concurrent CertFreeCertificateChainEngine stress
 *  5. CertStore bogus handle rejection, double-close, and concurrent CertCloseStore UAF stress
 *  6. Schannel EncryptMessage/DecryptMessage guest buffer probing + TLS 1.1/1.0 CBC round-trip
 *  7. ActCtx CreateActCtxW/A, ActivateActCtx, GetCurrentActCtx guest pointer probing
 */
#define SECURITY_WIN32
#include <winsock2.h>
#include <windows.h>
#include <wincrypt.h>
#include <bcrypt.h>
#include <schannel.h>
#include <security.h>
#include <sspi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#ifndef STATUS_INVALID_HANDLE
#define STATUS_INVALID_HANDLE    ((NTSTATUS)0xC0000008L)
#endif
#ifndef STATUS_INVALID_PARAMETER
#define STATUS_INVALID_PARAMETER ((NTSTATUS)0xC000000DL)
#endif
#ifndef STATUS_INVALID_SIGNATURE
#define STATUS_INVALID_SIGNATURE ((NTSTATUS)0xC000A000L)
#endif
#ifndef BCRYPT_USE_SYSTEM_PREFERRED_RNG
#define BCRYPT_USE_SYSTEM_PREFERRED_RNG 0x00000002
#endif
#ifndef BCRYPT_PAD_PKCS1
#define BCRYPT_PAD_PKCS1 0x00000002
#endif

static int fails = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        printf("FAIL %s:%d: ", __FILE__, __LINE__); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fails++; \
    } \
} while (0)

static void *bad_ptr(void) { return (void *)(uintptr_t)0x12345678u; }

static void *alloc_noaccess_page(void)
{
    void *p = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    return p ? p : bad_ptr();
}

static void *alloc_ro_page(const void *init, size_t len)
{
    void *p = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!p) return NULL;
    if (init && len) memcpy(p, init, len);
    DWORD old = 0;
    VirtualProtect(p, 4096, PAGE_READONLY, &old);
    return p;
}

static PCCERT_CONTEXT make_self_signed_cert(HCRYPTPROV *out_prov)
{
    HCRYPTPROV prov = 0;
    HCRYPTKEY key = 0;
    const wchar_t *cname = L"TitaniaWave960TestKey";
    CryptAcquireContextW(&prov, cname, MS_ENHANCED_PROV_W, PROV_RSA_FULL, CRYPT_DELETEKEYSET);
    if (!CryptAcquireContextW(&prov, cname, MS_ENHANCED_PROV_W, PROV_RSA_FULL, CRYPT_NEWKEYSET))
        return NULL;
    if (!CryptGenKey(prov, AT_KEYEXCHANGE, (2048u << 16) | CRYPT_EXPORTABLE, &key)) {
        CryptReleaseContext(prov, 0);
        return NULL;
    }
    CryptDestroyKey(key);

    BYTE name_blob[128];
    DWORD name_len = sizeof(name_blob);
    if (!CertStrToNameA(X509_ASN_ENCODING, "CN=localhost", CERT_X500_NAME_STR, NULL, name_blob, &name_len, NULL)) {
        CryptReleaseContext(prov, 0);
        return NULL;
    }
    CERT_NAME_BLOB subj = { name_len, name_blob };
    CRYPT_KEY_PROV_INFO kpi;
    memset(&kpi, 0, sizeof(kpi));
    kpi.pwszContainerName = (LPWSTR)cname;
    kpi.pwszProvName = (LPWSTR)MS_ENHANCED_PROV_W;
    kpi.dwProvType = PROV_RSA_FULL;
    kpi.dwKeySpec = AT_KEYEXCHANGE;

    PCCERT_CONTEXT cert = CertCreateSelfSignCertificate(0, &subj, 0, &kpi, NULL, NULL, NULL, NULL);
    if (out_prov) *out_prov = prov;
    else CryptReleaseContext(prov, 0);
    return cert;
}

/* ---- 1 & 2: BCrypt bogus handles, huge RSA sig / CCM AAD, guest pointer probes ---- */
static void test_bcrypt(void)
{
    void *bogus = bad_ptr();
    void *unmap = alloc_noaccess_page();
    BYTE ro_init[64];
    memset(ro_init, 0x42, sizeof(ro_init));
    BYTE *ro = (BYTE *)alloc_ro_page(ro_init, sizeof(ro_init));
    CHECK(ro != NULL, "alloc_ro_page");

    ULONG res = 0;
    BYTE buf[64] = {0};
    BCRYPT_ALG_HANDLE ah = NULL;
    BCRYPT_KEY_HANDLE kh = NULL;
    BCRYPT_HASH_HANDLE hh = NULL;

    /* 1. Bogus handles >= 0x10000 must return STATUS_INVALID_HANDLE (or INVALID_PARAMETER for DestroyHash) without crashing */
    CHECK(BCryptCloseAlgorithmProvider(bogus, 0) == STATUS_INVALID_HANDLE, "CloseAlg bogus");
    CHECK(BCryptCloseAlgorithmProvider(unmap, 0) == STATUS_INVALID_HANDLE, "CloseAlg unmap");
    CHECK(BCryptDestroyKey(bogus) == STATUS_INVALID_HANDLE, "DestroyKey bogus");
    CHECK(BCryptDestroyKey(unmap) == STATUS_INVALID_HANDLE, "DestroyKey unmap");
    CHECK(BCryptDestroyHash(bogus) == STATUS_INVALID_PARAMETER, "DestroyHash bogus");
    CHECK(BCryptDestroyHash(unmap) == STATUS_INVALID_PARAMETER, "DestroyHash unmap");
    CHECK(BCryptGetProperty(bogus, BCRYPT_OBJECT_LENGTH, buf, sizeof(buf), &res, 0) == STATUS_INVALID_HANDLE, "GetProp bogus");
    CHECK(BCryptSetProperty(bogus, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_CBC, sizeof(BCRYPT_CHAIN_MODE_CBC), 0) == STATUS_INVALID_HANDLE, "SetProp bogus");
    CHECK(BCryptGenerateSymmetricKey(bogus, &kh, NULL, 0, buf, 16, 0) == STATUS_INVALID_HANDLE, "GenSymKey bogus");
    CHECK(BCryptEncrypt(bogus, buf, 16, NULL, NULL, 0, buf, 16, &res, 0) == STATUS_INVALID_HANDLE, "Encrypt bogus");
    CHECK(BCryptDecrypt(bogus, buf, 16, NULL, NULL, 0, buf, 16, &res, 0) == STATUS_INVALID_HANDLE, "Decrypt bogus");
    CHECK(BCryptCreateHash(bogus, &hh, NULL, 0, NULL, 0, 0) == STATUS_INVALID_HANDLE, "CreateHash bogus");
    CHECK(BCryptHashData(bogus, buf, 16, 0) == STATUS_INVALID_HANDLE, "HashData bogus");
    CHECK(BCryptFinishHash(bogus, buf, 32, 0) == STATUS_INVALID_HANDLE, "FinishHash bogus");
    CHECK(BCryptDuplicateHash(bogus, &hh, NULL, 0, 0) == STATUS_INVALID_HANDLE, "DupHash bogus");
    CHECK(BCryptSignHash(bogus, NULL, buf, 32, buf, 64, &res, 0) == STATUS_INVALID_HANDLE, "SignHash bogus");
    CHECK(BCryptVerifySignature(bogus, NULL, buf, 32, buf, 64, 0) == STATUS_INVALID_HANDLE, "VerifySig bogus");
    CHECK(BCryptGenRandom(bogus, buf, 16, 0) == STATUS_INVALID_HANDLE, "GenRandom bogus");

    /* 2a. Guest pointer probing on OpenAlg, GenRandom, GetFipsAlgorithmMode, Hash* */
    CHECK(BCryptOpenAlgorithmProvider((BCRYPT_ALG_HANDLE *)unmap, BCRYPT_SHA256_ALGORITHM, NULL, 0) == STATUS_INVALID_PARAMETER, "OpenAlg bad out");
    CHECK(BCryptOpenAlgorithmProvider(&ah, (LPCWSTR)unmap, NULL, 0) == STATUS_INVALID_PARAMETER, "OpenAlg bad id");
    CHECK(BCryptOpenAlgorithmProvider(&ah, BCRYPT_SHA256_ALGORITHM, (LPCWSTR)unmap, 0) == STATUS_INVALID_PARAMETER, "OpenAlg bad impl");
    CHECK(BCryptGenRandom(NULL, (PUCHAR)unmap, 16, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == STATUS_INVALID_PARAMETER, "GenRandom unmap");
    CHECK(BCryptGenRandom(NULL, ro, 16, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == STATUS_INVALID_PARAMETER, "GenRandom ro");
    CHECK(BCryptGetFipsAlgorithmMode((BOOLEAN *)unmap) == STATUS_INVALID_PARAMETER, "Fips unmap");
    CHECK(BCryptGetFipsAlgorithmMode((BOOLEAN *)ro) == STATUS_INVALID_PARAMETER, "Fips ro");

    CHECK(BCryptOpenAlgorithmProvider(&ah, BCRYPT_SHA256_ALGORITHM, NULL, 0) == 0, "OpenAlg SHA256");
    CHECK(BCryptCreateHash(ah, (BCRYPT_HASH_HANDLE *)unmap, NULL, 0, NULL, 0, 0) == STATUS_INVALID_PARAMETER, "CreateHash bad out");
    CHECK(BCryptCreateHash(ah, &hh, NULL, 0, NULL, 0, 0) == 0, "CreateHash SHA256");
    CHECK(BCryptHashData(hh, (PUCHAR)unmap, 16, 0) == STATUS_INVALID_PARAMETER, "HashData unmap");
    CHECK(BCryptFinishHash(hh, (PUCHAR)unmap, 32, 0) == STATUS_INVALID_PARAMETER, "FinishHash unmap");
    CHECK(BCryptFinishHash(hh, ro, 32, 0) == STATUS_INVALID_PARAMETER, "FinishHash ro");
    CHECK(BCryptDuplicateHash(hh, (BCRYPT_HASH_HANDLE *)unmap, NULL, 0, 0) == STATUS_INVALID_PARAMETER, "DupHash unmap");
    CHECK(BCryptDuplicateHash(hh, (BCRYPT_HASH_HANDLE *)ro, NULL, 0, 0) == STATUS_INVALID_PARAMETER, "DupHash ro");
    CHECK(BCryptDestroyHash(hh) == 0, "DestroyHash");

    typedef NTSTATUS (WINAPI *fn_bcrypthash)(BCRYPT_ALG_HANDLE, PUCHAR, ULONG, PUCHAR, ULONG, PUCHAR, ULONG);
    fn_bcrypthash pBCryptHash = (fn_bcrypthash)GetProcAddress(GetModuleHandleA("bcrypt.dll"), "BCryptHash");
    if (pBCryptHash) {
        CHECK(pBCryptHash(ah, NULL, 0, (PUCHAR)unmap, 16, buf, 32) == STATUS_INVALID_PARAMETER, "BCryptHash bad in");
        CHECK(pBCryptHash(ah, NULL, 0, buf, 16, (PUCHAR)unmap, 32) == STATUS_INVALID_PARAMETER, "BCryptHash bad out");
        CHECK(pBCryptHash(ah, NULL, 0, buf, 16, ro, 32) == STATUS_INVALID_PARAMETER, "BCryptHash ro out");
    }
    BCryptCloseAlgorithmProvider(ah, 0);

    /* 2b. Symmetric key: bad pointers + AES-CCM streaming AAD (> 0xFF00) + huge bad AAD */
    BCRYPT_ALG_HANDLE aes = NULL;
    CHECK(BCryptOpenAlgorithmProvider(&aes, BCRYPT_AES_ALGORITHM, NULL, 0) == 0, "OpenAlg AES");
    BYTE keymat[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
    CHECK(BCryptGenerateSymmetricKey(aes, (BCRYPT_KEY_HANDLE *)unmap, NULL, 0, keymat, 16, 0) == STATUS_INVALID_PARAMETER, "GenSymKey bad out");
    CHECK(BCryptGenerateSymmetricKey(aes, &kh, NULL, 0, (PUCHAR)unmap, 16, 0) == STATUS_INVALID_PARAMETER, "GenSymKey bad secret");

    /* CBC bad pointers */
    CHECK(BCryptSetProperty(aes, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_CBC, sizeof(BCRYPT_CHAIN_MODE_CBC), 0) == 0, "SetProp CBC");
    CHECK(BCryptGenerateSymmetricKey(aes, &kh, NULL, 0, keymat, 16, 0) == 0, "GenSymKey CBC");
    CHECK(BCryptEncrypt(kh, buf, 16, NULL, NULL, 0, buf, 16, (ULONG *)unmap, 0) == STATUS_INVALID_PARAMETER, "Enc bad res");
    CHECK(BCryptEncrypt(kh, (PUCHAR)unmap, 16, NULL, NULL, 0, buf, 16, &res, 0) == STATUS_INVALID_PARAMETER, "Enc bad in");
    CHECK(BCryptEncrypt(kh, buf, 16, NULL, NULL, 0, (PUCHAR)unmap, 16, &res, 0) == STATUS_INVALID_PARAMETER, "Enc bad out");
    CHECK(BCryptEncrypt(kh, buf, 16, NULL, NULL, 0, ro, 16, &res, 0) == STATUS_INVALID_PARAMETER, "Enc ro out");
    CHECK(BCryptEncrypt(kh, buf, 16, NULL, (PUCHAR)unmap, 16, buf, 16, &res, 0) == STATUS_INVALID_PARAMETER, "Enc bad iv");
    CHECK(BCryptEncrypt(kh, buf, 16, NULL, ro, 16, buf, 16, &res, 0) == STATUS_INVALID_PARAMETER, "Enc ro iv");
    BCryptDestroyKey(kh);

    /* AES-CCM streaming AAD > 0xFF00 (70000 bytes) + in-place round-trip + bad/huge AAD */
    CHECK(BCryptSetProperty(aes, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_CCM, sizeof(BCRYPT_CHAIN_MODE_CCM), 0) == 0, "SetProp CCM");
    CHECK(BCryptGenerateSymmetricKey(aes, &kh, NULL, 0, keymat, 16, 0) == 0, "GenSymKey CCM");
    BYTE nonce[12] = { 0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1a,0x1b };
    BYTE tag[16] = {0};
    size_t big_aad_len = 70000;
    BYTE *big_aad = (BYTE *)malloc(big_aad_len);
    for (size_t i = 0; i < big_aad_len; i++) big_aad[i] = (BYTE)(i * 37u + 13u);
    BYTE pt[47], io[47];
    for (size_t i = 0; i < sizeof(pt); i++) pt[i] = (BYTE)(0xA0 + i);
    memcpy(io, pt, sizeof(pt));

    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO ai;
    BCRYPT_INIT_AUTH_MODE_INFO(ai);
    ai.pbNonce = nonce; ai.cbNonce = sizeof(nonce);
    ai.pbAuthData = big_aad; ai.cbAuthData = (ULONG)big_aad_len;
    ai.pbTag = tag; ai.cbTag = sizeof(tag);

    /* In-place encrypt (in == out) with > 0xFF00 AAD */
    NTSTATUS st = BCryptEncrypt(kh, io, sizeof(io), &ai, NULL, 0, io, sizeof(io), &res, 0);
    CHECK(st == 0 && res == sizeof(io), "CCM big-AAD in-place enc st=0x%lx res=%lu", (unsigned long)st, (unsigned long)res);
    CHECK(memcmp(io, pt, sizeof(pt)) != 0, "CCM ciphertext differs from plaintext");
    st = BCryptDecrypt(kh, io, sizeof(io), &ai, NULL, 0, io, sizeof(io), &res, 0);
    CHECK(st == 0 && res == sizeof(io) && memcmp(io, pt, sizeof(pt)) == 0, "CCM big-AAD in-place dec st=0x%lx", (unsigned long)st);

    /* Flip 1 bit of big AAD -> decrypt must fail tag check */
    st = BCryptEncrypt(kh, pt, sizeof(pt), &ai, NULL, 0, io, sizeof(io), &res, 0);
    CHECK(st == 0, "CCM re-enc");
    big_aad[69999] ^= 1;
    st = BCryptDecrypt(kh, io, sizeof(io), &ai, NULL, 0, io, sizeof(io), &res, 0);
    CHECK(st != 0, "CCM tampered big-AAD must fail");
    free(big_aad);

    /* Bad auth_info / huge 4 GiB unmapped AAD */
    CHECK(BCryptEncrypt(kh, pt, sizeof(pt), unmap, NULL, 0, io, sizeof(io), &res, 0) == STATUS_INVALID_PARAMETER, "CCM bad ai");
    BCRYPT_INIT_AUTH_MODE_INFO(ai);
    ai.pbNonce = nonce; ai.cbNonce = sizeof(nonce);
    ai.pbAuthData = (PUCHAR)unmap; ai.cbAuthData = 0xFFFFFFFFu;
    ai.pbTag = tag; ai.cbTag = sizeof(tag);
    CHECK(BCryptEncrypt(kh, pt, sizeof(pt), &ai, NULL, 0, io, sizeof(io), &res, 0) == STATUS_INVALID_PARAMETER, "CCM 4GiB bad AAD");
    ai.pbAuthData = NULL; ai.cbAuthData = 0; ai.pbTag = ro;
    CHECK(BCryptEncrypt(kh, pt, sizeof(pt), &ai, NULL, 0, io, sizeof(io), &res, 0) == STATUS_INVALID_PARAMETER, "CCM ro tag enc");
    BCryptDestroyKey(kh);
    BCryptCloseAlgorithmProvider(aes, 0);

    /* 2c. RSA VerifySignature huge cbsig cap (no 4 GiB alloc / std::terminate) + bad pointers */
    BCRYPT_ALG_HANDLE rsa = NULL;
    BCRYPT_KEY_HANDLE rkey = NULL;
    CHECK(BCryptOpenAlgorithmProvider(&rsa, BCRYPT_RSA_ALGORITHM, NULL, 0) == 0, "OpenAlg RSA");
    CHECK(BCryptGenerateKeyPair(rsa, &rkey, 1024, 0) == 0 && BCryptFinalizeKeyPair(rkey, 0) == 0, "GenKeyPair RSA-1024");
    BYTE digest[32] = { 1,2,3,4 };
    BCRYPT_PKCS1_PADDING_INFO pkcs1 = { BCRYPT_SHA256_ALGORITHM };
    CHECK(BCryptVerifySignature(rkey, &pkcs1, digest, sizeof(digest), buf, 0xFFFFFFFFu, BCRYPT_PAD_PKCS1) == STATUS_INVALID_SIGNATURE,
          "RSA VerifySignature 4GiB cbsig capped");
    CHECK(BCryptVerifySignature(rkey, &pkcs1, (PUCHAR)unmap, sizeof(digest), buf, 128, BCRYPT_PAD_PKCS1) == STATUS_INVALID_PARAMETER,
          "RSA VerifySignature bad hash");
    CHECK(BCryptVerifySignature(rkey, &pkcs1, digest, sizeof(digest), (PUCHAR)unmap, 128, BCRYPT_PAD_PKCS1) == STATUS_INVALID_PARAMETER,
          "RSA VerifySignature bad sig");
    CHECK(BCryptVerifySignature(rkey, unmap, digest, sizeof(digest), buf, 128, BCRYPT_PAD_PKCS1) == STATUS_INVALID_PARAMETER,
          "RSA VerifySignature bad pad");
    CHECK(BCryptSignHash(rkey, &pkcs1, digest, sizeof(digest), buf, 128, (ULONG *)unmap, BCRYPT_PAD_PKCS1) == STATUS_INVALID_PARAMETER,
          "RSA SignHash bad res");
    CHECK(BCryptSignHash(rkey, &pkcs1, (PUCHAR)unmap, sizeof(digest), buf, 128, &res, BCRYPT_PAD_PKCS1) == STATUS_INVALID_PARAMETER,
          "RSA SignHash bad in");
    CHECK(BCryptSignHash(rkey, &pkcs1, digest, sizeof(digest), ro, 128, &res, BCRYPT_PAD_PKCS1) == STATUS_INVALID_PARAMETER,
          "RSA SignHash ro out");
    CHECK(BCryptSignHash(rkey, unmap, digest, sizeof(digest), buf, 128, &res, BCRYPT_PAD_PKCS1) == STATUS_INVALID_PARAMETER,
          "RSA SignHash bad pad");
    BCryptDestroyKey(rkey);
    BCryptCloseAlgorithmProvider(rsa, 0);

    if (ro) VirtualFree(ro, 0, MEM_RELEASE);
}

/* ---- 3: CryptMsg bogus handles + duplicate/close + concurrent CryptMsgClose stress ---- */
static volatile HCRYPTMSG g_cmsg_h = NULL;
static volatile LONG g_cmsg_go = 0;

static DWORD WINAPI cmsg_worker(LPVOID arg)
{
    int role = (int)(intptr_t)arg;
    while (!InterlockedCompareExchange(&g_cmsg_go, 0, 0)) Sleep(0);
    HCRYPTMSG h = (HCRYPTMSG)g_cmsg_h;
    if (role == 0 || role == 1) {
        CryptMsgClose(h);
    } else {
        DWORD sz = 0;
        CryptMsgGetParam(h, CMSG_TYPE_PARAM, 0, NULL, &sz);
        CryptMsgUpdate(h, (const BYTE *)"abc", 3, TRUE);
    }
    return 0;
}

static void test_crypt_cmsg(void)
{
    void *bogus = bad_ptr();
    DWORD sz = 0;
    CHECK(!CryptMsgUpdate(bogus, (const BYTE *)"a", 1, TRUE) && GetLastError() == (DWORD)E_INVALIDARG, "CryptMsgUpdate bogus");
    CHECK(!CryptMsgGetParam(bogus, CMSG_TYPE_PARAM, 0, NULL, &sz) && GetLastError() == (DWORD)E_INVALIDARG, "CryptMsgGetParam bogus");
    CHECK(!CryptMsgControl(bogus, 0, CMSG_CTRL_VERIFY_SIGNATURE, NULL) && GetLastError() == (DWORD)E_INVALIDARG, "CryptMsgControl bogus");
    CHECK(CryptMsgClose(bogus), "CryptMsgClose bogus");

    /* Duplicate + close + extra close */
    HCRYPTMSG m = CryptMsgOpenToEncode(PKCS_7_ASN_ENCODING | X509_ASN_ENCODING, 0, CMSG_DATA, NULL, NULL, NULL);
    CHECK(m != NULL, "CryptMsgOpenToEncode");
    HCRYPTMSG dup = CryptMsgDuplicate(m);
    CHECK(dup == m, "CryptMsgDuplicate");
    CHECK(CryptMsgClose(m), "CryptMsgClose first");
    CHECK(CryptMsgUpdate(dup, (const BYTE *)"hello", 5, TRUE), "CryptMsgUpdate after first close");
    CHECK(CryptMsgGetParam(dup, CMSG_CONTENT_PARAM, 0, NULL, &sz) && sz > 0, "CryptMsgGetParam after first close");
    CHECK(CryptMsgClose(dup), "CryptMsgClose second");
    CHECK(CryptMsgClose(dup), "CryptMsgClose third (no double-free)");
    CHECK(!CryptMsgGetParam(dup, CMSG_CONTENT_PARAM, 0, NULL, &sz), "CryptMsgGetParam after final close");

    /* Concurrent CryptMsgClose + CryptMsgGetParam/Update race */
    for (int it = 0; it < 120; it++) {
        HCRYPTMSG h = CryptMsgOpenToEncode(PKCS_7_ASN_ENCODING | X509_ASN_ENCODING, 0, CMSG_DATA, NULL, NULL, NULL);
        if (!h) { fails++; break; }
        g_cmsg_h = h;
        InterlockedExchange(&g_cmsg_go, 0);
        HANDLE th[4];
        for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, cmsg_worker, (LPVOID)(intptr_t)i, 0, NULL);
        InterlockedExchange(&g_cmsg_go, 1);
        WaitForMultipleObjects(4, th, TRUE, INFINITE);
        for (int i = 0; i < 4; i++) CloseHandle(th[i]);
    }
}

/* ---- 4: HCERTCHAINENGINE bogus handles + concurrent CertFreeCertificateChainEngine stress ---- */
static volatile HCERTCHAINENGINE g_eng_h = NULL;
static PCCERT_CONTEXT g_eng_cert = NULL;
static volatile LONG g_eng_go = 0;

static DWORD WINAPI eng_worker(LPVOID arg)
{
    int role = (int)(intptr_t)arg;
    while (!InterlockedCompareExchange(&g_eng_go, 0, 0)) Sleep(0);
    HCERTCHAINENGINE eng = (HCERTCHAINENGINE)g_eng_h;
    if (role == 0 || role == 1) {
        CertFreeCertificateChainEngine(eng);
    } else {
        CERT_CHAIN_PARA para;
        memset(&para, 0, sizeof(para));
        para.cbSize = sizeof(para);
        PCCERT_CHAIN_CONTEXT chain = NULL;
        if (CertGetCertificateChain(eng, g_eng_cert, NULL, NULL, &para, 0, NULL, &chain) && chain)
            CertFreeCertificateChain(chain);
    }
    return 0;
}

static void test_chain_engine(PCCERT_CONTEXT cert)
{
    void *bogus = bad_ptr();
    CERT_CHAIN_PARA para;
    memset(&para, 0, sizeof(para));
    para.cbSize = sizeof(para);
    PCCERT_CHAIN_CONTEXT chain = NULL;
    CHECK(!CertGetCertificateChain((HCERTCHAINENGINE)bogus, cert, NULL, NULL, &para, 0, NULL, &chain) &&
          GetLastError() == (DWORD)E_INVALIDARG, "CertGetCertificateChain bogus");
    CertFreeCertificateChainEngine((HCERTCHAINENGINE)bogus);

    /* Double free + use after free */
    CERT_CHAIN_ENGINE_CONFIG cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.cbSize = sizeof(cfg);
    HCERTCHAINENGINE eng = NULL;
    CHECK(CertCreateCertificateChainEngine(&cfg, &eng) && eng != NULL, "CertCreateCertificateChainEngine");
    CertFreeCertificateChainEngine(eng);
    CertFreeCertificateChainEngine(eng);
    CHECK(!CertGetCertificateChain(eng, cert, NULL, NULL, &para, 0, NULL, &chain), "CertGetCertificateChain after free");

    /* Concurrent race */
    g_eng_cert = cert;
    for (int it = 0; it < 40; it++) {
        eng = NULL;
        if (!CertCreateCertificateChainEngine(&cfg, &eng)) { fails++; break; }
        g_eng_h = eng;
        InterlockedExchange(&g_eng_go, 0);
        HANDLE th[4];
        for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, eng_worker, (LPVOID)(intptr_t)i, 0, NULL);
        InterlockedExchange(&g_eng_go, 1);
        WaitForMultipleObjects(4, th, TRUE, INFINITE);
        for (int i = 0; i < 4; i++) CloseHandle(th[i]);
    }
}

/* ---- 5: CertStore bogus handles + double-close + concurrent CertCloseStore stress ---- */
static volatile HCERTSTORE g_st_h = NULL;
static volatile LONG g_st_go = 0;

static DWORD WINAPI store_worker(LPVOID arg)
{
    int role = (int)(intptr_t)arg;
    while (!InterlockedCompareExchange(&g_st_go, 0, 0)) Sleep(0);
    HCERTSTORE s = (HCERTSTORE)g_st_h;
    if (role == 0 || role == 1) {
        CertCloseStore(s, 0);
    } else if (role == 2) {
        PCCERT_CONTEXT c = CertEnumCertificatesInStore(s, NULL);
        if (c) CertFreeCertificateContext(c);
    } else {
        DWORD sz = 0;
        CertGetStoreProperty(s, CERT_ACCESS_STATE_PROP_ID, NULL, &sz);
    }
    return 0;
}

static void test_cert_store(PCCERT_CONTEXT cert)
{
    void *bogus = bad_ptr();
    DWORD sz = 0;
    CHECK(!CertCloseStore((HCERTSTORE)bogus, 0) && GetLastError() == (DWORD)E_INVALIDARG, "CertCloseStore bogus");
    CHECK(CertEnumCertificatesInStore((HCERTSTORE)bogus, NULL) == NULL && GetLastError() == (DWORD)E_INVALIDARG, "CertEnum bogus");
    CHECK(!CertGetStoreProperty((HCERTSTORE)bogus, CERT_ACCESS_STATE_PROP_ID, NULL, &sz), "CertGetStoreProp bogus");
    CHECK(!CertControlStore((HCERTSTORE)bogus, 0, CERT_STORE_CTRL_RESYNC, NULL), "CertControlStore bogus");

    HCERTSTORE s = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    CHECK(s != NULL, "CertOpenStore");
    CHECK(CertCloseStore(s, 0), "CertCloseStore first");
    CHECK(!CertCloseStore(s, 0) && GetLastError() == (DWORD)E_INVALIDARG, "CertCloseStore double");

    /* Concurrent CertCloseStore vs CertEnumCertificatesInStore / CertGetStoreProperty */
    for (int it = 0; it < 120; it++) {
        HCERTSTORE h = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
        if (!h) { fails++; break; }
        CertAddCertificateContextToStore(h, cert, CERT_STORE_ADD_ALWAYS, NULL);
        g_st_h = h;
        InterlockedExchange(&g_st_go, 0);
        HANDLE th[4];
        for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, store_worker, (LPVOID)(intptr_t)i, 0, NULL);
        InterlockedExchange(&g_st_go, 1);
        WaitForMultipleObjects(4, th, TRUE, INFINITE);
        for (int i = 0; i < 4; i++) CloseHandle(th[i]);
    }
}

/* ---- 6: Schannel CBC EncryptMessage/DecryptMessage round-trip + guest buffer probes ---- */
static void test_schannel_cbc_and_probes(PCCERT_CONTEXT cert, DWORD cli_prot, DWORD srv_prot, const char *label)
{
    SCHANNEL_CRED cc, sc;
    memset(&cc, 0, sizeof(cc));
    memset(&sc, 0, sizeof(sc));
    cc.dwVersion = SCHANNEL_CRED_VERSION;
    cc.grbitEnabledProtocols = cli_prot;
    cc.dwFlags = SCH_CRED_NO_DEFAULT_CREDS | SCH_CRED_MANUAL_CRED_VALIDATION;
    sc.dwVersion = SCHANNEL_CRED_VERSION;
    sc.grbitEnabledProtocols = srv_prot;
    sc.dwFlags = SCH_CRED_NO_DEFAULT_CREDS | SCH_CRED_MANUAL_CRED_VALIDATION;
    sc.cCreds = 1;
    sc.paCred = &cert;

    CredHandle ccred, scred;
    SECURITY_STATUS st = AcquireCredentialsHandleA(NULL, (SEC_CHAR *)UNISP_NAME_A, SECPKG_CRED_OUTBOUND, NULL, &cc, NULL, NULL, &ccred, NULL);
    CHECK(st == SEC_E_OK, "%s AcquireCred client 0x%lx", label, (unsigned long)st);
    if (st != SEC_E_OK) return;
    st = AcquireCredentialsHandleA(NULL, (SEC_CHAR *)UNISP_NAME_A, SECPKG_CRED_INBOUND, NULL, &sc, NULL, NULL, &scred, NULL);
    CHECK(st == SEC_E_OK, "%s AcquireCred server 0x%lx", label, (unsigned long)st);
    if (st != SEC_E_OK) { FreeCredentialsHandle(&ccred); return; }

    static BYTE c2s[32768], s2c[32768];
    ULONG c2s_len = 0, s2c_len = 0, attr = 0;
    CtxtHandle cctx, sctx;
    int c_init = 0, s_init = 0, c_done = 0, s_done = 0;

    for (int step = 0; step < 16 && (!c_done || !s_done); step++) {
        if (!c_done) {
            SecBuffer ib[2] = { { s2c_len, SECBUFFER_TOKEN, s2c }, { 0, SECBUFFER_EMPTY, NULL } };
            SecBufferDesc id = { SECBUFFER_VERSION, 2, ib };
            SecBuffer ob = { sizeof(c2s), SECBUFFER_TOKEN, c2s };
            SecBufferDesc od = { SECBUFFER_VERSION, 1, &ob };
            st = InitializeSecurityContextA(&ccred, c_init ? &cctx : NULL, (SEC_CHAR *)"localhost",
                                            ISC_REQ_CONFIDENTIALITY | ISC_REQ_STREAM, 0, 0,
                                            c_init ? &id : NULL, 0, c_init ? NULL : &cctx, &od, &attr, NULL);
            c_init = 1;
            s2c_len = 0;
            c2s_len = ob.cbBuffer;
            if (st == SEC_E_OK) c_done = 1;
            else CHECK(st == SEC_I_CONTINUE_NEEDED, "%s client step %d st=0x%lx", label, step, (unsigned long)st);
            if (st != SEC_E_OK && st != SEC_I_CONTINUE_NEEDED) break;
        }
        if (!s_done && c2s_len > 0) {
            SecBuffer ib[2] = { { c2s_len, SECBUFFER_TOKEN, c2s }, { 0, SECBUFFER_EMPTY, NULL } };
            SecBufferDesc id = { SECBUFFER_VERSION, 2, ib };
            SecBuffer ob = { sizeof(s2c), SECBUFFER_TOKEN, s2c };
            SecBufferDesc od = { SECBUFFER_VERSION, 1, &ob };
            st = AcceptSecurityContext(&scred, s_init ? &sctx : NULL, &id,
                                       ASC_REQ_CONFIDENTIALITY | ASC_REQ_STREAM, 0,
                                       s_init ? NULL : &sctx, &od, &attr, NULL);
            s_init = 1;
            c2s_len = 0;
            s2c_len = ob.cbBuffer;
            if (st == SEC_E_OK) s_done = 1;
            else CHECK(st == SEC_I_CONTINUE_NEEDED, "%s server step %d st=0x%lx", label, step, (unsigned long)st);
            if (st != SEC_E_OK && st != SEC_I_CONTINUE_NEEDED) break;
        }
    }
    CHECK(c_done && s_done, "%s handshake completed", label);
    if (c_done && s_done) {
        SecPkgContext_StreamSizes sz;
        memset(&sz, 0, sizeof(sz));
        CHECK(QueryContextAttributesA(&cctx, SECPKG_ATTR_STREAM_SIZES, &sz) == SEC_E_OK, "%s STREAM_SIZES", label);
        CHECK(sz.cbHeader >= 5 && sz.cbTrailer >= 16, "%s sizes hdr=%lu trl=%lu", label, (unsigned long)sz.cbHeader, (unsigned long)sz.cbTrailer);

        /* Round-trip multiple lengths across CBC block boundaries (1, 15, 16, 17, 63, 64, 200) */
        const ULONG lens[] = { 1, 15, 16, 17, 63, 64, 200 };
        for (size_t li = 0; li < sizeof(lens) / sizeof(lens[0]); li++) {
            ULONG mlen = lens[li];
            BYTE plain[256], wire[1024];
            for (ULONG i = 0; i < mlen; i++) plain[i] = (BYTE)((i * 29u + li * 7u) & 0xFFu);
            memcpy(wire + sz.cbHeader, plain, mlen);
            SecBuffer eb[4] = {
                { sz.cbHeader, SECBUFFER_STREAM_HEADER, wire },
                { mlen, SECBUFFER_DATA, wire + sz.cbHeader },
                { sz.cbTrailer, SECBUFFER_STREAM_TRAILER, wire + sz.cbHeader + mlen },
                { 0, SECBUFFER_EMPTY, NULL }
            };
            SecBufferDesc ed = { SECBUFFER_VERSION, 4, eb };
            st = EncryptMessage(&cctx, 0, &ed, 0);
            CHECK(st == SEC_E_OK, "%s EncryptMessage len=%lu st=0x%lx", label, (unsigned long)mlen, (unsigned long)st);
            if (st != SEC_E_OK) break;

            ULONG wlen = eb[0].cbBuffer + eb[1].cbBuffer + eb[2].cbBuffer;
            SecBuffer db[4] = {
                { wlen, SECBUFFER_DATA, wire },
                { 0, SECBUFFER_EMPTY, NULL },
                { 0, SECBUFFER_EMPTY, NULL },
                { 0, SECBUFFER_EMPTY, NULL }
            };
            SecBufferDesc dd = { SECBUFFER_VERSION, 4, db };
            st = DecryptMessage(&sctx, &dd, 0, NULL);
            CHECK(st == SEC_E_OK && db[1].BufferType == SECBUFFER_DATA && db[1].cbBuffer == mlen &&
                  memcmp(db[1].pvBuffer, plain, mlen) == 0,
                  "%s DecryptMessage len=%lu st=0x%lx got=%lu", label, (unsigned long)mlen, (unsigned long)st, (unsigned long)db[1].cbBuffer);
        }

        /* Bad / read-only guest buffer probes on EncryptMessage and DecryptMessage */
        if (cli_prot == SP_PROT_TLS1_2_CLIENT) {
            void *unmap = alloc_noaccess_page();
            BYTE scratch[512];
            memset(scratch, 0x55, sizeof(scratch));
            BYTE *ro_buf = (BYTE *)alloc_ro_page(scratch, sizeof(scratch));

            /* Unmapped pBuffers */
            SecBufferDesc bad_desc = { SECBUFFER_VERSION, 4, (PSecBuffer)unmap };
            CHECK(EncryptMessage(&cctx, 0, &bad_desc, 0) == SEC_E_INVALID_TOKEN, "Encrypt unmap pBuffers");
            CHECK(DecryptMessage(&sctx, &bad_desc, 0, NULL) == SEC_E_INVALID_TOKEN, "Decrypt unmap pBuffers");

            /* Unmapped / RO pvBuffers in EncryptMessage */
            SecBuffer eb1[4] = {
                { sz.cbHeader, SECBUFFER_STREAM_HEADER, unmap },
                { 16, SECBUFFER_DATA, scratch },
                { sz.cbTrailer, SECBUFFER_STREAM_TRAILER, scratch + 64 },
                { 0, SECBUFFER_EMPTY, NULL }
            };
            SecBufferDesc ed1 = { SECBUFFER_VERSION, 4, eb1 };
            CHECK(EncryptMessage(&cctx, 0, &ed1, 0) == SEC_E_INVALID_TOKEN, "Encrypt unmap hdr");

            SecBuffer eb2[4] = {
                { sz.cbHeader, SECBUFFER_STREAM_HEADER, scratch },
                { 16, SECBUFFER_DATA, ro_buf },
                { sz.cbTrailer, SECBUFFER_STREAM_TRAILER, scratch + 64 },
                { 0, SECBUFFER_EMPTY, NULL }
            };
            SecBufferDesc ed2 = { SECBUFFER_VERSION, 4, eb2 };
            CHECK(EncryptMessage(&cctx, 0, &ed2, 0) == SEC_E_INVALID_TOKEN, "Encrypt ro data");

            SecBuffer eb3[4] = {
                { sz.cbHeader, SECBUFFER_STREAM_HEADER, scratch },
                { 16, SECBUFFER_DATA, scratch + 64 },
                { sz.cbTrailer, SECBUFFER_STREAM_TRAILER, ro_buf },
                { 0, SECBUFFER_EMPTY, NULL }
            };
            SecBufferDesc ed3 = { SECBUFFER_VERSION, 4, eb3 };
            CHECK(EncryptMessage(&cctx, 0, &ed3, 0) == SEC_E_INVALID_TOKEN, "Encrypt ro trailer");

            /* Read-only SecBuffer array itself */
            SecBuffer eb_ro_init[4] = {
                { sz.cbHeader, SECBUFFER_STREAM_HEADER, scratch },
                { 16, SECBUFFER_DATA, scratch + 64 },
                { sz.cbTrailer, SECBUFFER_STREAM_TRAILER, scratch + 128 },
                { 0, SECBUFFER_EMPTY, NULL }
            };
            SecBuffer *eb_ro = (SecBuffer *)alloc_ro_page(eb_ro_init, sizeof(eb_ro_init));
            SecBufferDesc ed_ro = { SECBUFFER_VERSION, 4, eb_ro };
            CHECK(EncryptMessage(&cctx, 0, &ed_ro, 0) == SEC_E_INVALID_TOKEN, "Encrypt ro pBuffers");

            /* DecryptMessage with unmapped data buffer, and read-only buffer containing a complete TLS record header */
            SecBuffer db1[4] = {
                { 64, SECBUFFER_DATA, unmap },
                { 0, SECBUFFER_EMPTY, NULL }, { 0, SECBUFFER_EMPTY, NULL }, { 0, SECBUFFER_EMPTY, NULL }
            };
            SecBufferDesc dd1 = { SECBUFFER_VERSION, 4, db1 };
            CHECK(DecryptMessage(&sctx, &dd1, 0, NULL) == SEC_E_INVALID_TOKEN, "Decrypt unmap data");

            BYTE fake_rec[64];
            memset(fake_rec, 0, sizeof(fake_rec));
            fake_rec[0] = 23; fake_rec[1] = 3; fake_rec[2] = 2; fake_rec[3] = 0; fake_rec[4] = 32;
            BYTE *ro_rec = (BYTE *)alloc_ro_page(fake_rec, sizeof(fake_rec));
            SecBuffer db2[4] = {
                { 37, SECBUFFER_DATA, ro_rec },
                { 0, SECBUFFER_EMPTY, NULL }, { 0, SECBUFFER_EMPTY, NULL }, { 0, SECBUFFER_EMPTY, NULL }
            };
            SecBufferDesc dd2 = { SECBUFFER_VERSION, 4, db2 };
            CHECK(DecryptMessage(&sctx, &dd2, 0, NULL) == SEC_E_INVALID_TOKEN, "Decrypt ro record");

            if (ro_rec) VirtualFree(ro_rec, 0, MEM_RELEASE);
            if (eb_ro) VirtualFree(eb_ro, 0, MEM_RELEASE);
            if (ro_buf) VirtualFree(ro_buf, 0, MEM_RELEASE);
        }
    }
    if (c_init) DeleteSecurityContext(&cctx);
    if (s_init) DeleteSecurityContext(&sctx);
    FreeCredentialsHandle(&ccred);
    FreeCredentialsHandle(&scred);
}

/* ---- 7: ActCtx unprobed guest pointers ---- */
static void test_actctx(void)
{
    void *unmap = alloc_noaccess_page();
    ULONG_PTR ro_init = 0;
    ULONG_PTR *ro = (ULONG_PTR *)alloc_ro_page(&ro_init, sizeof(ro_init));
    CHECK(ro != NULL, "alloc_ro_page actctx");

    /* CreateActCtxW/A bad struct pointer */
    CHECK(CreateActCtxW((const ACTCTXW *)unmap) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_NOACCESS, "CreateActCtxW unmap");
    CHECK(CreateActCtxA((const ACTCTXA *)unmap) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_NOACCESS, "CreateActCtxA unmap");

    /* CreateActCtxW/A bad lpSource and bad string lpResourceName */
    ACTCTXW acw;
    memset(&acw, 0, sizeof(acw));
    acw.cbSize = sizeof(acw);
    acw.lpSource = (LPCWSTR)unmap;
    CHECK(CreateActCtxW(&acw) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_NOACCESS, "CreateActCtxW bad lpSource");
    acw.lpSource = L"C:\\nonexistent_wave960.manifest";
    acw.dwFlags = ACTCTX_FLAG_RESOURCE_NAME_VALID;
    acw.lpResourceName = (LPCWSTR)unmap;
    CHECK(CreateActCtxW(&acw) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_NOACCESS, "CreateActCtxW bad lpResourceName");

    ACTCTXA aca;
    memset(&aca, 0, sizeof(aca));
    aca.cbSize = sizeof(aca);
    aca.lpSource = (LPCSTR)unmap;
    CHECK(CreateActCtxA(&aca) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_NOACCESS, "CreateActCtxA bad lpSource");
    aca.lpSource = "C:\\nonexistent_wave960.manifest";
    aca.dwFlags = ACTCTX_FLAG_RESOURCE_NAME_VALID;
    aca.lpResourceName = (LPCSTR)unmap;
    CHECK(CreateActCtxA(&aca) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_NOACCESS, "CreateActCtxA bad lpResourceName");

    /* Partial cbSize ending at page boundary right before unmapped page: lpResourceName must not be read OOB */
    BYTE *two = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (two) {
        DWORD oldp = 0;
        VirtualProtect(two + 4096, 4096, PAGE_NOACCESS, &oldp);
        ULONG part_w = (ULONG)(offsetof(ACTCTXW, lpResourceName) + 1);
        ACTCTXW *pw = (ACTCTXW *)(two + 4096 - part_w);
        memset(pw, 0, part_w);
        pw->cbSize = part_w;
        pw->dwFlags = ACTCTX_FLAG_RESOURCE_NAME_VALID;
        pw->lpSource = L"C:\\nonexistent_wave960.manifest";
        /* Win11 26100 (9e8d3e034 / wave_1134): cbSize shorter than the flagged field fails ERROR_INVALID_PARAMETER
         * without reading OOB into the guard page; dwFlags=0 proceeds to manifest lookup (ERROR_FILE_NOT_FOUND). */
        CHECK(CreateActCtxW(pw) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_PARAMETER, "CreateActCtxW partial cbSize page-boundary (flagged)");
        pw->dwFlags = 0;
        CHECK(CreateActCtxW(pw) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND, "CreateActCtxW partial cbSize page-boundary");
        ULONG part_a = (ULONG)(offsetof(ACTCTXA, lpResourceName) + 1);
        ACTCTXA *pa = (ACTCTXA *)(two + 4096 - part_a);
        memset(pa, 0, part_a);
        pa->cbSize = part_a;
        pa->dwFlags = ACTCTX_FLAG_RESOURCE_NAME_VALID;
        pa->lpSource = "C:\\nonexistent_wave960.manifest";
        CHECK(CreateActCtxA(pa) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_PARAMETER, "CreateActCtxA partial cbSize page-boundary (flagged)");
        pa->dwFlags = 0;
        CHECK(CreateActCtxA(pa) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND, "CreateActCtxA partial cbSize page-boundary");
        VirtualFree(two, 0, MEM_RELEASE);
    }

    /* ActivateActCtx / GetCurrentActCtx bad and read-only output pointers must fail BEFORE pushing/addref */
    HANDLE before = (HANDLE)(uintptr_t)0xdead;
    CHECK(GetCurrentActCtx(&before), "GetCurrentActCtx before");
    CHECK(!ActivateActCtx(NULL, (ULONG_PTR *)unmap) && GetLastError() == ERROR_NOACCESS, "ActivateActCtx unmap cookie");
    CHECK(!ActivateActCtx(NULL, ro) && GetLastError() == ERROR_NOACCESS, "ActivateActCtx ro cookie");
    CHECK(!GetCurrentActCtx((HANDLE *)unmap) && GetLastError() == ERROR_NOACCESS, "GetCurrentActCtx unmap");
    CHECK(!GetCurrentActCtx((HANDLE *)ro) && GetLastError() == ERROR_NOACCESS, "GetCurrentActCtx ro");

    /* Verify stack wasn't corrupted by failed ActivateActCtx calls */
    HANDLE after = (HANDLE)(uintptr_t)0xbeef;
    CHECK(GetCurrentActCtx(&after) && after == before, "ActCtx stack intact after failed ActivateActCtx");
    if (before) ReleaseActCtx(before);
    if (after) ReleaseActCtx(after);

    if (ro) VirtualFree(ro, 0, MEM_RELEASE);
}

int main(void)
{
    test_bcrypt();
    test_crypt_cmsg();

    HCRYPTPROV prov = 0;
    PCCERT_CONTEXT cert = make_self_signed_cert(&prov);
    CHECK(cert != NULL, "make_self_signed_cert");
    if (cert) {
        test_chain_engine(cert);
        test_cert_store(cert);
        /* Win11 24H2 (26100, secur32:schannel:257,640,700,1660,1928): TLS 1.0/1.1 disabled by default; run round-trip & probes on TLS 1.2 */
        test_schannel_cbc_and_probes(cert, SP_PROT_TLS1_2_CLIENT, SP_PROT_TLS1_2_SERVER, "TLS1.2");
        CertFreeCertificateContext(cert);
    }
    if (prov) CryptReleaseContext(prov, 0);

    test_actctx();

    if (fails) {
        printf("WAVE_960 FAIL (%d failures)\n", fails);
        return 1;
    }
    printf("WAVE_960 OK\n");
    return 0;
}
