/*
 * Wave 1192: Win11 26100 sweep99 D3/D4/D5 parity:
 *   D3: bcryptprimitives, rsaenh, sspicli
 *   D4: sppc, slc, wldp
 *   D5: mssign32, mssip32, softpub, cryptnet
 */
#define WIN32_LEAN_AND_MEAN
#define SECURITY_WIN32
#include <windows.h>
#include <wincrypt.h>
#include <sspi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL (%s:%d): %s\n", __FILE__, __LINE__, (msg)); \
        g_fail++; \
    } \
} while (0)

/* ===== D3: bcryptprimitives / rsaenh / sspicli ===== */
#include <setjmp.h>

static volatile LONG d3_armed;
static volatile DWORD d3_code;
static jmp_buf d3_jb;

static LONG CALLBACK d3_veh(EXCEPTION_POINTERS *ep)
{
    if (!d3_armed || ep->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION)
        return EXCEPTION_CONTINUE_SEARCH;
    d3_armed = 0;
    d3_code = ep->ExceptionRecord->ExceptionCode;
    longjmp(d3_jb, 1);
}

#define D3_AV(expr, msg) do { \
    d3_code = 0; \
    if (setjmp(d3_jb) == 0) { d3_armed = 1; (void)(expr); d3_armed = 0; } \
    CHECK(d3_code == EXCEPTION_ACCESS_VIOLATION, msg); \
} while (0)

typedef LONG (WINAPI *d3_getif_fn)(LPCWSTR, LPCWSTR, void **, ULONG);
typedef struct { USHORT major, minor; void *fn[14]; } d3_table;
typedef LONG (WINAPI *d3_open_fn)(void **, LPCWSTR, ULONG);
typedef LONG (WINAPI *d3_close_fn)(void *, ULONG);
typedef LONG (WINAPI *d3_chash_fn)(void *, void **, BYTE *, ULONG, BYTE *, ULONG, ULONG);
typedef LONG (WINAPI *d3_hdata_fn)(void *, BYTE *, ULONG, ULONG);
typedef LONG (WINAPI *d3_fhash_fn)(void *, BYTE *, ULONG, ULONG);
typedef LONG (WINAPI *d3_dhash_fn)(void *);
typedef LONG (WINAPI *d3_rng_fn)(void *, BYTE *, ULONG, ULONG);

static void test_d3_bcp(void)
{
    HMODULE m = LoadLibraryA("bcryptprimitives.dll");
    CHECK(m != NULL, "load bcryptprimitives");
    if (!m) return;
    BOOL (WINAPI *pGuid)(GUID *) = (void *)GetProcAddress(m, "ProcessPrngGuid");
    LONG (WINAPI *pConv)(const void *, ULONG, void *, ULONG, ULONG *) = (void *)GetProcAddress(m, "MSCryptConvertRsaPrivateBlobToFullRsaBlob");
    LONG (WINAPI *pRng)(LPCWSTR, void **, ULONG) = (void *)GetProcAddress(m, "GetRngInterface");
    static const char *names[] = { "GetCipherInterface", "GetHashInterface", "GetAsymmetricEncryptionInterface",
        "GetSecretAgreementInterface", "GetSignatureInterface", "GetKeyDerivationInterface", "GetKeyEncapsulationInterface" };
    static const WCHAR *algs[] = { L"AES", L"SHA256", L"RSA", L"ECDH_P256", L"RSA_SIGN", L"SP800_108_CTR_HMAC", L"ML-KEM" };
    const WCHAR *prov = L"Microsoft Primitive Provider";
    CHECK(pGuid && pConv && pRng, "bcryptprimitives exports");
    if (!pGuid || !pConv || !pRng) return;

    /* ProcessPrngGuid faults on NULL; a GUID is RFC 4122 v4 */
    GUID g;
    memset(&g, 0, sizeof g);
    D3_AV(pGuid(NULL), "ProcessPrngGuid(NULL) faults");
    CHECK(pGuid(&g) && ((g.Data3 >> 12) & 0xF) == 4 && ((g.Data4[0] >> 6) & 3) == 2, "ProcessPrngGuid v4");

    /* a missing or malformed private blob is NTE_BAD_DATA */
    BYTE bad[32];
    ULONG res = 0;
    memset(bad, 0, sizeof bad);
    CHECK(pConv(NULL, 0, NULL, 0, &res) == (LONG)0x80090005, "MSCryptConvert NULL blob -> NTE_BAD_DATA");
    CHECK(pConv(bad, sizeof bad, NULL, 0, &res) == (LONG)0x80090005, "MSCryptConvert zero blob -> NTE_BAD_DATA");

    /* every interface hands out a table for its algorithm class and faults on a NULL out pointer */
    for (int i = 0; i < 7; i++) {
        d3_getif_fn f = (d3_getif_fn)(void *)GetProcAddress(m, names[i]);
        void *t = NULL;
        CHECK(f && f(prov, algs[i], &t, 0) == 0 && t != NULL, names[i]);
        if (t) CHECK(((d3_table *)t)->major >= 1 && ((d3_table *)t)->fn[0] != NULL, "interface table filled");
        if (f) D3_AV(f(prov, algs[i], NULL, 0), "Get*Interface(NULL out) faults");
    }
    void *t = NULL;
    CHECK(pRng(prov, &t, 0) == 0 && t != NULL, "GetRngInterface");
    D3_AV(pRng(prov, NULL, 0), "GetRngInterface(NULL out) faults");

    /* an algorithm of another class is STATUS_NOT_SUPPORTED, before the out pointer is touched */
    d3_getif_fn pSig = (d3_getif_fn)(void *)GetProcAddress(m, "GetSignatureInterface");
    d3_getif_fn pHash = (d3_getif_fn)(void *)GetProcAddress(m, "GetHashInterface");
    d3_getif_fn pAgree = (d3_getif_fn)(void *)GetProcAddress(m, "GetSecretAgreementInterface");
    t = NULL;
    CHECK(pSig(prov, L"RSA", &t, 0) == (LONG)0xC00000BB && t == NULL, "GetSignatureInterface(RSA) not supported");
    CHECK(pSig(prov, L"RSA", NULL, 0) == (LONG)0xC00000BB, "GetSignatureInterface(RSA, NULL) not supported");
    CHECK(pHash(prov, L"AES", &t, 0) == (LONG)0xC00000BB && t == NULL, "GetHashInterface(AES) not supported");
    CHECK(pHash(prov, L"NoSuchAlg", &t, 0) == (LONG)0xC00000BB, "GetHashInterface(unknown) not supported");

    /* BCRYPT_SIGNATURE_FUNCTION_TABLE & BCRYPT_SECRET_AGREEMENT_FUNCTION_TABLE layout checks */
    d3_table *st = NULL, *at = NULL;
    CHECK(pSig(prov, L"RSA_SIGN", (void **)&st, 0) == 0 && st, "GetSignatureInterface(RSA_SIGN)");
    if (st) {
        /* indices 4..10: GenerateKeyPair, FinalizeKeyPair, SignHash, VerifySignature, ImportKeyPair, ExportKey, DestroyKey */
        for (int i = 0; i < 11; i++) CHECK(st->fn[i] != NULL, "signature table slot non-NULL");
        /* invoke GenerateKeyPair + FinalizeKeyPair + DestroyKey through the table */
        typedef LONG (WINAPI *gen_t)(void *, void **, ULONG, ULONG);
        typedef LONG (WINAPI *fin_t)(void *, ULONG);
        typedef LONG (WINAPI *dest_t)(void *);
        void *alg = NULL, *key = NULL;
        CHECK(((d3_open_fn)st->fn[0])(&alg, L"RSA_SIGN", 0) == 0 && alg, "sig table Open");
        CHECK(alg && ((gen_t)st->fn[4])(alg, &key, 1024, 0) == 0 && key, "sig table GenerateKeyPair");
        CHECK(key && ((fin_t)st->fn[5])(key, 0) == 0, "sig table FinalizeKeyPair");
        if (key) CHECK(((dest_t)st->fn[10])(key) == 0, "sig table DestroyKey");
        if (alg) ((d3_close_fn)st->fn[3])(alg, 0);
    }
    CHECK(pAgree && pAgree(prov, L"ECDH_P256", (void **)&at, 0) == 0 && at, "GetSecretAgreementInterface(ECDH_P256)");
    if (at) {
        /* indices 0..11: Open,GetProp,SetProp,Close, SecretAgreement,DeriveKey,DestroySecret, GenKP,FinKP,ImpKP,ExpKey,DestKey */
        for (int i = 0; i < 12; i++) CHECK(at->fn[i] != NULL, "secret agreement table slot non-NULL");
    }

    /* the hash table works: SHA256("abc") through OpenAlgorithmProvider/CreateHash/HashData/FinishHash */
    d3_table *ht = NULL;
    if (pHash(prov, L"SHA256", (void **)&ht, 0) == 0 && ht) {
        static const BYTE want[32] = { 0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
                                       0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad };
        void *alg = NULL, *h = NULL;
        BYTE dig[32];
        memset(dig, 0, sizeof dig);
        CHECK(((d3_open_fn)ht->fn[0])(&alg, L"SHA256", 0) == 0 && alg, "hash table OpenAlgorithmProvider");
        CHECK(alg && ((d3_chash_fn)ht->fn[4])(alg, &h, NULL, 0, NULL, 0, 0) == 0 && h, "hash table CreateHash");
        CHECK(h && ((d3_hdata_fn)ht->fn[5])(h, (BYTE *)"abc", 3, 0) == 0, "hash table HashData");
        CHECK(h && ((d3_fhash_fn)ht->fn[6])(h, dig, 32, 0) == 0 && !memcmp(dig, want, 32), "hash table FinishHash SHA256");
        if (h) ((d3_dhash_fn)ht->fn[8])(h);
        if (alg) ((d3_close_fn)ht->fn[3])(alg, 0);
    }
    /* the RNG table: OpenAlgorithmProvider(RNG) + GenRandom */
    d3_table *rt = NULL;
    if (pRng(prov, (void **)&rt, 0) == 0 && rt) {
        void *alg = NULL;
        BYTE r[16];
        memset(r, 0, sizeof r);
        int nz = 0;
        CHECK(((d3_open_fn)rt->fn[0])(&alg, L"RNG", 0) == 0 && alg, "rng table OpenAlgorithmProvider");
        CHECK(alg && ((d3_rng_fn)rt->fn[4])(alg, r, sizeof r, 0) == 0, "rng table GenRandom");
        for (int i = 0; i < 16; i++) if (r[i]) nz = 1;
        CHECK(nz, "rng table output");
        if (alg) ((d3_close_fn)rt->fn[3])(alg, 0);
    }
}

typedef struct { DWORD Version; void *FuncVerifyImage; void *FuncReturnhWnd; DWORD dwProvType;
                 BYTE *pbContextInfo; DWORD cbContextInfo; const void *pszProvName; } d3_vtable;

static BOOL WINAPI d3_verify(LPCSTR img, BYTE *sig) { (void)img; (void)sig; return TRUE; }

static void test_d3_rsaenh(void)
{
    HMODULE m = LoadLibraryA("rsaenh.dll");
    CHECK(m != NULL, "load rsaenh");
    if (!m) return;
    BOOL (WINAPI *pAcq)(HCRYPTPROV *, LPCSTR, DWORD, const d3_vtable *) = (void *)GetProcAddress(m, "CPAcquireContext");
    BOOL (WINAPI *pAcqW)(HCRYPTPROV *, LPCWSTR, DWORD, const d3_vtable *) = (void *)GetProcAddress(m, "CPAcquireContextW");
    BOOL (WINAPI *pRel)(HCRYPTPROV, DWORD) = (void *)GetProcAddress(m, "CPReleaseContext");
    CHECK(pAcq && pAcqW && pRel, "rsaenh exports");
    if (!pAcq || !pAcqW || !pRel) return;
    d3_vtable vt;
    memset(&vt, 0, sizeof vt);
    vt.Version = 3;
    vt.FuncVerifyImage = (void *)d3_verify;
    vt.dwProvType = PROV_RSA_AES;
    HCRYPTPROV hp = 0;
    /* a v3 VTableProvStruc without a provider name: the ANSI entry faults, the wide one fails */
    D3_AV(pAcq(&hp, NULL, CRYPT_VERIFYCONTEXT, &vt), "CPAcquireContext(v3, NULL name) faults");
    hp = 0;
    CHECK(!pAcqW(&hp, NULL, CRYPT_VERIFYCONTEXT, &vt) && hp == 0, "CPAcquireContextW(v3, NULL name) fails");
    vt.pszProvName = MS_ENH_RSA_AES_PROV_A;
    CHECK(pAcq(&hp, NULL, CRYPT_VERIFYCONTEXT, &vt) && hp, "CPAcquireContext(v3, AES name)");
    if (hp) pRel(hp, 0);
    hp = 0;
    vt.pszProvName = MS_ENH_RSA_AES_PROV_W;
    CHECK(pAcqW(&hp, NULL, CRYPT_VERIFYCONTEXT, &vt) && hp, "CPAcquireContextW(v3, AES name)");
    if (hp) pRel(hp, 0);
}

typedef struct { LPWSTR TargetName, NetbiosServerName, DnsServerName, NetbiosDomainName, DnsDomainName, DnsTreeName, PackageName;
                 ULONG Flags; DWORD CredTypeCount; LPDWORD CredTypes; } d3_cred_ti;

static void test_d3_sspi(void)
{
    HMODULE m = LoadLibraryA("sspicli.dll");
    CHECK(m != NULL, "load sspicli");
    if (!m) return;
    LONG (WINAPI *pHost)(PCWSTR, PWSTR *) = (void *)GetProcAddress(m, "SspiGetTargetHostName");
    BOOLEAN (WINAPI *pComp)(PCWSTR, PWSTR *) = (void *)GetProcAddress(m, "SspiGetComputerNameForSPN");
    LONG (WINAPI *pPrep)(void *, PCWSTR, PULONG, PCWSTR *) = (void *)GetProcAddress(m, "SspiPrepareForCredRead");
    LONG (WINAPI *pMarsh)(d3_cred_ti *, PUSHORT *, PULONG) = (void *)GetProcAddress(m, "CredMarshalTargetInfo");
    LONG (WINAPI *pIp)(PUCHAR, ULONG, BOOLEAN *) = (void *)GetProcAddress(m, "SeciAllocateAndSetIPAddress");
    void (WINAPI *pFreeCtx)(void) = (void *)GetProcAddress(m, "SeciFreeCallContext");
    LONG (WINAPI *pEnc)(PCWSTR, PCWSTR, PCWSTR, void **) = (void *)GetProcAddress(m, "SspiEncodeStringsAsAuthIdentity");
    void (WINAPI *pFreeId)(void *) = (void *)GetProcAddress(m, "SspiFreeAuthIdentity");
    void (WINAPI *pLFree)(void *) = (void *)GetProcAddress(m, "SspiLocalFree");
    BOOLEAN (WINAPI *pIsEnc)(void *) = (void *)GetProcAddress(m, "SspiIsAuthIdentityEncrypted");
    LONG (WINAPI *pEncrypt)(void *) = (void *)GetProcAddress(m, "SspiEncryptAuthIdentity");
    LONG (WINAPI *pDecrypt)(void *) = (void *)GetProcAddress(m, "SspiDecryptAuthIdentity");
    LONG (WINAPI *pEncryptEx)(ULONG, void *) = (void *)GetProcAddress(m, "SspiEncryptAuthIdentityEx");
    LONG (WINAPI *pDecryptEx)(ULONG, void *) = (void *)GetProcAddress(m, "SspiDecryptAuthIdentityEx");
    LONG (WINAPI *pEnumA)(LPSTR *, ULONG *) = (void *)GetProcAddress(m, "SaslEnumerateProfilesA");
    LONG (WINAPI *pEnumW)(LPWSTR *, ULONG *) = (void *)GetProcAddress(m, "SaslEnumerateProfilesW");
    LONG (WINAPI *pProfA)(LPSTR, void **) = (void *)GetProcAddress(m, "SaslGetProfilePackageA");
    LONG (WINAPI *pIdA)(PSecBufferDesc, void **) = (void *)GetProcAddress(m, "SaslIdentifyPackageA");
    LONG (WINAPI *pIdW)(PSecBufferDesc, void **) = (void *)GetProcAddress(m, "SaslIdentifyPackageW");
    LONG (WINAPI *pFree)(void *) = (void *)GetProcAddress(m, "FreeContextBuffer");
    CHECK(pHost && pComp && pPrep && pMarsh && pIp && pFreeCtx && pEnc && pFreeId && pLFree && pIsEnc && pEncrypt &&
          pDecrypt && pEncryptEx && pDecryptEx && pEnumA && pEnumW && pProfA && pIdA && pIdW && pFree, "sspicli exports");
    if (!pHost || !pComp || !pPrep || !pMarsh || !pIp || !pFreeCtx || !pEnc || !pFreeId || !pLFree || !pIsEnc ||
        !pEncrypt || !pDecrypt || !pEncryptEx || !pDecryptEx || !pEnumA || !pEnumW || !pProfA || !pIdA || !pIdW || !pFree)
        return;

    /* SspiGetTargetHostName: NULL target -> empty host; an SPN -> its host */
    PWSTR host = NULL;
    CHECK(pHost(NULL, &host) == 0 && host && host[0] == 0, "SspiGetTargetHostName(NULL) -> empty");
    if (host) pLFree(host);
    host = NULL;
    CHECK(pHost(L"HOST/server01", &host) == 0 && host && !wcscmp(host, L"server01"), "SspiGetTargetHostName(HOST/server01)");
    if (host) pLFree(host);

    /* SspiGetComputerNameForSPN: no SPN resolves outside a domain */
    PWSTR comp = NULL;
    CHECK(!pComp(L"HOST/server01", &comp) && comp == NULL, "SspiGetComputerNameForSPN(HOST/server01) FALSE");
    CHECK(!pComp(NULL, &comp) && comp == NULL, "SspiGetComputerNameForSPN(NULL) FALSE");

    /* SspiPrepareForCredRead needs an identity */
    ULONG ct = 0;
    PCWSTR tgt = NULL;
    CHECK(pPrep(NULL, L"HOST/server01", &ct, &tgt) == (LONG)0x80090308 && ct == 0 && tgt == NULL, "SspiPrepareForCredRead(NULL id)");
    CHECK(pPrep(NULL, NULL, &ct, &tgt) == (LONG)0x80090308 && tgt == NULL, "SspiPrepareForCredRead(NULL id, NULL target)");

    /* CredMarshalTargetInfo reads the target info blindly */
    PUSHORT mbuf = NULL;
    ULONG msz = 0;
    D3_AV(pMarsh(NULL, &mbuf, &msz), "CredMarshalTargetInfo(NULL) faults");

    /* SeciAllocateAndSetIPAddress: NULL address -> SEC_E_INVALID_PARAMETER */
    BOOLEAN fr = FALSE;
    BYTE ip4[16] = { 2, 0, 0, 80, 127, 0, 0, 1 };
    CHECK(pIp(NULL, 0, &fr) == (LONG)0x8009035D, "SeciAllocateAndSetIPAddress(NULL)");
    fr = FALSE;
    CHECK(pIp(ip4, sizeof ip4, &fr) == 0, "SeciAllocateAndSetIPAddress(ip4)");
    if (fr) pFreeCtx();

    /* an encoded (marshalled) identity cannot be encrypted; decrypting a plaintext one is an invalid token */
    void *id = NULL;
    CHECK(pEnc(L"w20user", L"W20DOM", L"SecretPass!", &id) == 0 && id, "SspiEncodeStringsAsAuthIdentity");
    if (id) {
        CHECK(pEncrypt(id) == (LONG)0x80090308 && !pIsEnc(id), "SspiEncryptAuthIdentity(encoded) invalid token");
        CHECK(pEncryptEx(1, id) == (LONG)0x80090308 && !pIsEnc(id), "SspiEncryptAuthIdentityEx(encoded) invalid token");
        CHECK(pDecrypt(id) == (LONG)0x80090308, "SspiDecryptAuthIdentity(plaintext) invalid token");
        CHECK(pDecryptEx(1, id) == (LONG)0x80090308, "SspiDecryptAuthIdentityEx(plaintext) invalid token");
        pFreeId(id);
    }

    /* SASL: one profile (GSSAPI); identify faults on NULL, needs a known GSS mechanism OID */
    LPSTR pa = NULL;
    LPWSTR pw = NULL;
    ULONG ca = 0, cw = 0;
    CHECK(pEnumA(&pa, &ca) == 0 && ca == 1 && pa && !strcmp(pa, "GSSAPI"), "SaslEnumerateProfilesA -> GSSAPI");
    CHECK(pEnumW(&pw, &cw) == 0 && cw == 1 && pw && !wcscmp(pw, L"GSSAPI"), "SaslEnumerateProfilesW -> GSSAPI");
    if (pa) pFree(pa);
    if (pw) pFree(pw);
    void *pk = NULL;
    CHECK(pProfA((LPSTR)"GSSAPI", &pk) == 0 && pk, "SaslGetProfilePackageA(GSSAPI)");
    if (pk) pFree(pk);
    pk = NULL;
    CHECK(pProfA((LPSTR)"NO_SUCH_SASL", &pk) == (LONG)0x80090305 && !pk, "SaslGetProfilePackageA(unknown)");
    D3_AV(pIdA(NULL, &pk), "SaslIdentifyPackageA(NULL) faults");
    D3_AV(pIdW(NULL, &pk), "SaslIdentifyPackageW(NULL) faults");
    BYTE tok[8] = { 0x60, 0x06, 0x06, 0x04, 0x2B, 0x06, 0x01, 0x05 };
    SecBuffer sb = { sizeof tok, SECBUFFER_TOKEN, tok };
    SecBufferDesc sbd = { SECBUFFER_VERSION, 1, &sb };
    pk = NULL;
    CHECK(pIdA(&sbd, &pk) == (LONG)0x80090308 && !pk, "SaslIdentifyPackageA(unknown OID) invalid token");
    CHECK(pIdW(&sbd, &pk) == (LONG)0x80090308 && !pk, "SaslIdentifyPackageW(unknown OID) invalid token");
    BYTE spnego[10] = { 0x60, 0x08, 0x06, 0x06, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x02 };
    SecBuffer sb2 = { sizeof spnego, SECBUFFER_TOKEN, spnego };
    SecBufferDesc sbd2 = { SECBUFFER_VERSION, 1, &sb2 };
    CHECK(pIdA(&sbd2, &pk) == 0 && pk, "SaslIdentifyPackageA(SPNEGO OID)");
    if (pk) pFree(pk);
    /* Long-form DER length (>= 128 bytes) Kerberos v5 / SPNEGO token */
    BYTE krb_long[160];
    memset(krb_long, 0, sizeof krb_long);
    krb_long[0] = 0x60; krb_long[1] = 0x81; krb_long[2] = 0x9D;
    krb_long[3] = 0x06; krb_long[4] = 0x09;
    { static const BYTE oid[9] = { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x12, 0x01, 0x02, 0x02 }; memcpy(krb_long + 5, oid, 9); }
    SecBuffer sb3 = { sizeof krb_long, SECBUFFER_TOKEN, krb_long };
    SecBufferDesc sbd3 = { SECBUFFER_VERSION, 1, &sb3 };
    pk = NULL;
    CHECK(pIdA(&sbd3, &pk) == 0 && pk, "SaslIdentifyPackageA(long-form DER Kerberos OID)");
    if (pk) pFree(pk);
    pk = NULL;
    CHECK(pIdW(&sbd3, &pk) == 0 && pk, "SaslIdentifyPackageW(long-form DER Kerberos OID)");
    if (pk) pFree(pk);
}

static void test_d3(void)
{
    PVOID vh = AddVectoredExceptionHandler(1, d3_veh);
    test_d3_bcp();
    test_d3_rsaenh();
    test_d3_sspi();
    if (vh) RemoveVectoredExceptionHandler(vh);
}

/* ===== end D3 ===== */




/* ===== D4: sppc / slc / wldp ===== */
#include <setjmp.h>

static volatile LONG d4_av_armed;
static volatile DWORD d4_av_code;
static jmp_buf d4_av_jb;

static LONG CALLBACK d4_av_veh(EXCEPTION_POINTERS *ep)
{
    if (d4_av_armed && ep->ExceptionRecord->ExceptionCode == STATUS_ACCESS_VIOLATION) {
        d4_av_armed = 0;
        d4_av_code = ep->ExceptionRecord->ExceptionCode;
        longjmp(d4_av_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

#define D4_EXPECT_AV(expr, msg) do { \
    PVOID vh_ = AddVectoredExceptionHandler(1, d4_av_veh); \
    d4_av_code = 0; \
    if (setjmp(d4_av_jb) == 0) { d4_av_armed = 1; (void)(expr); d4_av_armed = 0; } \
    RemoveVectoredExceptionHandler(vh_); \
    CHECK(d4_av_code == STATUS_ACCESS_VIOLATION, msg); \
} while (0)

typedef struct d4_wldp_host_ {
    DWORD dwRevision;
    DWORD dwHostId;
    PCWSTR szSource;
    HANDLE hSource;
} d4_wldp_host;

typedef struct d4_wldp_ustr_ {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} d4_wldp_ustr;

static void test_d4_sl_dll(const char *dll_name, int is_sppc)
{
    static const GUID kWinApp =
        { 0x55c92734, 0xd682, 0x4d71, { 0x98, 0x3e, 0xd6, 0xec, 0x3f, 0x16, 0x05, 0x9f } };
    static const GUID kDummy =
        { 0x11223344, 0x5566, 0x7788, { 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01 } };

    HMODULE m = LoadLibraryA(dll_name);
    CHECK(m != NULL, "LoadLibrary slc/sppc");
    if (!m) return;

    HRESULT (WINAPI *pOpen)(HANDLE *) = (void *)GetProcAddress(m, "SLOpen");
    HRESULT (WINAPI *pClose)(HANDLE) = (void *)GetProcAddress(m, "SLClose");
    HRESULT (WINAPI *pPol)(HANDLE, LPCWSTR, DWORD *, UINT *, BYTE **) = (void *)GetProcAddress(m, "SLGetPolicyInformation");
    HRESULT (WINAPI *pPolDW)(HANDLE, LPCWSTR, DWORD *) = (void *)GetProcAddress(m, "SLGetPolicyInformationDWORD");
    HRESULT (WINAPI *pLicSt)(HANDLE, const GUID *, const GUID *, LPCWSTR, UINT *, void **) = (void *)GetProcAddress(m, "SLGetLicensingStatusInformation");
    HRESULT (WINAPI *pAppInf)(HANDLE, const GUID *, LPCWSTR, DWORD *, UINT *, BYTE **) = (void *)GetProcAddress(m, "SLGetApplicationInformation");
    HRESULT (WINAPI *pSvcInf)(HANDLE, LPCWSTR, DWORD *, UINT *, BYTE **) = (void *)GetProcAddress(m, "SLGetServiceInformation");
    HRESULT (WINAPI *pPKeyInf)(HANDLE, const GUID *, LPCWSTR, DWORD *, UINT *, BYTE **) = (void *)GetProcAddress(m, "SLGetPKeyInformation");
    HRESULT (WINAPI *pConsume)(HANDLE, const GUID *, const GUID *, LPCWSTR, void *) = (void *)GetProcAddress(m, "SLConsumeRight");
    HRESULT (WINAPI *pGenInf)(const GUID *, LPCWSTR, DWORD *, UINT *, BYTE **) = (void *)GetProcAddress(m, "SLGetGenuineInformation");
    HRESULT (WINAPI *pIsGenEx)(const GUID *, const GUID *, DWORD *) = (void *)GetProcAddress(m, "SLIsGenuineLocalEx");

    CHECK(pOpen && pClose && pPol && pPolDW && pLicSt && pAppInf && pSvcInf && pPKeyInf && pConsume && pGenInf,
          "SL core exports resolved");
    if (!pOpen || !pClose || !pPol || !pPolDW || !pLicSt || !pAppInf || !pSvcInf || !pPKeyInf || !pConsume || !pGenInf) {
        FreeLibrary(m);
        return;
    }

    /* SLClose(NULL) == S_OK on Win11 26100; non-NULL bogus handle == E_INVALIDARG */
    CHECK(pClose(NULL) == S_OK, "SLClose(NULL) == S_OK");
    CHECK(pClose((HANDLE)(uintptr_t)0xdeadbeef) == E_INVALIDARG, "SLClose(bogus) == E_INVALIDARG");

    HANDLE h = NULL;
    CHECK(pOpen(&h) == S_OK && h != NULL, "SLOpen");

    /* Before SLConsumeRight, SLGetPolicyInformation* returns SL_E_RIGHT_NOT_GRANTED (0xC004F013) */
    DWORD dt = 0, dw = 0;
    UINT cb = 0;
    BYTE *pb = NULL;
    CHECK(pPol(h, L"Kernel-ProductInfo", &dt, &cb, &pb) == (HRESULT)0xC004F013,
          "SLGetPolicyInformation before ConsumeRight == SL_E_RIGHT_NOT_GRANTED");
    CHECK(pPolDW(h, L"Kernel-ProductInfo", &dw) == (HRESULT)0xC004F013,
          "SLGetPolicyInformationDWORD before ConsumeRight == SL_E_RIGHT_NOT_GRANTED");
    CHECK(pPol(h, L"Titania-NoSuchPolicy", &dt, &cb, &pb) == (HRESULT)0xC004F013,
          "SLGetPolicyInformation(unknown) before ConsumeRight == SL_E_RIGHT_NOT_GRANTED");

    /* SLConsumeRight with unknown AppId -> SL_E_PRODUCT_SKU_NOT_INSTALLED (0xC004F015) */
    CHECK(pConsume(h, &kDummy, NULL, L"NonExistentRight", NULL) == (HRESULT)0xC004F015,
          "SLConsumeRight(unknown) == SL_E_PRODUCT_SKU_NOT_INSTALLED");
    /* Failed ConsumeRight must NOT grant policy queries */
    CHECK(pPolDW(h, L"Kernel-ProductInfo", &dw) == (HRESULT)0xC004F013,
          "SLGetPolicyInformationDWORD still SL_E_RIGHT_NOT_GRANTED after failed ConsumeRight");

    /* Successful SLConsumeRight unlocks SLGetPolicyInformation* on that HSLC */
    CHECK(pConsume(h, &kWinApp, NULL, NULL, NULL) == S_OK, "SLConsumeRight(WinApp) == S_OK");
    CHECK(pPolDW(h, L"Kernel-ProductInfo", &dw) == S_OK, "SLGetPolicyInformationDWORD after ConsumeRight == S_OK");
    CHECK(pPol(h, L"Kernel-ProductInfo", &dt, &cb, &pb) == S_OK && pb != NULL,
          "SLGetPolicyInformation after ConsumeRight == S_OK");
    if (pb) { LocalFree(pb); pb = NULL; }
    CHECK(pPol(h, L"Titania-NoSuchPolicy", &dt, &cb, &pb) == (HRESULT)0xC004F012,
          "SLGetPolicyInformation(unknown) after ConsumeRight == SL_E_VALUE_NOT_FOUND");

    /* SLGetLicensingStatusInformation unknown AppId -> SL_E_PRODUCT_SKU_NOT_INSTALLED (0xC004F015) */
    UINT cnt = 0;
    void *st = NULL;
    CHECK(pLicSt(h, &kDummy, NULL, NULL, &cnt, &st) == (HRESULT)0xC004F015,
          "SLGetLicensingStatusInformation(unknown) == SL_E_PRODUCT_SKU_NOT_INSTALLED");
    CHECK(pLicSt(h, &kWinApp, NULL, NULL, &cnt, &st) == S_OK && cnt == 1 && st != NULL,
          "SLGetLicensingStatusInformation(WinApp) == S_OK");
    if (st) { LocalFree(st); st = NULL; }

    /* SLGetApplicationInformation(WinApp, "Name") -> SL_E_VALUE_NOT_FOUND (0xC004F012) */
    CHECK(pAppInf(h, &kWinApp, L"Name", &dt, &cb, &pb) == (HRESULT)0xC004F012,
          "SLGetApplicationInformation(WinApp, Name) == SL_E_VALUE_NOT_FOUND");

    /* SLGetServiceInformation("Version") -> S_OK */
    pb = NULL; cb = 0; dt = 0;
    CHECK(pSvcInf(h, L"Version", &dt, &cb, &pb) == S_OK && dt == 1 && pb != NULL,
          "SLGetServiceInformation(Version) == S_OK");
    if (pb) { LocalFree(pb); pb = NULL; }
    CHECK(pSvcInf(h, L"NonExistentSvcProp", &dt, &cb, &pb) == (HRESULT)0xC004F012,
          "SLGetServiceInformation(unknown) == SL_E_VALUE_NOT_FOUND");

    /* SLGetPKeyInformation unsupported prop -> SL_E_NOT_SUPPORTED (0xC004F016); known prop + unknown pkey -> 0xC004F014 */
    CHECK(pPKeyInf(h, &kDummy, L"Name", &dt, &cb, &pb) == (HRESULT)0xC004F016,
          "SLGetPKeyInformation(Name) == SL_E_NOT_SUPPORTED");
    CHECK(pPKeyInf(h, &kDummy, L"PartialProductKey", &dt, &cb, &pb) == (HRESULT)0xC004F014,
          "SLGetPKeyInformation(PartialProductKey, unknown) == SL_E_PKEY_NOT_INSTALLED");

    /* SLGetGenuineInformation unknown prop -> SL_E_NOT_SUPPORTED (0xC004F016) */
    CHECK(pGenInf(&kDummy, L"NonExistentGenProp", &dt, &cb, &pb) == (HRESULT)0xC004F016,
          "SLGetGenuineInformation(unknown) == SL_E_NOT_SUPPORTED");

    /* SLIsGenuineLocalEx (sppc) unknown AppId -> SL_E_PRODUCT_SKU_NOT_INSTALLED (0xC004F015) */
    if (is_sppc) {
        DWORD gs = 99;
        CHECK(pIsGenEx != NULL, "sppc!SLIsGenuineLocalEx resolved");
        if (pIsGenEx) {
            CHECK(pIsGenEx(&kDummy, NULL, &gs) == (HRESULT)0xC004F015 && gs == 1,
                  "SLIsGenuineLocalEx(unknown) == SL_E_PRODUCT_SKU_NOT_INSTALLED");
            CHECK(pIsGenEx(&kWinApp, NULL, &gs) == S_OK && gs == 0,
                  "SLIsGenuineLocalEx(WinApp) == S_OK");
        }
    }

    /* Closing h clears consumed state */
    CHECK(pClose(h) == S_OK, "SLClose(h) == S_OK");
    CHECK(pClose(h) == E_INVALIDARG, "SLClose(h) double close == E_INVALIDARG");
    CHECK(pPolDW(h, L"Kernel-ProductInfo", &dw) == E_INVALIDARG, "SLGetPolicyInformationDWORD(closed) == E_INVALIDARG");
    FreeLibrary(m);
}

static void test_d4(void)
{
    static const GUID kDummy =
        { 0x11223344, 0x5566, 0x7788, { 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01 } };
    static const GUID kHostPS =
        { 0x8e9aaa7c, 0x198b, 0x4879, { 0xae, 0x41, 0xa5, 0x0d, 0x47, 0xad, 0x64, 0x58 } };
    static const GUID kHostOther =
        { 0x626cbec3, 0xe1fa, 0x4227, { 0x98, 0x00, 0xed, 0x21, 0x02, 0x74, 0xcf, 0x7c } };

    test_d4_sl_dll("slc.dll", 0);
    test_d4_sl_dll("sppc.dll", 1);

    HMODULE mw = LoadLibraryA("wldp.dll");
    CHECK(mw != NULL, "LoadLibrary wldp.dll");
    if (!mw) return;

    HRESULT (WINAPI *pGetLP)(const d4_wldp_host *, DWORD *, DWORD) = (void *)GetProcAddress(mw, "WldpGetLockdownPolicy");
    HRESULT (WINAPI *pIsClass)(const GUID *, const d4_wldp_host *, BOOL *, ULONG) = (void *)GetProcAddress(mw, "WldpIsClassInApprovedList");
    HRESULT (WINAPI *pIsDyn)(BOOL *) = (void *)GetProcAddress(mw, "WldpIsDynamicCodePolicyEnabled");
    HRESULT (WINAPI *pQMode)(DWORD *) = (void *)GetProcAddress(mw, "WldpQueryWindowsLockdownMode");
    HRESULT (WINAPI *pQRestr)(DWORD *) = (void *)GetProcAddress(mw, "WldpQueryWindowsLockdownRestriction");
    HRESULT (WINAPI *pQPolEn)(DWORD, BOOL *) = (void *)GetProcAddress(mw, "WldpQueryPolicySettingEnabled");
    HRESULT (WINAPI *pQSecPol)(const d4_wldp_ustr *, const d4_wldp_ustr *, const d4_wldp_ustr *, DWORD *, void *, DWORD *) = (void *)GetProcAddress(mw, "WldpQuerySecurityPolicy");
    HRESULT (WINAPI *pCanBuf)(const GUID *, DWORD, const BYTE *, ULONG, PCWSTR, DWORD *) = (void *)GetProcAddress(mw, "WldpCanExecuteBuffer");
    HRESULT (WINAPI *pCanStream)(const GUID *, DWORD, void *, PCWSTR, DWORD *) = (void *)GetProcAddress(mw, "WldpCanExecuteStream");
    HRESULT (WINAPI *pIsProd)(BOOL *) = (void *)GetProcAddress(mw, "WldpIsProductionConfiguration");
    HRESULT (WINAPI *pIsProdIn)(BOOL *) = (void *)GetProcAddress(mw, "WldpIsProductionConfigurationInProc");
    HRESULT (WINAPI *pQDevSec)(void *, DWORD, DWORD *) = (void *)GetProcAddress(mw, "WldpQueryDeviceSecurityInformation");
    HRESULT (WINAPI *pAppBool)(PCWSTR, PCWSTR, BOOL *) = (void *)GetProcAddress(mw, "WldpGetApplicationSettingBoolean");
    HRESULT (WINAPI *pAppList)(PCWSTR, PCWSTR, SIZE_T, SIZE_T *, PWSTR) = (void *)GetProcAddress(mw, "WldpGetApplicationSettingStringList");
    HRESULT (WINAPI *pAppSet)(PCWSTR, PCWSTR, SIZE_T, SIZE_T *, PWSTR) = (void *)GetProcAddress(mw, "WldpGetApplicationSettingStringSet");

    CHECK(pGetLP && pIsClass && pIsDyn && pQMode && pQRestr && pQPolEn && pQSecPol &&
          pCanBuf && pCanStream && pIsProd && pIsProdIn && pQDevSec && pAppBool && pAppList && pAppSet,
          "wldp exports resolved");
    if (!pGetLP || !pIsClass || !pIsDyn || !pQMode || !pQRestr || !pQPolEn || !pQSecPol ||
        !pCanBuf || !pCanStream || !pIsProd || !pIsProdIn || !pQDevSec || !pAppBool || !pAppList || !pAppSet) {
        FreeLibrary(mw);
        return;
    }

    /* NULL output pointer AV parity vs E_INVALIDARG parity */
    d4_wldp_host hi = { 1, 2, L"probe.ps1", NULL };
    CHECK(pGetLP(&hi, NULL, 0) == E_INVALIDARG, "WldpGetLockdownPolicy(NULL state) == E_INVALIDARG");
    CHECK(pQRestr(NULL) == E_INVALIDARG, "WldpQueryWindowsLockdownRestriction(NULL) == E_INVALIDARG");
    D4_EXPECT_AV(pIsClass(&kDummy, &hi, NULL, 0), "WldpIsClassInApprovedList(NULL isApproved) raises AV");
    D4_EXPECT_AV(pIsDyn(NULL), "WldpIsDynamicCodePolicyEnabled(NULL) raises AV");
    D4_EXPECT_AV(pQMode(NULL), "WldpQueryWindowsLockdownMode(NULL) raises AV");
    CHECK(pIsProd(NULL) == E_INVALIDARG, "WldpIsProductionConfiguration(NULL) == E_INVALIDARG");
    CHECK(pIsProdIn(NULL) == E_INVALIDARG, "WldpIsProductionConfigurationInProc(NULL) == E_INVALIDARG");

    /* WldpQueryPolicySettingEnabled: 1000 -> S_OK/FALSE, others -> 0xD000000D */
    BOOL en = TRUE;
    CHECK(pQPolEn(1000, &en) == S_OK && en == FALSE, "WldpQueryPolicySettingEnabled(1000) == S_OK");
    CHECK(pQPolEn(1001, &en) == (HRESULT)0xD000000D, "WldpQueryPolicySettingEnabled(1001) == 0xD000000D");
    CHECK(pQPolEn(1002, &en) == (HRESULT)0xD000000D, "WldpQueryPolicySettingEnabled(1002) == 0xD000000D");
    CHECK(pQPolEn(1003, &en) == (HRESULT)0xD000000D, "WldpQueryPolicySettingEnabled(1003) == 0xD000000D");

    /* WldpQuerySecurityPolicy: NULL provider -> E_INVALIDARG, unknown provider -> 0xD000000D */
    WCHAR sp[] = L"W20Prov", sk[] = L"W20Key", sv[] = L"W20Val";
    d4_wldp_ustr up = { sizeof(sp) - 2, sizeof(sp), sp };
    d4_wldp_ustr uk = { sizeof(sk) - 2, sizeof(sk), sk };
    d4_wldp_ustr uv = { sizeof(sv) - 2, sizeof(sv), sv };
    DWORD vt = 0, vsz = 0;
    CHECK(pQSecPol(NULL, &uk, &uv, &vt, NULL, &vsz) == E_INVALIDARG, "WldpQuerySecurityPolicy(NULL) == E_INVALIDARG");
    CHECK(pQSecPol(&up, &uk, &uv, &vt, NULL, &vsz) == (HRESULT)0xD000000D, "WldpQuerySecurityPolicy(unknown) == 0xD000000D");

    /* WldpCanExecuteBuffer / Stream: rejects unknown host GUID & NULL/0 buffer; accepts WLDP_HOST_* */
    BYTE script[] = "Write-Output 1\r\n";
    DWORD res = 99;
    CHECK(pCanBuf(&kDummy, 0, script, sizeof(script) - 1, L"w20.ps1", &res) == E_INVALIDARG,
          "WldpCanExecuteBuffer(unknown host) == E_INVALIDARG");
    CHECK(pCanBuf(&kHostPS, 0, NULL, 0, L"w20.ps1", &res) == E_INVALIDARG,
          "WldpCanExecuteBuffer(NULL/0 buf) == E_INVALIDARG");
    CHECK(pCanBuf(&kHostPS, 2, script, sizeof(script) - 1, L"w20.ps1", &res) == E_INVALIDARG,
          "WldpCanExecuteBuffer(bad options) == E_INVALIDARG");
    CHECK(pCanBuf(&kHostPS, 0, script, sizeof(script) - 1, L"w20.ps1", &res) == S_OK && res == 1,
          "WldpCanExecuteBuffer(WLDP_HOST_POWERSHELL) == S_OK/ALLOWED");
    res = 0;
    CHECK(pCanBuf(&kHostOther, 1, script, sizeof(script) - 1, NULL, &res) == S_OK && res == 1,
          "WldpCanExecuteBuffer(WLDP_HOST_OTHER, interactive) == S_OK/ALLOWED");
    CHECK(pCanStream(&kDummy, 0, &res, NULL, &res) == E_INVALIDARG,
          "WldpCanExecuteStream(unknown host) == E_INVALIDARG");
    res = 0;
    CHECK(pCanStream(&kHostPS, 0, &res, NULL, &res) == S_OK && res == 1,
          "WldpCanExecuteStream(WLDP_HOST_POWERSHELL) == S_OK/ALLOWED");

    /* WldpQueryDeviceSecurityInformation: unlocked desktop returns S_OK with returnLength == 0 */
    DWORD retlen = 99;
    ULONGLONG dev_buf[16];
    memset(dev_buf, 0, sizeof(dev_buf));
    CHECK(pQDevSec(NULL, 0, &retlen) == S_OK && retlen == 0,
          "WldpQueryDeviceSecurityInformation(NULL, 0) == S_OK, retlen=0");
    retlen = 99;
    CHECK(pQDevSec(dev_buf, sizeof(dev_buf), &retlen) == S_OK && retlen == 0,
          "WldpQueryDeviceSecurityInformation(buf) == S_OK, retlen=0");

    /* WldpGetApplicationSetting*: NULL id -> E_INVALIDARG, unknown setting -> 0x80070490 (ERROR_NOT_FOUND) */
    BOOL bres = TRUE;
    SIZE_T req = 99;
    WCHAR sbuf[32];
    CHECK(pAppBool(NULL, L"W20Setting", &bres) == E_INVALIDARG, "WldpGetApplicationSettingBoolean(NULL) == E_INVALIDARG");
    CHECK(pAppBool(L"W20App", L"W20Setting", &bres) == (HRESULT)0x80070490 && bres == FALSE,
          "WldpGetApplicationSettingBoolean(unknown) == ERROR_NOT_FOUND");
    CHECK(pAppList(NULL, L"W20List", 32, &req, sbuf) == E_INVALIDARG, "WldpGetApplicationSettingStringList(NULL) == E_INVALIDARG");
    CHECK(pAppList(L"W20App", L"W20List", 32, &req, sbuf) == (HRESULT)0x80070490 && req == 0,
          "WldpGetApplicationSettingStringList(unknown) == ERROR_NOT_FOUND");
    req = 99;
    CHECK(pAppSet(NULL, L"W20Set", 32, &req, sbuf) == E_INVALIDARG, "WldpGetApplicationSettingStringSet(NULL) == E_INVALIDARG");
    CHECK(pAppSet(L"W20App", L"W20Set", 32, &req, sbuf) == (HRESULT)0x80070490 && req == 0,
          "WldpGetApplicationSettingStringSet(unknown) == ERROR_NOT_FOUND");

    FreeLibrary(mw);
}

/* ===== end D4 ===== */




/* ===== D5: mssign32 / mssip32 / softpub / cryptnet ===== */
#include <setjmp.h>

static volatile LONG g_d5_av_armed = 0;
static volatile DWORD g_d5_av_code = 0;
static DWORD g_d5_tid = 0;
static jmp_buf g_d5_jb;
static HHOOK g_d5_cbt = NULL;

static LONG CALLBACK d5_veh(EXCEPTION_POINTERS *ep)
{
    if (!g_d5_av_armed || GetCurrentThreadId() != g_d5_tid) return EXCEPTION_CONTINUE_SEARCH;
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION) return EXCEPTION_CONTINUE_SEARCH;
    g_d5_av_armed = 0;
    g_d5_av_code = ep->ExceptionRecord->ExceptionCode;
    longjmp(g_d5_jb, 1);
}

#define D5_EXPECT_AV(expr, label) do { \
    g_d5_av_code = 0; \
    if (setjmp(g_d5_jb) == 0) { \
        g_d5_av_armed = 1; \
        (void)(expr); \
        g_d5_av_armed = 0; \
    } \
    CHECK(g_d5_av_code == EXCEPTION_ACCESS_VIOLATION, label); \
} while (0)

static LRESULT CALLBACK d5_cbt_block(int code, WPARAM wp, LPARAM lp)
{
    if (code == HCBT_CREATEWND) return 1;
    return CallNextHookEx(g_d5_cbt, code, wp, lp);
}

static BOOL WINAPI d5_enum_cache_cb(const void *pEntry, DWORD dwFlags, void *pvArg)
{
    (void)pEntry; (void)dwFlags; (void)pvArg;
    return FALSE;
}

static void test_d5(void)
{
    g_d5_tid = GetCurrentThreadId();
    PVOID veh = AddVectoredExceptionHandler(1, d5_veh);
    CHECK(veh != NULL, "d5: AddVectoredExceptionHandler");

    /* 1. mssign32: PvkPrivateKeySaveToMemory(A/W) CBT dialog block + GetCryptProvFromCert NULL AV */
    {
        HMODULE hSign = LoadLibraryA("mssign32.dll");
        CHECK(hSign != NULL, "d5: LoadLibrary(mssign32.dll)");
        if (hSign) {
            typedef BOOL (WINAPI *pvk_save_w_t)(HCRYPTPROV, DWORD, HWND, LPCWSTR, DWORD, BYTE *, DWORD *);
            typedef BOOL (WINAPI *pvk_save_a_t)(HCRYPTPROV, DWORD, HWND, LPCSTR, DWORD, BYTE *, DWORD *);
            typedef BOOL (WINAPI *pvk_load_w_t)(HCRYPTPROV, BYTE *, DWORD, HWND, LPCWSTR, DWORD, DWORD *);
            typedef BOOL (WINAPI *get_prov_t)(HWND, PCCERT_CONTEXT, HCRYPTPROV *, DWORD *, BOOL *, LPWSTR *, LPWSTR *, DWORD *);
            pvk_save_w_t pSaveW = (pvk_save_w_t)(void *)GetProcAddress(hSign, "PvkPrivateKeySaveToMemory");
            pvk_save_a_t pSaveA = (pvk_save_a_t)(void *)GetProcAddress(hSign, "PvkPrivateKeySaveToMemoryA");
            pvk_load_w_t pLoadW = (pvk_load_w_t)(void *)GetProcAddress(hSign, "PvkPrivateKeyLoadFromMemory");
            get_prov_t   pGetProv = (get_prov_t)(void *)GetProcAddress(hSign, "GetCryptProvFromCert");
            CHECK(pSaveW && pSaveA && pLoadW && pGetProv, "d5: mssign32 exports");

            HCRYPTPROV hp = 0;
            HCRYPTKEY hk = 0;
            if (pSaveW && pSaveA && pLoadW &&
                CryptAcquireContextW(&hp, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT) &&
                CryptGenKey(hp, AT_SIGNATURE, (1024u << 16) | CRYPT_EXPORTABLE, &hk)) {
                BYTE pvk[2048];
                DWORD psz = sizeof(pvk);

                /* Under WH_CBT HCBT_CREATEWND block: fails with ERROR_CANCELLED and zeroes *pcbData */
                g_d5_cbt = SetWindowsHookExW(WH_CBT, d5_cbt_block, NULL, GetCurrentThreadId());
                CHECK(g_d5_cbt != NULL, "d5: SetWindowsHookExW(WH_CBT)");
                SetLastError(0);
                CHECK(!pSaveW(hp, AT_SIGNATURE, NULL, NULL, 0, pvk, &psz) && psz == 0 && GetLastError() == ERROR_CANCELLED,
                      "d5: PvkPrivateKeySaveToMemory blocked by WH_CBT zeroes pcbData");
                psz = sizeof(pvk);
                SetLastError(0);
                CHECK(!pSaveA(hp, AT_SIGNATURE, NULL, NULL, 0, pvk, &psz) && psz == 0 && GetLastError() == ERROR_CANCELLED,
                      "d5: PvkPrivateKeySaveToMemoryA blocked by WH_CBT zeroes pcbData");
                if (g_d5_cbt) { UnhookWindowsHookEx(g_d5_cbt); g_d5_cbt = NULL; }

                /* Without CBT hook: save + load round-trip succeeds, even with stale/invalid hwndOwner */
                psz = sizeof(pvk);
                SetLastError(0x12345u);
                CHECK(pSaveW(hp, AT_SIGNATURE, (HWND)(uintptr_t)0xdeadbeef, NULL, 0, pvk, &psz) && psz > 24,
                      "d5: PvkPrivateKeySaveToMemory with invalid hwndOwner succeeds without CBT");
                CHECK(GetLastError() == 0x12345u, "d5: PvkPrivateKeySaveToMemory preserves LastError");
                HCRYPTPROV hp2 = 0;
                DWORD ks = 0;
                if (CryptAcquireContextW(&hp2, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT)) {
                    CHECK(pLoadW(hp2, pvk, psz, NULL, NULL, 0, &ks) && ks == AT_SIGNATURE,
                          "d5: PvkPrivateKeyLoadFromMemory round-trip");
                    CryptReleaseContext(hp2, 0);
                }
                CryptDestroyKey(hk);
                CryptReleaseContext(hp, 0);
            }

            if (pGetProv) {
                HCRYPTPROV hp2 = 0;
                DWORD ks2 = 0, pt2 = 0;
                BOOL did = FALSE;
                LPWSTR tmpc = NULL, pname = NULL;
                D5_EXPECT_AV(pGetProv(NULL, NULL, &hp2, &ks2, &did, &tmpc, &pname, &pt2),
                             "d5: GetCryptProvFromCert(NULL cert) raises AV");
            }
            FreeLibrary(hSign);
        }
    }

    /* 2. mssip32: CryptSIPGetRegWorkingFlags & CryptSIPGetInfo NULL AV + valid TRUE */
    {
        HMODULE hSip = LoadLibraryA("mssip32.dll");
        CHECK(hSip != NULL, "d5: LoadLibrary(mssip32.dll)");
        if (hSip) {
            typedef BOOL (WINAPI *wf_t)(DWORD *);
            typedef BOOL (WINAPI *info_t)(void *);
            wf_t pWf = (wf_t)(void *)GetProcAddress(hSip, "CryptSIPGetRegWorkingFlags");
            info_t pInfo = (info_t)(void *)GetProcAddress(hSip, "CryptSIPGetInfo");
            CHECK(pWf && pInfo, "d5: mssip32 exports");
            if (pWf) {
                D5_EXPECT_AV(pWf(NULL), "d5: CryptSIPGetRegWorkingFlags(NULL) raises AV");
                DWORD wf = 0xDEADBEEFu;
                CHECK(pWf(&wf) && wf == 0, "d5: CryptSIPGetRegWorkingFlags(&wf) == 0");
            }
            if (pInfo) {
                D5_EXPECT_AV(pInfo(NULL), "d5: CryptSIPGetInfo(NULL) raises AV");
                DWORD bad_info[4] = { 0, 0, 0, 0 };
                SetLastError(0);
                CHECK(!pInfo(bad_info) && GetLastError() == ERROR_INVALID_PARAMETER,
                      "d5: CryptSIPGetInfo(cbSize=0) fails with ERROR_INVALID_PARAMETER");
                /* Read-only PAGE_READONLY input buffer succeeds without spurious write-AV */
                DWORD *ro_info = (DWORD *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                if (ro_info) {
                    DWORD oldp = 0;
                    ro_info[0] = sizeof(DWORD);
                    VirtualProtect(ro_info, 4096, PAGE_READONLY, &oldp);
                    CHECK(pInfo(ro_info), "d5: CryptSIPGetInfo(PAGE_READONLY) succeeds");
                    VirtualFree(ro_info, 0, MEM_RELEASE);
                }
                DWORD ok_info[64];
                memset(ok_info, 0, sizeof(ok_info));
                ok_info[0] = sizeof(ok_info);
                CHECK(pInfo(ok_info) == TRUE, "d5: CryptSIPGetInfo(valid) returns TRUE");
            }
            FreeLibrary(hSip);
        }
    }

    /* 3. softpub: NULL & zeroed CRYPT_PROVIDER_DATA Win11 26100 AV parity */
    {
        HMODULE hSpub = LoadLibraryA("softpub.dll");
        CHECK(hSpub != NULL, "d5: LoadLibrary(softpub.dll)");
        if (hSpub) {
            typedef HRESULT (WINAPI *pd_fn_t)(void *);
            typedef BOOL (WINAPI *chk_fn_t)(void *, DWORD, BOOL, DWORD);
            pd_fn_t pInit = (pd_fn_t)(void *)GetProcAddress(hSpub, "SoftpubInitialize");
            pd_fn_t pLoadMsg = (pd_fn_t)(void *)GetProcAddress(hSpub, "SoftpubLoadMessage");
            pd_fn_t pLoadSig = (pd_fn_t)(void *)GetProcAddress(hSpub, "SoftpubLoadSignature");
            chk_fn_t pChk = (chk_fn_t)(void *)GetProcAddress(hSpub, "SoftpubCheckCert");
            pd_fn_t pAuth = (pd_fn_t)(void *)GetProcAddress(hSpub, "SoftpubAuthenticode");
            pd_fn_t pDef = (pd_fn_t)(void *)GetProcAddress(hSpub, "SoftpubDefCertInit");
            pd_fn_t pCln = (pd_fn_t)(void *)GetProcAddress(hSpub, "SoftpubCleanup");
            pd_fn_t pGcCert = (pd_fn_t)(void *)GetProcAddress(hSpub, "GenericChainCertificateTrust");
            pd_fn_t pGcFin = (pd_fn_t)(void *)GetProcAddress(hSpub, "GenericChainFinalProv");
            pd_fn_t pHtCert = (pd_fn_t)(void *)GetProcAddress(hSpub, "HTTPSCertificateTrust");
            pd_fn_t pHtFin = (pd_fn_t)(void *)GetProcAddress(hSpub, "HTTPSFinalProv");
            pd_fn_t pDrvInit = (pd_fn_t)(void *)GetProcAddress(hSpub, "DriverInitializePolicy");
            pd_fn_t pDrvFin = (pd_fn_t)(void *)GetProcAddress(hSpub, "DriverFinalPolicy");
            pd_fn_t pDrvCln = (pd_fn_t)(void *)GetProcAddress(hSpub, "DriverCleanupPolicy");
            pd_fn_t pOffInit = (pd_fn_t)(void *)GetProcAddress(hSpub, "OfficeInitializePolicy");
            pd_fn_t pOffCln = (pd_fn_t)(void *)GetProcAddress(hSpub, "OfficeCleanupPolicy");
            CHECK(pInit && pLoadMsg && pLoadSig && pChk && pAuth && pDef && pCln &&
                  pGcCert && pGcFin && pHtCert && pHtFin &&
                  pDrvInit && pDrvFin && pDrvCln && pOffInit && pOffCln,
                  "d5: softpub exports");

            DWORD zpd[128];
            memset(zpd, 0, sizeof(zpd));
            zpd[0] = 128;

            if (pInit) {
                D5_EXPECT_AV(pInit(NULL), "d5: SoftpubInitialize(NULL) raises AV");
                CHECK(pInit(zpd) == S_FALSE, "d5: SoftpubInitialize(zeroed) == S_FALSE");
            }
            if (pLoadMsg) {
                D5_EXPECT_AV(pLoadMsg(NULL), "d5: SoftpubLoadMessage(NULL) raises AV");
                D5_EXPECT_AV(pLoadMsg(zpd), "d5: SoftpubLoadMessage(zeroed) raises AV");
            }
            if (pLoadSig) D5_EXPECT_AV(pLoadSig(NULL), "d5: SoftpubLoadSignature(NULL) raises AV");
            if (pChk)     D5_EXPECT_AV(pChk(NULL, 0, FALSE, 0), "d5: SoftpubCheckCert(NULL) raises AV");
            if (pAuth)    D5_EXPECT_AV(pAuth(NULL), "d5: SoftpubAuthenticode(NULL) raises AV");
            if (pDef)     D5_EXPECT_AV(pDef(NULL), "d5: SoftpubDefCertInit(NULL) raises AV");
            if (pCln)     D5_EXPECT_AV(pCln(NULL), "d5: SoftpubCleanup(NULL) raises AV");
            if (pGcCert) {
                D5_EXPECT_AV(pGcCert(NULL), "d5: GenericChainCertificateTrust(NULL) raises AV");
                D5_EXPECT_AV(pGcCert(zpd), "d5: GenericChainCertificateTrust(zeroed) raises AV");
            }
            if (pGcFin)   D5_EXPECT_AV(pGcFin(NULL), "d5: GenericChainFinalProv(NULL) raises AV");
            if (pHtCert) {
                D5_EXPECT_AV(pHtCert(NULL), "d5: HTTPSCertificateTrust(NULL) raises AV");
                D5_EXPECT_AV(pHtCert(zpd), "d5: HTTPSCertificateTrust(zeroed) raises AV");
            }
            if (pHtFin)   D5_EXPECT_AV(pHtFin(NULL), "d5: HTTPSFinalProv(NULL) raises AV");
            if (pDrvInit) D5_EXPECT_AV(pDrvInit(NULL), "d5: DriverInitializePolicy(NULL) raises AV");
            if (pDrvFin)  D5_EXPECT_AV(pDrvFin(NULL), "d5: DriverFinalPolicy(NULL) raises AV");
            if (pDrvCln)  D5_EXPECT_AV(pDrvCln(NULL), "d5: DriverCleanupPolicy(NULL) raises AV");
            if (pOffInit) D5_EXPECT_AV(pOffInit(NULL), "d5: OfficeInitializePolicy(NULL) raises AV");
            if (pOffCln)  D5_EXPECT_AV(pOffCln(NULL), "d5: OfficeCleanupPolicy(NULL) raises AV");
            FreeLibrary(hSpub);
        }
    }

    /* 4. cryptnet: CryptGetObjectUrl, CertDllVerifyRevocation, I_CryptNetEnumUrlCacheEntry, I_CryptConvertIri* */
    {
        HMODULE hCnet = LoadLibraryA("cryptnet.dll");
        CHECK(hCnet != NULL, "d5: LoadLibrary(cryptnet.dll)");
        if (hCnet) {
            typedef BOOL (WINAPI *get_url_t)(LPCSTR, LPVOID, DWORD, void *, DWORD *, void *, DWORD *, LPVOID);
            typedef BOOL (WINAPI *ver_rev_t)(DWORD, DWORD, DWORD, void **, DWORD, void *, PCERT_REVOCATION_STATUS);
            typedef BOOL (WINAPI *enum_cache_t)(DWORD, LPCWSTR, void *, void *);
            typedef BOOL (WINAPI *iri_t)(BOOL, LPCWSTR, DWORD *, LPWSTR);
            typedef BOOL (WINAPI *iri_fl_t)(DWORD, LPCWSTR, DWORD *, LPWSTR);
            get_url_t    pGetUrl = (get_url_t)(void *)GetProcAddress(hCnet, "CryptGetObjectUrl");
            ver_rev_t    pVerRev = (ver_rev_t)(void *)GetProcAddress(hCnet, "CertDllVerifyRevocation");
            enum_cache_t pEnum   = (enum_cache_t)(void *)GetProcAddress(hCnet, "I_CryptNetEnumUrlCacheEntry");
            iri_t        pIri    = (iri_t)(void *)GetProcAddress(hCnet, "I_CryptConvertIriToAsciiOrUnicode");
            iri_fl_t     pIriFl  = (iri_fl_t)(void *)GetProcAddress(hCnet, "I_CryptConvertIriToAsciiOrUnicodeWithFlags");
            CHECK(pGetUrl && pVerRev && pEnum && pIri && pIriFl, "d5: cryptnet exports");

            if (pGetUrl) {
                DWORD cb = 0;
                SetLastError(0);
                CHECK(!pGetUrl(NULL, NULL, 0, NULL, NULL, NULL, NULL, NULL) && GetLastError() == ERROR_FILE_NOT_FOUND,
                      "d5: CryptGetObjectUrl(NULL OID) -> ERROR_FILE_NOT_FOUND");
                D5_EXPECT_AV(pGetUrl(URL_OID_CERTIFICATE_ISSUER, NULL, 0, NULL, &cb, NULL, NULL, NULL),
                             "d5: CryptGetObjectUrl(valid OID, NULL pvPara) raises AV");
                D5_EXPECT_AV(pGetUrl(URL_OID_CTL_ISSUER, (LPVOID)(uintptr_t)0x1234, 0, NULL, &cb, NULL, NULL, NULL),
                             "d5: CryptGetObjectUrl(CTL OID, invalid non-NULL pvPara) raises AV");
            }
            if (pVerRev) {
                D5_EXPECT_AV(pVerRev(X509_ASN_ENCODING, CERT_CONTEXT_REVOCATION_TYPE, 0, NULL, 0, NULL, NULL),
                             "d5: CertDllVerifyRevocation(NULL status) raises AV");
                CERT_REVOCATION_STATUS st;
                memset(&st, 0, sizeof(st));
                st.cbSize = sizeof(st);
                SetLastError(0);
                CHECK(!pVerRev(X509_ASN_ENCODING, CERT_CONTEXT_REVOCATION_TYPE, 0, NULL, 0, NULL, &st) &&
                      GetLastError() == (DWORD)E_INVALIDARG && st.dwError == (DWORD)E_INVALIDARG,
                      "d5: CertDllVerifyRevocation(cContext=0) -> E_INVALIDARG");
            }
            if (pEnum) {
                D5_EXPECT_AV(pEnum(0, (LPCWSTR)(void *)d5_enum_cache_cb, NULL, NULL),
                             "d5: I_CryptNetEnumUrlCacheEntry(NULL cb) raises AV");
                CHECK(pEnum(0, NULL, (void *)d5_enum_cache_cb, NULL) == TRUE,
                      "d5: I_CryptNetEnumUrlCacheEntry(valid cb) == TRUE");
            }
            if (pIri && pIriFl) {
                /* Win11 26100 4-arg ABI: (BOOL/DWORD, LPCWSTR, DWORD *pcchOut, LPWSTR pwszOut) */
                D5_EXPECT_AV(pIri(TRUE, L"http://example.com/", (DWORD *)(ULONG_PTR)19u, NULL),
                             "d5: I_CryptConvertIriToAsciiOrUnicode(bad pcchOut) raises AV");
                D5_EXPECT_AV(pIriFl(0, L"http://example.com/", NULL, NULL),
                             "d5: I_CryptConvertIriToAsciiOrUnicodeWithFlags(NULL pcchOut) raises AV");
                DWORD qlen = 0;
                SetLastError(0);
                CHECK(!pIriFl(0, L"http://example.com/b", &qlen, NULL) &&
                      GetLastError() == 0x80090028u && qlen == 21,
                      "d5: I_CryptConvertIriToAsciiOrUnicodeWithFlags size query -> NTE_BUFFER_TOO_SMALL");
                WCHAR out1[64], out2[64];
                DWORD c1 = 64, c2 = 64;
                CHECK(pIri(TRUE, L"http://example.com/a", &c1, out1) && wcscmp(out1, L"http://example.com/a") == 0,
                      "d5: I_CryptConvertIriToAsciiOrUnicode(valid) round-trip");
                CHECK(pIriFl(0, L"http://example.com/b", &c2, out2) && wcscmp(out2, L"http://example.com/b") == 0,
                      "d5: I_CryptConvertIriToAsciiOrUnicodeWithFlags(valid) round-trip");
            }
            FreeLibrary(hCnet);
        }
    }

    if (veh) RemoveVectoredExceptionHandler(veh);
}

/* ===== end D5 ===== */




int main(void)
{
    test_d3();
    test_d4();
    test_d5();
    if (g_fail) {
        printf("WAVE_1192 FAIL (%d)\n", g_fail);
        return 1;
    }
    printf("WAVE_1192 OK\n");
    return 0;
}
