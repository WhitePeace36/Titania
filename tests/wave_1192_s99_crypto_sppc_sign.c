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
    t = NULL;
    CHECK(pSig(prov, L"RSA", &t, 0) == (LONG)0xC00000BB && t == NULL, "GetSignatureInterface(RSA) not supported");
    CHECK(pSig(prov, L"RSA", NULL, 0) == (LONG)0xC00000BB, "GetSignatureInterface(RSA, NULL) not supported");
    CHECK(pHash(prov, L"AES", &t, 0) == (LONG)0xC00000BB && t == NULL, "GetHashInterface(AES) not supported");
    CHECK(pHash(prov, L"NoSuchAlg", &t, 0) == (LONG)0xC00000BB, "GetHashInterface(unknown) not supported");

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

static void test_d4(void)
{
}

/* ===== end D4 ===== */




/* ===== D5: mssign32 / mssip32 / softpub / cryptnet ===== */

static void test_d5(void)
{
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
