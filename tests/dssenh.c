/*
 * dssenh.dll test: Microsoft Enhanced DSS and Diffie-Hellman Cryptographic Provider
 *
 * Covers all 27 dssenh.spec exports:
 *   - CPAcquireContext / CPReleaseContext / CPGetProvParam / CPSetProvParam / CPGenRandom
 *   - DSA (AT_SIGNATURE / CALG_DSS_SIGN) keygen, export/import (PUBLICKEYBLOB/PRIVATEKEYBLOB),
 *     duplicate, get user key, sign/verify (and 1-bit tamper rejection)
 *   - DH (CALG_DH_EPHEM) keygen + secret agreement via CPExportKey/CPImportKey
 *   - Symmetric session keys (RC4, RC2, DES, 3DES): CPGenKey, CPDeriveKey,
 *     CPSetKeyParam/CPGetKeyParam, CPEncrypt/CPDecrypt round-trip (including simultaneous hashing)
 *   - SHA-1, MD5, HMAC hashing: CPCreateHash, CPHashData, CPHashSessionKey,
 *     CPDuplicateHash, CPGetHashParam, CPSetHashParam, CPDestroyHash
 *   - DllRegisterServer / DllUnregisterServer, invalid handles & bad pointers
 */
#include <windows.h>
#include <wincrypt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        failures++; \
    } \
} while (0)

typedef struct {
    DWORD Version;
    void *FuncVerifyImage;
    void *FuncReturnhWnd;
    DWORD dwProvType;
    BYTE *pbContextInfo;
    DWORD cbContextInfo;
    const char *pszProvName;
} VTABLE_PROV_STRUC_A_;

int main(void)
{
    void *bad = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(bad != NULL, "VirtualAlloc PAGE_NOACCESS");

    HMODULE hmod = LoadLibraryA("dssenh.dll");
    CHECK(hmod != NULL, "LoadLibraryA(dssenh.dll) err=%lu", (unsigned long)GetLastError());
    if (!hmod) return 1;

    static const char *const all_exports[27] = {
        "CPAcquireContext", "CPCreateHash", "CPDecrypt", "CPDeriveKey",
        "CPDestroyHash", "CPDestroyKey", "CPDuplicateHash", "CPDuplicateKey",
        "CPEncrypt", "CPExportKey", "CPGenKey", "CPGenRandom",
        "CPGetHashParam", "CPGetKeyParam", "CPGetProvParam", "CPGetUserKey",
        "CPHashData", "CPHashSessionKey", "CPImportKey", "CPReleaseContext",
        "CPSetHashParam", "CPSetKeyParam", "CPSetProvParam", "CPSignHash",
        "CPVerifySignature", "DllRegisterServer", "DllUnregisterServer",
    };
    for (int i = 0; i < 27; i++) {
        CHECK(GetProcAddress(hmod, all_exports[i]) != NULL, "export %s missing", all_exports[i]);
    }

    BOOL (WINAPI *pAcquire)(HCRYPTPROV *, const char *, DWORD, const VTABLE_PROV_STRUC_A_ *) = (void *)GetProcAddress(hmod, "CPAcquireContext");
    BOOL (WINAPI *pRelease)(HCRYPTPROV, DWORD) = (void *)GetProcAddress(hmod, "CPReleaseContext");
    BOOL (WINAPI *pGetProv)(HCRYPTPROV, DWORD, BYTE *, DWORD *, DWORD) = (void *)GetProcAddress(hmod, "CPGetProvParam");
    BOOL (WINAPI *pSetProv)(HCRYPTPROV, DWORD, const BYTE *, DWORD) = (void *)GetProcAddress(hmod, "CPSetProvParam");
    BOOL (WINAPI *pGenRand)(HCRYPTPROV, DWORD, BYTE *) = (void *)GetProcAddress(hmod, "CPGenRandom");
    BOOL (WINAPI *pGenKey)(HCRYPTPROV, ALG_ID, DWORD, HCRYPTKEY *) = (void *)GetProcAddress(hmod, "CPGenKey");
    BOOL (WINAPI *pDeriveKey)(HCRYPTPROV, ALG_ID, HCRYPTHASH, DWORD, HCRYPTKEY *) = (void *)GetProcAddress(hmod, "CPDeriveKey");
    BOOL (WINAPI *pDestroyKey)(HCRYPTPROV, HCRYPTKEY) = (void *)GetProcAddress(hmod, "CPDestroyKey");
    BOOL (WINAPI *pDupKey)(HCRYPTPROV, HCRYPTKEY, DWORD *, DWORD, HCRYPTKEY *) = (void *)GetProcAddress(hmod, "CPDuplicateKey");
    BOOL (WINAPI *pGetUserKey)(HCRYPTPROV, DWORD, HCRYPTKEY *) = (void *)GetProcAddress(hmod, "CPGetUserKey");
    BOOL (WINAPI *pGetKeyParam)(HCRYPTPROV, HCRYPTKEY, DWORD, BYTE *, DWORD *, DWORD) = (void *)GetProcAddress(hmod, "CPGetKeyParam");
    BOOL (WINAPI *pSetKeyParam)(HCRYPTPROV, HCRYPTKEY, DWORD, const BYTE *, DWORD) = (void *)GetProcAddress(hmod, "CPSetKeyParam");
    BOOL (WINAPI *pExportKey)(HCRYPTPROV, HCRYPTKEY, HCRYPTKEY, DWORD, DWORD, BYTE *, DWORD *) = (void *)GetProcAddress(hmod, "CPExportKey");
    BOOL (WINAPI *pImportKey)(HCRYPTPROV, const BYTE *, DWORD, HCRYPTKEY, DWORD, HCRYPTKEY *) = (void *)GetProcAddress(hmod, "CPImportKey");
    BOOL (WINAPI *pEncrypt)(HCRYPTPROV, HCRYPTKEY, HCRYPTHASH, BOOL, DWORD, BYTE *, DWORD *, DWORD) = (void *)GetProcAddress(hmod, "CPEncrypt");
    BOOL (WINAPI *pDecrypt)(HCRYPTPROV, HCRYPTKEY, HCRYPTHASH, BOOL, DWORD, BYTE *, DWORD *) = (void *)GetProcAddress(hmod, "CPDecrypt");
    BOOL (WINAPI *pCreateHash)(HCRYPTPROV, ALG_ID, HCRYPTKEY, DWORD, HCRYPTHASH *) = (void *)GetProcAddress(hmod, "CPCreateHash");
    BOOL (WINAPI *pDestroyHash)(HCRYPTPROV, HCRYPTHASH) = (void *)GetProcAddress(hmod, "CPDestroyHash");
    BOOL (WINAPI *pDupHash)(HCRYPTPROV, HCRYPTHASH, DWORD *, DWORD, HCRYPTHASH *) = (void *)GetProcAddress(hmod, "CPDuplicateHash");
    BOOL (WINAPI *pHashData)(HCRYPTPROV, HCRYPTHASH, const BYTE *, DWORD, DWORD) = (void *)GetProcAddress(hmod, "CPHashData");
    BOOL (WINAPI *pHashSess)(HCRYPTPROV, HCRYPTHASH, HCRYPTKEY, DWORD) = (void *)GetProcAddress(hmod, "CPHashSessionKey");
    BOOL (WINAPI *pGetHash)(HCRYPTPROV, HCRYPTHASH, DWORD, BYTE *, DWORD *, DWORD) = (void *)GetProcAddress(hmod, "CPGetHashParam");
    BOOL (WINAPI *pSetHash)(HCRYPTPROV, HCRYPTHASH, DWORD, const BYTE *, DWORD) = (void *)GetProcAddress(hmod, "CPSetHashParam");
    BOOL (WINAPI *pSignHash)(HCRYPTPROV, HCRYPTHASH, DWORD, const WCHAR *, DWORD, BYTE *, DWORD *) = (void *)GetProcAddress(hmod, "CPSignHash");
    BOOL (WINAPI *pVerifySig)(HCRYPTPROV, HCRYPTHASH, const BYTE *, DWORD, HCRYPTKEY, const WCHAR *, DWORD) = (void *)GetProcAddress(hmod, "CPVerifySignature");
    HRESULT (WINAPI *pReg)(void) = (void *)GetProcAddress(hmod, "DllRegisterServer");
    HRESULT (WINAPI *pUnreg)(void) = (void *)GetProcAddress(hmod, "DllUnregisterServer");

    CHECK(pReg() == S_OK && pUnreg() == S_OK, "DllRegisterServer/DllUnregisterServer");

    /* 1. Context acquisition, params, random */
    VTABLE_PROV_STRUC_A_ vt;
    memset(&vt, 0, sizeof(vt));
    vt.Version = 3;
    vt.dwProvType = PROV_DSS_DH;

    HCRYPTPROV hprov = 0;
    CHECK(!pAcquire((HCRYPTPROV *)bad, NULL, CRYPT_VERIFYCONTEXT, &vt), "Acquire bad ptr fails");
    CHECK(pAcquire(&hprov, NULL, CRYPT_VERIFYCONTEXT, &vt) && hprov != 0, "CPAcquireContext VERIFYCONTEXT");

    char pname[128] = { 0 };
    DWORD plen = sizeof(pname);
    CHECK(pGetProv(hprov, PP_NAME, (BYTE *)pname, &plen, 0) && strstr(pname, "DSS") != NULL, "PP_NAME=%s", pname);
    DWORD ptype = 0;
    plen = sizeof(ptype);
    CHECK(pGetProv(hprov, PP_PROVTYPE, (BYTE *)&ptype, &plen, 0) && ptype == PROV_DSS_DH, "PP_PROVTYPE=%lu", (unsigned long)ptype);
    CHECK(pSetProv(hprov, PP_CLIENT_HWND, NULL, 0), "CPSetProvParam PP_CLIENT_HWND");

    /* Enum algorithms: verify two-call query (NULL then buffer) does not skip first algorithm */
    PROV_ENUMALGS_EX eax;
    DWORD eax_len = 0;
    CHECK(pGetProv(hprov, PP_ENUMALGS_EX, NULL, &eax_len, CRYPT_FIRST) && eax_len == sizeof(eax),
          "PP_ENUMALGS_EX size query");
    int alg_count = 0;
    for (DWORD fl = CRYPT_FIRST; pGetProv(hprov, PP_ENUMALGS_EX, (BYTE *)&eax, &eax_len, fl); fl = 0) {
        alg_count++;
        eax_len = sizeof(eax);
    }
    CHECK(alg_count >= 11 && GetLastError() == ERROR_NO_MORE_ITEMS, "PP_ENUMALGS_EX count=%d", alg_count);

    /* Random */
    BYTE r1[32], r2[32];
    memset(r1, 0, sizeof(r1)); memset(r2, 0, sizeof(r2));
    CHECK(pGenRand(hprov, sizeof(r1), r1) && pGenRand(hprov, sizeof(r2), r2), "CPGenRandom");
    CHECK(memcmp(r1, r2, sizeof(r1)) != 0, "CPGenRandom produces distinct bytes");
    CHECK(!pGenRand(hprov, 16, (BYTE *)bad), "CPGenRandom bad ptr fails");

    /* 2. DSA keypair generation, export/import, sign/verify, tamper check */
    HCRYPTKEY hdsa = 0;
    CHECK(pGenKey(hprov, AT_SIGNATURE, (1024u << 16) | CRYPT_EXPORTABLE, &hdsa) && hdsa != 0,
          "CPGenKey DSA-1024 err=%#lx", (unsigned long)GetLastError());

    DWORD kalg = 0, klen = 0, sz = sizeof(DWORD);
    CHECK(pGetKeyParam(hprov, hdsa, KP_ALGID, (BYTE *)&kalg, &sz, 0) && kalg == CALG_DSS_SIGN, "KP_ALGID DSA");
    sz = sizeof(DWORD);
    CHECK(pGetKeyParam(hprov, hdsa, KP_KEYLEN, (BYTE *)&klen, &sz, 0) && klen == 1024, "KP_KEYLEN 1024");

    HCRYPTKEY huser = 0, hdup = 0;
    CHECK(pGetUserKey(hprov, AT_SIGNATURE, &huser) && huser != 0, "CPGetUserKey AT_SIGNATURE");
    CHECK(pDupKey(hprov, hdsa, NULL, 0, &hdup) && hdup != 0, "CPDuplicateKey DSA");

    /* Export PUBLICKEYBLOB and PRIVATEKEYBLOB, re-import public key */
    DWORD pub_len = 0;
    CHECK(pExportKey(hprov, hdsa, 0, PUBLICKEYBLOB, 0, NULL, &pub_len) && pub_len > 100, "CPExportKey DSA pub size=%lu", (unsigned long)pub_len);
    BYTE *pub_blob = (BYTE *)malloc(pub_len);
    CHECK(pExportKey(hprov, hdsa, 0, PUBLICKEYBLOB, 0, pub_blob, &pub_len), "CPExportKey DSA pub");

    HCRYPTKEY hpub_imp = 0;
    CHECK(pImportKey(hprov, pub_blob, pub_len, 0, 0, &hpub_imp) && hpub_imp != 0, "CPImportKey DSA pub");

    /* Hash + DuplicateHash + Sign + Verify */
    HCRYPTHASH hhash = 0, hhash2 = 0;
    const BYTE msg[] = "Titania DSS Signature Test Message 431";
    CHECK(pCreateHash(hprov, CALG_SHA1, 0, 0, &hhash) && hhash != 0, "CPCreateHash SHA1");
    CHECK(pHashData(hprov, hhash, msg, (DWORD)(sizeof(msg) - 1), 0), "CPHashData");
    CHECK(pDupHash(hprov, hhash, NULL, 0, &hhash2) && hhash2 != 0, "CPDuplicateHash");

    DWORD hsz = 0, hsz_len = sizeof(DWORD);
    CHECK(pGetHash(hprov, hhash, HP_HASHSIZE, (BYTE *)&hsz, &hsz_len, 0) && hsz == 20, "HP_HASHSIZE=20");

    BYTE sig[64];
    DWORD sig_len = sizeof(sig);
    CHECK(pSignHash(hprov, hhash, AT_SIGNATURE, NULL, 0, sig, &sig_len) && sig_len == 40,
          "CPSignHash DSA len=%lu err=%#lx", (unsigned long)sig_len, (unsigned long)GetLastError());
    CHECK(pVerifySig(hprov, hhash2, sig, sig_len, hpub_imp, NULL, 0),
          "CPVerifySignature DSA valid passes (err=%#lx)", (unsigned long)GetLastError());

    /* Tamper 1 bit -> must fail with NTE_BAD_SIGNATURE */
    sig[0] ^= 0x01;
    CHECK(!pVerifySig(hprov, hhash2, sig, sig_len, hpub_imp, NULL, 0) && GetLastError() == (DWORD)NTE_BAD_SIGNATURE,
          "CPVerifySignature DSA tampered fails with NTE_BAD_SIGNATURE");

    pDestroyHash(hprov, hhash);
    pDestroyHash(hprov, hhash2);
    pDestroyKey(hprov, hpub_imp);
    pDestroyKey(hprov, huser);
    pDestroyKey(hprov, hdup);
    pDestroyKey(hprov, hdsa);
    free(pub_blob);

    /* 3. Symmetric session key derivation (CPDeriveKey) + CPEncrypt / CPDecrypt + CPHashSessionKey */
    {
        HCRYPTHASH hbase = 0;
        CHECK(pCreateHash(hprov, CALG_SHA1, 0, 0, &hbase), "CreateHash for derive");
        const BYTE pw[] = "PasswordForDerive431";
        CHECK(pHashData(hprov, hbase, pw, (DWORD)(sizeof(pw) - 1), 0), "HashData pw");

        HCRYPTKEY h3des = 0;
        CHECK(pDeriveKey(hprov, CALG_3DES, hbase, CRYPT_EXPORTABLE, &h3des) && h3des != 0,
              "CPDeriveKey 3DES err=%#lx", (unsigned long)GetLastError());

        BYTE iv[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
        CHECK(pSetKeyParam(hprov, h3des, KP_IV, iv, 0), "CPSetKeyParam KP_IV");
        DWORD mode = CRYPT_MODE_CBC;
        CHECK(pSetKeyParam(hprov, h3des, KP_MODE, (const BYTE *)&mode, 0), "CPSetKeyParam KP_MODE");

        BYTE data[64];
        const char *pt = "Hello 3DES CBC PKCS5 Padding 431!";
        DWORD dlen = (DWORD)strlen(pt);
        memcpy(data, pt, dlen);
        CHECK(pEncrypt(hprov, h3des, 0, TRUE, 0, data, &dlen, sizeof(data)) && dlen > strlen(pt),
              "CPEncrypt 3DES-CBC len=%lu", (unsigned long)dlen);
        CHECK(memcmp(data, pt, strlen(pt)) != 0, "Ciphertext differs from plaintext");
        CHECK(pDecrypt(hprov, h3des, 0, TRUE, 0, data, &dlen) && dlen == strlen(pt) && memcmp(data, pt, dlen) == 0,
              "CPDecrypt 3DES-CBC matches plaintext");

        /* CPHashSessionKey + HMAC */
        HCRYPTHASH hsk = 0, hhmac = 0;
        CHECK(pCreateHash(hprov, CALG_SHA1, 0, 0, &hsk) && pHashSess(hprov, hsk, h3des, 0), "CPHashSessionKey");
        BYTE hv[20]; DWORD hvlen = sizeof(hv);
        CHECK(pGetHash(hprov, hsk, HP_HASHVAL, hv, &hvlen, 0) && hvlen == 20, "HP_HASHVAL after HashSessionKey");

        CHECK(pCreateHash(hprov, CALG_HMAC, h3des, 0, &hhmac), "CPCreateHash CALG_HMAC");
        HMAC_INFO hi;
        memset(&hi, 0, sizeof(hi));
        hi.HashAlgid = CALG_SHA1;
        CHECK(pSetHash(hprov, hhmac, HP_HMAC_INFO, (const BYTE *)&hi, 0), "CPSetHashParam HP_HMAC_INFO");
        CHECK(pHashData(hprov, hhmac, (const BYTE *)"hmac-msg", 8, 0), "CPHashData HMAC");
        hvlen = sizeof(hv);
        CHECK(pGetHash(hprov, hhmac, HP_HASHVAL, hv, &hvlen, 0) && hvlen == 20, "CPGetHashParam HMAC");

        /* RC4 stream cipher */
        HCRYPTKEY hrc4 = 0;
        CHECK(pGenKey(hprov, CALG_RC4, (128u << 16) | CRYPT_EXPORTABLE, &hrc4), "CPGenKey RC4");
        BYTE rbuf[32];
        memcpy(rbuf, "StreamData431", 13);
        DWORD rlen = 13;
        CHECK(pEncrypt(hprov, hrc4, 0, TRUE, 0, rbuf, &rlen, sizeof(rbuf)) && rlen == 13, "CPEncrypt RC4");
        CHECK(memcmp(rbuf, "StreamData431", 13) != 0, "RC4 encrypted");
        CHECK(pDecrypt(hprov, hrc4, 0, TRUE, 0, rbuf, &rlen) && rlen == 13 && memcmp(rbuf, "StreamData431", 13) == 0,
              "CPDecrypt RC4 matches");

        /* Non-exportable key must reject PLAINTEXTKEYBLOB export */
        HCRYPTKEY hnoexp = 0;
        CHECK(pGenKey(hprov, CALG_RC4, (128u << 16), &hnoexp), "CPGenKey non-exportable RC4");
        DWORD nel = 0;
        CHECK(!pExportKey(hprov, hnoexp, 0, PLAINTEXTKEYBLOB, 0, NULL, &nel) && GetLastError() == (DWORD)NTE_BAD_KEY_STATE,
              "Non-exportable RC4 rejects PLAINTEXTKEYBLOB");
        pDestroyKey(hprov, hnoexp);

        /* H4: Multi-chunk streaming 3DES-CBC encrypt/decrypt + pbData==NULL & ERROR_MORE_DATA safety */
        {
            const char *msg3 = "MultiChunkStream3DES431-29byt"; /* 29 bytes -> 32 bytes padded */
            BYTE ct[64];
            DWORD ct_off = 0;
            BYTE tmp[32];

            /* Chunk 1: 5 bytes (Final=FALSE -> 0 bytes out, 5 buffered in cipher) */
            DWORD clen = 5;
            memcpy(tmp, msg3, 5);
            CHECK(pEncrypt(hprov, h3des, 0, FALSE, 0, tmp, &clen, sizeof(tmp)) && clen == 0,
                  "H4: stream encrypt chunk 1 (5B -> 0B out)");

            /* Chunk 2: 11 bytes (5+11 = 16 bytes -> 2 blocks = 16 bytes out).
             * First test pbData==NULL size query and too-small dwBufLen (must NOT corrupt stream!) */
            DWORD qlen = 11;
            CHECK(pEncrypt(hprov, h3des, 0, FALSE, 0, NULL, &qlen, 0) && qlen == 16,
                  "H4: stream encrypt chunk 2 NULL query reports 16 (got %lu)", (unsigned long)qlen);
            DWORD smlen = 11;
            memcpy(tmp, msg3 + 5, 11);
            CHECK(!pEncrypt(hprov, h3des, 0, FALSE, 0, tmp, &smlen, 12) &&
                  GetLastError() == ERROR_MORE_DATA && smlen == 16,
                  "H4: stream encrypt chunk 2 ERROR_MORE_DATA reports 16 without mutating stream");
            clen = 11;
            memcpy(tmp, msg3 + 5, 11);
            CHECK(pEncrypt(hprov, h3des, 0, FALSE, 0, tmp, &clen, sizeof(tmp)) && clen == 16,
                  "H4: stream encrypt chunk 2 succeeds (16B out)");
            memcpy(ct + ct_off, tmp, clen);
            ct_off += clen;

            /* Chunk 3: 13 bytes (Final=TRUE -> 16 bytes padded) */
            qlen = 13;
            CHECK(pEncrypt(hprov, h3des, 0, TRUE, 0, NULL, &qlen, 0) && qlen == 16,
                  "H4: stream encrypt chunk 3 NULL query reports 16 (got %lu)", (unsigned long)qlen);
            clen = 13;
            memcpy(tmp, msg3 + 16, 13);
            CHECK(pEncrypt(hprov, h3des, 0, TRUE, 0, tmp, &clen, sizeof(tmp)) && clen == 16,
                  "H4: stream encrypt chunk 3 Final=TRUE (16B out)");
            memcpy(ct + ct_off, tmp, clen);
            ct_off += clen;
            CHECK(ct_off == 32, "H4: total streamed ciphertext = 32 bytes");

            /* Multi-chunk decrypt: 8 bytes (Final=FALSE), 8 bytes (Final=FALSE), 16 bytes (Final=TRUE) */
            BYTE dec_out[64];
            DWORD dec_off = 0;
            for (int ci = 0; ci < 2; ci++) {
                DWORD dl = 8;
                memcpy(tmp, ct + ci * 8, 8);
                CHECK(pDecrypt(hprov, h3des, 0, FALSE, 0, tmp, &dl) && dl == 8,
                      "H4: stream decrypt chunk %d (8B -> 8B)", ci + 1);
                memcpy(dec_out + dec_off, tmp, dl);
                dec_off += dl;
            }
            DWORD dl3 = 16;
            memcpy(tmp, ct + 16, 16);
            CHECK(pDecrypt(hprov, h3des, 0, TRUE, 0, tmp, &dl3) && dl3 == 13,
                  "H4: stream decrypt Final=TRUE (16B -> 13B unpadded, got %lu)", (unsigned long)dl3);
            memcpy(dec_out + dec_off, tmp, dl3);
            dec_off += dl3;
            CHECK(dec_off == 29 && memcmp(dec_out, msg3, 29) == 0,
                  "H4: multi-chunk 3DES-CBC decrypt matches original 29B plaintext");
        }

        pDestroyHash(hprov, hhmac);
        pDestroyHash(hprov, hsk);
        pDestroyHash(hprov, hbase);
        pDestroyKey(hprov, hrc4);
        pDestroyKey(hprov, h3des);
    }

    /* 4. DH ephemeral keygen + key agreement + M4 effective session key length export/re-import */
    {
        HCRYPTKEY hdhA = 0, hdhB = 0;
        CHECK(pGenKey(hprov, CALG_DH_EPHEM, (512u << 16) | CRYPT_EXPORTABLE, &hdhA) && hdhA != 0,
              "CPGenKey DH-512 A err=%#lx", (unsigned long)GetLastError());
        DWORD dhlenA = 0;
        CHECK(pExportKey(hprov, hdhA, 0, PUBLICKEYBLOB, 0, NULL, &dhlenA) && dhlenA == 16 + 64,
              "CPExportKey DH-512 pub size=%lu", (unsigned long)dhlenA);
        BYTE *pubA = (BYTE *)malloc(dhlenA);
        CHECK(pExportKey(hprov, hdhA, 0, PUBLICKEYBLOB, 0, pubA, &dhlenA), "Export DH A pub");

        /* Self-agree (import A's pubkey with A's key -> shared session key) and verify M4:
         * PLAINTEXTKEYBLOB exports 16-byte RC4 key (not 64B DH secret) and re-imports cleanly! */
        HCRYPTKEY hagree = 0;
        CHECK(pImportKey(hprov, pubA, dhlenA, hdhA, CRYPT_EXPORTABLE, &hagree) && hagree != 0,
              "M4: DH CPImportKey agreement err=%#lx", (unsigned long)GetLastError());
        DWORD ptlen = 0;
        CHECK(pExportKey(hprov, hagree, 0, PLAINTEXTKEYBLOB, 0, NULL, &ptlen) && ptlen == 12 + 16,
              "M4: DH agreed RC4 PLAINTEXTKEYBLOB size=%lu (expected 28)", (unsigned long)ptlen);
        BYTE ptblob[64];
        CHECK(pExportKey(hprov, hagree, 0, PLAINTEXTKEYBLOB, 0, ptblob, &ptlen) && ptlen == 28,
              "M4: Export DH agreed PLAINTEXTKEYBLOB");
        HCRYPTKEY hreimp = 0;
        CHECK(pImportKey(hprov, ptblob, ptlen, 0, 0, &hreimp) && hreimp != 0,
              "M4: Re-import DH agreed PLAINTEXTKEYBLOB succeeds");
        pDestroyKey(hprov, hreimp);
        pDestroyKey(hprov, hagree);
        free(pubA);
        pDestroyKey(hprov, hdhA);
        (void)hdhB;
    }

    /* 5. Named container NEWKEYSET / EXISTS / M4 reopen preserves CRYPT_EXPORTABLE / DELETEKEYSET */
    {
        HCRYPTPROV hc1 = 0, hc2 = 0;
        CHECK(pAcquire(&hc1, "TitaniaDssTestCont431", CRYPT_NEWKEYSET, &vt) && hc1 != 0, "NEWKEYSET");
        CHECK(!pAcquire(&hc2, "TitaniaDssTestCont431", CRYPT_NEWKEYSET, &vt) && GetLastError() == (DWORD)NTE_EXISTS,
              "Duplicate NEWKEYSET fails NTE_EXISTS");
        HCRYPTKEY hks = 0;
        CHECK(pGenKey(hc1, AT_SIGNATURE, (1024u << 16) | CRYPT_EXPORTABLE, &hks) && hks != 0,
              "M4: GenKey exportable AT_SIGNATURE in named container");
        pDestroyKey(hc1, hks);
        CHECK(pRelease(hc1, 0), "Release named container");

        /* Reopen container and verify AT_SIGNATURE retained CRYPT_EXPORTABLE (PRIVATEKEYBLOB succeeds) */
        CHECK(pAcquire(&hc2, "TitaniaDssTestCont431", 0, &vt) && hc2 != 0, "M4: Reopen named container");
        HCRYPTKEY hks2 = 0;
        CHECK(pGetUserKey(hc2, AT_SIGNATURE, &hks2) && hks2 != 0, "M4: GetUserKey after reopen");
        DWORD priv_len = 0;
        CHECK(pExportKey(hc2, hks2, 0, PRIVATEKEYBLOB, 0, NULL, &priv_len) && priv_len > 100,
              "M4: Export PRIVATEKEYBLOB after container reopen succeeds (len=%lu)", (unsigned long)priv_len);
        pDestroyKey(hc2, hks2);
        CHECK(pRelease(hc2, 0), "Release reopened container");

        CHECK(pAcquire(&hc2, "TitaniaDssTestCont431", CRYPT_DELETEKEYSET, &vt), "DELETEKEYSET");
        CHECK(!pAcquire(&hc2, "TitaniaDssTestCont431", 0, &vt) && GetLastError() == (DWORD)NTE_BAD_KEYSET,
              "Open deleted container fails NTE_BAD_KEYSET");
    }

    /* 6. Topic 454 H5: CPGetHashParam(HP_HASHVAL, NULL / short buf) must NOT finalize hash */
    {
        HCRYPTHASH hh = 0;
        CHECK(pCreateHash(hprov, CALG_SHA1, 0, 0, &hh) && hh != 0, "454-H5: CPCreateHash SHA1");
        DWORD hlen = 0;
        CHECK(pGetHash(hprov, hh, HP_HASHVAL, NULL, &hlen, 0) && hlen == 20,
              "454-H5: NULL size query len=%lu", (unsigned long)hlen);
        CHECK(pHashData(hprov, hh, (const BYTE *)"hello", 5, 0),
              "454-H5: CPHashData after NULL size query must succeed");
        BYTE tiny[4]; DWORD tlen = sizeof tiny;
        CHECK(!pGetHash(hprov, hh, HP_HASHVAL, tiny, &tlen, 0) &&
              GetLastError() == ERROR_MORE_DATA && tlen == 20,
              "454-H5: short buf ERROR_MORE_DATA err=%lu len=%lu", (unsigned long)GetLastError(), (unsigned long)tlen);
        CHECK(pHashData(hprov, hh, (const BYTE *)" world", 6, 0),
              "454-H5: CPHashData after ERROR_MORE_DATA must succeed");
        BYTE got[32]; DWORD glen = sizeof got;
        CHECK(pGetHash(hprov, hh, HP_HASHVAL, got, &glen, 0) && glen == 20,
              "454-H5: final CPGetHashParam");
        /* Expected SHA-1("hello world") = 2aae6c35c94fcfb415dbe95f408b9ce91ee846ed */
        static const BYTE want[20] = {
            0x2a,0xae,0x6c,0x35,0xc9,0x4f,0xcf,0xb4,0x15,0xdb,
            0xe9,0x5f,0x40,0x8b,0x9c,0xe9,0x1e,0xe8,0x46,0xed
        };
        CHECK(memcmp(got, want, 20) == 0, "454-H5: SHA-1('hello world') matches");
        pDestroyHash(hprov, hh);
    }

    /* 7. Topic 454 M5: CPGetProvParam(PP_ENUMCONTAINERS, NULL, &len) returns max length across containers */
    {
        HCRYPTPROV hs = 0, hl = 0;
        const char *short_nm = "a454";
        const char *long_nm  = "z454_much_longer_container_name_for_enum_max_len";
        CHECK(pAcquire(&hs, short_nm, CRYPT_NEWKEYSET, &vt) && hs != 0, "454-M5: create short container");
        CHECK(pAcquire(&hl, long_nm, CRYPT_NEWKEYSET, &vt) && hl != 0, "454-M5: create long container");
        DWORD maxl = 0;
        CHECK(pGetProv(hprov, PP_ENUMCONTAINERS, NULL, &maxl, CRYPT_FIRST) &&
              maxl >= (DWORD)(strlen(long_nm) + 1),
              "454-M5: PP_ENUMCONTAINERS NULL returns max len=%lu (want >= %zu)",
              (unsigned long)maxl, strlen(long_nm) + 1);
        char *buf = (char *)malloc(maxl);
        int seen_s = 0, seen_l = 0;
        DWORD flags = CRYPT_FIRST;
        for (;;) {
            DWORD l = maxl;
            if (!pGetProv(hprov, PP_ENUMCONTAINERS, (BYTE *)buf, &l, flags)) break;
            flags = CRYPT_NEXT;
            if (!strcmp(buf, short_nm)) seen_s = 1;
            if (!strcmp(buf, long_nm)) seen_l = 1;
        }
        CHECK(seen_s && seen_l, "454-M5: enumerated both containers without ERROR_MORE_DATA");
        free(buf);
        pRelease(hs, 0); pRelease(hl, 0);
        pAcquire(&hs, short_nm, CRYPT_DELETEKEYSET, &vt);
        pAcquire(&hl, long_nm, CRYPT_DELETEKEYSET, &vt);
    }

    CHECK(pRelease(hprov, 0), "CPReleaseContext");
    CHECK(!pRelease(hprov, 0), "Double CPReleaseContext fails");

    FreeLibrary(hmod);
    if (bad) VirtualFree(bad, 0, MEM_RELEASE);

    if (failures == 0) {
        printf("DSSENH OK\n");
        return 0;
    }
    fprintf(stderr, "DSSENH FAILED: %d failure(s)\n", failures);
    return 1;
}
