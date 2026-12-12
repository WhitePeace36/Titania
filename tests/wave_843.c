/* Wave 843 regression test: rsaenh, bcrypt, wintrust, and crypt32 ASN.1/SIP parity + sibling fixes. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <mssip.h>
#include <bcrypt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL line %d: %s (err 0x%08lx)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)

static void test_wintrust_asn(void)
{
    SPC_FINANCIAL_CRITERIA fc = { TRUE, FALSE };
    BYTE *buf = NULL;
    DWORD sz = 0;
    CHECK(CryptEncodeObjectEx(X509_ASN_ENCODING, SPC_FINANCIAL_CRITERIA_STRUCT, &fc,
                              CRYPT_ENCODE_ALLOC_FLAG, NULL, &buf, &sz));
    if (buf) {
        SPC_FINANCIAL_CRITERIA dec = { 0 };
        DWORD dsz = sizeof(dec);
        CHECK(CryptDecodeObjectEx(X509_ASN_ENCODING, SPC_FINANCIAL_CRITERIA_STRUCT,
                                  buf, sz, 0, NULL, &dec, &dsz));
        CHECK(dec.fFinancialInfoAvailable == TRUE && dec.fMeetsCriteria == FALSE);
        LocalFree(buf);
    }

    /* Invalid IA5 char in SPC_LINK URL must set size == 0 (unlike crypt32 string encoders) */
    static const WCHAR bad_url[] = { 'h','t','t','p',':','/','/',0x226f,0 };
    SPC_LINK link = { 0 };
    link.dwLinkChoice = SPC_URL_LINK_CHOICE;
    link.pwszUrl = (LPWSTR)bad_url;
    sz = 99;
    buf = (BYTE *)(ULONG_PTR)0x1;
    SetLastError(0);
    CHECK(!CryptEncodeObjectEx(X509_ASN_ENCODING, SPC_LINK_STRUCT, &link,
                               CRYPT_ENCODE_ALLOC_FLAG, NULL, &buf, &sz));
    CHECK(GetLastError() == (DWORD)CRYPT_E_INVALID_IA5_STRING);
    CHECK(sz == 0 && buf == NULL);

    /* Invalid encoding must fail CryptGetOIDFunctionAddress for WVT codecs */
    HCRYPTOIDFUNCSET set = CryptInitOIDFunctionSet("CryptDllEncodeObject", 0);
    CHECK(set != NULL);
    void *fn = (void *)(ULONG_PTR)1;
    HCRYPTOIDFUNCADDR hfa = (HCRYPTOIDFUNCADDR)(ULONG_PTR)1;
    CHECK(!CryptGetOIDFunctionAddress(set, 0, SPC_LINK_STRUCT, 0, &fn, &hfa));
    CHECK(GetLastError() == ERROR_FILE_NOT_FOUND);
    CHECK(CryptGetOIDFunctionAddress(set, X509_ASN_ENCODING, SPC_LINK_STRUCT, 0, &fn, &hfa));
    CHECK(fn != NULL);
    if (hfa) CryptFreeOIDFunctionAddress(hfa, 0);
}

static void test_wintrust_sip_multi(void)
{
    static const struct {
        WORD e_magic;
        WORD unused[29];
        DWORD e_lfanew;
    } dos_hdr = { IMAGE_DOS_SIGNATURE, { 0 }, sizeof(dos_hdr) };
    IMAGE_NT_HEADERS nt_hdr;
    memset(&nt_hdr, 0, sizeof(nt_hdr));
    nt_hdr.Signature = IMAGE_NT_SIGNATURE;
    nt_hdr.FileHeader.Machine = IMAGE_FILE_MACHINE_I386;
    nt_hdr.FileHeader.NumberOfSections = 1;
    nt_hdr.FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER);
    nt_hdr.FileHeader.Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE;
    nt_hdr.OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR_MAGIC;
    nt_hdr.OptionalHeader.SizeOfImage = 0x200;
    nt_hdr.OptionalHeader.SizeOfHeaders = sizeof(dos_hdr) + sizeof(nt_hdr);
    nt_hdr.OptionalHeader.Subsystem = IMAGE_SUBSYSTEM_WINDOWS_CUI;
    nt_hdr.OptionalHeader.NumberOfRvaAndSizes = 1; /* smaller than 5, SizeOfOptionalHeader still covers DataDirectory[4] */

    WCHAR tmpdir[MAX_PATH], path[MAX_PATH];
    CHECK(GetTempPathW(MAX_PATH, tmpdir) > 0);
    CHECK(GetTempFileNameW(tmpdir, L"sip", 0, path) != 0);

    HANDLE f = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(f != INVALID_HANDLE_VALUE);
    BYTE pad[0x200];
    memset(pad, 0, sizeof(pad));
    DWORD nw = 0;
    CHECK(WriteFile(f, &dos_hdr, sizeof(dos_hdr), &nw, NULL));
    CHECK(WriteFile(f, &nt_hdr, sizeof(nt_hdr), &nw, NULL));
    CHECK(WriteFile(f, pad, 0x200 - sizeof(dos_hdr) - sizeof(nt_hdr), &nw, NULL));
    CloseHandle(f);

    SIP_SUBJECTINFO si;
    memset(&si, 0, sizeof(si));
    si.cbSize = sizeof(si);
    GUID g;
    si.pgSubjectType = &g;
    f = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(f != INVALID_HANDLE_VALUE);
    CHECK(CryptSIPRetrieveSubjectGuid(NULL, f, &g));

    /* Empty subject fails with ERROR_PATH_NOT_FOUND */
    DWORD idx = 99;
    CHECK(!CryptSIPPutSignedDataMsg(&si, X509_ASN_ENCODING, &idx, 4, (BYTE *)"test"));
    CHECK(GetLastError() == ERROR_PATH_NOT_FOUND);

    /* Put two signatures via hFile (pwsFileName intentionally invalid) */
    si.hFile = f;
    si.pwsFileName = (LPCWSTR)(ULONG_PTR)0xdeadbeef;
    CHECK(CryptSIPPutSignedDataMsg(&si, X509_ASN_ENCODING, &idx, 4, (BYTE *)"test"));
    CHECK(idx == 0);
    CHECK(CryptSIPPutSignedDataMsg(&si, X509_ASN_ENCODING, &idx, 14, (BYTE *)"longer message"));
    CHECK(idx == 1);

    /* Size query leaves encoding untouched and returns aligned WIN_CERTIFICATE length */
    DWORD enc = 0xdeadbeef, sz = 0;
    CHECK(CryptSIPGetSignedDataMsg(&si, &enc, 0, &sz, NULL));
    CHECK(enc == 0xdeadbeef && sz == 16);
    BYTE out[64];
    memset(out, 0xaa, sizeof(out));
    CHECK(CryptSIPGetSignedDataMsg(&si, &enc, 0, &sz, out));
    CHECK(enc == (X509_ASN_ENCODING | PKCS_7_ASN_ENCODING) && sz == 8 && memcmp(out, "test\0\0\0\0", 8) == 0);

    enc = 0xdeadbeef; sz = 0;
    CHECK(CryptSIPGetSignedDataMsg(&si, &enc, 1, &sz, NULL));
    CHECK(enc == 0xdeadbeef && sz == 24);
    CHECK(CryptSIPGetSignedDataMsg(&si, &enc, 1, &sz, out));
    CHECK(sz == 16 && strcmp((char *)out, "longer message") == 0);

    /* Removing index 0 keeps index 1 (now at index 0) */
    CHECK(CryptSIPRemoveSignedDataMsg(&si, 0));
    enc = 0xdeadbeef; sz = sizeof(out);
    CHECK(CryptSIPGetSignedDataMsg(&si, &enc, 0, &sz, out));
    CHECK(sz == 16 && strcmp((char *)out, "longer message") == 0);
    CHECK(!CryptSIPGetSignedDataMsg(&si, &enc, 1, &sz, NULL));

    CloseHandle(f);
    DeleteFileW(path);
}

static void test_rsaenh_and_siblings(void)
{
    HCRYPTPROV hp = 0;
    /* Invalid provType checked before phProv == NULL */
    CHECK(!CryptAcquireContextA(NULL, "w843_none", NULL, 0, 0));
    CHECK(GetLastError() == (DWORD)NTE_BAD_PROV_TYPE);

    CHECK(CryptAcquireContextA(&hp, NULL, MS_ENHANCED_PROV_A, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT));

    /* Hash flags validation + finalized hash state (CryptHashData and CryptEncrypt sibling) */
    HCRYPTHASH hh = 0;
    BYTE msg[8] = { 1, 2, 3, 4, 5, 6, 7, 8 }, digest[16];
    DWORD dlen = sizeof(digest);
    CHECK(CryptCreateHash(hp, CALG_MD5, 0, 0, &hh));
    CHECK(!CryptHashData(hh, msg, sizeof(msg), ~0u));
    CHECK(GetLastError() == (DWORD)NTE_BAD_FLAGS);
    CHECK(CryptHashData(hh, msg, sizeof(msg), CRYPT_USERDATA));
    CHECK(!CryptGetHashParam(hh, HP_HASHVAL, digest, &dlen, 1));
    CHECK(GetLastError() == (DWORD)NTE_BAD_FLAGS);
    dlen = sizeof(digest);
    CHECK(CryptGetHashParam(hh, HP_HASHVAL, digest, &dlen, 0));
    CHECK(!CryptHashData(hh, msg, 1, 0));
    CHECK(GetLastError() == (DWORD)NTE_BAD_HASH_STATE);

    HCRYPTKEY hk = 0;
    CHECK(CryptGenKey(hp, CALG_RC4, (40 << 16) | CRYPT_CREATE_SALT, &hk));
    DWORD perm = 0, plen = sizeof(perm);
    CHECK(CryptGetKeyParam(hk, KP_PERMISSIONS, (BYTE *)&perm, &plen, 0));
    CHECK(perm == (CRYPT_ENCRYPT | CRYPT_DECRYPT | CRYPT_READ | CRYPT_WRITE | CRYPT_MAC));
    /* Enhanced provider CRYPT_CREATE_SALT uses 0-byte salt; KP_IV on RC4 succeeds with 0 */
    DWORD slen = 99;
    CHECK(CryptGetKeyParam(hk, KP_SALT, NULL, &slen, 0));
    CHECK(slen == 0);
    slen = 99;
    CHECK(CryptGetKeyParam(hk, KP_IV, NULL, &slen, 0));
    CHECK(slen == 0);
    /* Finalized hash passed to CryptEncrypt/CryptDecrypt -> NTE_BAD_HASH_STATE */
    DWORD enc_len = 4;
    BYTE pt[16] = "abcd";
    CHECK(!CryptEncrypt(hk, hh, TRUE, 0, pt, &enc_len, sizeof(pt)));
    CHECK(GetLastError() == (DWORD)NTE_BAD_HASH_STATE);
    CHECK(!CryptDecrypt(hk, hh, TRUE, 0, pt, &enc_len));
    CHECK(GetLastError() == (DWORD)NTE_BAD_HASH_STATE);
    CHECK(memcmp(pt, "abcd", 4) == 0);
    /* Unknown flags rejected */
    CHECK(!CryptEncrypt(hk, 0, TRUE, 1, pt, &enc_len, sizeof(pt)));
    CHECK(GetLastError() == (DWORD)NTE_BAD_FLAGS);
    CryptDestroyKey(hk);
    CryptDestroyHash(hh);

    /* DES OFB mode (CRYPT_MODE_OFB == 3) accepted by SetKeyParam, rejected by CryptEncrypt with NTE_BAD_ALGID */
    CHECK(CryptGenKey(hp, CALG_DES, 0, &hk));
    DWORD mode = CRYPT_MODE_OFB;
    CHECK(CryptSetKeyParam(hk, KP_MODE, (BYTE *)&mode, 0));
    enc_len = 8;
    CHECK(!CryptEncrypt(hk, 0, TRUE, 0, pt, &enc_len, sizeof(pt)));
    CHECK(GetLastError() == (DWORD)NTE_BAD_ALGID);
    CryptDestroyKey(hk);

    /* RSA pubkey with leading zero bit (0x11...11) preserves 512-bit bitlen in CAPI and BCrypt */
    BYTE pub512[84] = { 0x06, 0x02, 0x00, 0x00, 0x00, 0xa4, 0x00, 0x00,
                        0x52, 0x53, 0x41, 0x31, 0x00, 0x02, 0x00, 0x00,
                        0x01, 0x00, 0x01, 0x00 };
    memset(pub512 + 20, 0x11, 64);
    CHECK(CryptImportKey(hp, pub512, sizeof(pub512), 0, 0, &hk));
    BYTE exp512[84];
    DWORD elen = sizeof(exp512);
    CHECK(CryptExportKey(hk, 0, PUBLICKEYBLOB, 0, exp512, &elen));
    CHECK(elen == sizeof(pub512) && memcmp(exp512, pub512, sizeof(pub512)) == 0);
    /* RSA KP_SALT -> NTE_BAD_KEY */
    DWORD kslen = 0;
    CHECK(!CryptGetKeyParam(hk, KP_SALT, NULL, &kslen, 0));
    CHECK(GetLastError() == (DWORD)NTE_BAD_KEY);
    CryptDestroyKey(hk);

    /* BCrypt sibling: CAPIPUBLICBLOB with leading zero bit preserves 512-bit BCRYPT_KEY_LENGTH */
    BCRYPT_ALG_HANDLE halg = NULL;
    BCRYPT_KEY_HANDLE bkey = NULL;
    CHECK(BCryptOpenAlgorithmProvider(&halg, BCRYPT_RSA_ALGORITHM, NULL, 0) == 0);
    CHECK(BCryptImportKeyPair(halg, NULL, LEGACY_RSAPUBLIC_BLOB, &bkey, pub512, sizeof(pub512), 0) == 0);
    DWORD bbits = 0, bout = 0;
    CHECK(BCryptGetProperty(bkey, BCRYPT_KEY_LENGTH, (PUCHAR)&bbits, sizeof(bbits), &bout, 0) == 0);
    CHECK(bbits == 512);
    BCryptDestroyKey(bkey);
    BCryptCloseAlgorithmProvider(halg, 0);

    CryptReleaseContext(hp, 0);

    /* Base provider: 56-bit RC2 eff_bits starts at 56, fails 128 -> clamps to 40; 56-bit RC4 CRYPT_CREATE_SALT -> 11 */
    CHECK(CryptAcquireContextA(&hp, NULL, MS_DEF_PROV_A, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT));
    CHECK(CryptGenKey(hp, CALG_RC4, (56 << 16) | CRYPT_CREATE_SALT, &hk));
    slen = 99;
    CHECK(CryptGetKeyParam(hk, KP_SALT, NULL, &slen, 0));
    CHECK(slen == 11);
    CryptDestroyKey(hk);
    CHECK(CryptCreateHash(hp, CALG_MD5, 0, 0, &hh));
    CHECK(CryptHashData(hh, msg, sizeof(msg), 0));
    CHECK(CryptDeriveKey(hp, CALG_RC2, hh, 56 << 16, &hk));
    DWORD eff = 0, efflen = sizeof(eff);
    CHECK(CryptGetKeyParam(hk, KP_EFFECTIVE_KEYLEN, (BYTE *)&eff, &efflen, 0));
    CHECK(eff == 56);
    eff = 128;
    CHECK(!CryptSetKeyParam(hk, KP_EFFECTIVE_KEYLEN, (BYTE *)&eff, 0));
    CHECK(GetLastError() == (DWORD)NTE_BAD_DATA);
    CHECK(CryptGetKeyParam(hk, KP_EFFECTIVE_KEYLEN, (BYTE *)&eff, &efflen, 0));
    CHECK(eff == 40);
    CryptDestroyKey(hk);
    CryptDestroyHash(hh);
    CryptReleaseContext(hp, 0);
}

static void test_crypt32_encode_fixes(void)
{
    /* X509_BASIC_CONSTRAINTS2 rejects trailing/inverted elements with CRYPT_E_ASN1_CORRUPT */
    static const BYTE inverted[] = { 0x30, 0x06, 0x02, 0x01, 0x01, 0x01, 0x01, 0xff };
    BYTE *buf = (BYTE *)(ULONG_PTR)1;
    DWORD sz = 0;
    CHECK(!CryptDecodeObjectEx(X509_ASN_ENCODING, X509_BASIC_CONSTRAINTS2, inverted, sizeof(inverted),
                               CRYPT_DECODE_ALLOC_FLAG, NULL, &buf, &sz));
    CHECK(GetLastError() == (DWORD)CRYPT_E_ASN1_CORRUPT && buf == NULL);

    /* CMS_SIGNER_INFO allows empty HashAlgorithm.pszObjId */
    static BYTE issuer[] = { 0x30, 0x0f, 0x31, 0x0d, 0x30, 0x0b, 0x06, 0x03, 0x55, 0x04, 0x03, 0x13, 0x04, 't','e','s','t' };
    CMSG_CMS_SIGNER_INFO si;
    memset(&si, 0, sizeof(si));
    si.SignerId.dwIdChoice = CERT_ID_ISSUER_SERIAL_NUMBER;
    si.SignerId.IssuerSerialNumber.Issuer.cbData = sizeof(issuer);
    si.SignerId.IssuerSerialNumber.Issuer.pbData = issuer;
    CHECK(CryptEncodeObjectEx(PKCS_7_ASN_ENCODING, CMS_SIGNER_INFO, &si,
                              CRYPT_ENCODE_ALLOC_FLAG, NULL, &buf, &sz));
    if (buf) LocalFree(buf);
}

int main(void)
{
    test_wintrust_asn();
    test_wintrust_sip_multi();
    test_rsaenh_and_siblings();
    test_crypt32_encode_fixes();
    if (fails) {
        fprintf(stderr, "WAVE_843 FAIL (%d failures)\n", fails);
        return 1;
    }
    printf("WAVE_843 OK\n");
    return 0;
}
