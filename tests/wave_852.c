/* Wave 852: Windows 10.0.26100 Oracle Parity:
 *  1. SSPI NTLM 3-leg loopback handshake, MakeSignature/VerifySignature, EncryptMessage/DecryptMessage, EnumerateSecurityPackages
 *  2. BCrypt Win11 SHA3-256/384/512 (including HMAC-SHA3-256 136-byte block) & generic ECDH bad curve -> STATUS_INVALID_PARAMETER
 *  3. Authenticode error parity: CryptQueryObject unsigned/corrupt PE -> CRYPT_E_NO_MATCH (0-byte file -> E_FAIL),
 *     WinVerifyTrust corrupt PKCS#7 -> CRYPT_E_BAD_MSG
 */
#define SECURITY_WIN32
#include <windows.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <softpub.h>
#include <bcrypt.h>
#include <sspi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

#ifndef STATUS_INVALID_PARAMETER
#define STATUS_INVALID_PARAMETER ((NTSTATUS)0xC000000DL)
#endif
#ifndef STATUS_NOT_SUPPORTED
#define STATUS_NOT_SUPPORTED ((NTSTATUS)0xC00000BBL)
#endif

static void test_sspi_ntlm(void)
{
    ULONG n_pkgs = 0;
    PSecPkgInfoW pkgs = NULL;
    SECURITY_STATUS st = EnumerateSecurityPackagesW(&n_pkgs, &pkgs);
    CHECK(st == SEC_E_OK && n_pkgs >= 4 && pkgs != NULL, "EnumerateSecurityPackagesW st=%#lx n=%lu", (unsigned long)st, (unsigned long)n_pkgs);
    int found_ntlm = 0, found_neg = 0, found_sch = 0;
    for (ULONG i = 0; pkgs && i < n_pkgs; i++) {
        if (wcscmp(pkgs[i].Name, L"NTLM") == 0) found_ntlm = 1;
        if (wcscmp(pkgs[i].Name, L"Negotiate") == 0) found_neg = 1;
        if (wcscmp(pkgs[i].Name, L"Schannel") == 0) found_sch = 1;
    }
    CHECK(found_ntlm && found_neg && found_sch, "EnumerateSecurityPackagesW missing expected packages (%d/%d/%d)", found_ntlm, found_neg, found_sch);
    if (pkgs) FreeContextBuffer(pkgs);

    CredHandle cCred = {0, 0}, sCred = {0, 0}, badCred = {0, 0};
    CtxtHandle cCtx = {0, 0}, sCtx = {0, 0};
    TimeStamp exp = {0};

    CHECK(AcquireCredentialsHandleW(NULL, (LPWSTR)L"NO_SUCH_PKG_852", SECPKG_CRED_OUTBOUND, NULL, NULL, NULL, NULL, &badCred, &exp) == SEC_E_SECPKG_NOT_FOUND,
          "bad package");

    SECURITY_STATUS s1 = AcquireCredentialsHandleW(NULL, (LPWSTR)L"NTLM", SECPKG_CRED_OUTBOUND, NULL, NULL, NULL, NULL, &cCred, &exp);
    SECURITY_STATUS s2 = AcquireCredentialsHandleW(NULL, (LPWSTR)L"NTLM", SECPKG_CRED_INBOUND, NULL, NULL, NULL, NULL, &sCred, &exp);
    CHECK(s1 == SEC_E_OK && s2 == SEC_E_OK, "AcquireCredentialsHandleW NTLM s1=%#lx s2=%#lx", (unsigned long)s1, (unsigned long)s2);
    if (s1 != SEC_E_OK || s2 != SEC_E_OK) return;

    BYTE t1[4096], t2[4096], t3[4096];
    ULONG req = ISC_REQ_CONFIDENTIALITY | ISC_REQ_INTEGRITY | ISC_REQ_REPLAY_DETECT | ISC_REQ_SEQUENCE_DETECT;
    ULONG cattr = 0, sattr = 0;

    SecBuffer b1 = { sizeof(t1), SECBUFFER_TOKEN, t1 };
    SecBufferDesc d1 = { SECBUFFER_VERSION, 1, &b1 };
    SECURITY_STATUS l1 = InitializeSecurityContextW(&cCred, NULL, NULL, req, 0, SECURITY_NATIVE_DREP, NULL, 0, &cCtx, &d1, &cattr, &exp);
    CHECK(l1 == SEC_I_CONTINUE_NEEDED && b1.cbBuffer >= 32 && memcmp(t1, "NTLMSSP\0\1\0\0\0", 12) == 0,
          "NTLM leg1 l1=%#lx len=%lu", (unsigned long)l1, (unsigned long)b1.cbBuffer);

    /* QueryContextAttributes(SECPKG_ATTR_SIZES) before completion fails */
    SecPkgContext_Sizes sz = {0};
    CHECK(QueryContextAttributesW(&cCtx, SECPKG_ATTR_SIZES, &sz) != SEC_E_OK, "ATTR_SIZES before completion must fail");

    SecBuffer b2 = { sizeof(t2), SECBUFFER_TOKEN, t2 };
    SecBufferDesc d2 = { SECBUFFER_VERSION, 1, &b2 };
    ULONG sreq = ASC_REQ_CONFIDENTIALITY | ASC_REQ_INTEGRITY | ASC_REQ_REPLAY_DETECT | ASC_REQ_SEQUENCE_DETECT;
    SECURITY_STATUS l2 = AcceptSecurityContext(&sCred, NULL, &d1, sreq, SECURITY_NATIVE_DREP, &sCtx, &d2, &sattr, &exp);
    /* Win11 26100: leg 2 (CHALLENGE) sets CONFIDENTIALITY|REPLAY|SEQUENCE (0x1c); ASC_RET_INTEGRITY is set on leg 4 */
    CHECK(l2 == SEC_I_CONTINUE_NEEDED && b2.cbBuffer >= 48 && memcmp(t2, "NTLMSSP\0\2\0\0\0", 12) == 0 &&
          (sattr & (ASC_RET_CONFIDENTIALITY | ASC_RET_REPLAY_DETECT | ASC_RET_SEQUENCE_DETECT)) ==
          (ASC_RET_CONFIDENTIALITY | ASC_RET_REPLAY_DETECT | ASC_RET_SEQUENCE_DETECT) &&
          !(sattr & ASC_RET_INTEGRITY),
          "NTLM leg2 l2=%#lx len=%lu sattr=%#lx", (unsigned long)l2, (unsigned long)b2.cbBuffer, (unsigned long)sattr);

    SecBuffer b3 = { sizeof(t3), SECBUFFER_TOKEN, t3 };
    SecBufferDesc d3 = { SECBUFFER_VERSION, 1, &b3 };
    SECURITY_STATUS l3 = InitializeSecurityContextW(&cCred, &cCtx, NULL, req, 0, SECURITY_NATIVE_DREP, &d2, 0, &cCtx, &d3, &cattr, &exp);
    CHECK(l3 == SEC_E_OK && b3.cbBuffer >= 72 && memcmp(t3, "NTLMSSP\0\3\0\0\0", 12) == 0,
          "NTLM leg3 l3=%#lx len=%lu", (unsigned long)l3, (unsigned long)b3.cbBuffer);

    SecBuffer bout = { 0, SECBUFFER_TOKEN, (void *)(uintptr_t)0x1234 };
    SecBufferDesc dout = { SECBUFFER_VERSION, 1, &bout };
    SECURITY_STATUS l4 = AcceptSecurityContext(&sCred, &sCtx, &d3, sreq | ASC_REQ_ALLOCATE_MEMORY, SECURITY_NATIVE_DREP, &sCtx, &dout, &sattr, &exp);
    CHECK(l4 == SEC_E_OK && (sattr & ASC_RET_INTEGRITY) && !(sattr & ASC_RET_ALLOCATED_MEMORY) && bout.pvBuffer == NULL && bout.cbBuffer == 0,
          "NTLM leg4 l4=%#lx sattr=%#lx pv=%p cb=%lu", (unsigned long)l4, (unsigned long)sattr, bout.pvBuffer, (unsigned long)bout.cbBuffer);

    if (l1 == SEC_I_CONTINUE_NEEDED && l2 == SEC_I_CONTINUE_NEEDED && l3 == SEC_E_OK && l4 == SEC_E_OK) {
        CHECK(QueryContextAttributesW(&cCtx, SECPKG_ATTR_SIZES, &sz) == SEC_E_OK &&
              sz.cbMaxSignature > 0 && sz.cbSecurityTrailer > 0,
              "ATTR_SIZES after completion sig=%lu trl=%lu",
              (unsigned long)sz.cbMaxSignature, (unsigned long)sz.cbSecurityTrailer);

        /* MakeSignature / VerifySignature + tamper + wrong seq */
        BYTE msg[32] = "SSPI_SIGN_MSG";
        BYTE sig[256];
        ULONG qop = 0;
        SecBuffer sbufs[2] = {
            { 13, SECBUFFER_DATA, msg },
            { sz.cbMaxSignature <= sizeof(sig) ? sz.cbMaxSignature : (ULONG)sizeof(sig), SECBUFFER_TOKEN, sig }
        };
        SecBufferDesc sdesc = { SECBUFFER_VERSION, 2, sbufs };
        CHECK(MakeSignature(&cCtx, 0, &sdesc, 0) == SEC_E_OK, "MakeSignature");
        CHECK(VerifySignature(&sCtx, &sdesc, 0, &qop) == SEC_E_OK, "VerifySignature");
        CHECK(VerifySignature(&sCtx, &sdesc, 99, &qop) == SEC_E_MESSAGE_ALTERED, "VerifySignature wrong seq");

        sbufs[1].cbBuffer = sz.cbMaxSignature <= sizeof(sig) ? sz.cbMaxSignature : (ULONG)sizeof(sig);
        CHECK(MakeSignature(&cCtx, 0, &sdesc, 1) == SEC_E_OK, "MakeSignature tamper");
        msg[0] ^= 0x01;
        CHECK(VerifySignature(&sCtx, &sdesc, 1, &qop) == SEC_E_MESSAGE_ALTERED, "VerifySignature tampered");

        /* EncryptMessage / DecryptMessage + tamper */
        const char *orig = "SSPI_SECRET_DATA";
        BYTE data[32], trl[256];
        memcpy(data, orig, 16);
        SecBuffer ebufs[2] = {
            { sz.cbSecurityTrailer <= sizeof(trl) ? sz.cbSecurityTrailer : (ULONG)sizeof(trl), SECBUFFER_TOKEN, trl },
            { 16, SECBUFFER_DATA, data }
        };
        SecBufferDesc edesc = { SECBUFFER_VERSION, 2, ebufs };
        CHECK(EncryptMessage(&cCtx, 0, &edesc, 2) == SEC_E_OK, "EncryptMessage");
        CHECK(memcmp(data, orig, 16) != 0, "EncryptMessage changed data");
        CHECK(DecryptMessage(&sCtx, &edesc, 2, &qop) == SEC_E_OK, "DecryptMessage");
        CHECK(memcmp(data, orig, 16) == 0, "DecryptMessage restored plaintext");

        /* Tamper ciphertext must return SEC_E_MESSAGE_ALTERED */
        ebufs[0].cbBuffer = sz.cbSecurityTrailer <= sizeof(trl) ? sz.cbSecurityTrailer : (ULONG)sizeof(trl);
        CHECK(EncryptMessage(&cCtx, 0, &edesc, 3) == SEC_E_OK, "EncryptMessage tamper");
        data[4] ^= 0x80;
        CHECK(DecryptMessage(&sCtx, &edesc, 3, &qop) == SEC_E_MESSAGE_ALTERED, "DecryptMessage tampered");

        /* Invalid later DATA buffer must fail SEC_E_INVALID_TOKEN without modifying earlier plaintext */
        memcpy(data, orig, 16);
        SecBuffer bad_bufs[3] = {
            { sz.cbSecurityTrailer <= sizeof(trl) ? sz.cbSecurityTrailer : (ULONG)sizeof(trl), SECBUFFER_TOKEN, trl },
            { 16, SECBUFFER_DATA, data },
            { 16, SECBUFFER_DATA, NULL }
        };
        SecBufferDesc bad_desc = { SECBUFFER_VERSION, 3, bad_bufs };
        CHECK(EncryptMessage(&cCtx, 0, &bad_desc, 4) == SEC_E_INVALID_TOKEN && memcmp(data, orig, 16) == 0,
              "EncryptMessage bad later buffer preserves earlier plaintext");
    }

    CHECK(DeleteSecurityContext(&cCtx) == SEC_E_OK && DeleteSecurityContext(&cCtx) == SEC_E_INVALID_HANDLE, "DeleteSecurityContext cCtx");
    CHECK(DeleteSecurityContext(&sCtx) == SEC_E_OK && DeleteSecurityContext(&sCtx) == SEC_E_INVALID_HANDLE, "DeleteSecurityContext sCtx");
    /* Stale/non-NULL deleted phContext must fail SEC_E_INVALID_HANDLE rather than creating a fresh context */
    CtxtHandle stale = { 0x1234, 0x5678 }, out_ctx = { 0, 0 };
    b1.cbBuffer = sizeof(t1);
    CHECK(InitializeSecurityContextW(&cCred, &stale, NULL, req, 0, SECURITY_NATIVE_DREP, NULL, 0, &out_ctx, &d1, &cattr, &exp) == SEC_E_INVALID_HANDLE,
          "stale phContext in ISC");
    b2.cbBuffer = sizeof(t2);
    CHECK(AcceptSecurityContext(&sCred, &stale, &d1, sreq, SECURITY_NATIVE_DREP, &out_ctx, &d2, &sattr, &exp) == SEC_E_INVALID_HANDLE,
          "stale phContext in ASC");
    CHECK(FreeCredentialsHandle(&cCred) == SEC_E_OK && FreeCredentialsHandle(&sCred) == SEC_E_OK, "FreeCredentialsHandle");
}

static void test_bcrypt_win11(void)
{
    static const UCHAR k_sha3_256_abc[32] = {
        0x3a,0x98,0x5d,0xa7,0x4f,0xe2,0x25,0xb2,0x04,0x5c,0x17,0x2d,0x6b,0xd3,0x90,0xbd,
        0x85,0x5f,0x08,0x6e,0x3e,0x9d,0x52,0x5b,0x46,0xbf,0xe2,0x45,0x11,0x43,0x15,0x32
    };
    static const UCHAR k_sha3_384_abc[48] = {
        0xec,0x01,0x49,0x82,0x88,0x51,0x6f,0xc9,0x26,0x45,0x9f,0x58,0xe2,0xc6,0xad,0x8d,
        0xf9,0xb4,0x73,0xcb,0x0f,0xc0,0x8c,0x25,0x96,0xda,0x7c,0xf0,0xe4,0x9b,0xe4,0xb2,
        0x98,0xd8,0x8c,0xea,0x92,0x7a,0xc7,0xf5,0x39,0xf1,0xed,0xf2,0x28,0x37,0x6d,0x25
    };
    static const UCHAR k_sha3_512_abc[64] = {
        0xb7,0x51,0x85,0x0b,0x1a,0x57,0x16,0x8a,0x56,0x93,0xcd,0x92,0x4b,0x6b,0x09,0x6e,
        0x08,0xf6,0x21,0x82,0x74,0x44,0xf7,0x0d,0x88,0x4f,0x5d,0x02,0x40,0xd2,0x71,0x2e,
        0x10,0xe1,0x16,0xe9,0x19,0x2a,0xf3,0xc9,0x1a,0x7e,0xc5,0x76,0x47,0xe3,0x93,0x40,
        0x57,0x34,0x0b,0x4c,0xf4,0x08,0xd5,0xa5,0x65,0x92,0xf8,0x27,0x4e,0xec,0x53,0xf0
    };

    typedef NTSTATUS (WINAPI *fn_BCryptHash)(BCRYPT_ALG_HANDLE, PUCHAR, ULONG, PUCHAR, ULONG, PUCHAR, ULONG);
    fn_BCryptHash pHash = (fn_BCryptHash)(void *)GetProcAddress(GetModuleHandleW(L"bcrypt.dll"), "BCryptHash");
    UCHAR abc[3] = { 'a', 'b', 'c' };
    UCHAR out[64];

    BCRYPT_ALG_HANDLE h256 = NULL, h384 = NULL, h512 = NULL, hhmac = NULL;
    CHECK(BCryptOpenAlgorithmProvider(&h256, L"SHA3-256", NULL, 0) == 0 && h256, "open SHA3-256");
    if (h256) {
        if (pHash) {
            memset(out, 0, sizeof(out));
            CHECK(pHash(h256, NULL, 0, abc, 3, out, 32) == 0 && memcmp(out, k_sha3_256_abc, 32) == 0, "BCryptHash SHA3-256");
        }
        BCRYPT_HASH_HANDLE hh = NULL;
        memset(out, 0, sizeof(out));
        CHECK(BCryptCreateHash(h256, &hh, NULL, 0, NULL, 0, 0) == 0 &&
              BCryptHashData(hh, abc, 3, 0) == 0 &&
              BCryptFinishHash(hh, out, 32, 0) == 0 &&
              memcmp(out, k_sha3_256_abc, 32) == 0, "streaming SHA3-256");
        if (hh) BCryptDestroyHash(hh);
        BCryptCloseAlgorithmProvider(h256, 0);
    }

    CHECK(BCryptOpenAlgorithmProvider(&h384, L"SHA3-384", NULL, 0) == 0 && h384, "open SHA3-384");
    if (h384 && pHash) {
        memset(out, 0, sizeof(out));
        CHECK(pHash(h384, NULL, 0, abc, 3, out, 48) == 0 && memcmp(out, k_sha3_384_abc, 48) == 0, "BCryptHash SHA3-384");
        BCryptCloseAlgorithmProvider(h384, 0);
    }

    CHECK(BCryptOpenAlgorithmProvider(&h512, L"SHA3-512", NULL, 0) == 0 && h512, "open SHA3-512");
    if (h512 && pHash) {
        memset(out, 0, sizeof(out));
        CHECK(pHash(h512, NULL, 0, abc, 3, out, 64) == 0 && memcmp(out, k_sha3_512_abc, 64) == 0, "BCryptHash SHA3-512");
        BCryptCloseAlgorithmProvider(h512, 0);
    }

    /* HMAC-SHA3-256 exercises 136-byte block size (> 128) */
    CHECK(BCryptOpenAlgorithmProvider(&hhmac, L"SHA3-256", NULL, BCRYPT_ALG_HANDLE_HMAC_FLAG) == 0 && hhmac, "open HMAC-SHA3-256");
    if (hhmac && pHash) {
        UCHAR key[4] = { 'k', 'e', 'y', '1' };
        memset(out, 0, sizeof(out));
        CHECK(pHash(hhmac, key, sizeof(key), abc, 3, out, 32) == 0, "HMAC-SHA3-256");
        BCryptCloseAlgorithmProvider(hhmac, 0);
    }

    /* Generic ECDH bad curve -> STATUS_INVALID_PARAMETER (Win11 26100); ECDSA + curve25519 -> STATUS_NOT_SUPPORTED */
    BCRYPT_ALG_HANDLE ecdh = NULL, ecdsa = NULL;
    CHECK(BCryptOpenAlgorithmProvider(&ecdh, L"ECDH", NULL, 0) == 0 && ecdh, "open ECDH");
    if (ecdh) {
        WCHAR bad[] = L"no_such_curve";
        WCHAR good[] = L"curve25519";
        CHECK(BCryptSetProperty(ecdh, L"ECCCurveName", (PUCHAR)bad, sizeof(bad), 0) == STATUS_INVALID_PARAMETER,
              "ECDH bad curve -> STATUS_INVALID_PARAMETER");
        CHECK(BCryptSetProperty(ecdh, L"ECCCurveName", (PUCHAR)good, sizeof(good), 0) == 0,
              "ECDH curve25519 -> OK");
        BCryptCloseAlgorithmProvider(ecdh, 0);
    }
    CHECK(BCryptOpenAlgorithmProvider(&ecdsa, L"ECDSA", NULL, 0) == 0 && ecdsa, "open ECDSA");
    if (ecdsa) {
        WCHAR c25[] = L"curve25519";
        CHECK(BCryptSetProperty(ecdsa, L"ECCCurveName", (PUCHAR)c25, sizeof(c25), 0) == STATUS_NOT_SUPPORTED,
              "ECDSA curve25519 -> STATUS_NOT_SUPPORTED");
        BCryptCloseAlgorithmProvider(ecdsa, 0);
    }
}

static int write_min_pe(const WCHAR *path, int add_corrupt_sig)
{
    unsigned char buf[1024 + 64];
    memset(buf, 0, sizeof(buf));
    buf[0] = 'M'; buf[1] = 'Z';
    *(DWORD *)(buf + 0x3Cu) = 0x40u;
    BYTE *nt = buf + 0x40u;
    nt[0] = 'P'; nt[1] = 'E'; nt[2] = 0; nt[3] = 0;
    IMAGE_FILE_HEADER *fh = (IMAGE_FILE_HEADER *)(nt + 4);
    fh->Machine              = 0x014Cu;
    fh->NumberOfSections     = 1;
    fh->SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER32);
    fh->Characteristics      = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_32BIT_MACHINE;
    IMAGE_OPTIONAL_HEADER32 *oh = (IMAGE_OPTIONAL_HEADER32 *)(nt + 4 + sizeof(IMAGE_FILE_HEADER));
    oh->Magic                   = IMAGE_NT_OPTIONAL_HDR32_MAGIC;
    oh->SizeOfCode              = 0x200u;
    oh->AddressOfEntryPoint     = 0x1000u;
    oh->BaseOfCode              = 0x1000u;
    oh->ImageBase               = 0x00400000u;
    oh->SectionAlignment        = 0x1000u;
    oh->FileAlignment           = 0x200u;
    oh->MajorOperatingSystemVersion = 6;
    oh->MajorSubsystemVersion   = 6;
    oh->SizeOfImage             = 0x2000u;
    oh->SizeOfHeaders           = 0x200u;
    oh->Subsystem               = IMAGE_SUBSYSTEM_WINDOWS_CUI;
    oh->NumberOfRvaAndSizes     = 16;
    if (add_corrupt_sig) {
        oh->DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY].VirtualAddress = 1024u;
        oh->DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY].Size           = 64u;
    }
    IMAGE_SECTION_HEADER *sh = (IMAGE_SECTION_HEADER *)((BYTE *)oh + sizeof(IMAGE_OPTIONAL_HEADER32));
    memcpy(sh->Name, ".text", 5);
    sh->Misc.VirtualSize = 0x200u;
    sh->VirtualAddress   = 0x1000u;
    sh->SizeOfRawData    = 0x200u;
    sh->PointerToRawData = 0x200u;
    sh->Characteristics  = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ;
    buf[0x200u] = 0xC3u;
    DWORD total = 1024u;
    if (add_corrupt_sig) {
        BYTE *cert = buf + 1024u;
        *(DWORD *)(cert + 0) = 64u;
        *(WORD  *)(cert + 4) = 0x0200u;
        *(WORD  *)(cert + 6) = 0x0002u;
        cert[8] = 0x30u; cert[9] = 0x36u;
        for (int i = 10; i < 64; i++) cert[i] = (BYTE)(0xA0u + (i & 0x1Fu));
        total = 1024u + 64u;
    }
    HANDLE hf = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return 0;
    DWORD w = 0;
    BOOL ok = WriteFile(hf, buf, total, &w, NULL);
    CloseHandle(hf);
    return (ok && w == total) ? 1 : 0;
}

static void test_authenticode_errors(void)
{
    WCHAR tmp[MAX_PATH], unsig_p[MAX_PATH], badsig_p[MAX_PATH], empty_p[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmp);
    CHECK(n > 0 && n < MAX_PATH, "GetTempPathW");
    DWORD pid = GetCurrentProcessId();
    swprintf(unsig_p, MAX_PATH, L"%lsw852_unsig_%lu.exe", tmp, (unsigned long)pid);
    swprintf(badsig_p, MAX_PATH, L"%lsw852_badsig_%lu.exe", tmp, (unsigned long)pid);
    swprintf(empty_p, MAX_PATH, L"%lsw852_empty_%lu.txt", tmp, (unsigned long)pid);
    CHECK(write_min_pe(unsig_p, 0), "write unsigned PE");
    CHECK(write_min_pe(badsig_p, 1), "write corrupt-sig PE");
    HANDLE he = CreateFileW(empty_p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(he != INVALID_HANDLE_VALUE, "create empty file");
    if (he != INVALID_HANDLE_VALUE) CloseHandle(he);

    DWORD enc = 0, ctype = 0, ftype = 0;
    SetLastError(0xdeadbeef);
    BOOL ok1 = CryptQueryObject(CERT_QUERY_OBJECT_FILE, unsig_p, CERT_QUERY_CONTENT_FLAG_ALL, CERT_QUERY_FORMAT_FLAG_ALL,
                                0, &enc, &ctype, &ftype, NULL, NULL, NULL);
    DWORD gle1 = GetLastError();
    CHECK(!ok1 && gle1 == (DWORD)CRYPT_E_NO_MATCH, "CQO unsigned PE ok=%d gle=%#lx", ok1, (unsigned long)gle1);

    SetLastError(0xdeadbeef);
    BOOL ok2 = CryptQueryObject(CERT_QUERY_OBJECT_FILE, badsig_p, CERT_QUERY_CONTENT_FLAG_ALL, CERT_QUERY_FORMAT_FLAG_ALL,
                                0, &enc, &ctype, &ftype, NULL, NULL, NULL);
    DWORD gle2 = GetLastError();
    CHECK(!ok2 && gle2 == (DWORD)CRYPT_E_NO_MATCH, "CQO corrupt sig ok=%d gle=%#lx", ok2, (unsigned long)gle2);

    SetLastError(0xdeadbeef);
    BOOL ok3 = CryptQueryObject(CERT_QUERY_OBJECT_FILE, empty_p, CERT_QUERY_CONTENT_FLAG_ALL, CERT_QUERY_FORMAT_FLAG_ALL,
                                0, &enc, &ctype, &ftype, NULL, NULL, NULL);
    DWORD gle3 = GetLastError();
    CHECK(!ok3 && gle3 == (DWORD)E_FAIL, "CQO empty file ok=%d gle=%#lx", ok3, (unsigned long)gle3);

    GUID act = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    WINTRUST_FILE_INFO fi;
    WINTRUST_DATA wd;

    memset(&fi, 0, sizeof(fi));
    fi.cbStruct = sizeof(fi);
    fi.pcwszFilePath = unsig_p;
    memset(&wd, 0, sizeof(wd));
    wd.cbStruct = sizeof(wd);
    wd.dwUIChoice = WTD_UI_NONE;
    wd.fdwRevocationChecks = WTD_REVOKE_NONE;
    wd.dwUnionChoice = WTD_CHOICE_FILE;
    wd.pFile = &fi;
    wd.dwStateAction = WTD_STATEACTION_IGNORE;
    wd.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;
    LONG r_unsig = WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &act, &wd);
    CHECK(r_unsig == (LONG)TRUST_E_NOSIGNATURE, "WVT unsigned PE r=%#lx", (unsigned long)r_unsig);

    fi.pcwszFilePath = badsig_p;
    LONG r_bad = WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &act, &wd);
    CHECK(r_bad == (LONG)CRYPT_E_BAD_MSG, "WVT corrupt sig r=%#lx", (unsigned long)r_bad);

    DeleteFileW(unsig_p);
    DeleteFileW(badsig_p);
    DeleteFileW(empty_p);
}

int main(void)
{
    test_sspi_ntlm();
    test_bcrypt_win11();
    test_authenticode_errors();
    if (g_fail) {
        fprintf(stderr, "WAVE_852 FAILED (%d errors)\n", g_fail);
        return 1;
    }
    printf("WAVE_852 OK\n");
    return 0;
}
