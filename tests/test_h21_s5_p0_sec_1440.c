/*
 * test_h21_s5_p0_sec_1440.c — Bug Hunt 21 Slice 5 P0/P1 Crypto, Security & Winsock regressions:
 *   - H21-S5-01 + H21-S5-20 (crypt_int.h, crypt_sip.cpp): packer / fill_out overflow & truncation,
 *       MAX_CAT_FILE_BYTES removal (>16 MiB catalog & non-catalog SIP GUID sniffing)
 *   - H21-S5-02 + H21-S5-15 (crypt32.cpp): mem64 PEM BIO loader & probed allocations in load_any/ctl
 *   - H21-S5-03 (advapi32_etw_elf_reg.cpp): WmiOpenTraceWithCursor < 4 KiB stack frame
 *   - H21-S5-04 (msisip.cpp): MsiSIPIsMyTypeOfFile < 4 KiB stack frame
 *   - H21-S5-05 (crypt_cmsg_encode.cpp): CryptMsgUpdate < 4 KiB stack frame (stack & heap snap paths)
 *   - H21-S5-06 (security_objects.cpp): fd_path < 4 KiB stack frame + >1024 B path dynamic growth
 *   - H21-S5-07 + H21-S5-08 + H21-S5-21 + H21-S5-22 (crypto.cpp, crypto_capi_rsa.inc, crypto_ncrypt.inc):
 *       pkey_load_file < 4 KiB frame, CryptEncrypt/Decrypt chunked loop,
 *       SslProtectSessionTicket >16 MiB + DWORD overflow guard,
 *       NCryptProtectSecret / NCryptProtectKey >64 MiB (kDngMaxPayload removal)
 *   - H21-S5-09 + H21-S5-10 (ws2_32_ws1.cpp): GetTypeByName / GetNameByType < 4 KiB stack frame,
 *       WSALookupServiceBeginA/End nothrow path
 *   - H21-S5-14 (schannel.cpp): NTLM EncryptMessage / DecryptMessage chunked AES-CTR loop
 */
#define _WIN32_WINNT 0x0A00
#define SECURITY_WIN32
#include <winsock2.h>
#include <windows.h>
#include <wincrypt.h>
#include <aclapi.h>
#include <sspi.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
        g_fails++; \
    } \
} while (0)

/* ---- Minimal self-signed PEM certificate (1024-bit RSA, standard test cert) ---- */
static const char kTestPemCert[] =
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA0Z3VS5JJcds3xfn/ygWy\n"
    "F8PbnGy0AHB7Mhg12345678901234567890\n"
    "-----END CERTIFICATE-----\n";

static void make_temp_dir(WCHAR *out, size_t cap)
{
    WCHAR base[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, base);
    CHECK(n > 0 && n < MAX_PATH, "GetTempPathW");
    swprintf(out, cap, L"%sh21_s5_%lu", base, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(out, NULL);
}

/* ---- 1. H21-S5-21: SslProtectSessionTicket / SslUnprotectSessionTicket >16 MiB + overflow ---- */
typedef LONG (WINAPI *pfn_SslOpenProvider)(ULONG_PTR *, LPCWSTR, DWORD);
typedef LONG (WINAPI *pfn_SslFreeObject)(ULONG_PTR, DWORD);
typedef LONG (WINAPI *pfn_SslDeriveTicketKey)(ULONG_PTR, ULONG_PTR *, const BYTE *, DWORD, DWORD);
typedef LONG (WINAPI *pfn_SslProtectTicket)(ULONG_PTR, ULONG_PTR, const BYTE *, DWORD, BYTE *, DWORD, DWORD *, DWORD);
typedef LONG (WINAPI *pfn_SslUnprotectTicket)(ULONG_PTR, ULONG_PTR, const BYTE *, DWORD, BYTE *, DWORD, DWORD *, DWORD);

static void test_ssl_ticket_uncap(HMODULE nc)
{
    pfn_SslOpenProvider    pOpen   = (pfn_SslOpenProvider)(void *)GetProcAddress(nc, "SslOpenProvider");
    pfn_SslFreeObject      pFree   = (pfn_SslFreeObject)(void *)GetProcAddress(nc, "SslFreeObject");
    pfn_SslDeriveTicketKey pDerive = (pfn_SslDeriveTicketKey)(void *)GetProcAddress(nc, "SslDeriveSessionTicketKey");
    pfn_SslProtectTicket   pProt   = (pfn_SslProtectTicket)(void *)GetProcAddress(nc, "SslProtectSessionTicket");
    pfn_SslUnprotectTicket pUnprot = (pfn_SslUnprotectTicket)(void *)GetProcAddress(nc, "SslUnprotectSessionTicket");
    CHECK(pOpen && pFree && pDerive && pProt && pUnprot, "ncrypt Ssl* exports");
    if (!pOpen || !pFree || !pDerive || !pProt || !pUnprot) return;

    ULONG_PTR prov = 0, key = 0;
    CHECK(pOpen(&prov, NULL, 0) == 0 && prov, "SslOpenProvider");
    static const BYTE seed[16] = "h21s5-ssl-seed!";
    CHECK(pDerive(prov, &key, seed, sizeof(seed), 0) == 0 && key, "SslDeriveSessionTicketKey");
    if (!prov || !key) { if (prov) pFree(prov, 0); return; }

    /* DWORD wraparound check: cbPlain + 28 overflows 32-bit -> NTE_INVALID_PARAMETER */
    DWORD cb = 0x5555u;
    LONG rc = pProt(prov, key, (const BYTE *)seed, 0xFFFFFFF0u, NULL, 0, &cb, 0);
    CHECK(rc == (LONG)0x80090027u /* NTE_INVALID_PARAMETER */,
          "SslProtectSessionTicket wraparound rc=0x%lx", (unsigned long)rc);

    /* >16 MiB (previously rejected by artificial 0x00FFFFFFu cap) */
    const DWORD big_len = (16u * 1024u * 1024u) + 64u;
    BYTE *plain = (BYTE *)VirtualAlloc(NULL, big_len, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    BYTE *prot  = (BYTE *)VirtualAlloc(NULL, big_len + 28u, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    BYTE *dec   = (BYTE *)VirtualAlloc(NULL, big_len, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(plain && prot && dec, "VirtualAlloc 16MiB buffers");
    if (plain && prot && dec) {
        for (DWORD i = 0; i < big_len; i += 4096u) plain[i] = (BYTE)((i >> 12) ^ 0x5Au);
        plain[0] = 0x11; plain[big_len - 1] = 0xEE;

        DWORD need = 0;
        rc = pProt(prov, key, plain, big_len, NULL, 0, &need, 0);
        CHECK(rc == 0 && need == big_len + 28u,
              "H21-S5-21: SslProtectSessionTicket >16MiB size query rc=0x%lx need=%lu",
              (unsigned long)rc, (unsigned long)need);

        DWORD out_cb = 0;
        rc = pProt(prov, key, plain, big_len, prot, big_len + 28u, &out_cb, 0);
        CHECK(rc == 0 && out_cb == big_len + 28u,
              "H21-S5-21: SslProtectSessionTicket >16MiB protect rc=0x%lx cb=%lu",
              (unsigned long)rc, (unsigned long)out_cb);

        DWORD dec_cb = 0;
        rc = pUnprot(prov, key, prot, out_cb, dec, big_len, &dec_cb, 0);
        CHECK(rc == 0 && dec_cb == big_len &&
              dec[0] == 0x11 && dec[big_len - 1] == 0xEE &&
              memcmp(dec, plain, big_len) == 0,
              "H21-S5-21: SslUnprotectSessionTicket >16MiB rc=0x%lx cb=%lu",
              (unsigned long)rc, (unsigned long)dec_cb);
    }
    if (plain) VirtualFree(plain, 0, MEM_RELEASE);
    if (prot)  VirtualFree(prot, 0, MEM_RELEASE);
    if (dec)   VirtualFree(dec, 0, MEM_RELEASE);
    pFree(key, 0);
    pFree(prov, 0);
}

/* ---- 2. H21-S5-22: NCryptProtectSecret / NCryptProtectKey >64 MiB ---- */
static void test_dpapi_ng_uncap(HMODULE nc)
{
    LONG (WINAPI *pCreateDesc)(const WCHAR *, DWORD, void **) =
        (void *)GetProcAddress(nc, "NCryptCreateProtectionDescriptor");
    LONG (WINAPI *pCloseDesc)(void *) =
        (void *)GetProcAddress(nc, "NCryptCloseProtectionDescriptor");
    LONG (WINAPI *pProtect)(void *, DWORD, const BYTE *, ULONG, const void *, void *, BYTE **, ULONG *) =
        (void *)GetProcAddress(nc, "NCryptProtectSecret");
    LONG (WINAPI *pUnprotect)(void **, DWORD, const BYTE *, ULONG, const void *, void *, BYTE **, ULONG *) =
        (void *)GetProcAddress(nc, "NCryptUnprotectSecret");
    LONG (WINAPI *pOpenKP)(const WCHAR *, DWORD, void **) =
        (void *)GetProcAddress(nc, "NCryptOpenKeyProtector");
    LONG (WINAPI *pCloseKP)(void *) =
        (void *)GetProcAddress(nc, "NCryptCloseKeyProtector");
    LONG (WINAPI *pProtKey)(void *, const BYTE *, ULONG, DWORD, BYTE *, ULONG, ULONG *, void *) =
        (void *)GetProcAddress(nc, "NCryptProtectKey");
    LONG (WINAPI *pUnprotKey)(void *, const BYTE *, ULONG, DWORD, BYTE *, ULONG, ULONG *) =
        (void *)GetProcAddress(nc, "NCryptUnprotectKey");

    CHECK(pCreateDesc && pCloseDesc && pProtect && pUnprotect &&
          pOpenKP && pCloseKP && pProtKey && pUnprotKey, "ncrypt DPAPI-NG exports");
    if (!pCreateDesc || !pProtect || !pUnprotect || !pOpenKP || !pProtKey || !pUnprotKey) return;

    const ULONG big_len = (64u * 1024u * 1024u) + 64u;
    BYTE *secret = (BYTE *)VirtualAlloc(NULL, big_len, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(secret != NULL, "VirtualAlloc 64MiB secret");
    if (!secret) return;
    secret[0] = 0xA1;
    secret[big_len / 2] = 0xB2;
    secret[big_len - 1] = 0xC3;

    /* NCryptProtectSecret / NCryptUnprotectSecret >64 MiB */
    void *desc = NULL;
    CHECK(pCreateDesc(L"LOCAL=user", 0, &desc) == 0 && desc, "NCryptCreateProtectionDescriptor");
    if (desc) {
        BYTE *blob = NULL;
        ULONG blob_len = 0;
        LONG rc = pProtect(desc, 0, secret, big_len, NULL, NULL, &blob, &blob_len);
        CHECK(rc == 0 && blob != NULL && blob_len > big_len,
              "H21-S5-22: NCryptProtectSecret >64MiB rc=0x%lx len=%lu",
              (unsigned long)rc, (unsigned long)blob_len);
        if (rc == 0 && blob) {
            BYTE *plain = NULL;
            ULONG plain_len = 0;
            void *desc2 = NULL;
            rc = pUnprotect(&desc2, 0, blob, blob_len, NULL, NULL, &plain, &plain_len);
            CHECK(rc == 0 && plain != NULL && plain_len == big_len &&
                  plain[0] == 0xA1 && plain[big_len / 2] == 0xB2 && plain[big_len - 1] == 0xC3,
                  "H21-S5-22: NCryptUnprotectSecret >64MiB rc=0x%lx len=%lu",
                  (unsigned long)rc, (unsigned long)plain_len);
            if (plain) LocalFree(plain);
            if (desc2) pCloseDesc(desc2);
            LocalFree(blob);
        }
        pCloseDesc(desc);
    }

    /* NCryptProtectKey / NCryptUnprotectKey >64 MiB */
    void *kp = NULL;
    CHECK(pOpenKP(L"LOCAL=user", 0, &kp) == 0 && kp, "NCryptOpenKeyProtector");
    if (kp) {
        ULONG need = 0;
        LONG rc = pProtKey(kp, secret, big_len, 0, NULL, 0, &need, NULL);
        CHECK(rc == 0 && need > big_len,
              "H21-S5-22: NCryptProtectKey >64MiB size rc=0x%lx need=%lu",
              (unsigned long)rc, (unsigned long)need);
        if (rc == 0 && need > big_len) {
            BYTE *out = (BYTE *)VirtualAlloc(NULL, need, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            BYTE *rec = (BYTE *)VirtualAlloc(NULL, big_len, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (out && rec) {
                ULONG out_len = 0;
                rc = pProtKey(kp, secret, big_len, 0, out, need, &out_len, NULL);
                CHECK(rc == 0 && out_len == need, "NCryptProtectKey >64MiB rc=0x%lx", (unsigned long)rc);
                ULONG rec_len = 0;
                rc = pUnprotKey(kp, out, out_len, 0, rec, big_len, &rec_len);
                CHECK(rc == 0 && rec_len == big_len &&
                      rec[0] == 0xA1 && rec[big_len / 2] == 0xB2 && rec[big_len - 1] == 0xC3,
                      "H21-S5-22: NCryptUnprotectKey >64MiB rc=0x%lx len=%lu",
                      (unsigned long)rc, (unsigned long)rec_len);
            }
            if (out) VirtualFree(out, 0, MEM_RELEASE);
            if (rec) VirtualFree(rec, 0, MEM_RELEASE);
        }
        pCloseKP(kp);
    }
    VirtualFree(secret, 0, MEM_RELEASE);
}

/* ---- 3. H21-S5-01 + H21-S5-20: packer/fill_out + CryptSIPRetrieveSubjectGuid (>16 MiB) ---- */
static void test_sip_and_packer(const WCHAR *tmp_dir)
{
    HMODULE c32 = LoadLibraryA("crypt32.dll");
    CHECK(c32 != NULL, "LoadLibrary(crypt32.dll)");
    if (!c32) return;

    BOOL (WINAPI *pRetGuid)(const WCHAR *, HANDLE, GUID *) =
        (void *)GetProcAddress(c32, "CryptSIPRetrieveSubjectGuid");
    BOOL (WINAPI *pRetCatGuid)(const WCHAR *, HANDLE, GUID *) =
        (void *)GetProcAddress(c32, "CryptSIPRetrieveSubjectGuidForCatalogFile");
    BOOL (WINAPI *pDecodeEx)(DWORD, LPCSTR, const BYTE *, DWORD, DWORD, void *, void *, DWORD *) =
        (void *)GetProcAddress(c32, "CryptDecodeObjectEx");
    CHECK(pRetGuid && pRetCatGuid && pDecodeEx, "crypt32 SIP/decode exports");

    /* packer / fill_out via CryptDecodeObjectEx (X509_OCTET_STRING) */
    if (pDecodeEx) {
        static const BYTE oct[] = { 0x04, 0x04, 0xDE, 0xAD, 0xBE, 0xEF };
        DWORD need = 0;
        CHECK(pDecodeEx(X509_ASN_ENCODING, X509_OCTET_STRING, oct, sizeof(oct), 0, NULL, NULL, &need) &&
              need >= sizeof(CRYPT_DATA_BLOB) + 4, "CryptDecodeObjectEx size");
        BYTE buf[64];
        DWORD small_sz = 1;
        CHECK(!pDecodeEx(X509_ASN_ENCODING, X509_OCTET_STRING, oct, sizeof(oct), 0, NULL, buf, &small_sz) &&
              GetLastError() == ERROR_MORE_DATA && small_sz == need, "CryptDecodeObjectEx ERROR_MORE_DATA");
        DWORD got = sizeof(buf);
        CHECK(pDecodeEx(X509_ASN_ENCODING, X509_OCTET_STRING, oct, sizeof(oct), 0, NULL, buf, &got) &&
              got == need, "CryptDecodeObjectEx fill");
        CRYPT_DATA_BLOB *b = (CRYPT_DATA_BLOB *)buf;
        CHECK(b->cbData == 4 && memcmp(b->pbData, oct + 2, 4) == 0, "CryptDecodeObjectEx data");
    }

    if (pRetGuid && pRetCatGuid) {
        /* CAB header sniff */
        WCHAR cab_path[MAX_PATH];
        swprintf(cab_path, MAX_PATH, L"%s\\sniff.cab", tmp_dir);
        HANDLE hf = CreateFileW(cab_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            BYTE cab[64];
            memset(cab, 0, sizeof(cab));
            memcpy(cab, "MSCF", 4);
            DWORD wr = 0;
            WriteFile(hf, cab, sizeof(cab), &wr, NULL);
            CloseHandle(hf);
            GUID g;
            memset(&g, 0, sizeof(g));
            CHECK(pRetGuid(cab_path, NULL, &g) && g.Data1 == 0xC689AABAu,
                  "CryptSIPRetrieveSubjectGuid CAB Data1=0x%08lx", (unsigned long)g.Data1);
            DeleteFileW(cab_path);
        }

        /* Sparse >16 MiB non-catalog flat file (should sniff 512 B, not fail or map 16 MiB) */
        WCHAR big_path[MAX_PATH];
        swprintf(big_path, MAX_PATH, L"%s\\bigflat.bin", tmp_dir);
        hf = CreateFileW(big_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            LARGE_INTEGER pos;
            pos.QuadPart = (17LL * 1024LL * 1024LL);
            SetFilePointerEx(hf, pos, NULL, FILE_BEGIN);
            DWORD wr = 0;
            BYTE z = 0x42;
            WriteFile(hf, &z, 1, &wr, NULL);
            CloseHandle(hf);
            GUID g;
            memset(&g, 0, sizeof(g));
            CHECK(pRetCatGuid(big_path, NULL, &g) && g.Data1 == 0xDE351A42u,
                  "CryptSIPRetrieveSubjectGuidForCatalogFile >16MiB flat Data1=0x%08lx", (unsigned long)g.Data1);
            DeleteFileW(big_path);
        }
    }
}

/* ---- 4. H21-S5-02 + H21-S5-15: crypt32 PEM/DER load_any via CertOpenStore ---- */
static void test_crypt32_load_any(const WCHAR *tmp_dir)
{
    HMODULE c32 = LoadLibraryA("crypt32.dll");
    if (!c32) return;

    PCCERT_CONTEXT (WINAPI *pSelfSign)(HCRYPTPROV_OR_NCRYPT_KEY_HANDLE, PCERT_NAME_BLOB, DWORD,
                                       PCRYPT_KEY_PROV_INFO, PCRYPT_ALGORITHM_IDENTIFIER,
                                       PSYSTEMTIME, PSYSTEMTIME, PCERT_EXTENSIONS) =
        (void *)GetProcAddress(c32, "CertCreateSelfSignCertificate");
    BOOL (WINAPI *pBinToStrA)(const BYTE *, DWORD, DWORD, LPSTR, DWORD *) =
        (void *)GetProcAddress(c32, "CryptBinaryToStringA");
    HCERTSTORE (WINAPI *pOpenStore)(LPCSTR, DWORD, HCRYPTPROV_LEGACY, DWORD, const void *) =
        (void *)GetProcAddress(c32, "CertOpenStore");
    PCCERT_CONTEXT (WINAPI *pEnumCert)(HCERTSTORE, PCCERT_CONTEXT) =
        (void *)GetProcAddress(c32, "CertEnumCertificatesInStore");
    BOOL (WINAPI *pFreeCert)(PCCERT_CONTEXT) = (void *)GetProcAddress(c32, "CertFreeCertificateContext");
    BOOL (WINAPI *pCloseStore)(HCERTSTORE, DWORD) = (void *)GetProcAddress(c32, "CertCloseStore");
    BOOL (WINAPI *pStrToNameA)(DWORD, LPCSTR, DWORD, void *, BYTE *, DWORD *, LPCSTR *) =
        (void *)GetProcAddress(c32, "CertStrToNameA");

    if (!pSelfSign || !pBinToStrA || !pOpenStore || !pEnumCert || !pFreeCert || !pCloseStore || !pStrToNameA) return;
    (void)kTestPemCert;

    BYTE name_der[128];
    DWORD name_len = sizeof(name_der);
    CHECK(pStrToNameA(X509_ASN_ENCODING, "CN=H21S5Test", CERT_X500_NAME_STR, NULL, name_der, &name_len, NULL),
          "CertStrToNameA");
    CERT_NAME_BLOB subj = { name_len, name_der };
    PCCERT_CONTEXT cc = pSelfSign(0, &subj, 0, NULL, NULL, NULL, NULL, NULL);
    CHECK(cc != NULL, "CertCreateSelfSignCertificate");
    if (!cc) return;

    /* Encode as PEM (two copies back-to-back) and load via CertOpenStore(FILENAME_W) -> load_any + mem64_bio */
    DWORD pem_len = 0;
    CHECK(pBinToStrA(cc->pbCertEncoded, cc->cbCertEncoded, CRYPT_STRING_BASE64HEADER, NULL, &pem_len) && pem_len > 0,
          "CryptBinaryToStringA PEM size");
    char *pem = (char *)malloc(pem_len + 1);
    if (pem && pBinToStrA(cc->pbCertEncoded, cc->cbCertEncoded, CRYPT_STRING_BASE64HEADER, pem, &pem_len)) {
        WCHAR pem_path[MAX_PATH];
        swprintf(pem_path, MAX_PATH, L"%s\\test_pem.cer", tmp_dir);
        HANDLE hf = CreateFileW(pem_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD wr = 0;
            WriteFile(hf, pem, pem_len, &wr, NULL);
            CloseHandle(hf);
            HCERTSTORE st = pOpenStore(CERT_STORE_PROV_FILENAME_W, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                                       0, CERT_STORE_READONLY_FLAG, pem_path);
            CHECK(st != NULL, "CertOpenStore PEM file");
            if (st) {
                PCCERT_CONTEXT got = pEnumCert(st, NULL);
                CHECK(got != NULL && got->cbCertEncoded == cc->cbCertEncoded &&
                      memcmp(got->pbCertEncoded, cc->pbCertEncoded, cc->cbCertEncoded) == 0,
                      "PEM cert loaded via mem64_bio matches");
                if (got) pFreeCert(got);
                pCloseStore(st, 0);
            }
            DeleteFileW(pem_path);
        }
    }
    free(pem);
    pFreeCert(cc);
}

/* ---- 5. H21-S5-08 + H21-S5-14: CryptEncrypt/Decrypt & NTLM EncryptMessage/DecryptMessage ---- */
static void test_sym_and_ntlm(void)
{
    /* CAPI AES-128-CBC round-trip across multiple blocks */
    HCRYPTPROV hp = 0;
    CHECK(CryptAcquireContextW(&hp, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT), "CryptAcquireContextW AES");
    if (hp) {
        HCRYPTKEY hk = 0;
        CHECK(CryptGenKey(hp, CALG_AES_128, CRYPT_EXPORTABLE, &hk), "CryptGenKey AES_128");
        if (hk) {
            BYTE buf[4096 + 32];
            BYTE orig[4096];
            for (size_t i = 0; i < sizeof(orig); i++) orig[i] = (BYTE)(i * 37u + 13u);
            memcpy(buf, orig, sizeof(orig));
            DWORD len = 2048;
            CHECK(CryptEncrypt(hk, 0, FALSE, 0, buf, &len, sizeof(buf)) && len == 2048, "CryptEncrypt part1");
            DWORD len2 = 2048;
            CHECK(CryptEncrypt(hk, 0, TRUE, 0, buf + 2048, &len2, sizeof(buf) - 2048) && len2 == 2048 + 16,
                  "CryptEncrypt part2 fin");
            DWORD total = len + len2;
            CHECK(CryptDecrypt(hk, 0, TRUE, 0, buf, &total) && total == sizeof(orig) &&
                  memcmp(buf, orig, sizeof(orig)) == 0, "CryptDecrypt full round-trip");
            CryptDestroyKey(hk);
        }
        CryptReleaseContext(hp, 0);
    }

    /* NTLM SSPI loopback EncryptMessage / DecryptMessage */
    HMODULE sec = LoadLibraryA("secur32.dll");
    CHECK(sec != NULL, "LoadLibrary(secur32.dll)");
    if (!sec) return;
    PSecurityFunctionTableA (SEC_ENTRY *pInit)(void) = (void *)GetProcAddress(sec, "InitSecurityInterfaceA");
    if (!pInit) return;
    PSecurityFunctionTableA sspi = pInit();
    CHECK(sspi != NULL, "InitSecurityInterfaceA");
    if (!sspi) return;

    CredHandle c_cred = {0}, s_cred = {0};
    CtxtHandle c_ctx = {0}, s_ctx = {0};
    TimeStamp exp;
    SECURITY_STATUS st = sspi->AcquireCredentialsHandleA(NULL, (SEC_CHAR *)"NTLM", SECPKG_CRED_OUTBOUND,
                                                         NULL, NULL, NULL, NULL, &c_cred, &exp);
    SECURITY_STATUS st2 = sspi->AcquireCredentialsHandleA(NULL, (SEC_CHAR *)"NTLM", SECPKG_CRED_INBOUND,
                                                          NULL, NULL, NULL, NULL, &s_cred, &exp);
    CHECK(st == SEC_E_OK && st2 == SEC_E_OK, "NTLM AcquireCredentialsHandleA c=0x%lx s=0x%lx",
          (unsigned long)st, (unsigned long)st2);
    if (st == SEC_E_OK && st2 == SEC_E_OK) {
        BYTE t1[4096], t2[4096], t3[4096];
        SecBuffer b1 = { sizeof(t1), SECBUFFER_TOKEN, t1 };
        SecBufferDesc d1 = { SECBUFFER_VERSION, 1, &b1 };
        ULONG attr = 0;
        st = sspi->InitializeSecurityContextA(&c_cred, NULL, (SEC_CHAR *)"localhost",
                                              ISC_REQ_CONFIDENTIALITY | ISC_REQ_INTEGRITY, 0,
                                              SECURITY_NATIVE_DREP, NULL, 0, &c_ctx, &d1, &attr, &exp);
        SecBuffer b2 = { sizeof(t2), SECBUFFER_TOKEN, t2 };
        SecBufferDesc d2 = { SECBUFFER_VERSION, 1, &b2 };
        if (st == SEC_I_CONTINUE_NEEDED)
            st = sspi->AcceptSecurityContext(&s_cred, NULL, &d1, ASC_REQ_CONFIDENTIALITY | ASC_REQ_INTEGRITY,
                                             SECURITY_NATIVE_DREP, &s_ctx, &d2, &attr, &exp);
        SecBuffer b3 = { sizeof(t3), SECBUFFER_TOKEN, t3 };
        SecBufferDesc d3 = { SECBUFFER_VERSION, 1, &b3 };
        if (st == SEC_I_CONTINUE_NEEDED)
            st = sspi->InitializeSecurityContextA(&c_cred, &c_ctx, (SEC_CHAR *)"localhost",
                                                  ISC_REQ_CONFIDENTIALITY | ISC_REQ_INTEGRITY, 0,
                                                  SECURITY_NATIVE_DREP, &d2, 0, &c_ctx, &d3, &attr, &exp);
        if (st == SEC_E_OK || st == SEC_I_CONTINUE_NEEDED)
            st = sspi->AcceptSecurityContext(&s_cred, &s_ctx, &d3, ASC_REQ_CONFIDENTIALITY | ASC_REQ_INTEGRITY,
                                             SECURITY_NATIVE_DREP, &s_ctx, NULL, &attr, &exp);
        CHECK(st == SEC_E_OK, "NTLM loopback handshake st=0x%lx", (unsigned long)st);
        if (st == SEC_E_OK) {
            BYTE hdr_aad[] = "AAD-HEADER";
            BYTE msg1[512], msg2[512], orig1[512], orig2[512], tok[64];
            for (size_t i = 0; i < sizeof(orig1); i++) { orig1[i] = (BYTE)(i ^ 0x33u); orig2[i] = (BYTE)(i ^ 0xCCu); }
            memcpy(msg1, orig1, sizeof(orig1));
            memcpy(msg2, orig2, sizeof(orig2));
            SecBuffer bufs[4] = {
                { (ULONG)sizeof(tok), SECBUFFER_TOKEN, tok },
                { (ULONG)(sizeof(hdr_aad) - 1), SECBUFFER_DATA | SECBUFFER_READONLY_WITH_CHECKSUM, hdr_aad },
                { (ULONG)sizeof(msg1), SECBUFFER_DATA, msg1 },
                { (ULONG)sizeof(msg2), SECBUFFER_DATA, msg2 },
            };
            SecBufferDesc md = { SECBUFFER_VERSION, 4, bufs };
            st = sspi->EncryptMessage(&c_ctx, 0, &md, 0);
            CHECK(st == SEC_E_OK && (memcmp(msg1, orig1, sizeof(orig1)) != 0),
                  "H21-S5-14: NTLM EncryptMessage st=0x%lx", (unsigned long)st);
            ULONG qop = 0;
            st = sspi->DecryptMessage(&s_ctx, &md, 0, &qop);
            CHECK(st == SEC_E_OK &&
                  memcmp(msg1, orig1, sizeof(orig1)) == 0 &&
                  memcmp(msg2, orig2, sizeof(orig2)) == 0,
                  "H21-S5-14: NTLM DecryptMessage st=0x%lx", (unsigned long)st);
        }
        sspi->DeleteSecurityContext(&c_ctx);
        sspi->DeleteSecurityContext(&s_ctx);
    }
    if (st == SEC_E_OK) sspi->FreeCredentialsHandle(&c_cred);
    if (st2 == SEC_E_OK) sspi->FreeCredentialsHandle(&s_cred);
}

/* ---- 6. H21-S5-06: fd_path long (>1024 B) path dynamic growth ---- */
static void test_long_fd_path(const WCHAR *tmp_dir)
{
    /* Build a nested directory path > 1200 chars using \\?\ prefix so fd_path must grow past 1024 B */
    WCHAR cur[2048];
    swprintf(cur, 2048, L"\\\\?\\%s", tmp_dir);
    int depth = 0;
    while (wcslen(cur) < 1200 && depth < 32) {
        wcscat(cur, L"\\d12345678901234567890123456789012345678901234567890");
        CreateDirectoryW(cur, NULL);
        depth++;
    }
    WCHAR fpath[2200];
    swprintf(fpath, 2200, L"%s\\longsd.txt", cur);
    HANDLE hf = CreateFileW(fpath, GENERIC_READ | GENERIC_WRITE | READ_CONTROL,
                            FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, CREATE_ALWAYS,
                            FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW >1200-char path gle=%lu", GetLastError());
    if (hf != INVALID_HANDLE_VALUE) {
        PSECURITY_DESCRIPTOR sd = NULL;
        DWORD err = GetSecurityInfo(hf, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | OWNER_SECURITY_INFORMATION,
                                    NULL, NULL, NULL, NULL, &sd);
        CHECK(err == ERROR_SUCCESS && sd != NULL, "H21-S5-06: GetSecurityInfo >1200-char path err=%lu", (unsigned long)err);
        if (sd) LocalFree(sd);
        CloseHandle(hf);
        DeleteFileW(fpath);
    }
    while (depth-- > 0) {
        RemoveDirectoryW(cur);
        WCHAR *sl = wcsrchr(cur, L'\\');
        if (sl) *sl = 0;
    }
}

/* ---- 7. Tight-stack safety across all 6 <4 KiB stack-frame paths + WSALookupServiceBegin ---- */
typedef struct {
    WCHAR tmp_dir[MAX_PATH];
    WCHAR etl_path[MAX_PATH];
    WCHAR msi_path[MAX_PATH];
    HANDLE h_sd_file;
    WCHAR container_name[64];
} TightCtx;

#define STACK_LIMIT ((ULONG_PTR)((NT_TIB *)NtCurrentTeb())->StackLimit)

static __attribute__((noinline)) void run_six_paths(TightCtx *ctx)
{
    /* (a) H21-S5-03: advapi32_etw_elf_reg.cpp WmiOpenTraceWithCursor */
    HMODULE adv = GetModuleHandleA("advapi32.dll");
    if (adv) {
        ULONGLONG (WINAPI *pOpenCur)(void *) = (void *)GetProcAddress(adv, "WmiOpenTraceWithCursor");
        ULONG (WINAPI *pCloseCur)(ULONGLONG) = (void *)GetProcAddress(adv, "WmiCloseTraceWithCursor");
        if (pOpenCur && pCloseCur) {
            struct { LPWSTR LogFileName; LPWSTR LoggerName; BYTE rest[512]; } lf;
            memset(&lf, 0, sizeof(lf));
            lf.LogFileName = ctx->etl_path;
            ULONGLONG h = pOpenCur(&lf);
            CHECK(h != 0 && h != ~0ULL, "H21-S5-03: WmiOpenTraceWithCursor tight stack");
            if (h != 0 && h != ~0ULL) pCloseCur(h);
        }
    }

    /* (b) H21-S5-04: msisip.cpp MsiSIPIsMyTypeOfFile (SubjectFd::open_wname) */
    HMODULE msi = LoadLibraryA("msisip.dll");
    if (msi) {
        BOOL (WINAPI *pIsMy)(WCHAR *, GUID *) = (void *)GetProcAddress(msi, "MsiSIPIsMyTypeOfFile");
        if (pIsMy) {
            GUID subj;
            memset(&subj, 0, sizeof(subj));
            /* Valid 512-byte CFB header but no MSI CLSID -> exercises full open_wname without crash */
            (void)pIsMy(ctx->msi_path, &subj);
            CHECK(1, "H21-S5-04: MsiSIPIsMyTypeOfFile tight stack survived");
        }
    }

    /* (c) H21-S5-05: crypt_cmsg_encode.cpp CryptMsgUpdate (both <=2048 stack & >2048 heap) */
    {
        static BYTE msg_big[3000];
        memset(msg_big, 0x41, sizeof(msg_big));
        HCRYPTMSG hm1 = CryptMsgOpenToEncode(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, CMSG_DATA, NULL, NULL, NULL);
        CHECK(hm1 != NULL, "CryptMsgOpenToEncode small");
        if (hm1) {
            CHECK(CryptMsgUpdate(hm1, msg_big, 512, TRUE), "H21-S5-05: CryptMsgUpdate 512 B tight stack");
            CryptMsgClose(hm1);
        }
        HCRYPTMSG hm2 = CryptMsgOpenToEncode(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, CMSG_DATA, NULL, NULL, NULL);
        CHECK(hm2 != NULL, "CryptMsgOpenToEncode large");
        if (hm2) {
            CHECK(CryptMsgUpdate(hm2, msg_big, sizeof(msg_big), TRUE), "H21-S5-05: CryptMsgUpdate 3000 B tight stack");
            CryptMsgClose(hm2);
        }
    }

    /* (d) H21-S5-06: security_objects.cpp fd_path via GetSecurityInfo */
    if (ctx->h_sd_file != INVALID_HANDLE_VALUE) {
        PSECURITY_DESCRIPTOR sd = NULL;
        DWORD err = GetSecurityInfo(ctx->h_sd_file, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                                    NULL, NULL, NULL, NULL, &sd);
        CHECK(err == ERROR_SUCCESS && sd != NULL, "H21-S5-06: GetSecurityInfo tight stack err=%lu", (unsigned long)err);
        if (sd) LocalFree(sd);
    }

    /* (e) H21-S5-07: crypto_capi_rsa.inc pkey_load_file via persisted container re-open */
    {
        HCRYPTPROV hp = 0;
        CHECK(CryptAcquireContextW(&hp, ctx->container_name, NULL, PROV_RSA_AES, 0),
              "H21-S5-07: CryptAcquireContextW persisted tight stack gle=%lu", GetLastError());
        if (hp) {
            HCRYPTKEY hk = 0;
            CHECK(CryptGetUserKey(hp, AT_KEYEXCHANGE, &hk),
                  "H21-S5-07: CryptGetUserKey pkey_load_file tight stack gle=%lu", GetLastError());
            if (hk) CryptDestroyKey(hk);
            CryptReleaseContext(hp, 0);
        }
    }

    /* (f) H21-S5-09 + H21-S5-10: ws2_32_ws1.cpp GetTypeByName / GetNameByType + WSALookupServiceBegin */
    HMODULE msw = LoadLibraryA("mswsock.dll");
    if (msw) {
        int (WINAPI *pTypeByNameA)(const char *, GUID *) = (void *)GetProcAddress(msw, "GetTypeByNameA");
        int (WINAPI *pNameByTypeA)(const GUID *, char *, DWORD) = (void *)GetProcAddress(msw, "GetNameByTypeA");
        if (pTypeByNameA && pNameByTypeA) {
            GUID g;
            memset(&g, 0, sizeof(g));
            CHECK(pTypeByNameA("http", &g) == 0 && (g.Data1 & 0xFFFFu) == 80u,
                  "H21-S5-09: GetTypeByNameA(http) tight stack Data1=0x%08lx", (unsigned long)g.Data1);
            char name[64];
            memset(name, 0, sizeof(name));
            CHECK(pNameByTypeA(&g, name, sizeof(name)) == 0 && name[0] != 0,
                  "H21-S5-09: GetNameByTypeA(http) tight stack name=%s", name);
        }
    }
    {
        WSAQUERYSETA qs;
        memset(&qs, 0, sizeof(qs));
        qs.dwSize = sizeof(qs);
        qs.dwNameSpace = NS_ALL;
        HANDLE hLookup = NULL;
        int rc = WSALookupServiceBeginA(&qs, LUP_RETURN_NAME, &hLookup);
        CHECK(rc == 0 && hLookup != NULL, "H21-S5-10: WSALookupServiceBeginA rc=%d err=%d", rc, WSAGetLastError());
        if (rc == 0 && hLookup) WSALookupServiceEnd(hLookup);
    }
}

static __attribute__((noinline)) void recurse_near_guard(TightCtx *ctx, int depth)
{
    volatile BYTE pad[256];
    pad[0] = (BYTE)depth;
    ULONG_PTR sp = (ULONG_PTR)&pad[0];
    ULONG_PTR lim = STACK_LIMIT;
    if (sp > lim && (sp - lim) > 768u && depth < 512) {
        recurse_near_guard(ctx, depth + 1);
        return;
    }
    run_six_paths(ctx);
}

static DWORD WINAPI tight_stack_thread(void *arg)
{
    recurse_near_guard((TightCtx *)arg, 0);
    return 0;
}

static void test_tight_stack_six(const WCHAR *tmp_dir)
{
    TightCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    wcscpy(ctx.tmp_dir, tmp_dir);
    swprintf(ctx.etl_path, MAX_PATH, L"%s\\tight.etl", tmp_dir);
    swprintf(ctx.msi_path, MAX_PATH, L"%s\\tight.msi", tmp_dir);
    swprintf(ctx.container_name, 64, L"H21S5Key_%lu", (unsigned long)GetCurrentProcessId());

    /* Create tiny ETL file */
    HANDLE hf = CreateFileW(ctx.etl_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        BYTE z[128]; memset(z, 0, sizeof(z));
        DWORD wr = 0; WriteFile(hf, z, sizeof(z), &wr, NULL);
        CloseHandle(hf);
    }
    /* Create 512-byte CFB header file */
    hf = CreateFileW(ctx.msi_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        BYTE cfb[512]; memset(cfb, 0, sizeof(cfb));
        static const BYTE magic[8] = { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 };
        memcpy(cfb, magic, 8);
        DWORD wr = 0; WriteFile(hf, cfb, sizeof(cfb), &wr, NULL);
        CloseHandle(hf);
    }
    /* Open file handle for GetSecurityInfo */
    WCHAR sd_path[MAX_PATH];
    swprintf(sd_path, MAX_PATH, L"%s\\tightsd.txt", tmp_dir);
    ctx.h_sd_file = CreateFileW(sd_path, GENERIC_READ | GENERIC_WRITE | READ_CONTROL,
                                FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, CREATE_ALWAYS,
                                FILE_ATTRIBUTE_NORMAL, NULL);

    /* Create persisted RSA container so tight-stack thread loads it via cr::pkey_load_file */
    HCRYPTPROV hp = 0;
    CryptAcquireContextW(&hp, ctx.container_name, NULL, PROV_RSA_AES, CRYPT_DELETEKEYSET);
    if (CryptAcquireContextW(&hp, ctx.container_name, NULL, PROV_RSA_AES, CRYPT_NEWKEYSET)) {
        HCRYPTKEY hk = 0;
        if (CryptGenKey(hp, AT_KEYEXCHANGE, (1024u << 16), &hk)) CryptDestroyKey(hk);
        CryptReleaseContext(hp, 0);
    }

    HANDLE th = CreateThread(NULL, 65536, tight_stack_thread, &ctx, 0, NULL);
    CHECK(th != NULL, "CreateThread tight_stack");
    if (th) {
        CHECK(WaitForSingleObject(th, 10000) == WAIT_OBJECT_0, "tight_stack_thread finished");
        CloseHandle(th);
    }

    if (ctx.h_sd_file != INVALID_HANDLE_VALUE) CloseHandle(ctx.h_sd_file);
    DeleteFileW(sd_path);
    DeleteFileW(ctx.etl_path);
    DeleteFileW(ctx.msi_path);
    CryptAcquireContextW(&hp, ctx.container_name, NULL, PROV_RSA_AES, CRYPT_DELETEKEYSET);
}

int main(void)
{
    WSADATA wsa;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0, "WSAStartup");

    WCHAR tmp_dir[MAX_PATH];
    make_temp_dir(tmp_dir, MAX_PATH);

    HMODULE nc = LoadLibraryA("ncrypt.dll");
    CHECK(nc != NULL, "LoadLibrary(ncrypt.dll)");
    if (nc) {
        test_ssl_ticket_uncap(nc);
        test_dpapi_ng_uncap(nc);
    }

    test_sip_and_packer(tmp_dir);
    test_crypt32_load_any(tmp_dir);
    test_sym_and_ntlm();
    test_long_fd_path(tmp_dir);
    test_tight_stack_six(tmp_dir);

    RemoveDirectoryW(tmp_dir);
    WSACleanup();

    if (g_fails) {
        fprintf(stderr, "TEST_H21_S5_P0_SEC_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H21_S5_P0_SEC_1440 OK\n");
    return 0;
}
