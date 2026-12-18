/*
 * wave_936.c — Win11 10.0.26100 parity tests for Crypto (BCrypt, Crypt32,
 * WinVerifyTrust), WMI Schema (Win32_PnPEntity, Win32_TimeZone, CIMTYPEs),
 * and GetSystemFirmwareTable('ACPI', 0).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static void *gpa(const char *dll, const char *fn)
{
    HMODULE m = GetModuleHandleA(dll);
    if (!m) m = LoadLibraryA(dll);
    return m ? (void *)(uintptr_t)GetProcAddress(m, fn) : NULL;
}

/* Self-signed 1024-bit RSA X.509 v3 DER cert (CN=TitaniaSweep2) */
static const BYTE k_cert_der[] = {
    0x30, 0x82, 0x01, 0xed, 0x30, 0x82, 0x01, 0x56, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x14, 0x5e,
    0xb0, 0x8a, 0x8d, 0x08, 0x31, 0xf0, 0x76, 0xcc, 0xc6, 0xd1, 0xbb, 0xf0, 0x38, 0xc6, 0x22, 0x1a,
    0x06, 0x5e, 0x73, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b,
    0x05, 0x00, 0x30, 0x18, 0x31, 0x16, 0x30, 0x14, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x0d, 0x54,
    0x69, 0x74, 0x61, 0x6e, 0x69, 0x61, 0x53, 0x77, 0x65, 0x65, 0x70, 0x32, 0x30, 0x20, 0x17, 0x0d,
    0x32, 0x36, 0x31, 0x32, 0x31, 0x33, 0x32, 0x30, 0x31, 0x34, 0x31, 0x39, 0x5a, 0x18, 0x0f, 0x32,
    0x31, 0x32, 0x36, 0x31, 0x31, 0x31, 0x39, 0x32, 0x30, 0x31, 0x34, 0x31, 0x39, 0x5a, 0x30, 0x18,
    0x31, 0x16, 0x30, 0x14, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x0d, 0x54, 0x69, 0x74, 0x61, 0x6e,
    0x69, 0x61, 0x53, 0x77, 0x65, 0x65, 0x70, 0x32, 0x30, 0x81, 0x9f, 0x30, 0x0d, 0x06, 0x09, 0x2a,
    0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00, 0x03, 0x81, 0x8d, 0x00, 0x30, 0x81,
    0x89, 0x02, 0x81, 0x81, 0x00, 0xa4, 0x9f, 0x5e, 0x3e, 0xef, 0xa2, 0xbe, 0x03, 0xce, 0x16, 0xa3,
    0x94, 0x8d, 0x16, 0xa9, 0x64, 0x34, 0x53, 0x53, 0xb1, 0x46, 0x87, 0x37, 0x71, 0x75, 0xaa, 0xb0,
    0xbb, 0x75, 0xf2, 0xb6, 0xa8, 0x07, 0x01, 0x92, 0x30, 0x90, 0xea, 0xec, 0xe3, 0x80, 0xfc, 0x1c,
    0xf1, 0x54, 0x7d, 0x23, 0xa8, 0x57, 0xb5, 0xc2, 0xaa, 0xba, 0xc6, 0x41, 0x1c, 0xe7, 0x34, 0x63,
    0xb9, 0x39, 0x94, 0xbf, 0x3e, 0x03, 0xd9, 0x2f, 0xb5, 0x84, 0xed, 0xe8, 0x6a, 0xdd, 0x66, 0x5f,
    0xf9, 0x35, 0x59, 0x9c, 0x7d, 0xf7, 0x12, 0x28, 0x3e, 0x65, 0xcd, 0x94, 0xf3, 0x4c, 0x99, 0x78,
    0x35, 0x70, 0x70, 0x2b, 0x9d, 0xbb, 0x44, 0xa9, 0xfd, 0x18, 0xc6, 0xba, 0x08, 0xf9, 0x61, 0xec,
    0xc1, 0x68, 0x93, 0x31, 0x3a, 0x14, 0xd2, 0xde, 0x41, 0x56, 0xa2, 0x68, 0xdc, 0x83, 0x03, 0x83,
    0x99, 0x2c, 0x9c, 0xed, 0x5d, 0x02, 0x03, 0x01, 0x00, 0x01, 0xa3, 0x32, 0x30, 0x30, 0x30, 0x1d,
    0x06, 0x03, 0x55, 0x1d, 0x0e, 0x04, 0x16, 0x04, 0x14, 0x47, 0x04, 0x3b, 0xd7, 0x41, 0x62, 0xab,
    0xac, 0x9a, 0xdd, 0xae, 0x9f, 0xd5, 0x06, 0x71, 0x13, 0xbc, 0x30, 0x62, 0x55, 0x30, 0x0f, 0x06,
    0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xff, 0x30, 0x0d,
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00, 0x03, 0x81, 0x81,
    0x00, 0x27, 0xa1, 0x82, 0x01, 0x41, 0x16, 0x10, 0x8d, 0xc3, 0xd1, 0xf2, 0x12, 0x9c, 0x6b, 0xe3,
    0xd6, 0x3c, 0xbf, 0xdc, 0x07, 0x2b, 0xae, 0x55, 0x3b, 0x36, 0x39, 0xd0, 0x56, 0x4e, 0xe3, 0x91,
    0x81, 0x73, 0x31, 0x9c, 0x90, 0x18, 0xc3, 0x8b, 0xf9, 0x6c, 0xa7, 0x08, 0xcd, 0x8b, 0xf8, 0xed,
    0x2f, 0x01, 0xcc, 0xc4, 0xf3, 0xe4, 0x30, 0xa9, 0x14, 0x0c, 0xca, 0xa5, 0x78, 0x1d, 0x32, 0x3b,
    0x7b, 0x08, 0xb6, 0xc4, 0xa6, 0xad, 0x3d, 0x66, 0xd9, 0x61, 0x16, 0x7a, 0x3b, 0x6d, 0xed, 0xe9,
    0x47, 0xea, 0x83, 0x0f, 0x59, 0x36, 0xfe, 0xa9, 0xab, 0x07, 0x63, 0xe0, 0x15, 0x19, 0x1f, 0x76,
    0x5a, 0xc0, 0x4b, 0x87, 0x99, 0xb9, 0xb3, 0x00, 0xf3, 0x73, 0x16, 0x5c, 0x2f, 0x17, 0x85, 0x97,
    0x31, 0x1b, 0xf9, 0x09, 0x54, 0x06, 0x18, 0x58, 0x61, 0xe8, 0xc5, 0x53, 0x01, 0xad, 0x70, 0x24,
    0x8d
};

static void test_bcrypt_props(void)
{
    typedef LONG (WINAPI *fn_open)(void **, LPCWSTR, LPCWSTR, ULONG);
    typedef LONG (WINAPI *fn_close)(void *, ULONG);
    typedef LONG (WINAPI *fn_getp)(void *, LPCWSTR, BYTE *, ULONG, ULONG *, ULONG);

    fn_open  pOpen  = (fn_open)gpa("bcrypt.dll", "BCryptOpenAlgorithmProvider");
    fn_close pClose = (fn_close)gpa("bcrypt.dll", "BCryptCloseAlgorithmProvider");
    fn_getp  pGetP  = (fn_getp)gpa("bcrypt.dll", "BCryptGetProperty");
    CHECK(pOpen && pClose && pGetP, "bcrypt exports missing");
    if (!pOpen || !pClose || !pGetP) return;

    static const struct { const WCHAR *alg; DWORD want_prim; } cases[] = {
        { L"SHA256",     2 },
        { L"AES",        1 },
        { L"RSA",        3 },
        { L"ECDSA_P256", 5 },
        { L"RNG",        6 },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        void *h = NULL;
        LONG st = pOpen(&h, cases[i].alg, NULL, 0);
        CHECK(st == 0 && h != NULL, "BCryptOpenAlgorithmProvider(%ls) st=0x%lx", cases[i].alg, (unsigned long)st);
        if (!h) continue;

        ULONG rl = 0;
        DWORD prim = 0;
        st = pGetP(h, L"PrimitiveType", NULL, 0, &rl, 0);
        CHECK(st == 0 && rl == 4, "PrimitiveType null0 %ls st=0x%lx rl=%lu", cases[i].alg, (unsigned long)st, (unsigned long)rl);
        st = pGetP(h, L"PrimitiveType", (BYTE *)&prim, sizeof(prim), &rl, 0);
        CHECK(st == 0 && rl == 4 && prim == cases[i].want_prim,
              "PrimitiveType %ls got=%lu want=%lu", cases[i].alg, (unsigned long)prim, (unsigned long)cases[i].want_prim);

        void *prov = NULL;
        BYTE small4[4] = { 0 };
        st = pGetP(h, L"ProviderHandle", NULL, 0, &rl, 0);
        CHECK(st == 0 && rl == sizeof(void *), "ProviderHandle null0 %ls st=0x%lx rl=%lu", cases[i].alg, (unsigned long)st, (unsigned long)rl);
        st = pGetP(h, L"ProviderHandle", small4, sizeof(small4), &rl, 0);
        if (sizeof(void *) == 8) {
            CHECK((DWORD)st == 0xC0000023u && rl == 8, "ProviderHandle buf4 x64 %ls st=0x%lx rl=%lu", cases[i].alg, (unsigned long)st, (unsigned long)rl);
        } else {
            CHECK(st == 0 && rl == 4, "ProviderHandle buf4 x86 %ls st=0x%lx rl=%lu", cases[i].alg, (unsigned long)st, (unsigned long)rl);
        }
        st = pGetP(h, L"ProviderHandle", (BYTE *)&prov, sizeof(prov), &rl, 0);
        CHECK(st == 0 && rl == sizeof(void *) && prov != NULL, "ProviderHandle %ls st=0x%lx prov=%p", cases[i].alg, (unsigned long)st, prov);

        if (wcscmp(cases[i].alg, L"AES") == 0) {
            WCHAR mode[32] = { 0 };
            st = pGetP(h, L"ChainingMode", NULL, 0, &rl, 0);
            CHECK(st == 0 && rl == 32, "AES ChainingMode null0 st=0x%lx rl=%lu", (unsigned long)st, (unsigned long)rl);
            st = pGetP(h, L"ChainingMode", small4, sizeof(small4), &rl, 0);
            CHECK((DWORD)st == 0xC0000023u && rl == 32, "AES ChainingMode buf4 st=0x%lx rl=%lu", (unsigned long)st, (unsigned long)rl);
            st = pGetP(h, L"ChainingMode", (BYTE *)mode, sizeof(mode), &rl, 0);
            CHECK(st == 0 && rl == 32 && wcscmp(mode, L"ChainingModeCBC") == 0,
                  "AES ChainingMode buf st=0x%lx rl=%lu mode=%ls", (unsigned long)st, (unsigned long)rl, mode);
        }
        pClose(h, 0);
    }
}

static void test_cert_props(void)
{
    typedef const void *(WINAPI *fn_create)(DWORD, const BYTE *, DWORD);
    typedef BOOL (WINAPI *fn_free)(const void *);
    typedef BOOL (WINAPI *fn_getp)(const void *, DWORD, void *, DWORD *);

    fn_create pCreate = (fn_create)gpa("crypt32.dll", "CertCreateCertificateContext");
    fn_free   pFree   = (fn_free)gpa("crypt32.dll", "CertFreeCertificateContext");
    fn_getp   pGetP   = (fn_getp)gpa("crypt32.dll", "CertGetCertificateContextProperty");
    CHECK(pCreate && pFree && pGetP, "crypt32 cert exports missing");
    if (!pCreate || !pFree || !pGetP) return;

    const void *cert = pCreate(0x10001u, k_cert_der, (DWORD)sizeof(k_cert_der));
    CHECK(cert != NULL, "CertCreateCertificateContext failed");
    if (!cert) return;

    BYTE buf[128];
    DWORD cb = 64;
    /* Missing property must set *pcbData = 0 even when pvData != NULL */
    SetLastError(0x55AA1234u);
    CHECK(!pGetP(cert, 11 /* FRIENDLY_NAME */, buf, &cb) && GetLastError() == 0x80092004u && cb == 0,
          "missing cert prop 11 gle=0x%lx cb=%lu", (unsigned long)GetLastError(), (unsigned long)cb);

    /* Safe NULL cert returns FALSE + E_INVALIDARG (never crashes) */
    cb = 4;
    CHECK(!pGetP(NULL, 3, buf, &cb) && GetLastError() == 0x80070057u,
          "NULL cert prop gle=0x%lx", (unsigned long)GetLastError());

    /* First-compute gle=0 + cached gle=UNCHANGED for 15, 89, 92, 93 */
    static const struct { DWORD id; DWORD sz; } cached_gle0[] = {
        { 15, 32 }, { 89, 22 }, { 92, 4 }, { 93, 18 }
    };
    for (size_t i = 0; i < sizeof(cached_gle0) / sizeof(cached_gle0[0]); i++) {
        cb = 0;
        SetLastError(0x55AA1234u);
        CHECK(pGetP(cert, cached_gle0[i].id, NULL, &cb) && cb == cached_gle0[i].sz && GetLastError() == 0,
              "prop %lu first null0 cb=%lu gle=0x%lx", (unsigned long)cached_gle0[i].id, (unsigned long)cb, (unsigned long)GetLastError());
        cb = sizeof(buf);
        SetLastError(0x55AA1234u);
        CHECK(pGetP(cert, cached_gle0[i].id, buf, &cb) && cb == cached_gle0[i].sz && GetLastError() == 0x55AA1234u,
              "prop %lu cached buf cb=%lu gle=0x%lx", (unsigned long)cached_gle0[i].id, (unsigned long)cb, (unsigned long)GetLastError());
        if (cached_gle0[i].id == 93) {
            CHECK(wcscmp((const WCHAR *)buf, L"RSA/1024") == 0, "prop 93 value=%ls", (const WCHAR *)buf);
        }
    }

    /* New computed props 121 (OCSP must-staple), 124 (SPKI PIN SHA-256), 129 (52 bytes) */
    cb = 0;
    SetLastError(0x55AA1234u);
    CHECK(pGetP(cert, 121, NULL, &cb) && cb == 1 && GetLastError() == 0x55AA1234u, "prop 121 null0 cb=%lu", (unsigned long)cb);
    buf[0] = 0xFF; cb = sizeof(buf);
    CHECK(pGetP(cert, 121, buf, &cb) && cb == 1 && buf[0] == 0, "prop 121 val=%u", buf[0]);

    cb = 4;
    CHECK(!pGetP(cert, 124, buf, &cb) && GetLastError() == ERROR_MORE_DATA && cb == 32, "prop 124 buf4 cb=%lu", (unsigned long)cb);
    cb = sizeof(buf);
    CHECK(pGetP(cert, 124, buf, &cb) && cb == 32, "prop 124 buf cb=%lu", (unsigned long)cb);

    cb = 4;
    CHECK(!pGetP(cert, 129, buf, &cb) && GetLastError() == ERROR_MORE_DATA && cb == 52, "prop 129 buf4 cb=%lu", (unsigned long)cb);
    cb = sizeof(buf);
    CHECK(pGetP(cert, 129, buf, &cb) && cb == 52, "prop 129 buf cb=%lu", (unsigned long)cb);

    pFree(cert);
}

static void test_cmsg_param(void)
{
    typedef void *(WINAPI *fn_open)(DWORD, DWORD, DWORD, const void *, LPCSTR, void *);
    typedef BOOL  (WINAPI *fn_upd)(void *, const BYTE *, DWORD, BOOL);
    typedef BOOL  (WINAPI *fn_getp)(void *, DWORD, DWORD, void *, DWORD *);
    typedef BOOL  (WINAPI *fn_close)(void *);

    fn_open  pOpen  = (fn_open)gpa("crypt32.dll", "CryptMsgOpenToEncode");
    fn_upd   pUpd   = (fn_upd)gpa("crypt32.dll", "CryptMsgUpdate");
    fn_getp  pGetP  = (fn_getp)gpa("crypt32.dll", "CryptMsgGetParam");
    fn_close pClose = (fn_close)gpa("crypt32.dll", "CryptMsgClose");
    CHECK(pOpen && pUpd && pGetP && pClose, "crypt32 cmsg exports missing");
    if (!pOpen || !pUpd || !pGetP || !pClose) return;

    void *hmsg = pOpen(0x10001u, 0, 1u /* CMSG_DATA */, NULL, NULL, NULL);
    CHECK(hmsg != NULL && pUpd(hmsg, (const BYTE *)"Titania", 7, TRUE), "CryptMsgOpenToEncode/Update failed");
    if (!hmsg) return;

    BYTE buf[64];
    DWORD cb = 0;
    SetLastError(0x55AA1234u);
    CHECK(pGetP(hmsg, 2 /* CMSG_CONTENT_PARAM */, 0, NULL, &cb) && cb == 24 && GetLastError() == 0,
          "CMSG_CONTENT_PARAM null0 cb=%lu gle=0x%lx", (unsigned long)cb, (unsigned long)GetLastError());
    cb = 4;
    CHECK(!pGetP(hmsg, 2, 0, buf, &cb) && GetLastError() == ERROR_MORE_DATA && cb == 24,
          "CMSG_CONTENT_PARAM buf4 cb=%lu gle=0x%lx", (unsigned long)cb, (unsigned long)GetLastError());

    cb = 0;
    SetLastError(0x55AA1234u);
    CHECK(pGetP(hmsg, 3 /* CMSG_BARE_CONTENT_PARAM */, 0, NULL, &cb) && cb == 9 && GetLastError() == 0,
          "CMSG_BARE_CONTENT_PARAM null0 cb=%lu gle=0x%lx", (unsigned long)cb, (unsigned long)GetLastError());

    /* Unsupported param with non-NULL buffer must zero *pcbData */
    cb = 4;
    CHECK(!pGetP(hmsg, 1, 0, buf, &cb) && GetLastError() == 0x80091004u && cb == 0,
          "unsupported cmsg param 1 cb=%lu gle=0x%lx", (unsigned long)cb, (unsigned long)GetLastError());

    /* Safe NULL handle returns FALSE + E_INVALIDARG */
    cb = 4;
    CHECK(!pGetP(NULL, 2, 0, buf, &cb) && GetLastError() == 0x80070057u,
          "NULL cmsg handle gle=0x%lx", (unsigned long)GetLastError());

    pClose(hmsg);
}

static jmp_buf g_wvt_jb;
static volatile LONG g_wvt_armed;
static volatile DWORD g_wvt_exc;
static LONG CALLBACK wvt_veh(EXCEPTION_POINTERS *ep)
{
    if (g_wvt_armed && ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) {
        g_wvt_armed = 0;
        g_wvt_exc = ep->ExceptionRecord->ExceptionCode;
        longjmp(g_wvt_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void test_wintrust(void)
{
    typedef LONG (WINAPI *fn_wvt)(HWND, GUID *, LPVOID);
    fn_wvt pWVT = (fn_wvt)gpa("wintrust.dll", "WinVerifyTrust");
    CHECK(pWVT != NULL, "WinVerifyTrust export missing");
    if (!pWVT) return;

    struct {
        DWORD cbStruct;
        LPCWSTR pcwszFilePath;
        HANDLE hFile;
        GUID *pgKnownSubject;
    } fi = { 0 };
    struct {
        DWORD cbStruct;
        LPVOID pPolicyCallbackData;
        LPVOID pSIPClientData;
        DWORD dwUIChoice;
        DWORD fdwRevocationChecks;
        DWORD dwUnionChoice;
        void *pFile;
        DWORD dwStateAction;
        HANDLE hWVTStateData;
        WCHAR *pwszURLReference;
        DWORD dwProvFlags;
        DWORD dwUIContext;
        void *pSignatureSettings;
    } wd = { 0 };

    GUID act_v2  = { 0x00aac56bu, 0xcd44u, 0x11d0u, { 0x8c, 0xc2, 0x00, 0xc0, 0x4f, 0xc2, 0x95, 0xee } };
    GUID act_bad = { 0x11223344u, 0x5566u, 0x7788u, { 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x04 } };

    fi.cbStruct = sizeof(fi);
    fi.pcwszFilePath = L"C:\\nonexistent.bin";
    wd.cbStruct = 0;
    wd.dwUIChoice = 2;
    wd.dwUnionChoice = 1;
    wd.pFile = &fi;
    wd.dwProvFlags = 0x1010;

    LONG st = pWVT((HWND)(uintptr_t)-1, &act_v2, &wd);
    CHECK(st == 1, "WinVerifyTrust cbStruct=0 got 0x%08lx want 1", (unsigned long)(DWORD)st);

    wd.cbStruct = sizeof(wd);
    st = pWVT((HWND)(uintptr_t)-1, &act_bad, &wd);
    CHECK((DWORD)st == 0x800B0001u, "WinVerifyTrust bad_guid got 0x%08lx", (unsigned long)(DWORD)st);

    {
        PVOID veh = AddVectoredExceptionHandler(1, wvt_veh);
        g_wvt_exc = 0;
        if (setjmp(g_wvt_jb) == 0) {
            g_wvt_armed = 1;
            st = pWVT((HWND)(uintptr_t)-1, &act_v2, NULL);
            g_wvt_armed = 0;
        }
        RemoveVectoredExceptionHandler(veh);
        CHECK(g_wvt_exc == EXCEPTION_ACCESS_VIOLATION, "WinVerifyTrust null_data exc=0x%08lx want C0000005", (unsigned long)g_wvt_exc);
    }
}

static void test_firmware_table(void)
{
    typedef UINT (WINAPI *fn_gsft)(DWORD, DWORD, void *, DWORD);
    fn_gsft pGSFT = (fn_gsft)gpa("kernel32.dll", "GetSystemFirmwareTable");
    CHECK(pGSFT != NULL, "GetSystemFirmwareTable missing");
    if (!pGSFT) return;

    BYTE small4[4] = { 0 };
    UINT n0 = pGSFT(0x41435049u /* 'ACPI' */, 0, NULL, 0);
    CHECK(n0 >= 36 && GetLastError() == ERROR_INSUFFICIENT_BUFFER,
          "ACPI id=0 null0 n=%u gle=%lu", n0, (unsigned long)GetLastError());
    UINT n4 = pGSFT(0x41435049u, 0, small4, sizeof(small4));
    CHECK(n4 == n0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER,
          "ACPI id=0 buf4 n=%u gle=%lu", n4, (unsigned long)GetLastError());
    BYTE *buf = (BYTE *)HeapAlloc(GetProcessHeap(), 0, n0);
    CHECK(buf != NULL, "HeapAlloc failed");
    if (buf) {
        SetLastError(0x55AA1234u);
        UINT ng = pGSFT(0x41435049u, 0, buf, n0);
        CHECK(ng == n0 && GetLastError() == 0x55AA1234u,
              "ACPI id=0 full ng=%u n0=%u gle=0x%lx", ng, n0, (unsigned long)GetLastError());
        CHECK(memcmp(buf + 10, "TITAN", 5) != 0 && memcmp(buf + 16, "TITAN", 5) != 0,
              "ACPI id=0 must not leak Titania OEM string");
        HeapFree(GetProcessHeap(), 0, buf);
    }
    CHECK(pGSFT(0x41435049u, 0x12345678u, NULL, 0) == 0 && GetLastError() == ERROR_NOT_FOUND,
          "ACPI bogus id gle=%lu", (unsigned long)GetLastError());
}

typedef struct { WORD vt, r1, r2, r3; ULONGLONG d1, d2, d3; } SW_VARIANT;

static void test_wmi_schema(void)
{
    typedef HRESULT (WINAPI *fn_CoInitEx)(void *, DWORD);
    typedef void    (WINAPI *fn_CoUninit)(void);
    typedef HRESULT (WINAPI *fn_CoCI)(const GUID *, void *, DWORD, const GUID *, void **);
    typedef WCHAR  *(WINAPI *fn_SysAlloc)(const WCHAR *);
    typedef void    (WINAPI *fn_SysFree)(WCHAR *);
    typedef HRESULT (WINAPI *fn_VarClear)(SW_VARIANT *);
    typedef HRESULT (WINAPI *fn_SaBound)(void *, UINT, LONG *);
    typedef HRESULT (WINAPI *fn_SaDestroy)(void *);
    typedef ULONG   (WINAPI *fn_Release)(void *);
    typedef HRESULT (WINAPI *fn_Connect)(void *, WCHAR *, WCHAR *, WCHAR *, WCHAR *, LONG, WCHAR *, void *, void **);
    typedef HRESULT (WINAPI *fn_GetObj)(void *, WCHAR *, LONG, void *, void **, void **);
    typedef HRESULT (WINAPI *fn_ObjGet)(void *, LPCWSTR, LONG, SW_VARIANT *, LONG *, LONG *);
    typedef HRESULT (WINAPI *fn_GetNames)(void *, LPCWSTR, LONG, SW_VARIANT *, void **);

    static const GUID k_clsid = { 0x4590f811u, 0x1d3au, 0x11d0u, { 0x89, 0x1f, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24 } };
    static const GUID k_iid   = { 0xdc12a687u, 0x737fu, 0x11cfu, { 0x88, 0x4d, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24 } };

    fn_CoInitEx  pCoInit   = (fn_CoInitEx)gpa("ole32.dll", "CoInitializeEx");
    fn_CoUninit  pCoUninit = (fn_CoUninit)gpa("ole32.dll", "CoUninitialize");
    fn_CoCI      pCoCI     = (fn_CoCI)gpa("ole32.dll", "CoCreateInstance");
    fn_SysAlloc  pSysAlloc = (fn_SysAlloc)gpa("oleaut32.dll", "SysAllocString");
    fn_SysFree   pSysFree  = (fn_SysFree)gpa("oleaut32.dll", "SysFreeString");
    fn_VarClear  pVC       = (fn_VarClear)gpa("oleaut32.dll", "VariantClear");
    fn_SaBound   pSaLB     = (fn_SaBound)gpa("oleaut32.dll", "SafeArrayGetLBound");
    fn_SaBound   pSaUB     = (fn_SaBound)gpa("oleaut32.dll", "SafeArrayGetUBound");
    fn_SaDestroy pSaDest   = (fn_SaDestroy)gpa("oleaut32.dll", "SafeArrayDestroy");
    CHECK(pCoInit && pCoCI && pSysAlloc && pSysFree && pVC && pSaLB && pSaUB && pSaDest, "COM/OLEAUT missing");
    if (!pCoInit || !pCoCI || !pSysAlloc || !pSysFree) return;

    HRESULT co = pCoInit(NULL, 2u);
    void *loc = NULL, *svc = NULL;
    HRESULT hr = pCoCI(&k_clsid, NULL, 1u, &k_iid, &loc);
    CHECK(SUCCEEDED(hr) && loc, "CoCreateInstance(WbemLocator) hr=0x%lx", (unsigned long)hr);
    if (!loc) return;

    WCHAR *ns = pSysAlloc(L"ROOT\\CIMV2");
    void **lvt = *(void ***)loc;
    hr = ((fn_Connect)lvt[3])(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc);
    pSysFree(ns);
    CHECK(SUCCEEDED(hr) && svc, "ConnectServer hr=0x%lx", (unsigned long)hr);
    if (!svc) { ((fn_Release)lvt[2])(loc); return; }

    void **svt = *(void ***)svc;
    static const struct { const WCHAR *cls; const WCHAR *prop; LONG want_cim; } checks[] = {
        { L"Win32_PnPEntity",             L"Name",         8 },
        { L"Win32_PnPEntity",             L"Caption",      8 },
        { L"Win32_PnPEntity",             L"Description",  8 },
        { L"Win32_PnPEntity",             L"Status",       8 },
        { L"Win32_PnPEntity",             L"Manufacturer", 8 },
        { L"Win32_PnPEntity",             L"PNPDeviceID",  8 },
        { L"Win32_PnPEntity",             L"DeviceID",     8 },
        { L"Win32_PnPEntity",             L"ProcessId",    0 }, /* must be WBEM_E_NOT_FOUND */
        { L"Win32_TimeZone",              L"Caption",      8 },
        { L"Win32_TimeZone",              L"Description",  8 },
        { L"Win32_TimeZone",              L"Name",         0 }, /* must be WBEM_E_NOT_FOUND */
        { L"Win32_Process",               L"Status",       8 },
        { L"Win32_OperatingSystem",       L"Description",  8 },
        { L"Win32_ComputerSystem",        L"Description",  8 },
        { L"Win32_ComputerSystem",        L"Status",       8 },
        { L"Win32_BIOS",                  L"BuildNumber",  8 },
        { L"Win32_BaseBoard",             L"Description",  8 },
        { L"Win32_Processor",             L"SerialNumber", 8 },
        { L"Win32_Processor",             L"PNPDeviceID",  8 },
        { L"Win32_DiskDrive",             L"Description",  8 },
        { L"Win32_PhysicalMemory",        L"Name",         8 },
        { L"Win32_PhysicalMemory",        L"Description",  8 },
        { L"Win32_PhysicalMemory",        L"Status",       8 },
        { L"Win32_PhysicalMemory",        L"Version",      8 },
        { L"Win32_LogicalDisk",           L"Status",       8 },
        { L"Win32_LogicalDisk",           L"PNPDeviceID",  8 },
        { L"Win32_SoundDevice",           L"Caption",      8 },
        { L"Win32_SoundDevice",           L"Description",  8 },
        { L"Win32_SoundDevice",           L"PNPDeviceID",  8 },
        { L"Win32_ComputerSystemProduct", L"Description",  8 },
    };

    for (size_t i = 0; i < sizeof(checks) / sizeof(checks[0]); i++) {
        void *obj = NULL;
        WCHAR *bc = pSysAlloc(checks[i].cls);
        hr = ((fn_GetObj)svt[6])(svc, bc, 0, NULL, &obj, NULL);
        pSysFree(bc);
        CHECK(SUCCEEDED(hr) && obj, "GetObject(%ls) hr=0x%lx", checks[i].cls, (unsigned long)hr);
        if (!obj) continue;

        void **ovt = *(void ***)obj;
        if (i == 0 || i == 8) {
            void *sa = NULL;
            LONG lb = 0, ub = -1;
            hr = ((fn_GetNames)ovt[7])(obj, NULL, 0, NULL, &sa);
            CHECK(SUCCEEDED(hr) && sa && SUCCEEDED(pSaLB(sa, 1, &lb)) && SUCCEEDED(pSaUB(sa, 1, &ub)) && ub >= lb,
                  "GetNames(%ls) hr=0x%lx", checks[i].cls, (unsigned long)hr);
            if (sa) pSaDest(sa);
        }

        SW_VARIANT var;
        LONG cim = 0;
        memset(&var, 0, sizeof(var));
        hr = ((fn_ObjGet)ovt[4])(obj, checks[i].prop, 0, &var, &cim, NULL);
        if (checks[i].want_cim) {
            CHECK(hr == S_OK && cim == checks[i].want_cim,
                  "%ls.%ls hr=0x%lx cim=0x%lx want=0x%lx", checks[i].cls, checks[i].prop,
                  (unsigned long)hr, (unsigned long)cim, (unsigned long)checks[i].want_cim);
        } else {
            CHECK((DWORD)hr == 0x80041002u,
                  "%ls.%ls expected WBEM_E_NOT_FOUND got 0x%lx", checks[i].cls, checks[i].prop, (unsigned long)hr);
        }
        pVC(&var);
        ((fn_Release)ovt[2])(obj);
    }

    ((fn_Release)svt[2])(svc);
    ((fn_Release)lvt[2])(loc);
    if (co == S_OK && pCoUninit) pCoUninit();
}

int main(void)
{
    test_bcrypt_props();
    test_cert_props();
    test_cmsg_param();
    test_wintrust();
    test_firmware_table();
    test_wmi_schema();
    if (g_fails) {
        fprintf(stderr, "WAVE_936 FAIL (%d failures)\n", g_fails);
        return 1;
    }
    printf("WAVE_936 OK\n");
    return 0;
}
