/*
 * Wave 886B regression tests:
 *  1. x86 WoW64 NtQuery* thunk parity (NtQueryInformationProcess, NtQueryInformationThread,
 *     NtQueryObject, NtQuerySection, NtQuerySystemInformation, NtQueryInformationFile,
 *     NtQueryInformationToken, NtQueryVirtualMemory) while preserving x64 native precedence.
 *  2. Windows 10+ BCP-47 transient custom locales in GetLocaleInfoEx / CompareStringEx / LCMapStringEx.
 *  3. CertCreateSelfSignCertificate CRYPT_KEY_PROV_INFO & CRYPT_VERIFYCONTEXT parity.
 */
#include <windows.h>
#include <wincrypt.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); fails++; } } while (0)

typedef LONG NTSTATUS;
typedef struct {
    union { NTSTATUS Status; PVOID Pointer; } u;
    ULONG_PTR Information;
} IOSB_;

typedef NTSTATUS (WINAPI *fn_QIP)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (WINAPI *fn_QIT)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (WINAPI *fn_QObj)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (WINAPI *fn_QSec)(HANDLE, ULONG, PVOID, SIZE_T, PSIZE_T);
typedef NTSTATUS (WINAPI *fn_QSI)(ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (WINAPI *fn_QIF)(HANDLE, IOSB_ *, PVOID, ULONG, ULONG);
typedef NTSTATUS (WINAPI *fn_QTok)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (WINAPI *fn_QVM)(HANDLE, PVOID, ULONG, PVOID, SIZE_T, PSIZE_T);

static void test_ntinfo_parity(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    fn_QIP  pQIP  = (fn_QIP)(void *)GetProcAddress(nt, "NtQueryInformationProcess");
    fn_QIT  pQIT  = (fn_QIT)(void *)GetProcAddress(nt, "NtQueryInformationThread");
    fn_QObj pQObj = (fn_QObj)(void *)GetProcAddress(nt, "NtQueryObject");
    fn_QSec pQSec = (fn_QSec)(void *)GetProcAddress(nt, "NtQuerySection");
    fn_QSI  pQSI  = (fn_QSI)(void *)GetProcAddress(nt, "NtQuerySystemInformation");
    fn_QIF  pQIF  = (fn_QIF)(void *)GetProcAddress(nt, "NtQueryInformationFile");
    fn_QTok pQTok = (fn_QTok)(void *)GetProcAddress(nt, "NtQueryInformationToken");
    fn_QVM  pQVM  = (fn_QVM)(void *)GetProcAddress(nt, "NtQueryVirtualMemory");
    CHECK(pQIP && pQIT && pQObj && pQSec && pQSI && pQIF && pQTok && pQVM);
    if (!pQIP || !pQIT || !pQObj || !pQSec || !pQSI || !pQIF || !pQTok || !pQVM) return;

    BYTE buf[128] = {0};
    void *bad = (void *)(uintptr_t)0x1234u;
    HANDLE bogus = (HANDLE)(uintptr_t)0xdeadbeefu;
    HANDLE curp = GetCurrentProcess();
    HANDLE curt = GetCurrentThread();
    ULONG rl = 0;

#ifdef _WIN64
    /* x64 native precedence preserved */
    rl = 0xCAFEBABEu;
    CHECK(pQIP(curp, 7, buf, 3, &rl) == (NTSTATUS)0xC0000004 && rl == 0xCAFEBABEu);
    rl = 0xCAFEBABEu;
    CHECK(pQIT(curt, 0, NULL, 0, &rl) == (NTSTATUS)0xC0000004 && rl == 0xCAFEBABEu);
    rl = 0xCAFEBABEu;
    CHECK(pQSI(149, buf, 3, &rl) == 0 && rl == 3);
#else
    /* x86 WoW64 thunk parity */
    rl = 0xCAFEBABEu;
    CHECK(pQIP(curp, 7, buf, 3, &rl) == (NTSTATUS)0xC0000004 && rl == 0xFFFFFFFCu);
    rl = 0xCAFEBABEu;
    CHECK(pQIP(curp, 30, buf, 3, &rl) == (NTSTATUS)0xC0000004 && rl == 0xFFFFFFFCu);
    rl = 0xCAFEBABEu;
    CHECK(pQIP(curp, 37, buf, 3, &rl) == (NTSTATUS)0xC0000004 && rl == 0xFFFFFFF0u);
    rl = 0xCAFEBABEu;
    CHECK(pQIP(curp, 23, buf, 3, &rl) == (NTSTATUS)0xC0000004 && rl == 0u);
    rl = 0xCAFEBABEu;
    CHECK(pQIP(bogus, 31, NULL, 0, &rl) == (NTSTATUS)0xC0000003 && rl == 0xCAFEBABEu);
    rl = 0xCAFEBABEu;
    CHECK(pQIP(curp, 31, NULL, 0, &rl) == (NTSTATUS)0xC0000004 && rl == 0xCAFEBABEu);
    rl = 0xCAFEBABEu;
    CHECK(pQIP(bogus, 27, NULL, 0, &rl) == (NTSTATUS)0xC0000008 && rl != 0xCAFEBABEu && rl > 0);

    rl = 0xCAFEBABEu;
    CHECK(pQIT(curt, 0, NULL, 0, &rl) == (NTSTATUS)0xC000000D && rl == 0x1Cu);
    rl = 0xCAFEBABEu;
    CHECK(pQIT(bogus, 0, NULL, 0, &rl) == (NTSTATUS)0xC000000D && rl == 0x1Cu);

    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    CHECK(ev != NULL);
    if (ev) {
        rl = 0xCAFEBABEu;
        CHECK(pQObj(bogus, 0, buf, 3, &rl) == (NTSTATUS)0xC0000008 && rl == 0u);
        rl = 0xCAFEBABEu;
        CHECK(pQObj(ev, 0, bad, 64, &rl) == (NTSTATUS)0xC0000004 && rl == 0u);
        rl = 0xCAFEBABEu;
        CHECK(pQObj(ev, 2, bad, 64, &rl) == (NTSTATUS)0xC0000004 && rl > 0 && rl != 0xCAFEBABEu);
        rl = 0xCAFEBABEu;
        CHECK(pQObj(ev, 0xFFFF, bad, 64, &rl) == (NTSTATUS)0xC0000003 && rl == 0xCAFEBABEu);
        CloseHandle(ev);
    }

    HANDLE hs = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, NULL);
    CHECK(hs != NULL);
    if (hs) {
        SIZE_T srl = 0xCAFEBABEu;
        CHECK(pQSec(hs, 0, buf, 3, &srl) == (NTSTATUS)0xC0000004 && srl == 0xFFFFFFF8u);
        srl = 0xCAFEBABEu;
        CHECK(pQSec(hs, 1, buf, 3, &srl) == (NTSTATUS)0xC0000004 && srl == 0xFFFFFFF0u);
        srl = 0xCAFEBABEu;
        CHECK(pQSec(hs, 1, bad, 64, &srl) == (NTSTATUS)0xC0000049 && srl == 0xFFFFFFF0u);
        srl = 0xCAFEBABEu;
        CHECK(pQSec(hs, 0xFFFF, bad, 64, &srl) == (NTSTATUS)0xC0000003 && srl == 0xCAFEBABEu);
        CloseHandle(hs);
    }

    rl = 0xCAFEBABEu;
    CHECK(pQSI(2, bad, 64, &rl) == (NTSTATUS)0xC0000004 && rl == 0x178u);
    rl = 0xCAFEBABEu;
    CHECK(pQSI(5, bad, 64, &rl) == (NTSTATUS)0xC0000004 && rl > 0 && rl != 0xCAFEBABEu);
    rl = 0xCAFEBABEu;
    CHECK(pQSI(11, bad, 64, &rl) == (NTSTATUS)0xC0000005 && rl > 0 && rl != 0xCAFEBABEu);
    rl = 0xCAFEBABEu;
    CHECK(pQSI(140, bad, 64, &rl) == (NTSTATUS)0xC0000003 && rl == 0xCAFEBABEu);
    rl = 0xCAFEBABEu;
    CHECK(pQSI(149, buf, 3, &rl) == (NTSTATUS)0xC0000003 && rl == 0xCAFEBABEu);
    rl = 0xCAFEBABEu;
    CHECK(pQSI(159, bad, 64, &rl) == (NTSTATUS)0xC0000003 && rl == 0xCAFEBABEu);
    rl = 0xCAFEBABEu;
    CHECK(pQSI(0xFFFF, bad, 64, &rl) == (NTSTATUS)0xC0000003 && rl == 0xCAFEBABEu);

    {
        IOSB_ iosb = { { (NTSTATUS)0xCAFEBABEu }, 0 };
        CHECK(pQIF(bogus, &iosb, bad, 64, 0xFFFF) == (NTSTATUS)0xC0000005);
        CHECK(pQIF(bogus, &iosb, buf, 3, 0xFFFF) == (NTSTATUS)0xC0000002);
    }

    {
        HANDLE htok = NULL;
        CHECK(OpenProcessToken(curp, TOKEN_QUERY, &htok) && htok);
        rl = 0xCAFEBABEu;
        CHECK(pQTok(bogus, 1, buf, 3, &rl) == (NTSTATUS)0xC0000008 && rl > 0 && rl != 0xCAFEBABEu);
        if (htok) {
            rl = 0xCAFEBABEu;
            CHECK(pQTok(htok, 0xFFFF, bad, 64, &rl) == (NTSTATUS)0xC0000003 && rl == 0xCAFEBABEu);
            CloseHandle(htok);
        }
    }

    {
        SIZE_T srl = 0xDEADu;
        CHECK(pQVM(bogus, buf, 3, (void *)(uintptr_t)0x10u, 0x1Cu, &srl) == (NTSTATUS)0xC0000008);
        srl = 0xDEADu;
        CHECK(pQVM(curp, (void *)(uintptr_t)0x10000u, 3, buf, 0x1Cu, &srl) == (NTSTATUS)0xC0000141 && srl == 0x1Cu);
    }
#endif
}

static void test_bcp47_transient_locales(void)
{
    WCHAR out[32] = {0};
    CHECK(LCMapStringEx(L"zz-ZZ-bogus", LCMAP_UPPERCASE, L"abc", 3, out, 32, NULL, NULL, 0) == 3 && !wcsncmp(out, L"ABC", 3));
    CHECK(CompareStringEx(L"zz-ZZ-bogus", 0, L"a", 1, L"b", 1, NULL, NULL, 0) == CSTR_LESS_THAN);
    memset(out, 0, sizeof out);
    CHECK(GetLocaleInfoEx(L"zz-ZZ-bogus", LOCALE_SISO639LANGNAME, out, 32) == 3 && !wcscmp(out, L"zz"));

    /* Malformed BCP-47 tags must still fail with ERROR_INVALID_PARAMETER */
    SetLastError(0);
    CHECK(LCMapStringEx(L"zz-INVALID-LOCALE", LCMAP_UPPERCASE, L"abc", 3, out, 32, NULL, NULL, 0) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    CHECK(CompareStringEx(L"zz-INVALID-999", 0, L"a", 1, L"b", 1, NULL, NULL, 0) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    CHECK(GetLocaleInfoEx(L"zz-INVALID-LOCALE", LOCALE_SISO639LANGNAME, out, 32) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
}

static void test_selfsign_verifycontext(void)
{
    HCRYPTPROV hProv = 0;
    HCRYPTKEY hKey = 0;
    BYTE subj_buf[256] = {0};
    DWORD subj_cb = sizeof subj_buf;
    CHECK(CryptAcquireContextW(&hProv, NULL, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_VERIFYCONTEXT));
    CHECK(hProv && CryptGenKey(hProv, AT_SIGNATURE, (2048u << 16) | CRYPT_EXPORTABLE, &hKey));
    CHECK(CertStrToNameW(X509_ASN_ENCODING, L"CN=Wave886BTest", CERT_X500_NAME_STR, NULL, subj_buf, &subj_cb, NULL));
    CERT_NAME_BLOB subj = { subj_cb, subj_buf };
    CRYPT_ALGORITHM_IDENTIFIER sigAlg = { (LPSTR)szOID_RSA_SHA256RSA, { 0, NULL } };

    /* Without CERT_CREATE_SELFSIGN_NO_KEY_INFO, CRYPT_VERIFYCONTEXT has no container -> NULL */
    PCCERT_CONTEXT c_fail = CertCreateSelfSignCertificate(hProv, &subj, 0, NULL, &sigAlg, NULL, NULL, NULL);
    CHECK(c_fail == NULL);
    if (c_fail) CertFreeCertificateContext(c_fail);

    /* With CERT_CREATE_SELFSIGN_NO_KEY_INFO, CRYPT_VERIFYCONTEXT succeeds */
    PCCERT_CONTEXT c_ok = CertCreateSelfSignCertificate(hProv, &subj, CERT_CREATE_SELFSIGN_NO_KEY_INFO, NULL, &sigAlg, NULL, NULL, NULL);
    CHECK(c_ok != NULL);
    if (c_ok) CertFreeCertificateContext(c_ok);

    if (hKey) CryptDestroyKey(hKey);
    if (hProv) CryptReleaseContext(hProv, 0);
}

int main(void)
{
    test_ntinfo_parity();
    test_bcp47_transient_locales();
    test_selfsign_verifycontext();
    if (fails) { printf("WAVE_886B FAILED (%d)\n", fails); return 1; }
    printf("WAVE_886B OK\n");
    return 0;
}
