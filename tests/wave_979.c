/*
 * Wave 979 regression test: Sweep Pack 20 Win11 10.0.26100 behavioral parity
 * (PropSys, DPAPI, Cert/OID, WinTrust, CredMan, LZ32, ImageHlp, PSAPI, MSI).
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#define CRYPT_OID_INFO_HAS_EXTRA_FIELDS
#include <windows.h>
#include <wincrypt.h>
#include <wincred.h>
#include <wintrust.h>
#include <softpub.h>
#include <lzexpand.h>
#include <psapi.h>
#include <propsys.h>
#include <propvarutil.h>
#include <msi.h>
#include <msiquery.h>
#include <stdio.h>
#include <string.h>

static int fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { printf("FAIL:%d: " fmt "\n", __LINE__, ##__VA_ARGS__); fails++; } \
} while (0)

static const BYTE k_cert_der[] = {
    0x30, 0x82, 0x01, 0x52, 0x30, 0x81, 0xFD, 0xA0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x03, 0x12, 0x34,
    0x56, 0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B, 0x05, 0x00,
    0x30, 0x28, 0x31, 0x10, 0x30, 0x0E, 0x06, 0x03, 0x55, 0x04, 0x0A, 0x13, 0x07, 0x54, 0x69, 0x74,
    0x61, 0x6E, 0x69, 0x61, 0x31, 0x14, 0x30, 0x12, 0x06, 0x03, 0x55, 0x04, 0x03, 0x13, 0x0B, 0x53,
    0x77, 0x65, 0x65, 0x70, 0x32, 0x30, 0x54, 0x65, 0x73, 0x74, 0x30, 0x1E, 0x17, 0x0D, 0x32, 0x35,
    0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5A, 0x17, 0x0D, 0x33, 0x35, 0x30,
    0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5A, 0x30, 0x28, 0x31, 0x10, 0x30, 0x0E,
    0x06, 0x03, 0x55, 0x04, 0x0A, 0x13, 0x07, 0x54, 0x69, 0x74, 0x61, 0x6E, 0x69, 0x61, 0x31, 0x14,
    0x30, 0x12, 0x06, 0x03, 0x55, 0x04, 0x03, 0x13, 0x0B, 0x53, 0x77, 0x65, 0x65, 0x70, 0x32, 0x30,
    0x54, 0x65, 0x73, 0x74, 0x30, 0x5C, 0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D,
    0x01, 0x01, 0x01, 0x05, 0x00, 0x03, 0x4B, 0x00, 0x30, 0x48, 0x02, 0x41, 0x00, 0x80, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF1, 0x02, 0x03, 0x01,
    0x00, 0x01, 0xA3, 0x10, 0x30, 0x0E, 0x30, 0x0C, 0x06, 0x03, 0x55, 0x1D, 0x13, 0x01, 0x01, 0xFF,
    0x04, 0x02, 0x30, 0x00, 0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01,
    0x0B, 0x05, 0x00, 0x03, 0x41, 0x00, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA,
    0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA,
    0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA,
    0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA,
    0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA
};

static void test_propsys(void)
{
    HMODULE m = LoadLibraryA("propsys.dll");
    CHECK(m != NULL, "load propsys");
    if (!m) return;
    typedef HRESULT (WINAPI *fn_toi32)(const PROPVARIANT *, LONG *);
    typedef HRESULT (WINAPI *fn_tostr)(const PROPVARIANT *, PWSTR, UINT);
    typedef HRESULT (WINAPI *fn_chg)(PROPVARIANT *, const PROPVARIANT *, USHORT, VARTYPE);
    typedef HRESULT (WINAPI *fn_getpd)(LPCWSTR, REFIID, void **);
    fn_toi32 pToI32 = (fn_toi32)(void *)GetProcAddress(m, "PropVariantToInt32");
    fn_tostr pToStr = (fn_tostr)(void *)GetProcAddress(m, "PropVariantToString");
    fn_chg   pChg   = (fn_chg)(void *)GetProcAddress(m, "PropVariantChangeType");
    fn_getpd pGetPD = (fn_getpd)(void *)GetProcAddress(m, "PSGetPropertyDescriptionByName");
    CHECK(pToI32 && pToStr && pChg && pGetPD, "propsys exports");
    if (!pToI32 || !pToStr || !pChg || !pGetPD) return;

    PROPVARIANT pv_bl = {0}, pv_i4 = {0}, dst = {0};
    pv_bl.vt = VT_BOOL; pv_bl.boolVal = VARIANT_TRUE;
    pv_i4.vt = VT_I4; pv_i4.lVal = -42;

    LONG v = 0;
    CHECK(pToI32(&pv_bl, &v) == S_OK && v == -1, "ToInt32(VARIANT_TRUE) = %ld", (long)v);

    WCHAR s[16] = {0};
    CHECK(pToStr(&pv_bl, s, 16) == S_OK && wcscmp(s, L"-1") == 0, "ToString(VARIANT_TRUE) = %ls", s);

    CHECK(pChg(&dst, &pv_bl, 0, VT_I4) == S_OK && dst.vt == VT_I4 && dst.lVal == -1,
          "ChangeType(BOOL->I4) vt=%u v=%ld", dst.vt, (long)dst.lVal);
    PropVariantClear(&dst);

    CHECK(pChg(&dst, &pv_i4, 0, 0x7FFF) == E_INVALIDARG, "ChangeType(bad vt) hr");

    /* Before CoInitialize: PSGetPropertyDescriptionByName returns CO_E_NOTINITIALIZED even for NULL name */
    void *pd = NULL;
    CHECK(pGetPD(L"System.Title", &IID_IPropertyDescription, &pd) == CO_E_NOTINITIALIZED && !pd,
          "GetPDByName uninit title");
    CHECK(pGetPD(NULL, &IID_IPropertyDescription, &pd) == CO_E_NOTINITIALIZED,
          "GetPDByName uninit NULL name");
}

static void test_dpapi_cert_wvt(void)
{
    BYTE plain[] = "Wave979DPAPI";
    DATA_BLOB in = { sizeof(plain), plain }, enc = {0}, dec = {0};
    CHECK(CryptProtectData(&in, L"d979", NULL, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &enc), "CryptProtectData");
    if (enc.pbData) {
        SetLastError(0x55AA1234u);
        LPWSTR desc = NULL;
        CHECK(CryptUnprotectData(&enc, &desc, NULL, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &dec) && GetLastError() == 0,
              "CryptUnprotectData clears GLE=%lu", (unsigned long)GetLastError());
        LocalFree(dec.pbData);
        LocalFree(desc);
        LocalFree(enc.pbData);
    }

    BYTE buf[16] = {0};
    SetLastError(0x55AA1234u);
    CHECK(!CryptProtectMemory(buf, 0, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "ProtMem len0");
    SetLastError(0x55AA1234u);
    CHECK(!CryptUnprotectMemory(buf, 0, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "UnprotMem len0");
    SetLastError(0x55AA1234u);
    CHECK(!CryptProtectMemory(NULL, 16, 0) && GetLastError() == ERROR_NOACCESS, "ProtMem NULL");
    SetLastError(0x55AA1234u);
    CHECK(!CryptUnprotectMemory(NULL, 16, 0) && GetLastError() == ERROR_NOACCESS, "UnprotMem NULL");

    SetLastError(0x55AA1234u);
    PCCERT_CONTEXT ctx = CertCreateCertificateContext(X509_ASN_ENCODING, k_cert_der, sizeof(k_cert_der));
    CHECK(ctx != NULL && GetLastError() == 0, "CertCreateCertificateContext clears GLE=%lu", (unsigned long)GetLastError());
    if (ctx) CertFreeCertificateContext(ctx);

    CHECK(CertOIDToAlgId(szOID_NIST_sha256) == CALG_OID_INFO_CNG_ONLY, "OIDToAlgId sha256");
    CHECK(CertOIDToAlgId(szOID_NIST_sha384) == CALG_OID_INFO_CNG_ONLY, "OIDToAlgId sha384");
    CHECK(CertOIDToAlgId(szOID_NIST_sha512) == CALG_OID_INFO_CNG_ONLY, "OIDToAlgId sha512");
    CHECK(CertAlgIdToOID(CALG_SHA_256) == NULL, "AlgIdToOID sha256 NULL");
    CHECK(CertAlgIdToOID(CALG_SHA_384) == NULL, "AlgIdToOID sha384 NULL");
    CHECK(CertAlgIdToOID(CALG_SHA_512) == NULL, "AlgIdToOID sha512 NULL");

    PCCRYPT_OID_INFO oi = CryptFindOIDInfo(CRYPT_OID_INFO_OID_KEY, (void *)szOID_NIST_sha256, 0);
    CHECK(oi && oi->Algid == CALG_OID_INFO_CNG_ONLY && oi->dwGroupId == CRYPT_HASH_ALG_OID_GROUP_ID &&
          oi->pwszCNGAlgid && wcscmp(oi->pwszCNGAlgid, L"SHA256") == 0, "FindOIDInfo sha256");
    DWORD alg256 = CALG_SHA_256;
    CHECK(CryptFindOIDInfo(CRYPT_OID_INFO_ALGID_KEY, &alg256, 0) == NULL, "FindOIDInfo by CALG_SHA_256 NULL");
    SetLastError(0x55AA1234u);
    CHECK(CryptFindOIDInfo(CRYPT_OID_INFO_OID_KEY, NULL, 0) == NULL && GetLastError() == 0x55AA1234u,
          "FindOIDInfo NULL preserves GLE=%lu", (unsigned long)GetLastError());

    GUID act = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    WINTRUST_DATA wd;
    memset(&wd, 0, sizeof(wd));
    wd.cbStruct = sizeof(wd);
    wd.dwUIChoice = WTD_UI_NONE;
    wd.dwUnionChoice = 99;
    CHECK(WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &act, &wd) == ERROR_INVALID_PARAMETER,
          "WinVerifyTrust bad union");
}

static void test_credman(void)
{
    static const WCHAR tgt[] = L"TitaniaWave979_Cred";
    CredDeleteW(tgt, CRED_TYPE_GENERIC, 0);

    BYTE sec[] = "sec979";
    CREDENTIALW cr;
    memset(&cr, 0, sizeof(cr));
    cr.Type = CRED_TYPE_GENERIC;
    cr.TargetName = (LPWSTR)tgt;
    cr.CredentialBlobSize = sizeof(sec);
    cr.CredentialBlob = sec;
    cr.Persist = CRED_PERSIST_SESSION;
    CHECK(CredWriteW(&cr, 0), "CredWriteW");

    PCREDENTIALW out = NULL;
    SetLastError(0x55AA1234u);
    CHECK(CredReadW(tgt, CRED_TYPE_GENERIC, 0, &out) && GetLastError() == 0, "CredReadW clears GLE");
    if (out) CredFree(out);

    SetLastError(0x55AA1234u);
    CHECK(!CredReadW(L"", CRED_TYPE_GENERIC, 0, &out) && GetLastError() == ERROR_INVALID_PARAMETER,
          "CredReadW empty target");
    SetLastError(0x55AA1234u);
    CHECK(!CredReadW((LPCWSTR)(uintptr_t)0x1, CRED_TYPE_GENERIC, 0, &out) && GetLastError() == ERROR_NOACCESS,
          "CredReadW bad target ptr");

    DWORD cnt = 0; PCREDENTIALW *arr = NULL;
    SetLastError(0x55AA1234u);
    CHECK(CredEnumerateW(L"TitaniaWave979_*", 0, &cnt, &arr) && cnt == 1 && GetLastError() == 0,
          "CredEnumerateW clears GLE");
    if (arr) CredFree(arr);

    SetLastError(0x55AA1234u);
    CHECK(!CredDeleteW(L"", CRED_TYPE_GENERIC, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
          "CredDeleteW empty target");
    SetLastError(0x55AA1234u);
    CHECK(!CredDeleteW((LPCWSTR)(uintptr_t)0x1, CRED_TYPE_GENERIC, 0) && GetLastError() == ERROR_NOACCESS,
          "CredDeleteW bad target ptr");

    SetLastError(0x55AA1234u);
    CHECK(CredDeleteW(tgt, CRED_TYPE_GENERIC, 0) && GetLastError() == 0, "CredDeleteW clears GLE");
}

static void test_lz_dbg_psapi_msi(void)
{
    char tmpdir[MAX_PATH], rawp[MAX_PATH], missp[MAX_PATH], expa[MAX_PATH];
    GetTempPathA(MAX_PATH, tmpdir);
    snprintf(rawp, sizeof(rawp), "%sw979_lz.txt", tmpdir);
    snprintf(missp, sizeof(missp), "%sw979_no_such_lz.txt", tmpdir);
    HANDLE hf = CreateFileA(rawp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) { DWORD wr = 0; WriteFile(hf, "hello", 5, &wr, NULL); CloseHandle(hf); }
    OFSTRUCT ofs; memset(&ofs, 0, sizeof(ofs));
    INT lh = LZOpenFileA(rawp, &ofs, OF_READ);
    CHECK(lh >= 0, "LZOpenFileA");
    if (lh >= 0) {
        char rb[8];
        CHECK(LZRead(lh, rb, -1) == LZERROR_BADVALUE, "LZRead neg -> LZERROR_BADVALUE");
        LZClose(lh);
    }
    DeleteFileA(rawp);
    CHECK(GetExpandedNameA(missp, expa) == LZERROR_BADVALUE, "GetExpandedNameA miss -> LZERROR_BADVALUE");

    HMODULE ih = LoadLibraryA("imagehlp.dll");
    if (ih) {
        typedef PIMAGE_NT_HEADERS (WINAPI *csmf_t)(void *, DWORD, DWORD *, DWORD *);
        csmf_t pChk = (csmf_t)(void *)GetProcAddress(ih, "CheckSumMappedFile");
        BYTE syn[128] = { 'M', 'Z' };
        DWORD hs = 0x1111, cs = 0x2222;
        SetLastError(0x55AA1234u);
        CHECK(pChk && pChk(syn, 0, &hs, &cs) == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
              "CheckSumMappedFile len=0 -> NULL + ERROR_INVALID_PARAMETER");
    }

    HANDLE hp = GetCurrentProcess();
    HMODULE self = GetModuleHandleW(NULL);
    HMODULE badm = (HMODULE)(uintptr_t)0x12340000u;
    MODULEINFO mi;
    SetLastError(0x55AA1234u);
    CHECK(!GetModuleInformation(hp, badm, &mi, sizeof(mi)) && GetLastError() == ERROR_INVALID_HANDLE,
          "GetModuleInformation badmod -> ERROR_INVALID_HANDLE");

    WCHAR wb[8] = {0}; char ab[8] = {0};
    SetLastError(0x55AA1234u);
    CHECK(GetModuleBaseNameW(hp, badm, wb, 8) == 0 && GetLastError() == ERROR_INVALID_HANDLE,
          "GetModuleBaseNameW badmod -> ERROR_INVALID_HANDLE");
    SetLastError(0x55AA1234u);
    CHECK(GetModuleBaseNameW(hp, self, wb, 3) == 3 && wb[2] == 0 && GetLastError() == 0x55AA1234u,
          "GetModuleBaseNameW trunc3 -> 3");
    SetLastError(0x55AA1234u);
    CHECK(GetModuleBaseNameA(hp, self, ab, 3) == 3 && ab[2] == 0 && GetLastError() == 0x55AA1234u,
          "GetModuleBaseNameA trunc3 -> 3");
    SetLastError(0x55AA1234u);
    CHECK(GetModuleBaseNameA(hp, self, ab, 0) == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
          "GetModuleBaseNameA sz0 -> ERROR_INVALID_PARAMETER");

    SetLastError(0x55AA1234u);
    CHECK(GetMappedFileNameW(hp, (void *)self, wb, 4) == 4 && wb[3] == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER,
          "GetMappedFileNameW short4 -> 4 + ERROR_INSUFFICIENT_BUFFER");

    WCHAR dbp[MAX_PATH], wtmp[MAX_PATH];
    GetTempPathW(MAX_PATH, wtmp);
    swprintf(dbp, MAX_PATH, L"%sw979_test.msi", wtmp);
    DeleteFileW(dbp);
    MSIHANDLE hdb = 0, hv = 0;
    CHECK(MsiOpenDatabaseW(dbp, (LPCWSTR)(uintptr_t)3 /* MSIDBOPEN_CREATE */, &hdb) == ERROR_SUCCESS && hdb, "MsiOpenDatabaseW create");
    if (hdb) {
        SetLastError(0x55AA1234u);
        UINT u = MsiDatabaseOpenViewW(hdb, NULL, &hv);
        CHECK(u == ERROR_BAD_QUERY_SYNTAX && GetLastError() == 0,
              "MsiDatabaseOpenViewW(NULL) u=%u gle=%lu", u, (unsigned long)GetLastError());
        MsiCloseHandle(hdb);
    }
    DeleteFileW(dbp);
}

int main(void)
{
    test_propsys();
    test_dpapi_cert_wvt();
    test_credman();
    test_lz_dbg_psapi_msi();
    if (!fails) printf("WAVE_979 OK\n");
    return fails ? 1 : 0;
}
