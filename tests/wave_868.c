/* Wave 868: Win11 26100 Matrix OK->OK error-code & GLE parity across 8 DLLs:
 * dbghelp, crypt32, shlwapi, winmm, imm32, wintrust, comctl32, urlmon. */
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>

static int g_pass, g_fail;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); } \
} while (0)

static void *gp(HMODULE m, const char *n) { return m ? (void *)GetProcAddress(m, n) : NULL; }

static void test_dbghelp(void)
{
    HMODULE m = LoadLibraryA("dbghelp.dll");
    CHECK(m != NULL, "load dbghelp.dll");
    if (!m) return;

    BOOL (WINAPI *pSymInitW)(HANDLE, LPCWSTR, BOOL) = gp(m, "SymInitializeW");
    BOOL (WINAPI *pSymCleanup)(HANDLE) = gp(m, "SymCleanup");
    BOOL (WINAPI *pSymGetSearchPath)(HANDLE, LPSTR, DWORD) = gp(m, "SymGetSearchPath");
    BOOL (WINAPI *pSymRefresh)(HANDLE) = gp(m, "SymRefreshModuleList");
    DWORD64 (WINAPI *pSymLoadExW)(HANDLE, HANDLE, LPCWSTR, LPCWSTR, DWORD64, DWORD, void *, DWORD) = gp(m, "SymLoadModuleExW");
    void *(WINAPI *pSymFTA64)(HANDLE, DWORD64) = gp(m, "SymFunctionTableAccess64");
    BOOL (WINAPI *pSymMatchA)(LPCSTR, LPCSTR, BOOL) = gp(m, "SymMatchStringA");
    BOOL (WINAPI *pSymRegCb64)(HANDLE, void *, ULONG64) = gp(m, "SymRegisterCallback64");
    BOOL (WINAPI *pSymLineNextW64)(HANDLE, void *) = gp(m, "SymGetLineNextW64");
    BOOL (WINAPI *pEnumMods64)(HANDLE, void *, void *) = gp(m, "EnumerateLoadedModules64");
    void *(WINAPI *pImgDirEx)(void *, BOOLEAN, USHORT, ULONG *, void **) = gp(m, "ImageDirectoryEntryToDataEx");
    DWORD (WINAPI *pTsLib)(HMODULE) = gp(m, "GetTimestampForLoadedLibrary");
    BOOL (WINAPI *pMiniRead)(void *, ULONG, void **, void **, ULONG *) = gp(m, "MiniDumpReadDumpStream");
    BOOL (WINAPI *pUnmapDbg)(void *) = gp(m, "UnmapDebugInformation");

    /* SymGetSearchPath: huge/zero size -> ERROR_NOT_ENOUGH_MEMORY */
    if (pSymGetSearchPath) {
        char buf[8];
        SetLastError(0);
        CHECK(!pSymGetSearchPath((HANDLE)(ULONG_PTR)0xdead, buf, 0) && GetLastError() == ERROR_NOT_ENOUGH_MEMORY,
              "SymGetSearchPath(0) gle=%lu", (unsigned long)GetLastError());
    }
    /* SymRefreshModuleList: NULL -> ERROR_INVALID_HANDLE (uninit), initialized self -> TRUE */
    if (pSymRefresh) {
        SetLastError(0);
        CHECK(!pSymRefresh(NULL) && GetLastError() == ERROR_INVALID_HANDLE, "SymRefreshModuleList(NULL) gle=%#lx", (unsigned long)GetLastError());
    }
    if (pSymInitW && pSymCleanup) {
        SetLastError(0x77);
        CHECK(pSymInitW(GetCurrentProcess(), L"", FALSE) && GetLastError() == 0,
              "SymInitializeW non-null path clears GLE=%lu", (unsigned long)GetLastError());
        /* SymLoadModuleExW: bad flags -> ERROR_INVALID_PARAMETER, empty -> 0 with GLE=0 */
        if (pSymLoadExW) {
            SetLastError(0x11);
            CHECK(pSymLoadExW(GetCurrentProcess(), NULL, L"", NULL, 0, 0, NULL, 0) == 0 && GetLastError() == 0,
                  "SymLoadModuleExW empty gle=%lu", (unsigned long)GetLastError());
            SetLastError(0);
            CHECK(pSymLoadExW(GetCurrentProcess(), NULL, L"x", NULL, 0, 0, NULL, 0x100) == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
                  "SymLoadModuleExW bad flags gle=%lu", (unsigned long)GetLastError());
        }
        pSymCleanup(GetCurrentProcess());
    }
    /* SymFunctionTableAccess64: unknown process -> ERROR_INVALID_HANDLE */
    if (pSymFTA64) {
        SetLastError(0);
        CHECK(pSymFTA64((HANDLE)(ULONG_PTR)0x1234, 0x1000) == NULL && GetLastError() == ERROR_INVALID_HANDLE,
              "SymFunctionTableAccess64 bad proc gle=%lu", (unsigned long)GetLastError());
    }
    /* SymMatchStringA: NULL -> ERROR_INVALID_HANDLE */
    if (pSymMatchA) {
        SetLastError(0);
        CHECK(!pSymMatchA(NULL, "a", FALSE) && GetLastError() == ERROR_INVALID_HANDLE,
              "SymMatchStringA(NULL) gle=%lu", (unsigned long)GetLastError());
    }
    /* SymRegisterCallback64: NULL -> ERROR_INVALID_PARAMETER */
    if (pSymRegCb64) {
        SetLastError(0);
        CHECK(!pSymRegCb64(NULL, NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
              "SymRegisterCallback64(NULL) gle=%lu", (unsigned long)GetLastError());
    }
    /* SymGetLineNextW64: NULL line -> STATUS_ACCESS_VIOLATION, bad size -> ERROR_INVALID_PARAMETER */
    if (pSymLineNextW64) {
        DWORD bad_line[16] = { 4 };
        SetLastError(0);
        CHECK(!pSymLineNextW64((HANDLE)(ULONG_PTR)0x1234, NULL) && GetLastError() == 0xC0000005u,
              "SymGetLineNextW64(NULL) gle=%#lx", (unsigned long)GetLastError());
        SetLastError(0);
        CHECK(!pSymLineNextW64((HANDLE)(ULONG_PTR)0x1234, bad_line) && GetLastError() == ERROR_INVALID_PARAMETER,
              "SymGetLineNextW64(bad size) gle=%lu", (unsigned long)GetLastError());
    }
    /* EnumerateLoadedModules64: NULL proc -> STATUS_INVALID_HANDLE before NULL cb */
    if (pEnumMods64) {
        SetLastError(0);
        CHECK(!pEnumMods64(NULL, NULL, NULL) && GetLastError() == 0xC0000008u,
              "EnumerateLoadedModules64(NULL) gle=%#lx", (unsigned long)GetLastError());
    }
    /* ImageDirectoryEntryToDataEx / GetTimestampForLoadedLibrary / MiniDumpReadDumpStream / UnmapDebugInformation */
    if (pImgDirEx) {
        ULONG sz = 0;
        SetLastError(0);
        CHECK(pImgDirEx(NULL, TRUE, 0, &sz, NULL) == NULL && GetLastError() == ERROR_INVALID_HANDLE,
              "ImageDirectoryEntryToDataEx(NULL) gle=%lu", (unsigned long)GetLastError());
        BYTE z[64] = { 0 };
        SetLastError(0);
        CHECK(pImgDirEx(z, TRUE, 0, &sz, NULL) == NULL && GetLastError() == ERROR_BAD_EXE_FORMAT,
              "ImageDirectoryEntryToDataEx(non-PE) gle=%lu", (unsigned long)GetLastError());
    }
    if (pTsLib) {
        BYTE z[64] = { 0 };
        SetLastError(0);
        CHECK(pTsLib((HMODULE)z) == 0 && GetLastError() == ERROR_INVALID_ADDRESS,
              "GetTimestampForLoadedLibrary(non-PE) gle=%lu", (unsigned long)GetLastError());
    }
    if (pMiniRead) {
        DWORD bad[8] = { 0 };
        SetLastError(0);
        CHECK(!pMiniRead(bad, 0, NULL, NULL, NULL) && GetLastError() == ERROR_INVALID_DATA,
              "MiniDumpReadDumpStream(bad sig) gle=%lu", (unsigned long)GetLastError());
    }
    if (pUnmapDbg) {
        SetLastError(0x77);
        CHECK(pUnmapDbg(NULL) == TRUE && GetLastError() == 0x77, "UnmapDebugInformation(NULL)");
    }
    FreeLibrary(m);
}

static void test_crypt32(void)
{
    HMODULE m = LoadLibraryA("crypt32.dll");
    CHECK(m != NULL, "load crypt32.dll");
    if (!m) return;

    BOOL (WINAPI *pCtrl)(void *, DWORD, DWORD, const void *) = gp(m, "CertControlStore");
    void *(WINAPI *pOpenSysW)(ULONG_PTR, LPCWSTR) = gp(m, "CertOpenSystemStoreW");
    BOOL (WINAPI *pVerifyEx)(ULONG_PTR, DWORD, DWORD, void *, DWORD, void *, DWORD, void *) = gp(m, "CryptVerifyCertificateSignatureEx");
    BOOL (WINAPI *pImpEx2)(DWORD, const void *, DWORD, void *, void **) = gp(m, "CryptImportPublicKeyInfoEx2");
    BOOL (WINAPI *pSignCert)(ULONG_PTR, DWORD, DWORD, const BYTE *, DWORD, void *, const void *, BYTE *, DWORD *) = gp(m, "CryptSignCertificate");
    void *(WINAPI *pGetMsgCerts)(DWORD, ULONG_PTR, DWORD, const BYTE *, DWORD) = gp(m, "CryptGetMessageCertificates");
    BOOL (WINAPI *pPfxIs)(const void *) = gp(m, "PFXIsPFXBlob");
    void *(WINAPI *pGetOss)(DWORD) = gp(m, "I_CryptGetOssGlobal");
    void *(WINAPI *pGetTls)(DWORD) = gp(m, "I_CryptGetTls");

    if (pCtrl) {
        SetLastError(0);
        CHECK(!pCtrl(NULL, 0, 99, NULL) && GetLastError() == ERROR_CALL_NOT_IMPLEMENTED,
              "CertControlStore bad ctrl gle=%lu", (unsigned long)GetLastError());
    }
    if (pOpenSysW) {
        SetLastError(0);
        CHECK(pOpenSysW(0, L"") == NULL && GetLastError() == (DWORD)E_INVALIDARG,
              "CertOpenSystemStoreW empty gle=%#lx", (unsigned long)GetLastError());
    }
    if (pVerifyEx) {
        SetLastError(0);
        CHECK(!pVerifyEx(0, 0, 99, NULL, 99, NULL, 0, NULL) && GetLastError() == (DWORD)E_INVALIDARG,
              "CryptVerifyCertificateSignatureEx bad stype gle=%#lx", (unsigned long)GetLastError());
    }
    if (pImpEx2) {
        BYTE z[64] = { 0 };
        void *k = NULL;
        SetLastError(0);
        CHECK(!pImpEx2(1, z, 0, NULL, &k) && GetLastError() == 0x80091002u,
              "CryptImportPublicKeyInfoEx2 bad spki gle=%#lx", (unsigned long)GetLastError());
    }
    if (pSignCert) {
        struct { const char *oid; DWORD cb; BYTE *pb; } alg = { NULL, 0, NULL };
        DWORD len = 0;
        SetLastError(0);
        CHECK(!pSignCert(0, 0, 1, NULL, 0, &alg, NULL, NULL, &len) && GetLastError() == (DWORD)NTE_BAD_ALGID,
              "CryptSignCertificate null oid gle=%#lx", (unsigned long)GetLastError());
    }
    if (pGetMsgCerts) {
        SetLastError(0);
        CHECK(pGetMsgCerts(0x10001, 0, 0, NULL, 0) == NULL && GetLastError() == 0x80093102u,
              "CryptGetMessageCertificates 0-len gle=%#lx", (unsigned long)GetLastError());
    }
    if (pPfxIs) {
        struct { DWORD cb; BYTE *pb; } b = { 0, NULL };
        SetLastError(0x77);
        CHECK(!pPfxIs(&b) && GetLastError() == 0, "PFXIsPFXBlob false sets GLE=0 (got %lu)", (unsigned long)GetLastError());
    }
    if (pGetOss) {
        SetLastError(0);
        CHECK(pGetOss(0) == NULL && GetLastError() == ERROR_INVALID_FUNCTION,
              "I_CryptGetOssGlobal(0) gle=%lu", (unsigned long)GetLastError());
    }
    if (pGetTls) {
        SetLastError(0);
        CHECK(pGetTls(0) == NULL && GetLastError() == (DWORD)E_INVALIDARG,
              "I_CryptGetTls(0) gle=%#lx", (unsigned long)GetLastError());
    }
    FreeLibrary(m);
}

static void test_shlwapi(void)
{
    HMODULE m = LoadLibraryA("shlwapi.dll");
    CHECK(m != NULL, "load shlwapi.dll");
    if (!m) return;

    int (WINAPI *pUrlCmpA)(LPCSTR, LPCSTR, BOOL) = gp(m, "UrlCompareA");
    int (WINAPI *pUrlCmpW)(LPCWSTR, LPCWSTR, BOOL) = gp(m, "UrlCompareW");
    int (WINAPI *pStrCmpW)(LPCWSTR, LPCWSTR) = gp(m, "StrCmpW");
    HRESULT (WINAPI *pUrlApplyA)(LPCSTR, LPSTR, DWORD *, DWORD) = gp(m, "UrlApplySchemeA");
    HRESULT (WINAPI *pRelRef)(void) = gp(m, "SHReleaseThreadRef");
    HGDIOBJ (WINAPI *pShellPal)(HDC) = gp(m, "SHCreateShellPalette");
    LSTATUS (WINAPI *pRegGetW)(HKEY, LPCWSTR, LPCWSTR, DWORD, DWORD *, void *, DWORD *) = gp(m, "SHRegGetValueW");

    if (pUrlCmpA) {
        SetLastError(0);
        CHECK(pUrlCmpA(NULL, "a", FALSE) == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
              "UrlCompareA(NULL, a) gle=%lu", (unsigned long)GetLastError());
        SetLastError(0);
        CHECK(pUrlCmpA(NULL, NULL, FALSE) == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
              "UrlCompareA(NULL, NULL) gle=%lu", (unsigned long)GetLastError());
    }
    if (pUrlCmpW) {
        SetLastError(0);
        CHECK(pUrlCmpW(NULL, L"a", FALSE) == -2 && GetLastError() == ERROR_INVALID_PARAMETER,
              "UrlCompareW(NULL) gle=%lu", (unsigned long)GetLastError());
    }
    if (pStrCmpW) {
        int (WINAPI *pStrCmpIW)(LPCWSTR, LPCWSTR) = gp(m, "StrCmpIW");
        SetLastError(0);
        CHECK(pStrCmpW(NULL, L"a") == -2 && GetLastError() == ERROR_INVALID_PARAMETER,
              "StrCmpW(NULL, a) gle=%lu", (unsigned long)GetLastError());
        SetLastError(0);
        CHECK(pStrCmpW(L"a", NULL) == -2 && GetLastError() == ERROR_INVALID_PARAMETER,
              "StrCmpW(a, NULL) gle=%lu", (unsigned long)GetLastError());
        if (pStrCmpIW) {
            SetLastError(0);
            CHECK(pStrCmpIW(L"a", NULL) == -2 && GetLastError() == ERROR_INVALID_PARAMETER,
                  "StrCmpIW(a, NULL) gle=%lu", (unsigned long)GetLastError());
        }
    }
    if (pUrlApplyA) {
        char out[16];
        DWORD len = 0;
        CHECK(pUrlApplyA("http://a", out, &len, 1) == E_INVALIDARG, "UrlApplySchemeA(len=0) -> E_INVALIDARG");
    }
    if (pRelRef) {
        SetLastError(0x77);
        CHECK(pRelRef() == S_FALSE && GetLastError() == 0, "SHReleaseThreadRef no-ref -> S_FALSE, GLE=0");
    }
    if (pShellPal) {
        SetLastError(0);
        HGDIOBJ hp = pShellPal((HDC)(ULONG_PTR)0xdeadbeef);
        DWORD gle = GetLastError();
        if (hp) DeleteObject(hp);
        CHECK(hp != NULL && gle == ERROR_INVALID_HANDLE,
              "SHCreateShellPalette(bad hdc) hp=%p gle=%lu", (void *)hp, (unsigned long)gle);
    }
    if (pRegGetW) {
        CHECK(pRegGetW(NULL, L"sub", L"val", 0, NULL, NULL, NULL) == ERROR_INVALID_PARAMETER,
              "SHRegGetValueW(NULL key) -> ERROR_INVALID_PARAMETER");
        CHECK(pRegGetW(HKEY_CURRENT_USER, L"Software\\__NoSuchWave868Key__", L"v",
                       0x40000000u /* SRRF_NOVIRT */ | 0x0000FFFFu /* SRRF_RT_ANY */,
                       NULL, NULL, NULL) == ERROR_FILE_NOT_FOUND,
              "SHRegGetValueW(SRRF_NOVIRT) accepted -> ERROR_FILE_NOT_FOUND");
    }
    FreeLibrary(m);
}

static void test_winmm(void)
{
    HMODULE m = LoadLibraryA("winmm.dll");
    CHECK(m != NULL, "load winmm.dll");
    if (!m) return;

    UINT (WINAPI *pWaveErrA)(UINT, LPSTR, UINT) = gp(m, "waveOutGetErrorTextA");
    UINT (WINAPI *pWaveCapsA)(UINT_PTR, void *, UINT) = gp(m, "waveOutGetDevCapsA");
    UINT (WINAPI *pWaveOpen)(void **, UINT, const void *, DWORD_PTR, DWORD_PTR, DWORD) = gp(m, "waveOutOpen");
    UINT (WINAPI *pMidiOpen)(void **, UINT, DWORD_PTR, DWORD_PTR, DWORD) = gp(m, "midiOutOpen");
    UINT (WINAPI *pJoyRel)(UINT) = gp(m, "joyReleaseCapture");
    BOOL (WINAPI *pMciNotify)(HWND, UINT, UINT) = gp(m, "mciDriverNotify");
    UINT (WINAPI *pMmioAscend)(HANDLE, void *, UINT) = gp(m, "mmioAscend");

    if (pWaveErrA) {
        char eb[4] = { 0 };
        CHECK(pWaveErrA(0, eb, 0) == 0, "waveOutGetErrorTextA(buf, n=0) -> NOERROR");
    }
    if (pWaveCapsA) CHECK(pWaveCapsA(0, NULL, 0) == 0, "waveOutGetDevCapsA(size=0) -> NOERROR");
    if (pWaveOpen) CHECK(pWaveOpen(NULL, 0, NULL, 0, 0, 0x7f55aa55u) == 10 /* MMSYSERR_INVALFLAG */, "waveOutOpen bad flags -> INVALFLAG");
    if (pMidiOpen) CHECK(pMidiOpen(NULL, 0, 0, 0, 0x7f55aa55u) == 10 /* MMSYSERR_INVALFLAG */, "midiOutOpen bad flags -> INVALFLAG");
    if (pJoyRel) CHECK(pJoyRel(16) == 165 /* JOYERR_PARMS */, "joyReleaseCapture(16) -> JOYERR_PARMS");
    if (pMciNotify) {
        CHECK(pMciNotify(NULL, 0, 0) == TRUE, "mciDriverNotify(NULL) -> TRUE");
        SetLastError(0);
        CHECK(!pMciNotify((HWND)(ULONG_PTR)0x12345, 0, 0) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE,
              "mciDriverNotify(bad hwnd) gle=%lu", (unsigned long)GetLastError());
    }
    if (pMmioAscend) CHECK(pMmioAscend(NULL, NULL, 0xFF) == 10 /* MMSYSERR_INVALFLAG */, "mmioAscend bad flags -> INVALFLAG");
    FreeLibrary(m);
}

static void test_imm32(void)
{
    HMODULE m = LoadLibraryA("imm32.dll");
    CHECK(m != NULL, "load imm32.dll");
    if (!m) return;

    BOOL (WINAPI *pRel)(HWND, HANDLE) = gp(m, "ImmReleaseContext");
    BOOL (WINAPI *pDis)(DWORD) = gp(m, "ImmDisableIME");
    HWND (WINAPI *pDefWnd)(HWND) = gp(m, "ImmGetDefaultIMEWnd");
    HWND (WINAPI *pCreateKbd)(UINT, HWND, int, int) = gp(m, "ImmCreateSoftKeyboard");
    BOOL (WINAPI *pDestroyKbd)(HWND) = gp(m, "ImmDestroySoftKeyboard");
    BOOL (WINAPI *pSetCompW)(HANDLE, DWORD, const void *, DWORD, const void *, DWORD) = gp(m, "ImmSetCompositionStringW");
    UINT (WINAPI *pGetStyleW)(HKL, UINT, void *) = gp(m, "ImmGetRegisterWordStyleW");
    BOOL (WINAPI *pGetHotKey)(DWORD, UINT *, UINT *, HKL *) = gp(m, "ImmGetHotKey");
    DWORD (WINAPI *pLockCnt)(HANDLE) = gp(m, "ImmGetIMCLockCount");

    if (pRel) {
        SetLastError(0x77);
        CHECK(pRel(NULL, (HANDLE)(ULONG_PTR)0xdead) == TRUE && GetLastError() == 0x77, "ImmReleaseContext returns TRUE without touching GLE");
    }
    if (pDis) CHECK(!pDis(0xdeadbeefu), "ImmDisableIME(bogus tid) -> FALSE");
    if (pDefWnd) {
        SetLastError(0);
        CHECK(pDefWnd((HWND)(ULONG_PTR)0x12345) == NULL && GetLastError() == ERROR_INVALID_WINDOW_HANDLE,
              "ImmGetDefaultIMEWnd(bad hwnd) gle=%lu", (unsigned long)GetLastError());
    }
    if (pCreateKbd) {
        SetLastError(0x77);
        CHECK(pCreateKbd(99, NULL, 0, 0) == NULL && GetLastError() == 0x77, "ImmCreateSoftKeyboard(bad type) preserves GLE");
    }
    if (pDestroyKbd) {
        SetLastError(0);
        CHECK(!pDestroyKbd((HWND)(ULONG_PTR)0x12345) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE,
              "ImmDestroySoftKeyboard(bad hwnd) gle=%lu", (unsigned long)GetLastError());
    }
    if (pSetCompW) {
        SetLastError(0);
        CHECK(!pSetCompW(NULL, 9, L"a", 2, NULL, 0) && GetLastError() == ERROR_INVALID_HANDLE,
              "ImmSetCompositionStringW(NULL) gle=%lu", (unsigned long)GetLastError());
    }
    if (pGetStyleW) CHECK(pGetStyleW(NULL, 0, NULL) == 0, "ImmGetRegisterWordStyleW(NULL) -> 0");
    if (pGetHotKey) {
        SetLastError(0);
        CHECK(!pGetHotKey(0x9999, NULL, NULL, NULL) && GetLastError() == 1419 /* ERROR_HOTKEY_NOT_REGISTERED */,
              "ImmGetHotKey(unknown) gle=%lu", (unsigned long)GetLastError());
    }
    if (pLockCnt) {
        SetLastError(0);
        CHECK(pLockCnt((HANDLE)(ULONG_PTR)0xdeadbeef) == 0 && GetLastError() == ERROR_INVALID_HANDLE,
              "ImmGetIMCLockCount(bad) gle=%lu", (unsigned long)GetLastError());
    }
    FreeLibrary(m);
}

static void test_wintrust(void)
{
    HMODULE m = LoadLibraryA("wintrust.dll");
    CHECK(m != NULL, "load wintrust.dll");
    if (!m) return;

    LONG (WINAPI *pWvt)(HWND, const GUID *, void *) = gp(m, "WinVerifyTrust");
    BOOL (WINAPI *pLoadFn)(const GUID *, void *) = gp(m, "WintrustLoadFunctionPointers");
    BOOL (WINAPI *pFcEnc)(DWORD, LPCSTR, const void *, BYTE *, DWORD *) = gp(m, "WVTAsn1SpcFinancialCriteriaInfoEncode");
    BOOL (WINAPI *pFcDec)(DWORD, LPCSTR, const BYTE *, DWORD, DWORD, void *, DWORD *) = gp(m, "WVTAsn1SpcFinancialCriteriaInfoDecode");
    HANDLE (WINAPI *pCatOpen)(WCHAR *, DWORD, ULONG_PTR, DWORD, DWORD) = gp(m, "CryptCATOpen");
    void (WINAPI *pGetPol)(DWORD *) = gp(m, "WintrustGetRegPolicyFlags");
    LONG (WINAPI *pMscatUnreg)(void) = gp(m, "mscat32DllUnregisterServer");

    if (pWvt) {
        GUID unknown_act = { 0x11111111, 0x2222, 0x3333, { 1,2,3,4,5,6,7,8 } };
        DWORD wd[24] = { 0 };
        SetLastError(0x77);
        CHECK(pWvt(NULL, &unknown_act, wd) == (LONG)0x800B0001 && GetLastError() == 0,
              "WinVerifyTrust(unknown action) -> TRUST_E_PROVIDER_UNKNOWN, GLE=0");
    }
    if (pLoadFn) {
        GUID unknown_act = { 0x11111111, 0x2222, 0x3333, { 1,2,3,4,5,6,7,8 } };
        struct { DWORD cb; void *pad[24]; } pf;
        memset(&pf, 0, sizeof pf);
        pf.cb = sizeof pf;
        CHECK(!pLoadFn(&unknown_act, &pf), "WintrustLoadFunctionPointers(unknown) -> FALSE");
    }
    if (pFcEnc && pFcDec) {
        struct { BOOL a, b; } fc = { TRUE, FALSE };
        BYTE buf[32];
        DWORD sz = sizeof buf;
        SetLastError(0x77);
        CHECK(pFcEnc(0xdead0001u, NULL, &fc, buf, &sz) && GetLastError() == 0,
              "WVTAsn1 enc bitmask 0xdead0001 succeeds & sets GLE=0");
        BYTE bad1[1] = { 'C' };
        sz = sizeof buf;
        SetLastError(0);
        CHECK(!pFcDec(1, NULL, bad1, 1, 0, buf, &sz) && GetLastError() == 0x8009310bu,
              "WVTAsn1 1-byte non-SEQ -> CRYPT_E_ASN1_BADTAG gle=%#lx", (unsigned long)GetLastError());
    }
    if (pCatOpen) {
        SetLastError(0);
        CHECK(pCatOpen((WCHAR *)L"", 0, 0, 0, 0) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_PATH_NOT_FOUND,
              "CryptCATOpen(empty) gle=%lu", (unsigned long)GetLastError());
    }
    if (pGetPol) {
        DWORD pol = 0;
        SetLastError(0x77);
        pGetPol(&pol);
        CHECK(GetLastError() == 0, "WintrustGetRegPolicyFlags sets GLE=0 (got %lu)", (unsigned long)GetLastError());
    }
    if (pMscatUnreg) {
        SetLastError(0x77);
        CHECK(pMscatUnreg() == 0 && GetLastError() == 0x77, "mscat32DllUnregisterServer preserves GLE");
    }
    FreeLibrary(m);
}

static void test_comctl32(void)
{
    HMODULE m = LoadLibraryA("comctl32.dll");
    CHECK(m != NULL, "load comctl32.dll");
    if (!m) return;

    BOOL (WINAPI *pInitEx)(const DWORD *) = gp(m, "InitCommonControlsEx");
    void *(WINAPI *pIlCreate)(int, int, UINT, int, int) = gp(m, "ImageList_Create");
    BOOL (WINAPI *pIlDestroy)(void *) = gp(m, "ImageList_Destroy");
    COLORREF (WINAPI *pIlGetBk)(void *) = gp(m, "ImageList_GetBkColor");
    BOOL (WINAPI *pInitFSB)(HWND) = gp(m, "InitializeFlatSB");
    int (WINAPI *pLbItem)(HWND, POINT, BOOL) = gp(m, "LBItemFromPt");
    BOOL (WINAPI *pShowHide)(HWND, UINT_PTR, int *) = gp(m, "ShowHideMenuCtl");
    BOOL (WINAPI *pDpaGrow)(void *, int) = gp(m, "DPA_Grow");
    int (WINAPI *pDpaIns)(void *, int, void *) = gp(m, "DPA_InsertPtr");
    BOOL (WINAPI *pRegCls)(LPCWSTR) = gp(m, "RegisterClassNameW");

    if (pInitEx) {
        DWORD bad[2] = { 0xdead0001u, 0 };
        CHECK(!pInitEx(bad), "InitCommonControlsEx(dwSize != 8) -> FALSE");
    }
    if (pIlCreate) {
        void *il = pIlCreate(16, 16, 0, -1, 1);
        CHECK(il != NULL, "ImageList_Create(initial<0) clamps to 0 (Win11 26100)");
        if (il && pIlDestroy) pIlDestroy(il);
    }
    if (pIlGetBk) CHECK(pIlGetBk(NULL) == 0, "ImageList_GetBkColor(NULL) -> 0");
    if (pInitFSB) {
        SetLastError(0);
        CHECK(!pInitFSB(NULL) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE,
              "InitializeFlatSB(NULL) gle=%lu", (unsigned long)GetLastError());
    }
    if (pLbItem) {
        POINT pt = { 0, 0 };
        SetLastError(0);
        CHECK(pLbItem(NULL, pt, FALSE) == -1 && GetLastError() == ERROR_INVALID_WINDOW_HANDLE,
              "LBItemFromPt(NULL) gle=%lu", (unsigned long)GetLastError());
    }
    if (pShowHide) {
        int info[4] = { 0 };
        SetLastError(0);
        CHECK(!pShowHide((HWND)(ULONG_PTR)0x12345, 1, info) && GetLastError() == 1401 /* ERROR_INVALID_MENU_HANDLE */,
              "ShowHideMenuCtl(bad hwnd) gle=%lu", (unsigned long)GetLastError());
    }
    if (pDpaGrow && pDpaIns) {
        BYTE fake_dpa[64] = { 0 };
        SetLastError(0x77);
        CHECK(!pDpaGrow(fake_dpa, 4) && GetLastError() == 0x77, "DPA_Grow(zeroed heap) -> FALSE, GLE unchanged");
        CHECK(pDpaIns(fake_dpa, 0, (void *)1) == -1, "DPA_InsertPtr(zeroed heap) -> -1");
    }
    if (pRegCls) {
        SetLastError(0x77);
        CHECK(!pRegCls(L"__NoSuchClass868__") && GetLastError() == 0x77, "RegisterClassNameW unknown preserves GLE");
    }
    FreeLibrary(m);
}

static void test_urlmon(void)
{
    HMODULE m = LoadLibraryA("urlmon.dll");
    CHECK(m != NULL, "load urlmon.dll");
    if (!m) return;

    HRESULT (WINAPI *pCreateUri)(LPCWSTR, DWORD, ULONG_PTR, void **) = gp(m, "CreateUri");
    HRESULT (WINAPI *pCreateBuilder)(void *, DWORD, ULONG_PTR, void **) = gp(m, "CreateIUriBuilder");
    HRESULT (WINAPI *pZoneMgr)(void *, void **, DWORD) = gp(m, "CoInternetCreateZoneManager");
    HRESULT (WINAPI *pSetFeat)(DWORD, DWORD, BOOL) = gp(m, "CoInternetSetFeatureEnabled");
    HRESULT (WINAPI *pCmpSid)(BYTE *, DWORD, BYTE *, DWORD, DWORD) = gp(m, "CompareSecurityIds");
    HRESULT (WINAPI *pGetCls)(void *, LPCWSTR, void *, DWORD, LPCWSTR, DWORD, GUID *) = gp(m, "GetClassFileOrMime");
    HRESULT (WINAPI *pFaultIn)(HWND, void *, void *, DWORD) = gp(m, "FaultInIEFeature");
    BOOL (WINAPI *pLogW)(LPCWSTR) = gp(m, "IsLoggingEnabledW");
    BOOL (WINAPI *pLogA)(LPCSTR) = gp(m, "IsLoggingEnabledA");
    HRESULT (WINAPI *pCombIUri)(void *, void *, DWORD, void **, ULONG_PTR) = gp(m, "CoInternetCombineIUri");

    if (pCreateUri) {
        SetLastError(0x77);
        CHECK(pCreateUri(NULL, 0, 0, NULL) == E_INVALIDARG && GetLastError() == ERROR_FILE_NOT_FOUND,
              "CreateUri(NULL) sets GLE=2 (got %lu)", (unsigned long)GetLastError());
    }
    if (pCreateBuilder) CHECK(pCreateBuilder(NULL, 0, 0, NULL) == E_POINTER, "CreateIUriBuilder(NULL out) -> E_POINTER");
    if (pZoneMgr) {
        void *zm = NULL;
        CHECK(pZoneMgr(NULL, &zm, 0x1234) == S_OK && zm != NULL, "CoInternetCreateZoneManager ignores dwReserved");
        if (zm) {
            typedef ULONG (WINAPI *rel_t)(void *);
            ((rel_t *)(*(void **)zm))[2](zm);
        }
    }
    if (pSetFeat) CHECK(pSetFeat(0, 0, FALSE) == S_OK, "CoInternetSetFeatureEnabled(0, 0, 0) -> S_OK");
    if (pCmpSid) {
        BYTE b[4] = { 0 };
        CHECK(pCmpSid(b, 0, b, 0, 0) == E_INVALIDARG, "CompareSecurityIds(0 len) -> E_INVALIDARG");
    }
    if (pGetCls) {
        GUID g = { 0 };
        SetLastError(0);
        CHECK(pGetCls(NULL, L"", NULL, 0, NULL, 0, &g) == REGDB_E_CLASSNOTREG && GetLastError() == ERROR_FILE_NOT_FOUND,
              "GetClassFileOrMime(empty) -> REGDB_E_CLASSNOTREG, GLE=2");
    }
    if (pFaultIn) {
        DWORD bad_spec[8] = { 99 };
        DWORD empty_spec[8] = { 0 };
        CHECK(pFaultIn(NULL, bad_spec, NULL, 0) == E_INVALIDARG, "FaultInIEFeature(bad tyspec) -> E_INVALIDARG");
        CHECK(pFaultIn(NULL, empty_spec, NULL, 0) == S_FALSE, "FaultInIEFeature(unfound CLSID) -> S_FALSE");
    }
    if (pLogW && pLogA) {
        SetLastError(0x77);
        CHECK(!pLogW(NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "IsLoggingEnabledW(NULL) -> GLE=87");
        SetLastError(0x77);
        CHECK(!pLogA(NULL) && GetLastError() == 0, "IsLoggingEnabledA(NULL) -> GLE=0");
    }
    if (pCombIUri) CHECK(pCombIUri(NULL, NULL, 0, NULL, 0) == E_INVALIDARG, "CoInternetCombineIUri(all NULL) -> E_INVALIDARG");
    FreeLibrary(m);
}

static void test_rev868_regressions(void)
{
    /* 1. crypt32: CertGetValidUsages 32-bit overflow guard, PKCS12_EXPORT_PBES2_PARAMS, CryptRegisterOIDFunction NULL oid */
    {
        HMODULE c32 = LoadLibraryA("crypt32.dll");
        if (c32) {
            BOOL (WINAPI *pValidUsages)(DWORD, const void **, int *, char **, DWORD *) = gp(c32, "CertGetValidUsages");
            BOOL (WINAPI *pPfxExport)(void *, void *, LPCWSTR, void *, DWORD) = gp(c32, "PFXExportCertStoreEx");
            void *(WINAPI *pOpenStore)(LPCSTR, DWORD, ULONG_PTR, DWORD, const void *) = gp(c32, "CertOpenStore");
            BOOL (WINAPI *pCloseStore)(void *, DWORD) = gp(c32, "CertCloseStore");
            BOOL (WINAPI *pRegOid)(DWORD, LPCSTR, LPCSTR, LPCWSTR, LPCSTR) = gp(c32, "CryptRegisterOIDFunction");
            if (pValidUsages) {
                const void *dummy = NULL;
                int cnt = 0; DWORD len = 0;
                SetLastError(0);
                CHECK(!pValidUsages(0x40000001u, &dummy, &cnt, NULL, &len) && GetLastError() == ERROR_INVALID_PARAMETER,
                      "CertGetValidUsages(0x40000001u) overflow guard -> ERROR_INVALID_PARAMETER");
            }
            if (pPfxExport && pOpenStore && pCloseStore) {
                void *st = pOpenStore((LPCSTR)(ULONG_PTR)2 /* CERT_STORE_PROV_MEMORY */, 0, 0, 0, NULL);
                if (st) {
                    struct { DWORD cbData; BYTE *pbData; } blob = { 0, NULL };
                    SetLastError(0);
                    BOOL ok = pPfxExport(st, &blob, L"pw", NULL, 0x00000080u /* PKCS12_EXPORT_PBES2_PARAMS */);
                    CHECK(ok || GetLastError() != ERROR_INVALID_PARAMETER,
                          "PFXExportCertStoreEx accepts PKCS12_EXPORT_PBES2_PARAMS (gle=%lu)", (unsigned long)GetLastError());
                    pCloseStore(st, 0);
                }
            }
            if (pRegOid) {
                SetLastError(0);
                CHECK(!pRegOid(1 /* X509_ASN_ENCODING */, "foo", NULL, L"bogus.dll", NULL) &&
                      GetLastError() == (DWORD)E_INVALIDARG,
                      "CryptRegisterOIDFunction(NULL oid) -> E_INVALIDARG (gle=%#lx)", (unsigned long)GetLastError());
            }
            FreeLibrary(c32);
        }
    }
    /* 2. winmm: waveInAddBuffer param/WHDR_PREPARED precedence + midiInGetID / auxGetVolume / auxGetDevCaps */
    {
        HMODULE wm = LoadLibraryA("winmm.dll");
        if (wm) {
            UINT (WINAPI *pWaveInAdd)(HANDLE, void *, UINT) = gp(wm, "waveInAddBuffer");
            UINT (WINAPI *pMidiInId)(HANDLE, UINT *) = gp(wm, "midiInGetID");
            UINT (WINAPI *pAuxVol)(UINT, DWORD *) = gp(wm, "auxGetVolume");
            UINT (WINAPI *pAuxCaps)(UINT_PTR, void *, UINT) = gp(wm, "auxGetDevCapsW");
            if (pWaveInAdd) {
                WAVEHDR unprep;
                memset(&unprep, 0, sizeof unprep);
                CHECK(pWaveInAdd(NULL, NULL, 0) == MMSYSERR_INVALPARAM,
                      "waveInAddBuffer(NULL, NULL, 0) -> MMSYSERR_INVALPARAM");
                CHECK(pWaveInAdd((HANDLE)(ULONG_PTR)0xdead0, &unprep, sizeof unprep) == WAVERR_UNPREPARED,
                      "waveInAddBuffer(bad_h, unprepared) -> WAVERR_UNPREPARED");
            }
            if (pMidiInId) {
                UINT id = 0;
                CHECK(pMidiInId((HANDLE)(ULONG_PTR)0xdead0, &id) == MMSYSERR_INVALHANDLE,
                      "midiInGetID(bad_h) -> MMSYSERR_INVALHANDLE");
            }
            if (pAuxVol) {
                DWORD v = 0;
                CHECK(pAuxVol(99, &v) == MMSYSERR_BADDEVICEID, "auxGetVolume(99) -> MMSYSERR_BADDEVICEID");
            }
            if (pAuxCaps) {
                BYTE buf[64];
                CHECK(pAuxCaps(99, buf, sizeof buf) == MMSYSERR_BADDEVICEID, "auxGetDevCapsW(99) -> MMSYSERR_BADDEVICEID");
            }
            FreeLibrary(wm);
        }
    }
    /* 3. dbghelp: SymGetModuleInfo64 / SymSetContext lock-free probes on bad pointers */
    {
        HMODULE dh = LoadLibraryA("dbghelp.dll");
        if (dh) {
            BOOL (WINAPI *pInit)(HANDLE, LPCSTR, BOOL) = gp(dh, "SymInitialize");
            BOOL (WINAPI *pClean)(HANDLE) = gp(dh, "SymCleanup");
            BOOL (WINAPI *pModInfo)(HANDLE, DWORD64, void *) = gp(dh, "SymGetModuleInfo64");
            BOOL (WINAPI *pSetCtx)(HANDLE, void *, void *) = gp(dh, "SymSetContext");
            HANDLE h = (HANDLE)(ULONG_PTR)0x8681;
            if (pInit && pClean && pInit(h, NULL, FALSE)) {
                if (pModInfo) {
                    SetLastError(0);
                    CHECK(!pModInfo(h, 0x1000, (void *)(ULONG_PTR)0x10) && GetLastError() == ERROR_INVALID_PARAMETER,
                          "SymGetModuleInfo64(unmapped mi) -> ERROR_INVALID_PARAMETER");
                }
                if (pSetCtx) {
                    SetLastError(0);
                    CHECK(!pSetCtx(h, (void *)(ULONG_PTR)0x10, NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
                          "SymSetContext(unmapped frame) -> ERROR_INVALID_PARAMETER");
                }
                pClean(h);
            }
            FreeLibrary(dh);
        }
    }
}

int main(void)
{
    test_dbghelp();
    test_crypt32();
    test_shlwapi();
    test_winmm();
    test_imm32();
    test_wintrust();
    test_comctl32();
    test_urlmon();
    test_rev868_regressions();
    printf("wave_868: %d passed, %d failed\n", g_pass, g_fail);
    if (!g_fail) printf("WAVE_868 OK\n");
    return g_fail ? 1 : 0;
}
