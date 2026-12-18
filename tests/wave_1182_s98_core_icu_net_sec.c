/*
 * Wave 1182: Sweep98 Domain 1 (core/icu/print/comdlg) + Domain 2 (wininet/dnsapi/kerberos/msv1_0/urlmon/shdocvw/msi)
 * Win11 26100 behavioral parity + ntdll Class 1A RtlRcuFree / RtlDeCommitDebugInfo host-free safety.
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <winspool.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fail = 0;
static volatile LONG g_av_armed = 0;
static volatile DWORD g_av_code = 0;
static DWORD g_av_tid = 0;
static jmp_buf g_av_jb;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static LONG CALLBACK w1182_veh(EXCEPTION_POINTERS *ep)
{
    if (!g_av_armed || GetCurrentThreadId() != g_av_tid) return EXCEPTION_CONTINUE_SEARCH;
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION) return EXCEPTION_CONTINUE_SEARCH;
    g_av_armed = 0;
    g_av_code = ep->ExceptionRecord->ExceptionCode;
    longjmp(g_av_jb, 1);
}

#define EXPECT_AV(call_expr, label) do { \
    g_av_code = 0; \
    if (setjmp(g_av_jb) == 0) { \
        g_av_armed = 1; \
        (void)(call_expr); \
        g_av_armed = 0; \
    } \
    CHECK(g_av_code == EXCEPTION_ACCESS_VIOLATION, "%s expected AV (got 0x%08lX)", label, (unsigned long)g_av_code); \
} while (0)

#define GPA(mod, fn, var) do { \
    FARPROC fp_ = (mod) ? GetProcAddress((mod), fn) : NULL; \
    memcpy(&(var), &fp_, sizeof(fp_)); \
} while (0)

static void *g_noaccess = NULL;

static void test_ntdll_class1a(void)
{
    HMODULE h = GetModuleHandleW(L"ntdll.dll");
    CHECK(h != NULL, "ntdll handle");
    void *(WINAPI *pRcuAlloc)(SIZE_T) = NULL;
    void  (WINAPI *pRcuFree)(void *) = NULL;
    void *(WINAPI *pDbgCommit)(void *, SIZE_T) = NULL;
    void  (WINAPI *pDbgDecommit)(void *, void *, SIZE_T) = NULL;
    GPA(h, "RtlRcuAllocate", pRcuAlloc);
    GPA(h, "RtlRcuFree", pRcuFree);
    GPA(h, "RtlCommitDebugInfo", pDbgCommit);
    GPA(h, "RtlDeCommitDebugInfo", pDbgDecommit);
    CHECK(pRcuAlloc && pRcuFree && pDbgCommit && pDbgDecommit, "ntdll RCU/DebugInfo exports");
    if (!pRcuAlloc || !pRcuFree || !pDbgCommit || !pDbgDecommit) return;

    int stack_var = 42;
    void *p = pRcuAlloc(64);
    CHECK(p != NULL, "RtlRcuAllocate");
    pRcuFree(p);
    pRcuFree(p);            /* double free must be ignored */
    pRcuFree(&stack_var);   /* non-owned stack ptr must be ignored */
    pRcuFree((void *)(uintptr_t)0x12345u);
    pRcuFree(NULL);

    void *d = pDbgCommit(NULL, 128);
    CHECK(d != NULL, "RtlCommitDebugInfo");
    pDbgDecommit(NULL, d, 128);
    pDbgDecommit(NULL, d, 128); /* double free must be ignored */
    pDbgDecommit(NULL, &stack_var, sizeof(stack_var));
    pDbgDecommit(NULL, (void *)(uintptr_t)0x54321u, 16);
    pDbgDecommit(NULL, NULL, 0);
}

static void test_domain1_comdlg_winspool_icu(void)
{
    /* comdlg32!LoadAlterBitmap: all missing/non-positive IDs -> NULL + ERROR_RESOURCE_TYPE_NOT_FOUND (1813) */
    HMODULE hCd = LoadLibraryW(L"comdlg32.dll");
    HBITMAP (WINAPI *pLab)(int, DWORD, DWORD) = NULL;
    GPA(hCd, "LoadAlterBitmap", pLab);
    CHECK(pLab != NULL, "comdlg32!LoadAlterBitmap");
    if (pLab) {
        static const int ids[7] = { -1, 0, 100, 500, 600, 700, 9999 };
        for (int i = 0; i < 7; i++) {
            SetLastError(0);
            HBITMAP hb = pLab(ids[i], 0x00FFFFFFu, 0x00000000u);
            CHECK(hb == NULL && GetLastError() == ERROR_RESOURCE_TYPE_NOT_FOUND,
                  "LoadAlterBitmap(%d) -> NULL/1813 (gle=%lu)", ids[i], (unsigned long)GetLastError());
        }
    }

    /* winspool.drv!PrinterMessageBoxW + Convert*Devmode */
    HMODULE hWs = LoadLibraryW(L"winspool.drv");
    DWORD (WINAPI *pPmb)(HANDLE, DWORD, HWND, LPWSTR, LPWSTR, DWORD) = NULL;
    BOOL  (WINAPI *pA2W)(const void *, void *, DWORD, DWORD) = NULL;
    BOOL  (WINAPI *pW2A)(const void *, void *, DWORD, DWORD) = NULL;
    GPA(hWs, "PrinterMessageBoxW", pPmb);
    GPA(hWs, "ConvertAnsiDevModeToUnicodeDevmode", pA2W);
    GPA(hWs, "ConvertUnicodeDevModeToAnsiDevmode", pW2A);
    CHECK(pPmb && pA2W && pW2A, "winspool exports");
    if (pPmb) {
        SetLastError(0);
        CHECK(pPmb(NULL, 0, NULL, L"t", L"c", MB_OK) == ERROR_NOT_SUPPORTED && GetLastError() == 0,
              "PrinterMessageBoxW NULL -> 50/e0");
        SetLastError(0x77u);
        CHECK(pPmb(INVALID_HANDLE_VALUE, 0, NULL, L"t", L"c", MB_OK) == ERROR_NOT_SUPPORTED && GetLastError() == 0x77u,
              "PrinterMessageBoxW INVALID_HANDLE -> 50/preserve");
    }
    if (pA2W && pW2A) {
        DEVMODEA dma, dma2;
        DEVMODEW dmw;
        memset(&dma, 0, sizeof(dma));
        strcpy((char *)dma.dmDeviceName, "W1182");
        dma.dmSize = sizeof(dma);
        dma.dmFields = DM_ORIENTATION;
        dma.dmOrientation = DMORIENT_LANDSCAPE;
        memset(&dmw, 0, sizeof(dmw));
        memset(&dma2, 0, sizeof(dma2));
        CHECK(pA2W(&dma, &dmw, sizeof(dmw), 0) && pW2A(&dmw, &dma2, sizeof(dma2), 0), "Convert*Devmode round-trip");
        EXPECT_AV(pA2W(NULL, &dmw, sizeof(dmw), 0), "ConvertAnsiDevModeToUnicodeDevmode NULL src");
        EXPECT_AV(pW2A(NULL, &dma2, sizeof(dma2), 0), "ConvertUnicodeDevModeToAnsiDevmode NULL src");
    }

    /* icu.dll!Sort* & *ICUGroupingLetter* */
    HMODULE hIcu = LoadLibraryW(L"icu.dll");
    HANDLE (WINAPI *pSGet)(LPCWSTR, DWORD, void *) = NULL;
    BOOL   (WINAPI *pSClose)(HANDLE) = NULL;
    int    (WINAPI *pSKey)(HANDLE, DWORD, LPCWSTR, int, BYTE *, int) = NULL;
    BOOL   (WINAPI *pGClose)(HANDLE) = NULL;
    int    (WINAPI *pGLet)(HANDLE, LPCWSTR, int, LPWSTR, int) = NULL;
    GPA(hIcu, "SortGetHandle", pSGet);
    GPA(hIcu, "SortCloseHandle", pSClose);
    GPA(hIcu, "SortGetSearchKey", pSKey);
    GPA(hIcu, "CloseDefaultICUGroupingLetters", pGClose);
    GPA(hIcu, "GetICUGroupingLetter", pGLet);
    CHECK(pSGet && pSClose && pSKey && pGClose && pGLet, "icu exports");
    if (pSGet && pSClose && pSKey && pGClose && pGLet) {
        EXPECT_AV(pSGet((LPCWSTR)g_noaccess, 0, NULL), "SortGetHandle bad ptr");
        SetLastError(0);
        CHECK(pSClose(NULL) == TRUE && GetLastError() == 0, "SortCloseHandle(NULL)");
        SetLastError(0);
        CHECK(pGClose(NULL) == TRUE && GetLastError() == 0, "CloseDefaultICUGroupingLetters(NULL)");
        WCHAR gb[8] = {0};
        EXPECT_AV(pGLet(NULL, L"apple", -1, gb, 8), "GetICUGroupingLetter(NULL)");

        HANDLE hs = pSGet(L"en-US", 0, NULL);
        CHECK(hs != NULL, "SortGetHandle en-US");
        if (hs) {
            BYTE buf[128] = {0};
            SetLastError(0);
            CHECK(pSKey(hs, 0, NULL, -1, buf, sizeof(buf)) == -1 && GetLastError() == ERROR_INVALID_PARAMETER,
                  "SortGetSearchKey NULL src -> -1/87");
            SetLastError(0);
            CHECK(pSKey(NULL, 0, L"abc", -1, buf, sizeof(buf)) == -1 && GetLastError() == ERROR_INVALID_FLAGS,
                  "SortGetSearchKey flags=0 NULL h -> -1/1004");
            SetLastError(0);
            CHECK(pSKey(hs, 0, L"apple", -1, buf, 1) == -1 && GetLastError() == ERROR_INVALID_FLAGS,
                  "SortGetSearchKey flags=0 -> -1/1004");
            int n = pSKey(hs, LCMAP_SORTKEY, L"apple", -1, buf, sizeof(buf));
            CHECK(n > 0, "SortGetSearchKey LCMAP_SORTKEY -> %d", n);
            CHECK(pSClose(hs) == TRUE, "SortCloseHandle");
        }
    }
}

static void test_domain2_net_sec_web_msi(void)
{
    /* wininet.dll */
    HMODULE hWi = LoadLibraryW(L"wininet.dll");
    BOOL  (WINAPI *pAuto)(DWORD, const void *) = NULL;
    BOOL  (WINAPI *pFort)(DWORD *, DWORD_PTR) = NULL;
    BOOL  (WINAPI *pShowA)(LPSTR, HWND) = NULL;
    BOOL  (WINAPI *pShowW)(LPWSTR, HWND) = NULL;
    BOOL  (WINAPI *pLoad)(void) = NULL;
    DWORD (WINAPI *pParse)(const BYTE *, DWORD, char *, DWORD *) = NULL;
    BOOL  (WINAPI *pDavA)(const char *, const char *, BOOL *, HWND, void *) = NULL;
    BOOL  (WINAPI *pDavW)(const WCHAR *, const WCHAR *, BOOL *, HWND, void *) = NULL;
    BOOL  (WINAPI *pImpW)(const WCHAR *) = NULL;
    BOOL  (WINAPI *pExpW)(const WCHAR *, BOOL) = NULL;
    GPA(hWi, "InternetAutodialCallback", pAuto);
    GPA(hWi, "InternetQueryFortezzaStatus", pFort);
    GPA(hWi, "InternetShowSecurityInfoByURLA", pShowA);
    GPA(hWi, "InternetShowSecurityInfoByURLW", pShowW);
    GPA(hWi, "LoadUrlCacheContent", pLoad);
    GPA(hWi, "ParseX509EncodedCertificateForListBoxEntry", pParse);
    GPA(hWi, MAKEINTRESOURCEA(104), pDavA);
    GPA(hWi, MAKEINTRESOURCEA(105), pDavW);
    GPA(hWi, MAKEINTRESOURCEA(110), pImpW);
    GPA(hWi, MAKEINTRESOURCEA(111), pExpW);
    CHECK(pAuto && pFort && pShowA && pShowW && pLoad && pParse && pDavA && pDavW && pImpW && pExpW, "wininet exports");
    if (pAuto && pFort && pShowA && pShowW && pLoad && pParse && pDavA && pDavW && pImpW && pExpW) {
        SetLastError(7);
        CHECK(pAuto(0, NULL) == TRUE && GetLastError() == 0, "InternetAutodialCallback(0, NULL) -> 1/e0");
        DWORD st = 0xDEADBEEFu;
        SetLastError(0);
        CHECK(pFort(&st, 0) == FALSE && st == 0xDEADBEEFu && GetLastError() == ERROR_CALL_NOT_IMPLEMENTED,
              "InternetQueryFortezzaStatus(&st) -> 0/120");
        SetLastError(0);
        CHECK(pFort(NULL, 0) == FALSE && GetLastError() == ERROR_CALL_NOT_IMPLEMENTED,
              "InternetQueryFortezzaStatus(NULL) -> 0/120");
        SetLastError(0);
        CHECK(pShowA((LPSTR)"", NULL) == FALSE && GetLastError() == 0, "InternetShowSecurityInfoByURLA empty -> 0/e0");
        SetLastError(0);
        CHECK(pShowW((LPWSTR)L"", NULL) == FALSE && GetLastError() == 0, "InternetShowSecurityInfoByURLW empty -> 0/e0");
        EXPECT_AV(pShowA(NULL, NULL), "InternetShowSecurityInfoByURLA NULL");
        EXPECT_AV(pShowW(NULL, NULL), "InternetShowSecurityInfoByURLW NULL");
        CHECK(pLoad() == FALSE, "LoadUrlCacheContent -> FALSE");
        DWORD outlen = 0;
        BYTE bad[4] = { 0x30, 0x02, 0xFF, 0xFF };
        CHECK(pParse(bad, sizeof(bad), NULL, &outlen) == ERROR_CALL_NOT_IMPLEMENTED, "ParseX509 bad -> 120");
        CHECK(pParse(NULL, 0, NULL, &outlen) == ERROR_CALL_NOT_IMPLEMENTED, "ParseX509 NULL -> 120");
        BOOL found = TRUE;
        SetLastError(0);
        CHECK(pDavA("not a url", "1", &found, NULL, NULL) == FALSE && !found && GetLastError() == 12016u,
              "HttpCheckDavComplianceA invalid -> 12016");
        found = TRUE;
        SetLastError(0);
        CHECK(pDavW(L"not a url", L"1", &found, NULL, NULL) == FALSE && !found && GetLastError() == 12016u,
              "HttpCheckDavComplianceW invalid -> 12016");
        SetLastError(0);
        CHECK(pImpW(NULL) == FALSE && GetLastError() == ERROR_PATH_NOT_FOUND, "ImportCookieFileW(NULL) -> 3");
        SetLastError(0);
        CHECK(pExpW(NULL, FALSE) == FALSE && GetLastError() == ERROR_PATH_NOT_FOUND, "ExportCookieFileW(NULL) -> 3");
    }

    /* dnsapi.dll */
    HMODULE hDns = LoadLibraryW(L"dnsapi.dll");
    const char *(WINAPI *pRecStr)(WORD) = NULL;
    DWORD (WINAPI *pVss)(const void *, const WCHAR *, DWORD *) = NULL;
    GPA(hDns, "DnsRecordStringForType", pRecStr);
    GPA(hDns, "DnsValidateServerStatus", pVss);
    CHECK(pRecStr && pVss, "dnsapi exports");
    if (pRecStr) {
        const char *s = pRecStr(65000);
        CHECK(s != NULL && strcmp(s, "UNKNOWN") == 0, "DnsRecordStringForType(65000) -> UNKNOWN");
    }
    if (pVss) {
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET;
        sa.sin_addr.s_addr = 0xFFFFFFFFu;
        DWORD st = 77;
        CHECK(pVss(&sa, L"example.com", &st) == 0 && st == 4u, "DnsValidateServerStatus broadcast -> rc0,st4");
    }

    /* kerberos.dll & msv1_0.dll */
    HMODULE hK = LoadLibraryW(L"kerberos.dll");
    HMODULE hM = LoadLibraryW(L"msv1_0.dll");
    LONG (WINAPI *pKdc)(void *) = NULL;
    LONG (WINAPI *pSpInit)(ULONG_PTR, void *, void *) = NULL;
    BOOL (WINAPI *pSubA)(ULONG) = NULL;
    LONG (WINAPI *pLogoff)(void *, void *, void *) = NULL;
    GPA(hK, "KerbKdcCallBack", pKdc);
    GPA(hM, "SpInitialize", pSpInit);
    GPA(hM, "Msv1_0SubAuthenticationPresent", pSubA);
    GPA(hM, "MsvSamLogoff", pLogoff);
    CHECK(pKdc && pSpInit && pSubA && pLogoff, "kerberos/msv1_0 exports");
    if (pKdc) {
        DWORD dummy = 1;
        EXPECT_AV(pKdc(NULL), "KerbKdcCallBack(NULL)");
        EXPECT_AV(pKdc(&dummy), "KerbKdcCallBack(&dummy) uninit");
        EXPECT_AV(pKdc(g_noaccess), "KerbKdcCallBack(noaccess)");
    }
    if (pSpInit && pSubA && pLogoff) {
        EXPECT_AV(pSpInit(2, g_noaccess, NULL), "msv1_0!SpInitialize bad params");
        EXPECT_AV(pSpInit(2, NULL, g_noaccess), "msv1_0!SpInitialize bad lsa_fns");
        EXPECT_AV(pSubA(0), "Msv1_0SubAuthenticationPresent(0) uninit");
        CHECK(pLogoff(NULL, NULL, NULL) == 0, "MsvSamLogoff NULLs -> 0");
        CHECK(pLogoff((void *)(uintptr_t)1, g_noaccess, NULL) == 0, "MsvSamLogoff bad info -> 0");
    }

    /* urlmon.dll, shdocvw.dll, msi.dll */
    HMODULE hUrl = LoadLibraryW(L"urlmon.dll");
    HMODULE hShd = LoadLibraryW(L"shdocvw.dll");
    HMODULE hMsi = LoadLibraryW(L"msi.dll");
    HRESULT (WINAPI *pPF)(LPCWSTR, DWORD *, DWORD) = NULL;
    HRESULT (WINAPI *pCI)(void *, DWORD, void *, void *, LPWSTR) = NULL;
    HRESULT (WINAPI *pPCI)(void *, DWORD, void *, void *, LPWSTR) = NULL;
    BOOL    (WINAPI *pRegWC)(const void *) = NULL;
    UINT    (WINAPI *pMsiOff)(ULONG64) = NULL;
    GPA(hUrl, "CoInternetGetProtocolFlags", pPF);
    GPA(hUrl, "CoInstall", pCI);
    GPA(hUrl, "PrivateCoInstall", pPCI);
    GPA(hShd, "DllRegisterWindowClasses", pRegWC);
    GPA(hMsi, "MsiSetOfflineContextW", pMsiOff);
    CHECK(pPF && pCI && pPCI && pRegWC && pMsiOff, "urlmon/shdocvw/msi exports");
    if (pPF) {
        DWORD fl = 0xDEADBEEFu;
        CHECK(pPF(L"https://example.com/a", &fl, 0) == E_NOTIMPL && fl == 0xDEADBEEFu, "CoInternetGetProtocolFlags https");
        CHECK(pPF(L"https://example.com", &fl, 1) == E_NOTIMPL && fl == 0xDEADBEEFu, "CoInternetGetProtocolFlags reserved");
    }
    if (pCI && pPCI) {
        EXPECT_AV(pCI(NULL, 0, NULL, NULL, NULL), "urlmon!CoInstall NULL pbc");
        EXPECT_AV(pPCI(NULL, 0, NULL, NULL, NULL), "urlmon!PrivateCoInstall NULL pbc");
    }
    if (pRegWC) {
        EXPECT_AV(pRegWC(g_noaccess), "shdocvw!DllRegisterWindowClasses bad ptr");
        CHECK(pRegWC(NULL) == TRUE, "shdocvw!DllRegisterWindowClasses(NULL)");
    }
    if (pMsiOff) {
        CHECK(pMsiOff(0ULL) == ERROR_SUCCESS, "MsiSetOfflineContextW(0) -> 0");
        CHECK(pMsiOff(1ULL) == 1627u, "MsiSetOfflineContextW(1) -> 1627");
        CHECK(pMsiOff(0x10000ULL) == ERROR_INVALID_PARAMETER, "MsiSetOfflineContextW(0x10000) -> 87");
        CHECK(pMsiOff(0xFFFFFFFF00000000ULL) == ERROR_SUCCESS, "MsiSetOfflineContextW(upper32) -> 0");
    }
}

int main(void)
{
    g_av_tid = GetCurrentThreadId();
    g_noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    PVOID veh = AddVectoredExceptionHandler(1, w1182_veh);

    test_ntdll_class1a();
    test_domain1_comdlg_winspool_icu();
    test_domain2_net_sec_web_msi();

    if (veh) RemoveVectoredExceptionHandler(veh);
    if (g_noaccess) VirtualFree(g_noaccess, 0, MEM_RELEASE);

    if (g_fail) {
        fprintf(stderr, "WAVE_1182 FAILED (%d errors)\n", g_fail);
        return 1;
    }
    printf("WAVE_1182 OK\n");
    return 0;
}
