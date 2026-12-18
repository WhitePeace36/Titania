/*
 * Wave 1163: P1/P2 core/print/icu/auth/web/msi/d3d stub burn-down & missing exports regression test.
 * Covers ntdll, kernel32, winspool.drv, icu, kerberos, msv1_0, urlmon, ole32, shdocvw, msi,
 * d3dcompiler_46, d3dcompiler_47, d3d10, d3d10_1 on both x86-64 and i386.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winspool.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <setjmp.h>

static int g_fail = 0;
static volatile LONG g_av_armed = 0;
static volatile DWORD g_av_code = 0;
static DWORD g_av_tid = 0;
static jmp_buf g_av_jb;

static LONG CALLBACK w1163_veh(EXCEPTION_POINTERS *ep)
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

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static void *gpa(HMODULE h, const char *name)
{
    return (void *)(uintptr_t)GetProcAddress(h, name);
}

static void *bad_ptr(void)
{
    static void *p = NULL;
    if (!p) p = VirtualAlloc(NULL, 4096, MEM_RESERVE, PAGE_NOACCESS);
    return p;
}

static void test_ntdll(void)
{
    HMODULE h = GetModuleHandleW(L"ntdll.dll");
    CHECK(h != NULL, "ntdll handle");

    typedef void (WINAPI *fn_CheckOrphan)(HANDLE);
    typedef HRESULT (WINAPI *fn_InitMS)(void *);
    typedef HRESULT (WINAPI *fn_SetSize)(void *, ULARGE_INTEGER);
    typedef HRESULT (WINAPI *fn_Commit)(void *, DWORD);
    typedef HRESULT (WINAPI *fn_Revert)(void *);
    typedef HRESULT (WINAPI *fn_Lock)(void *, ULARGE_INTEGER, ULARGE_INTEGER, DWORD);

    fn_CheckOrphan pOrphan = (fn_CheckOrphan)gpa(h, "RtlCheckForOrphanedCriticalSections");
    fn_InitMS      pInit   = (fn_InitMS)gpa(h, "RtlInitMemoryStream");
    fn_SetSize     pSetSz  = (fn_SetSize)gpa(h, "RtlSetMemoryStreamSize");
    fn_Commit      pCommit = (fn_Commit)gpa(h, "RtlCommitMemoryStream");
    fn_Revert      pRevert = (fn_Revert)gpa(h, "RtlRevertMemoryStream");
    fn_Lock        pLock   = (fn_Lock)gpa(h, "RtlLockMemoryStreamRegion");
    fn_Lock        pUnlock = (fn_Lock)gpa(h, "RtlUnlockMemoryStreamRegion");

    CHECK(pOrphan && pInit && pSetSz && pCommit && pRevert && pLock && pUnlock, "ntdll exports resolve");
    if (!pOrphan || !pInit || !pSetSz || !pCommit || !pRevert || !pLock || !pUnlock) return;

    /* RtlCheckForOrphanedCriticalSections: NULL, current thread, and bogus handle must not crash */
    pOrphan(NULL);
    pOrphan(GetCurrentThread());
    pOrphan((HANDLE)(uintptr_t)0xDEADBEEFu);

    /* Win11 26100 read-only RTL_MEMORY_STREAM methods unconditionally return E_NOTIMPL */
    BYTE ms_buf[64];
    memset(ms_buf, 0, sizeof(ms_buf));
    pInit(ms_buf);
    ULARGE_INTEGER u = { .QuadPart = 16 };
    CHECK(pSetSz(ms_buf, u) == E_NOTIMPL, "RtlSetMemoryStreamSize valid -> E_NOTIMPL");
    CHECK(pSetSz(NULL, u) == E_NOTIMPL, "RtlSetMemoryStreamSize NULL -> E_NOTIMPL");
    CHECK(pCommit(ms_buf, 0) == E_NOTIMPL, "RtlCommitMemoryStream valid -> E_NOTIMPL");
    CHECK(pCommit(NULL, 0) == E_NOTIMPL, "RtlCommitMemoryStream NULL -> E_NOTIMPL");
    CHECK(pRevert(ms_buf) == E_NOTIMPL, "RtlRevertMemoryStream valid -> E_NOTIMPL");
    CHECK(pRevert(NULL) == E_NOTIMPL, "RtlRevertMemoryStream NULL -> E_NOTIMPL");
    CHECK(pLock(ms_buf, u, u, 1) == E_NOTIMPL, "RtlLockMemoryStreamRegion valid -> E_NOTIMPL");
    CHECK(pLock(NULL, u, u, 1) == E_NOTIMPL, "RtlLockMemoryStreamRegion NULL -> E_NOTIMPL");
    CHECK(pUnlock(ms_buf, u, u, 1) == E_NOTIMPL, "RtlUnlockMemoryStreamRegion valid -> E_NOTIMPL");
    CHECK(pUnlock(NULL, u, u, 1) == E_NOTIMPL, "RtlUnlockMemoryStreamRegion NULL -> E_NOTIMPL");
}

static void test_kernel32(void)
{
    HMODULE h = GetModuleHandleW(L"kernel32.dll");
    CHECK(h != NULL, "kernel32 handle");

    typedef BOOL (WINAPI *fn_FreeAC)(void *, void *, void *);
    fn_FreeAC pFree = (fn_FreeAC)gpa(h, "BasepFreeAppCompatData");
    CHECK(pFree != NULL, "BasepFreeAppCompatData resolves");
    if (!pFree) return;

    SetLastError(0x12345u);
    CHECK(pFree(NULL, NULL, NULL) == TRUE && GetLastError() == 0x12345u, "BasepFreeAppCompatData NULLs");

    void *p1 = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    void *p2 = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    void *p3 = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(p1 && p2 && p3, "VirtualAlloc buffers for BasepFreeAppCompatData");
    if (p1 && p2 && p3) {
        SetLastError(0x23456u);
        CHECK(pFree(p1, p2, p3) == TRUE && GetLastError() == 0x23456u, "BasepFreeAppCompatData frees VM");
        MEMORY_BASIC_INFORMATION mbi;
        memset(&mbi, 0, sizeof(mbi));
        CHECK(VirtualQuery(p1, &mbi, sizeof(mbi)) && mbi.State == MEM_FREE, "p1 released to MEM_FREE");
        CHECK(VirtualQuery(p2, &mbi, sizeof(mbi)) && mbi.State == MEM_FREE, "p2 released to MEM_FREE");
        CHECK(VirtualQuery(p3, &mbi, sizeof(mbi)) && mbi.State == MEM_FREE, "p3 released to MEM_FREE");
    }

    SetLastError(0x34567u);
    CHECK(pFree((void *)(uintptr_t)0x10000u, NULL, NULL) == FALSE && GetLastError() == 0x34567u,
          "BasepFreeAppCompatData unallocated ptr returns FALSE and preserves LastError");
}

static void test_winspool(void)
{
    HMODULE h = LoadLibraryW(L"winspool.drv");
    CHECK(h != NULL, "LoadLibrary winspool.drv");
    if (!h) return;

    typedef DWORD (WINAPI *fn_PMsgW)(HANDLE, DWORD, HWND, LPWSTR, LPWSTR, DWORD);
    typedef BOOL  (WINAPI *fn_SetAFC)(HANDLE, DWORD, DWORD, DWORD, DWORD);
    typedef BOOL  (WINAPI *fn_A2W)(const void *, void *, DWORD, DWORD);
    typedef BOOL  (WINAPI *fn_W2A)(const void *, void *, DWORD, DWORD);
    typedef BOOL  (WINAPI *fn_OpenPrnW)(LPWSTR, LPHANDLE, LPPRINTER_DEFAULTSW);
    typedef BOOL  (WINAPI *fn_ClosePrn)(HANDLE);

    fn_PMsgW   pMsgW  = (fn_PMsgW)gpa(h, "PrinterMessageBoxW");
    fn_SetAFC  pAFC   = (fn_SetAFC)gpa(h, "SetAllocFailCount");
    fn_A2W     pA2W   = (fn_A2W)gpa(h, "ConvertAnsiDevModeToUnicodeDevmode");
    fn_W2A     pW2A   = (fn_W2A)gpa(h, "ConvertUnicodeDevModeToAnsiDevmode");
    fn_OpenPrnW pOpen = (fn_OpenPrnW)gpa(h, "OpenPrinterW");
    fn_ClosePrn pClose= (fn_ClosePrn)gpa(h, "ClosePrinter");
    CHECK(pMsgW && pAFC && pA2W && pW2A && pOpen && pClose, "winspool exports resolve");
    if (!pMsgW || !pAFC || !pA2W || !pW2A || !pOpen || !pClose) return;

    /* Win11 26100: PrinterMessageBoxW returns ERROR_NOT_SUPPORTED (50) without modifying LastError */
    SetLastError(0);
    CHECK(pMsgW(NULL, 0, NULL, L"msg", L"cap", MB_OK) == ERROR_NOT_SUPPORTED && GetLastError() == 0,
          "PrinterMessageBoxW NULL handle -> ERROR_NOT_SUPPORTED");
    SetLastError(0);
    CHECK(pAFC(NULL, 0, 0, 0, 0) == FALSE && GetLastError() == ERROR_INVALID_HANDLE,
          "SetAllocFailCount NULL handle");

    HANDLE hp = NULL;
    BOOL opened = pOpen(NULL, &hp, NULL);
    CHECK(opened && hp != NULL, "OpenPrinterW local server");
    if (opened && hp) {
        SetLastError(0x1234u);
        CHECK(pMsgW(hp, 0, NULL, L"hello", L"title", MB_OK) == ERROR_NOT_SUPPORTED && GetLastError() == 0x1234u,
              "PrinterMessageBoxW valid handle -> ERROR_NOT_SUPPORTED");

        CHECK(pAFC(hp, 1, 2, 0, 0) == TRUE, "SetAllocFailCount valid");
        SetLastError(0);
        CHECK(pAFC(hp, 1, 2, 0, 1) == FALSE && GetLastError() == ERROR_INVALID_PARAMETER, "SetAllocFailCount bad reserved");
        SetLastError(0);
        CHECK(pAFC(hp, 1, 2, 0xFFu, 0) == FALSE && GetLastError() == ERROR_INVALID_PARAMETER, "SetAllocFailCount bad flags");
        pClose(hp);
    }

    /* Real Win11 lowercase-'m' Convert*Devmode round-trip; NULL src faults with C0000005 on Win11 26100 */
    DEVMODEA dma;
    DEVMODEW dmw;
    DEVMODEA dma2;
    memset(&dma, 0, sizeof(dma));
    strcpy((char *)dma.dmDeviceName, "TestPrinter");
    dma.dmSize = sizeof(DEVMODEA);
    dma.dmFields = DM_ORIENTATION;
    dma.dmOrientation = DMORIENT_LANDSCAPE;
    memset(&dmw, 0, sizeof(dmw));
    CHECK(pA2W(&dma, &dmw, sizeof(dmw), 0) == TRUE && wcscmp(dmw.dmDeviceName, L"TestPrinter") == 0 &&
          dmw.dmOrientation == DMORIENT_LANDSCAPE, "ConvertAnsiDevModeToUnicodeDevmode");
    memset(&dma2, 0, sizeof(dma2));
    CHECK(pW2A(&dmw, &dma2, sizeof(dma2), 0) == TRUE && strcmp((char *)dma2.dmDeviceName, "TestPrinter") == 0 &&
          dma2.dmOrientation == DMORIENT_LANDSCAPE, "ConvertUnicodeDevModeToAnsiDevmode");
    EXPECT_AV(pA2W(NULL, &dmw, sizeof(dmw), 0), "ConvertAnsiDevModeToUnicodeDevmode NULL");
    CHECK(pW2A(&dmw, &dma2, 4, 0) == FALSE, "ConvertUnicodeDevModeToAnsiDevmode small buf");
}

static void test_icu(void)
{
    HMODULE h = LoadLibraryW(L"icu.dll");
    CHECK(h != NULL, "LoadLibrary icu.dll");
    if (!h) return;

    typedef HANDLE (WINAPI *fn_SortGet)(LPCWSTR, DWORD, void *);
    typedef BOOL   (WINAPI *fn_SortClose)(HANDLE);
    typedef int    (WINAPI *fn_SortKey)(HANDLE, DWORD, LPCWSTR, int, BYTE *, int);
    typedef HANDLE (WINAPI *fn_GrpGet)(LPCWSTR);
    typedef BOOL   (WINAPI *fn_GrpClose)(HANDLE);
    typedef int    (WINAPI *fn_GrpLet)(HANDLE, LPCWSTR, int, LPWSTR, int);

    fn_SortGet   pSGet   = (fn_SortGet)gpa(h, "SortGetHandle");
    fn_SortClose pSClose = (fn_SortClose)gpa(h, "SortCloseHandle");
    fn_SortKey   pSKey   = (fn_SortKey)gpa(h, "SortGetSearchKey");
    fn_GrpGet    pGGet   = (fn_GrpGet)gpa(h, "GetDefaultICUGroupingLetters");
    fn_GrpClose  pGClose = (fn_GrpClose)gpa(h, "CloseDefaultICUGroupingLetters");
    fn_GrpLet    pGLet   = (fn_GrpLet)gpa(h, "GetICUGroupingLetter");
    CHECK(pSGet && pSClose && pSKey && pGGet && pGClose && pGLet, "icu Win11 exports resolve");
    if (!pSGet || !pSClose || !pSKey || !pGGet || !pGClose || !pGLet) return;

    /* SortGetHandle / SortGetSearchKey / SortCloseHandle (Win11 26100 parity) */
    EXPECT_AV(pSGet((LPCWSTR)bad_ptr(), 0, NULL), "SortGetHandle bad locale");
    SetLastError(0);
    CHECK(pSClose(NULL) == TRUE && GetLastError() == 0, "SortCloseHandle(NULL) -> TRUE");
    HANDLE hs = pSGet(L"en-US", 0, NULL);
    CHECK(hs != NULL, "SortGetHandle en-US");
    if (hs) {
        BYTE ka[128] = {0}, kb[128] = {0}, kA_ci[128] = {0}, ka_ci[128] = {0};
        SetLastError(0);
        CHECK(pSKey(hs, 0, L"apple", -1, ka, 1) == -1 && GetLastError() == ERROR_INVALID_FLAGS,
              "SortGetSearchKey flags=0 -> -1/1004");
        SetLastError(0);
        CHECK(pSKey(NULL, 0, L"abc", -1, ka, (int)sizeof(ka)) == -1 && GetLastError() == ERROR_INVALID_FLAGS,
              "SortGetSearchKey NULL handle flags=0 -> -1/1004");
        int need_a = pSKey(hs, LCMAP_SORTKEY, L"apple", -1, NULL, 0);
        int need_b = pSKey(hs, LCMAP_SORTKEY, L"banana", -1, NULL, 0);
        CHECK(need_a > 0 && need_b > 0, "SortGetSearchKey size query (%d, %d)", need_a, need_b);
        SetLastError(0);
        CHECK(pSKey(hs, LCMAP_SORTKEY, L"apple", -1, ka, 1) == -1 && GetLastError() == ERROR_INSUFFICIENT_BUFFER,
              "SortGetSearchKey small buf");
        int na = pSKey(hs, LCMAP_SORTKEY, L"apple", -1, ka, (int)sizeof(ka));
        int nb = pSKey(hs, LCMAP_SORTKEY, L"banana", -1, kb, (int)sizeof(kb));
        CHECK(na == need_a && nb == need_b, "SortGetSearchKey lengths match");
        int ml = na < nb ? na : nb;
        CHECK(memcmp(ka, kb, (size_t)ml) < 0, "SortGetSearchKey apple < banana");

        int n1 = pSKey(hs, LCMAP_SORTKEY | NORM_IGNORECASE, L"Apple", -1, kA_ci, (int)sizeof(kA_ci));
        int n2 = pSKey(hs, LCMAP_SORTKEY | NORM_IGNORECASE, L"apple", -1, ka_ci, (int)sizeof(ka_ci));
        CHECK(n1 > 0 && n1 == n2 && memcmp(kA_ci, ka_ci, (size_t)n1) == 0, "SortGetSearchKey IGNORECASE");

        SetLastError(0);
        CHECK(pSKey(hs, 0, NULL, -1, ka, (int)sizeof(ka)) == -1 && GetLastError() == ERROR_INVALID_PARAMETER,
              "SortGetSearchKey NULL src");
        CHECK(pSClose(hs) == TRUE, "SortCloseHandle valid");
        SetLastError(0);
        CHECK(pSClose(hs) == FALSE && GetLastError() == ERROR_INVALID_HANDLE, "SortCloseHandle double-close");
        SetLastError(0);
        CHECK(pSKey(hs, LCMAP_SORTKEY, L"apple", -1, ka, (int)sizeof(ka)) == -1 && GetLastError() == ERROR_INVALID_HANDLE,
              "SortGetSearchKey closed handle");
    }

    /* Grouping letters */
    SetLastError(0);
    CHECK(pGClose(NULL) == TRUE && GetLastError() == 0, "CloseDefaultICUGroupingLetters(NULL) -> TRUE");
    {
        WCHAR gbuf0[8] = {0};
        EXPECT_AV(pGLet(NULL, L"apple", -1, gbuf0, 8), "GetICUGroupingLetter NULL handle");
    }
    HANDLE hg = pGGet(L"en-US");
    CHECK(hg != NULL, "GetDefaultICUGroupingLetters en-US");
    if (hg) {
        WCHAR gbuf[8] = {0};
        CHECK(pGLet(hg, L"apple", -1, NULL, 0) == 2, "GetICUGroupingLetter size query");
        SetLastError(0);
        CHECK(pGLet(hg, L"apple", -1, gbuf, 1) == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER,
              "GetICUGroupingLetter small buf");
        CHECK(pGLet(hg, L"apple", -1, gbuf, 8) == 2 && gbuf[0] == L'A' && gbuf[1] == 0, "group apple -> A");
        static const WCHAR kEcole[] = { 0x00E9, 'c', 'o', 'l', 'e', 0 };
        CHECK(pGLet(hg, kEcole, -1, gbuf, 8) == 2 && gbuf[0] == L'E', "group ecole -> E");
        CHECK(pGLet(hg, L"42", -1, gbuf, 8) == 2 && gbuf[0] == L'#', "group 42 -> #");
        CHECK(pGLet(hg, L"@home", -1, gbuf, 8) == 2 && gbuf[0] == L'&', "group @home -> &");
        CHECK(pGClose(hg) == TRUE, "CloseDefaultICUGroupingLetters valid");
        SetLastError(0);
        CHECK(pGClose(hg) == FALSE && GetLastError() == ERROR_INVALID_HANDLE, "CloseDefaultICUGroupingLetters double-close");
    }
}

static void test_kerberos_msv1_0(void)
{
    HMODULE hK = LoadLibraryW(L"kerberos.dll");
    HMODULE hM = LoadLibraryW(L"msv1_0.dll");
    CHECK(hK && hM, "LoadLibrary kerberos & msv1_0");
    if (!hK || !hM) return;

    typedef LONG (WINAPI *fn_KerbDom)(DWORD);
    typedef LONG (WINAPI *fn_KerbKdc)(void *);
    typedef LONG (WINAPI *fn_SpInit)(ULONG_PTR, void *, void *);
    fn_KerbDom pDom = (fn_KerbDom)gpa(hK, "KerbDomainChangeCallback");
    fn_KerbKdc pKdc = (fn_KerbKdc)gpa(hK, "KerbKdcCallBack");
    fn_SpInit  pKInit = (fn_SpInit)gpa(hK, "SpInitialize");
    CHECK(pDom && pKdc && pKInit, "kerberos exports resolve");
    if (pDom && pKdc && pKInit) {
        CHECK(pDom(12) == 0, "KerbDomainChangeCallback(12) -> STATUS_SUCCESS");
        DWORD dummy = 1;
        EXPECT_AV(pKdc(NULL), "KerbKdcCallBack(NULL) uninit");
        EXPECT_AV(pKdc(&dummy), "KerbKdcCallBack(valid) uninit");
        EXPECT_AV(pKdc(bad_ptr()), "KerbKdcCallBack(bad) uninit");
        CHECK(pKInit(1, NULL, NULL) == 0, "kerberos SpInitialize");
        CHECK(pKdc(&dummy) == 0, "KerbKdcCallBack(valid) after SpInitialize");
    }

    typedef void (WINAPI *fn_LogonTerm)(void *);
    typedef BOOL (WINAPI *fn_SubAuth)(ULONG);
    typedef LONG (WINAPI *fn_SamLogoff)(void *, void *, void *);

    fn_SpInit    pSpInit = (fn_SpInit)gpa(hM, "SpInitialize");
    fn_LogonTerm pTerm   = (fn_LogonTerm)gpa(hM, "LsaApLogonTerminated");
    fn_SubAuth   pSubA   = (fn_SubAuth)gpa(hM, "Msv1_0SubAuthenticationPresent");
    fn_SamLogoff pLogoff = (fn_SamLogoff)gpa(hM, "MsvSamLogoff");
    CHECK(pSpInit && pTerm && pSubA && pLogoff, "msv1_0 exports resolve");
    if (pSpInit && pTerm && pSubA && pLogoff) {
        EXPECT_AV(pSpInit(2, bad_ptr(), NULL), "msv1_0 SpInitialize bad params");
        EXPECT_AV(pSpInit(2, NULL, bad_ptr()), "msv1_0 SpInitialize bad lsa_fns");
        EXPECT_AV(pSubA(0), "Msv1_0SubAuthenticationPresent uninit");
        CHECK(pSpInit(2, NULL, NULL) == 0, "msv1_0 SpInitialize valid");

        LUID luid = { 0x11223344u, 0 };
        pTerm(NULL);
        pTerm(&luid);
        pTerm(bad_ptr());

        CHECK(pSubA(256) == FALSE, "Msv1_0SubAuthenticationPresent(>255) -> FALSE");
        CHECK(pSubA(199) == FALSE, "Msv1_0SubAuthenticationPresent(199) absent -> FALSE");
        HKEY hk = NULL;
        if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Lsa\\MSV1_0",
                            0, NULL, 0, KEY_WRITE | KEY_READ, NULL, &hk, NULL) == ERROR_SUCCESS && hk) {
            const WCHAR val[] = L"testsubauth";
            RegSetValueExW(hk, L"Auth199", 0, REG_SZ, (const BYTE *)val, (DWORD)sizeof(val));
            CHECK(pSubA(199) == TRUE, "Msv1_0SubAuthenticationPresent(199) registered -> TRUE");
            RegDeleteValueW(hk, L"Auth199");
            RegCloseKey(hk);
            CHECK(pSubA(199) == FALSE, "Msv1_0SubAuthenticationPresent(199) after delete -> FALSE");
        }

        BYTE good_sid[12] = { 1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0 };
        BYTE bad_sid[8]   = { 2, 1, 0, 0, 0, 0, 0, 5 };
        DWORD info = 1;
        CHECK(pLogoff(NULL, NULL, NULL) == 0, "MsvSamLogoff all-NULL -> STATUS_SUCCESS");
        CHECK(pLogoff((void *)(uintptr_t)1, bad_ptr(), NULL) == 0, "MsvSamLogoff bad info -> STATUS_SUCCESS");
        CHECK(pLogoff((void *)(uintptr_t)1, &info, bad_sid) == 0, "MsvSamLogoff bad sid -> STATUS_SUCCESS");
        CHECK(pLogoff((void *)(uintptr_t)1, &info, good_sid) == 0, "MsvSamLogoff valid -> STATUS_SUCCESS");
    }
}

static void test_urlmon_ole32_shdocvw_msi(void)
{
    HMODULE hUrl = LoadLibraryW(L"urlmon.dll");
    HMODULE hOle = LoadLibraryW(L"ole32.dll");
    HMODULE hShd = LoadLibraryW(L"shdocvw.dll");
    HMODULE hMsi = LoadLibraryW(L"msi.dll");
    CHECK(hUrl && hOle && hShd && hMsi, "LoadLibrary urlmon/ole32/shdocvw/msi");
    if (!hUrl || !hOle || !hShd || !hMsi) return;

    typedef HRESULT (WINAPI *fn_ProtoFlags)(LPCWSTR, DWORD *, DWORD);
    typedef HRESULT (WINAPI *fn_CoInst)(void *, DWORD, void *, void *, LPWSTR);
    fn_ProtoFlags pPF = (fn_ProtoFlags)gpa(hUrl, "CoInternetGetProtocolFlags");
    fn_CoInst pCI_u   = (fn_CoInst)gpa(hUrl, "CoInstall");
    fn_CoInst pPCI_u  = (fn_CoInst)gpa(hUrl, "PrivateCoInstall");
    fn_CoInst pCI_o   = (fn_CoInst)gpa(hOle, "CoInstall");
    CHECK(pPF && pCI_u && pPCI_u && pCI_o, "urlmon/ole32 exports resolve");
    if (pPF && pCI_u && pPCI_u && pCI_o) {
        DWORD fl = 0xDEADBEEFu;
        CHECK(pPF(NULL, &fl, 0) == E_NOTIMPL && fl == 0xDEADBEEFu, "CoInternetGetProtocolFlags NULL url -> E_NOTIMPL");
        CHECK(pPF(L"https://example.com", NULL, 0) == E_NOTIMPL, "CoInternetGetProtocolFlags NULL flags -> E_NOTIMPL");
        CHECK(pPF(L"https://example.com", &fl, 1) == E_NOTIMPL && fl == 0xDEADBEEFu, "CoInternetGetProtocolFlags reserved!=0 -> E_NOTIMPL");
        CHECK(pPF(L"https://example.com/a", &fl, 0) == E_NOTIMPL && fl == 0xDEADBEEFu, "CoInternetGetProtocolFlags https -> E_NOTIMPL");
        CHECK(pPF(L"file:///C:/a.txt", &fl, 0) == E_NOTIMPL && fl == 0xDEADBEEFu, "CoInternetGetProtocolFlags file -> E_NOTIMPL");

        struct { DWORD tyspec; GUID clsid; } spec;
        memset(&spec, 0, sizeof(spec));
        spec.clsid.Data1 = 0xDEADBEEFu;
        EXPECT_AV(pCI_u(NULL, 0, NULL, NULL, NULL), "urlmon!CoInstall NULL pbc");
        EXPECT_AV(pPCI_u(NULL, 0, NULL, NULL, NULL), "urlmon!PrivateCoInstall NULL pbc");
        EXPECT_AV(pCI_o(NULL, 0, &spec, NULL, NULL), "ole32!CoInstall NULL pbc");

        typedef HRESULT (WINAPI *fn_CreateBC)(DWORD, void **);
        fn_CreateBC pCreateBC = (fn_CreateBC)gpa(hOle, "CreateBindCtx");
        void *pbc = NULL;
        if (pCreateBC && SUCCEEDED(pCreateBC(0, &pbc)) && pbc) {
            CHECK(pCI_u(pbc, 0, NULL, NULL, NULL) == E_INVALIDARG, "urlmon!CoInstall NULL spec");
            CHECK(pPCI_u(pbc, 0, NULL, NULL, NULL) == E_INVALIDARG, "urlmon!PrivateCoInstall NULL spec");
            CHECK(pCI_o(pbc, 0, NULL, NULL, NULL) == E_INVALIDARG, "ole32!CoInstall NULL spec");
            CHECK(pCI_u(pbc, 0, &spec, NULL, NULL) == (HRESULT)0x80040154u, "urlmon!CoInstall unknown CLSID");
            CHECK(pPCI_u(pbc, 0, &spec, NULL, NULL) == (HRESULT)0x80040154u, "urlmon!PrivateCoInstall unknown CLSID");
            CHECK(pCI_o(pbc, 0, &spec, NULL, NULL) == (HRESULT)0x80040154u, "ole32!CoInstall forwards to urlmon");
            typedef ULONG (WINAPI *fn_Rel)(void *);
            (*(fn_Rel **)pbc)[2](pbc);
        }
    }

    typedef BOOL (WINAPI *fn_RegWC)(const void *);
    fn_RegWC pRegWC = (fn_RegWC)gpa(hShd, "DllRegisterWindowClasses");
    CHECK(pRegWC != NULL, "shdocvw!DllRegisterWindowClasses resolves");
    if (pRegWC) {
        EXPECT_AV(pRegWC(bad_ptr()), "DllRegisterWindowClasses bad ptr");
        CHECK(pRegWC(NULL) == TRUE, "DllRegisterWindowClasses(NULL) succeeds");
        WNDCLASSW wc;
        memset(&wc, 0, sizeof(wc));
        CHECK(GetClassInfoW(NULL, L"Shell Embedding", &wc) != 0, "Shell Embedding registered");
        memset(&wc, 0, sizeof(wc));
        CHECK(GetClassInfoW(NULL, L"Shell DocObject View", &wc) != 0, "Shell DocObject View registered");
    }

    typedef UINT (WINAPI *fn_MsiOff)(ULONG64);
    fn_MsiOff pOff = (fn_MsiOff)gpa(hMsi, "MsiSetOfflineContextW");
    CHECK(pOff != NULL, "msi!MsiSetOfflineContextW resolves");
    if (pOff) {
        CHECK(pOff(0) == ERROR_SUCCESS, "MsiSetOfflineContextW(0)");
        CHECK(pOff(1) == 1627u /* ERROR_FUNCTION_FAILED */, "MsiSetOfflineContextW(1) -> ERROR_FUNCTION_FAILED");
        CHECK(pOff(0x10000ULL) == ERROR_INVALID_PARAMETER, "MsiSetOfflineContextW invalid bit");
        CHECK(pOff(0xFFFFFFFF00000000ULL) == ERROR_SUCCESS, "MsiSetOfflineContextW upper32 ignored");
        CHECK(pOff(0) == ERROR_SUCCESS, "MsiSetOfflineContextW restore 0");
    }
}

static void test_d3dcompiler_d3d10(void)
{
    const WCHAR *comp_dlls[2] = { L"d3dcompiler_46.dll", L"d3dcompiler_47.dll" };
    for (int i = 0; i < 2; i++) {
        HMODULE h = LoadLibraryW(comp_dlls[i]);
        CHECK(h != NULL, "LoadLibrary d3dcompiler %d", i);
        if (!h) continue;
        CHECK(GetProcAddress(h, "D3DCompile") != NULL, "D3DCompile (%d)", i);
        CHECK(GetProcAddress(h, "D3DCompile2") != NULL, "D3DCompile2 (%d)", i);
        CHECK(GetProcAddress(h, "D3DPreprocess") != NULL, "D3DPreprocess (%d)", i);
        CHECK(GetProcAddress(h, "D3DReflect") != NULL, "D3DReflect (%d)", i);
        typedef BOOL (WINAPI *fn_Mute)(void);
        typedef HRESULT (WINAPI *fn_RetFail1)(HRESULT, DWORD, const char *);
        fn_Mute pMute = (fn_Mute)gpa(h, "DebugSetMute");
        fn_RetFail1 pRF = (fn_RetFail1)gpa(h, "D3DReturnFailure1");
        CHECK(pMute && pRF, "DebugSetMute & D3DReturnFailure1 resolve (%d)", i);
        if (pMute && pRF) {
            CHECK(pMute() == TRUE, "DebugSetMute returns TRUE (%d)", i);
            CHECK(pRF(E_FAIL, 42, "test.hlsl") == E_FAIL, "D3DReturnFailure1 E_FAIL (%d)", i);
            CHECK(pRF(S_OK, 0, NULL) == S_OK, "D3DReturnFailure1 S_OK (%d)", i);
            CHECK(pRF(E_INVALIDARG, 1, (const char *)bad_ptr()) == E_INVALIDARG, "D3DReturnFailure1 bad file ptr (%d)", i);
        }
    }

    const WCHAR *d10_dlls[2] = { L"d3d10.dll", L"d3d10_1.dll" };
    for (int i = 0; i < 2; i++) {
        HMODULE h = LoadLibraryW(d10_dlls[i]);
        CHECK(h != NULL, "LoadLibrary d3d10 %d", i);
        if (!h) continue;
        typedef DWORD (WINAPI *fn_Ver)(void);
        typedef HRESULT (WINAPI *fn_Reg)(void);
        fn_Ver pVer = (fn_Ver)gpa(h, "D3D10GetVersion");
        fn_Reg pReg = (fn_Reg)gpa(h, "D3D10RegisterLayers");
        CHECK(pVer && pReg, "D3D10GetVersion & D3D10RegisterLayers resolve (%d)", i);
        if (pVer && pReg) {
            CHECK(pVer() != 0, "D3D10GetVersion non-zero (%d)", i);
            CHECK(pReg() == E_NOTIMPL, "D3D10RegisterLayers E_NOTIMPL on Win11 (%d)", i);
        }
    }
}

int main(void)
{
    g_av_tid = GetCurrentThreadId();
    PVOID veh = AddVectoredExceptionHandler(1, w1163_veh);
    test_ntdll();
    test_kernel32();
    test_winspool();
    test_icu();
    test_kerberos_msv1_0();
    test_urlmon_ole32_shdocvw_msi();
    test_d3dcompiler_d3d10();
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fail) {
        fprintf(stderr, "WAVE_1163 FAILED (%d errors)\n", g_fail);
        return 1;
    }
    printf("WAVE_1163 OK\n");
    return 0;
}
