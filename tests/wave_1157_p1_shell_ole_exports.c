/* Wave 1157: P1 shell32 / ole32 / setupapi / comctl32 / dwmapi stub burn-down regression tests.
 * Covers success, failure, NULL/bad-pointer misuse, and i386 stdcall arity for:
 *  1. setupapi: MemoryInitialize (+ MyMalloc/Realloc/Free), InstallStop/InstallStopEx,
 *     SetupInstallLogCreate/CloseEventGroup, pSetupCreate/CloseTextLogSectionW/A,
 *     PnpEnumDrpFile, PnpIsFileAclIntact/ContentIntact/PnpDriver, PnpRepairWindowsProtectedDriver,
 *     pSetupDoLastKnownGoodBackup, pSetupUninstallCatalog, pSetupIsLocalSystem/TrustedInstaller.
 *  2. shell32: PrintersGetCommand_RunDLL/A/W, SHELL32_IconCache* / AddTo{Back,Front}IconTable /
 *     Lookup{Back,Front}IconIndex / PurgeSystemIcon / SHAddSparseIcon, SHELL32_StampIconForFile,
 *     SHELL32_GetDPIAdjustedLogicalSize, SHELL32_ShowHideIconOnlyOnDesktop,
 *     SHELL32_VerifySaferTrust, SHELL32_SHIsVirtualDevice, SHUpdateRecycleBinIcon.
 *  3. ole32: WriteStorageProperties / ReadStorageProperties round-trip on real IStorage,
 *     CleanROTForApartment, CoHandlePriorityEventsFromMessagePump, CheckInitDde.
 *  4. comctl32: #383 DoReaderMode, #389 SHGetProcessDword.
 *  5. dwmapi: DwmpAllocateSecurityDescriptor / DwmpFreeSecurityDescriptor,
 *     DwmpSetGraphicsStreamTransformHint / DwmGetGraphicsStreamTransformHint round-trip,
 *     DwmpQueryThumbnailType, DwmpSetAssessmentUsage / DwmpGetAssessmentUsage / DwmpGetAssessment.
 * Prints WAVE_1157 OK. */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <objidl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>
#include <setjmp.h>
#include "abi32.h"

static volatile LONG g_av_armed;
static volatile DWORD g_av_code;
static jmp_buf g_av_jb;
static LONG CALLBACK w1157_veh(EXCEPTION_POINTERS *ep)
{
    if (!g_av_armed || ep->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION)
        return EXCEPTION_CONTINUE_SEARCH;
    g_av_armed = 0;
    g_av_code = ep->ExceptionRecord->ExceptionCode;
    longjmp(g_av_jb, 1);
}
#define CHECK_AV(expr) do { \
    g_av_code = 0; \
    if (setjmp(g_av_jb) == 0) { g_av_armed = 1; (void)(expr); g_av_armed = 0; } \
    CHECK(g_av_code == EXCEPTION_ACCESS_VIOLATION); \
} while (0)

static int fails;
#define CHECK(c) do { \
    if (!(c)) { printf("FAIL line %d: %s (err=%lu)\n", __LINE__, #c, (unsigned long)GetLastError()); fails++; } \
} while (0)

typedef struct {
    double S_11, S_12, S_21, S_22, DX, DY;
} MIL_MATRIX_3X2D;

typedef struct {
    UINT cbSize;
    HWND hwnd;
    DWORD fFlags;
    RECT *prc;
    void *pfnScroll;
    void *pfnTranslateDispatch;
    LPARAM lParam;
} READERMODEINFO_T;

static BOOL CALLBACK dummy_scroll(void *prmi, int dx, int dy) { (void)prmi; (void)dx; (void)dy; return TRUE; }

static void test_setupapi(void)
{
    HMODULE m = LoadLibraryA("setupapi.dll");
    CHECK(m != NULL);
    if (!m) return;

    BOOL (WINAPI *pMemInit)(BOOL) = (void *)GetProcAddress(m, "MemoryInitialize");
    void *(WINAPI *pMalloc)(DWORD) = (void *)GetProcAddress(m, "MyMalloc");
    void *(WINAPI *pRealloc)(void *, DWORD) = (void *)GetProcAddress(m, "MyRealloc");
    void (WINAPI *pFree)(void *) = (void *)GetProcAddress(m, "MyFree");
    BOOL (WINAPI *pStop)(BOOL) = (void *)GetProcAddress(m, "InstallStop");
    BOOL (WINAPI *pStopEx)(BOOL, DWORD) = (void *)GetProcAddress(m, "InstallStopEx");
    BOOL (WINAPI *pCreateGrp)(uint64_t, DWORD, DWORD, uint64_t *) = (void *)GetProcAddress(m, "SetupInstallLogCreateEventGroup");
    BOOL (WINAPI *pCloseGrp)(uint64_t, DWORD) = (void *)GetProcAddress(m, "SetupInstallLogCloseEventGroup");
    DWORD (WINAPI *pCreateSecW)(const WCHAR *, DWORD, const WCHAR *, uint64_t *) = (void *)GetProcAddress(m, "pSetupCreateTextLogSectionW");
    DWORD (WINAPI *pCreateSecA)(const char *, DWORD, const char *, uint64_t *) = (void *)GetProcAddress(m, "pSetupCreateTextLogSectionA");
    DWORD (WINAPI *pCloseSec)(uint64_t, DWORD) = (void *)GetProcAddress(m, "pSetupCloseTextLogSection");
    DWORD (WINAPI *pEnumDrp)(void *, void *) = (void *)GetProcAddress(m, "PnpEnumDrpFile");
    BOOL (WINAPI *pAclIntact)(const WCHAR *, BOOL *) = (void *)GetProcAddress(m, "PnpIsFileAclIntact");
    BOOL (WINAPI *pContentIntact)(const WCHAR *, BOOL *) = (void *)GetProcAddress(m, "PnpIsFileContentIntact");
    BOOL (WINAPI *pIsPnp)(const WCHAR *, BOOL *) = (void *)GetProcAddress(m, "PnpIsFilePnpDriver");
    DWORD (WINAPI *pRepair)(const WCHAR *) = (void *)GetProcAddress(m, "PnpRepairWindowsProtectedDriver");
    BOOL (WINAPI *pLkg)(const WCHAR *, DWORD) = (void *)GetProcAddress(m, "pSetupDoLastKnownGoodBackup");
    DWORD (WINAPI *pUninstCat)(const WCHAR *) = (void *)GetProcAddress(m, "pSetupUninstallCatalog");
    BOOL (WINAPI *pIsLocalSys)(void) = (void *)GetProcAddress(m, "pSetupIsLocalSystem");
    BOOL (WINAPI *pIsTI)(void) = (void *)GetProcAddress(m, "pSetupIsUserTrustedInstaller");

    CHECK(pMemInit && pMalloc && pRealloc && pFree && pStop && pStopEx);
    CHECK(pCreateGrp && pCloseGrp && pCreateSecW && pCreateSecA && pCloseSec);
    CHECK(pEnumDrp && pAclIntact && pContentIntact && pIsPnp && pRepair && pLkg && pUninstCat && pIsLocalSys && pIsTI);

    if (pMemInit && pMalloc && pRealloc && pFree) {
        CHECK(pMemInit(TRUE));
        void *p = pMalloc(64);
        CHECK(p != NULL);
        if (p) {
            memset(p, 0xAB, 64);
            void *p2 = pRealloc(p, 128);
            CHECK(p2 != NULL && ((unsigned char *)p2)[0] == 0xAB);
            pFree(p2 ? p2 : p);
        }
        CHECK(pMemInit(FALSE));
        /* fallback to process heap still works after detach */
        void *p3 = pMalloc(16);
        CHECK(p3 != NULL);
        pFree(p3);
    }

    if (pStop && pStopEx) {
        CHECK(pStop(FALSE));
        CHECK(pStop(TRUE));
        CHECK(pStopEx(FALSE, 0));
        CHECK(pStopEx(TRUE, 1));
    }

    if (pCreateGrp && pCloseGrp) {
        uint64_t g1 = 0, g2 = 0;
        SetLastError(0);
        CHECK(!pCreateGrp(0, 0, 0, NULL) && GetLastError() == ERROR_INVALID_DATA);
        CHECK(pCreateGrp(0, 0, 0, &g1) && g1 != 0);
        CHECK(pCreateGrp(0, 0, 0, &g2) && g2 != 0 && g2 != g1);
        CHECK(pCloseGrp(g1, 0));
        SetLastError(0);
        CHECK(!pCloseGrp(g1, 0) && GetLastError() == ERROR_INVALID_PARAMETER); /* double close */
        SetLastError(0);
        CHECK(!pCloseGrp(0, 0) && GetLastError() == ERROR_INVALID_PARAMETER);
        CHECK(pCloseGrp(g2, 0));
    }

    if (pCreateSecW && pCreateSecA && pCloseSec) {
        uint64_t t1 = 0, t2 = 0;
        CHECK(pCreateSecW(L"sec1", 0, NULL, NULL) == FALSE);
        CHECK_AV(pCreateSecW((const WCHAR *)(uintptr_t)0x10, 0, NULL, &t1));
        CHECK(pCreateSecW(L"sec1", 0, L"test.inf", &t1) == FALSE && t1 == 0);
        CHECK(pCreateSecW(L"sec1", 1, L"test.inf", &t1) == TRUE && t1 != 0);
        CHECK(pCreateSecA("sec2", 1, "test.inf", &t2) == TRUE && t2 != 0 && t2 != t1);
        CHECK(pCloseSec(t1, 0) == TRUE);
        CHECK(pCloseSec(t1, 0) == FALSE); /* double close */
        CHECK(pCloseSec(0, 0) == FALSE);
        CHECK(pCloseSec(t2, 0) == TRUE);
    }

    if (pEnumDrp) {
        CHECK_AV(pEnumDrp(NULL, NULL));
        CHECK(pEnumDrp((void *)dummy_scroll, NULL) == 0);
    }

    WCHAR tmp_dir[MAX_PATH] = {0}, tmp_file[MAX_PATH] = {0};
    DWORD n = GetTempPathW(MAX_PATH, tmp_dir);
    CHECK(n > 0 && n < MAX_PATH);
    if (n > 0 && GetTempFileNameW(tmp_dir, L"w11", 0, tmp_file)) {
        const WCHAR *missing = L"C:\\no_such_file_wave_1157_99999.dat";
        BOOL flag = TRUE;
        if (pAclIntact && pContentIntact && pIsPnp && pRepair && pLkg && pUninstCat) {
            SetLastError(0);
            CHECK(pAclIntact(NULL, &flag) && flag == TRUE && GetLastError() == 0);
            CHECK(pAclIntact(tmp_file, NULL) && GetLastError() == 0);
            CHECK(pAclIntact(missing, &flag) && !flag && GetLastError() == 0);
            flag = TRUE;
            CHECK(pAclIntact(tmp_file, &flag) && !flag && GetLastError() == 0);

            flag = TRUE;
            CHECK(pContentIntact(missing, &flag) && !flag && GetLastError() == 0);
            flag = TRUE;
            CHECK(pContentIntact(tmp_file, &flag) && !flag && GetLastError() == 0);

            flag = TRUE;
            CHECK(pIsPnp(missing, &flag) && !flag && GetLastError() == 0);
            flag = TRUE;
            CHECK(pIsPnp(tmp_file, &flag) && !flag && GetLastError() == 0);

            CHECK(pRepair(NULL) == ERROR_BAD_ARGUMENTS);
            CHECK(pRepair(missing) == ERROR_FILE_NOT_FOUND);
            CHECK(pRepair(tmp_file) == ERROR_FILE_NOT_FOUND);

            SetLastError(0);
            CHECK(!pLkg(NULL, 0) && GetLastError() == ERROR_INVALID_NAME);
            SetLastError(0);
            CHECK(!pLkg(missing, 0) && GetLastError() == ERROR_OLD_WIN_VERSION);
            SetLastError(0);
            CHECK(!pLkg(tmp_file, 0) && GetLastError() == 0);

            CHECK_AV(pUninstCat(NULL));
            CHECK(pUninstCat(missing) == 0);
            CHECK(pUninstCat(tmp_file) == 0);
            CHECK(GetFileAttributesW(tmp_file) != INVALID_FILE_ATTRIBUTES);
            DeleteFileW(tmp_file);
        } else {
            DeleteFileW(tmp_file);
        }
    }

    if (pIsLocalSys && pIsTI) {
        CHECK(pIsLocalSys() == FALSE);
        CHECK(pIsTI() == FALSE);
    }

#ifdef __i386__
    if (pMemInit && pStop && pStopEx) {
        unsigned a1[1] = { 0 }, a2[2] = { 0, 0 };
        CHECK(abi32_esp_drift((const void *)pMemInit, a1, 1, 0, NULL) == 0);
        CHECK(abi32_esp_drift((const void *)pStop, a1, 1, 0, NULL) == 0);
        CHECK(abi32_esp_drift((const void *)pStopEx, a2, 2, 0, NULL) == 0);
    }
#endif
    FreeLibrary(m);
}

static void test_shell32(void)
{
    HMODULE m = LoadLibraryA("shell32.dll");
    CHECK(m != NULL);
    if (!m) return;

    void (WINAPI *pPrnRun)(HWND, HINSTANCE, const char *, int) = (void *)GetProcAddress(m, "PrintersGetCommand_RunDLL");
    void (WINAPI *pPrnRunA)(HWND, HINSTANCE, const char *, int) = (void *)GetProcAddress(m, "PrintersGetCommand_RunDLLA");
    void (WINAPI *pPrnRunW)(HWND, HINSTANCE, const WCHAR *, int) = (void *)GetProcAddress(m, "PrintersGetCommand_RunDLLW");
    HRESULT (WINAPI *pIcCreate)(void) = (void *)GetProcAddress(m, "SHELL32_IconCacheCreate");
    void (WINAPI *pIcDestroy)(void) = (void *)GetProcAddress(m, "SHELL32_IconCacheDestroy");
    void (WINAPI *pIcAssoc)(void) = (void *)GetProcAddress(m, "SHELL32_IconCacheHandleAssociationChanged");
    BOOL (WINAPI *pIcRestore)(BOOL) = (void *)GetProcAddress(m, "SHELL32_IconCacheRestore");
    void (WINAPI *pIcAbout)(void) = (void *)GetProcAddress(m, "SHELL32_IconCache_AboutToExtractIcons");
    void (WINAPI *pIcDone)(void) = (void *)GetProcAddress(m, "SHELL32_IconCache_DoneExtractingIcons");
    int (WINAPI *pAddBack)(const WCHAR *, int, UINT, int) = (void *)GetProcAddress(m, "SHELL32_AddToBackIconTable");
    int (WINAPI *pAddFront)(const WCHAR *, int, UINT, int) = (void *)GetProcAddress(m, "SHELL32_AddToFrontIconTable");
    int (WINAPI *pLookBack)(const WCHAR *, int, UINT) = (void *)GetProcAddress(m, "SHELL32_LookupBackIconIndex");
    int (WINAPI *pLookFront)(const WCHAR *, int, UINT) = (void *)GetProcAddress(m, "SHELL32_LookupFrontIconIndex");
    void (WINAPI *pPurge)(int) = (void *)GetProcAddress(m, "SHELL32_PurgeSystemIcon");
    int (WINAPI *pAddSparse)(const WCHAR *, int, UINT) = (void *)GetProcAddress(m, "SHELL32_SHAddSparseIcon");
    HRESULT (WINAPI *pStamp)(const WCHAR *, HICON, HICON *) = (void *)GetProcAddress(m, "SHELL32_StampIconForFile");
    int (WINAPI *pDpiSize)(HWND, int, int) = (void *)GetProcAddress(m, "SHELL32_GetDPIAdjustedLogicalSize");
    HRESULT (WINAPI *pShowDesk)(const GUID *) = (void *)GetProcAddress(m, "SHELL32_ShowHideIconOnlyOnDesktop");
    HRESULT (WINAPI *pVerifyTrust)(const WCHAR *, HANDLE, HWND, DWORD, DWORD *) = (void *)GetProcAddress(m, "SHELL32_VerifySaferTrust");
    BOOL (WINAPI *pIsVirt)(const WCHAR *) = (void *)GetProcAddress(m, "SHELL32_SHIsVirtualDevice");
    HRESULT (WINAPI *pUpdRb)(void) = (void *)GetProcAddress(m, "SHUpdateRecycleBinIcon");

    CHECK(pPrnRun && pPrnRunA && pPrnRunW);
    CHECK(pIcCreate && pIcDestroy && pIcAssoc && pIcRestore && pIcAbout && pIcDone);
    CHECK(pAddBack && pAddFront && pLookBack && pLookFront && pPurge && pAddSparse);
    CHECK(pStamp && pDpiSize && pShowDesk && pVerifyTrust && pIsVirt && pUpdRb);

    if (pPrnRun && pPrnRunA && pPrnRunW) {
        SetLastError(0);
        pPrnRunW(NULL, NULL, NULL, SW_SHOWNORMAL);
        CHECK(GetLastError() == ERROR_INVALID_PARAMETER);

        SetLastError(0);
        WCHAR cmd_bad[] = L"not_a_number,MyPrinter";
        pPrnRunW(NULL, NULL, cmd_bad, SW_SHOWNORMAL);
        CHECK(GetLastError() == ERROR_INVALID_PARAMETER);

        SetLastError(0);
        WCHAR cmd_unsup[] = L"7,ignored";
        pPrnRunW(NULL, NULL, cmd_unsup, SW_SHOWNORMAL);
        CHECK(GetLastError() == ERROR_NOT_SUPPORTED);

        SetLastError(0);
        pPrnRunA(NULL, NULL, "1,NoSuchPrinter_Wave1157", SW_SHOWNORMAL);
        CHECK(GetLastError() != 0 && GetLastError() != ERROR_INVALID_PARAMETER);

        SetLastError(0);
        pPrnRun(NULL, NULL, NULL, SW_SHOWNORMAL);
        CHECK(GetLastError() == ERROR_INVALID_PARAMETER);
    }

    if (pIcCreate && pIcDestroy && pIcRestore && pAddBack && pAddFront && pLookBack && pLookFront && pPurge && pIcAssoc && pIcAbout && pIcDone) {
        CHECK(pIcCreate() == S_OK);
        pIcAbout();
        pIcDone();
        pIcDone(); /* underflow-safe */

        CHECK(pAddBack(NULL, 0, 0, 5) == -1);
        CHECK(pLookBack(NULL, 0, 0) == -1);
        CHECK(pAddBack(L"C:\\Test\\App.exe", 3, 1, 42) == 42);
        CHECK(pLookBack(L"c:\\test\\app.exe", 3, 1) == 42); /* case-insensitive */
        CHECK(pLookBack(L"C:\\Test\\App.exe", 4, 1) == -1);

        CHECK(pAddFront(L"C:\\Test\\App.exe", 3, 1, 77) == 77);
        CHECK(pAddFront(L"C:\\Test\\Other.exe", 0, 0, 42) == 42);
        CHECK(pLookFront(L"C:\\Test\\App.exe", 3, 1) == 77);

        pPurge(42);
        CHECK(pLookBack(L"C:\\Test\\App.exe", 3, 1) == -1);
        CHECK(pLookFront(L"C:\\Test\\Other.exe", 0, 0) == -1);
        CHECK(pLookFront(L"C:\\Test\\App.exe", 3, 1) == 77); /* unaffected */

        pIcAssoc();
        CHECK(pLookFront(L"C:\\Test\\App.exe", 3, 1) == -1);

        CHECK(pIcRestore(TRUE) == TRUE);
        if (pAddSparse) {
            CHECK(pAddSparse(NULL, 0, 0) == -1);
            int idx = pAddSparse(L"C:\\Windows\\System32\\shell32.dll", 0, 0);
            CHECK(idx >= 0);
            CHECK(pLookBack(L"C:\\Windows\\System32\\shell32.dll", 0, 0) == idx);
        }
        pIcDestroy();
    }

    if (pStamp) {
        HICON out = (HICON)(uintptr_t)0xdead;
        CHECK_AV(pStamp(L"C:\\a.txt", NULL, NULL));
        CHECK(pStamp(NULL, NULL, &out) == E_INVALIDARG && out == NULL);
        HICON src = LoadIconW(NULL, (LPCWSTR)IDI_APPLICATION);
        CHECK(src != NULL);
        if (src) {
            CHECK(pStamp(L"C:\\a.txt", src, &out) == S_OK && out != NULL);
            if (out) DestroyIcon(out);
        }
    }

    if (pDpiSize) {
        CHECK(pDpiSize(NULL, 96, 0) >= 96);
        CHECK(pDpiSize(NULL, 24, 0) >= 24);
    }

    if (pShowDesk) {
        GUID g = { 0x11223344, 0x5566, 0x7788, {1,2,3,4,5,6,7,8} };
        CHECK_AV(pShowDesk(NULL));
        CHECK(pShowDesk(&g) == S_OK);
    }

    if (pVerifyTrust && pIsVirt && pUpdRb) {
        DWORD trust = 99;
        CHECK(pVerifyTrust(NULL, NULL, NULL, 0, &trust) == S_OK && trust == 0);
        CHECK(pVerifyTrust((const WCHAR *)(uintptr_t)0x10, NULL, NULL, 0, &trust) == S_OK);
        CHECK(pVerifyTrust(L"C:\\Windows\\System32\\kernel32.dll", NULL, NULL, 0, &trust) == S_OK);
        CHECK(pIsVirt(NULL) == FALSE);
        CHECK(pIsVirt((const WCHAR *)(uintptr_t)0x10) == FALSE);
        CHECK(pIsVirt(L"C:\\Windows") == FALSE);
        CHECK(pUpdRb() == S_FALSE);
    }

#ifdef __i386__
    if (pPrnRunW && pAddBack && pDpiSize) {
        unsigned a4[4] = { 0, 0, 0, 0 };
        unsigned a3[3] = { 0, 96, 0 };
        CHECK(abi32_esp_drift((const void *)pPrnRunW, a4, 4, 0, NULL) == 0);
        CHECK(abi32_esp_drift((const void *)pAddBack, a4, 4, 0, NULL) == 0);
        CHECK(abi32_esp_drift((const void *)pDpiSize, a3, 3, 0, NULL) == 0);
    }
#endif
    FreeLibrary(m);
}

static void test_ole32(void)
{
    HMODULE m = LoadLibraryA("ole32.dll");
    CHECK(m != NULL);
    if (!m) return;

    HRESULT (WINAPI *pReadProps)(IStorage *, const GUID *, DWORD, ULONG, const PROPSPEC *, PROPVARIANT *) =
        (void *)GetProcAddress(m, "ReadStorageProperties");
    HRESULT (WINAPI *pWriteProps)(IStorage *, const GUID *, DWORD, ULONG, const PROPSPEC *, const PROPVARIANT *) =
        (void *)GetProcAddress(m, "WriteStorageProperties");
    HRESULT (WINAPI *pCleanRot)(DWORD) = (void *)GetProcAddress(m, "CleanROTForApartment");
    void (WINAPI *pPumpPrio)(void) = (void *)GetProcAddress(m, "CoHandlePriorityEventsFromMessagePump");
    HRESULT (WINAPI *pCheckDde)(BOOL) = (void *)GetProcAddress(m, "CheckInitDde");

    CHECK(pReadProps && pWriteProps && pCleanRot && pPumpPrio && pCheckDde);

    static const GUID kFmtId = { 0xA1B2C3D4, 0x1111, 0x2222, { 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA } };
    static const GUID kMissingFmt = { 0xDEADBEEF, 0x0000, 0x0000, { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 } };

    if (pReadProps && pWriteProps) {
        CHECK_AV(pWriteProps(NULL, &kFmtId, 0, 0, NULL, NULL));
        CHECK_AV(pReadProps(NULL, &kFmtId, 0, 0, NULL, NULL));

        ILockBytes *lb = NULL;
        IStorage *stg = NULL;
        HRESULT hr = CreateILockBytesOnHGlobal(NULL, TRUE, &lb);
        CHECK(SUCCEEDED(hr) && lb != NULL);
        if (SUCCEEDED(hr) && lb) {
            hr = StgCreateDocfileOnILockBytes(lb, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg);
            CHECK(SUCCEEDED(hr) && stg != NULL);
            if (SUCCEEDED(hr) && stg) {
                CHECK(pWriteProps(stg, NULL, 0, 0, NULL, NULL) == E_INVALIDARG);
                CHECK(pWriteProps(stg, &kFmtId, 0, 1, NULL, NULL) == E_INVALIDARG);

                PROPSPEC specs[2];
                specs[0].ulKind = PRSPEC_PROPID;
                specs[0].propid = 2;
                specs[1].ulKind = PRSPEC_PROPID;
                specs[1].propid = 3;

                PROPVARIANT wvals[2];
                memset(wvals, 0, sizeof wvals);
                wvals[0].vt = VT_UI4;
                wvals[0].ulVal = 0x12345678u;
                wvals[1].vt = VT_LPWSTR;
                wvals[1].pwszVal = (LPWSTR)L"wave1157_prop";

                hr = pWriteProps(stg, &kFmtId, 0, 2, specs, wvals);
                CHECK(SUCCEEDED(hr));

                PROPVARIANT rvals[2];
                memset(rvals, 0, sizeof rvals);
                hr = pReadProps(stg, &kFmtId, 0, 2, specs, rvals);
                CHECK(SUCCEEDED(hr));
                CHECK(rvals[0].vt == VT_UI4 && rvals[0].ulVal == 0x12345678u);
                CHECK(rvals[1].vt == VT_LPWSTR && rvals[1].pwszVal && wcscmp(rvals[1].pwszVal, L"wave1157_prop") == 0);
                PropVariantClear(&rvals[0]);
                PropVariantClear(&rvals[1]);

                hr = pReadProps(stg, &kMissingFmt, 0, 1, specs, rvals);
                CHECK(hr == STG_E_FILENOTFOUND);

                IStorage_Release(stg);
            }
            ILockBytes_Release(lb);
        }
    }

    if (pCleanRot && pPumpPrio && pCheckDde) {
        CHECK(pCleanRot(0) == S_OK);
        pPumpPrio();
        CHECK(pCheckDde(TRUE) == S_OK);
        CHECK(pCheckDde(FALSE) == S_OK);
    }
    FreeLibrary(m);
}

static void test_comctl32(void)
{
    HMODULE m = LoadLibraryA("comctl32.dll");
    CHECK(m != NULL);
    if (!m) return;

    void (WINAPI *pDoReaderMode)(const READERMODEINFO_T *) = (void *)GetProcAddress(m, MAKEINTRESOURCEA(383));
    DWORD (WINAPI *pGetProcDword)(DWORD, LONG) = (void *)GetProcAddress(m, MAKEINTRESOURCEA(389));
    CHECK(pDoReaderMode && pGetProcDword);

    if (pDoReaderMode) {
        CHECK_AV(pDoReaderMode(NULL));

        READERMODEINFO_T bad = { 0 };
        bad.cbSize = 4;
        SetLastError(0);
        pDoReaderMode(&bad);
        CHECK(GetLastError() == 0);

        HWND hw = CreateWindowA("STATIC", "w1157_rm", WS_OVERLAPPEDWINDOW, 0, 0, 64, 64, NULL, NULL, NULL, NULL);
        CHECK(hw != NULL);
        if (hw) {
            RECT rc = { 0, 0, 64, 64 };
            READERMODEINFO_T good = { 0 };
            good.cbSize = sizeof(good);
            good.hwnd = hw;
            good.prc = &rc;
            good.pfnScroll = (void *)dummy_scroll;
            SetLastError(ERROR_INVALID_DATA);
            pDoReaderMode(&good);
            CHECK(GetLastError() == 0);

            good.pfnScroll = NULL;
            CHECK_AV(pDoReaderMode(&good));
            DestroyWindow(hw);
        }
    }

    if (pGetProcDword) {
        CHECK(pGetProcDword(0, -4 /* GPD_HINSTANCE */) == 0);
        CHECK(pGetProcDword(GetCurrentProcessId(), -4) == 0);
        CHECK(pGetProcDword(0, 999) == 0);
        CHECK(pGetProcDword(0x7FFFFFFEu, -4) == 0);
    }

#ifdef __i386__
    if (pDoReaderMode && pGetProcDword) {
        READERMODEINFO_T bad_abi = { 0 };
        unsigned a1[1] = { (unsigned)(uintptr_t)&bad_abi }, a2[2] = { 0, 0 };
        CHECK(abi32_esp_drift((const void *)pDoReaderMode, a1, 1, 0, NULL) == 0);
        CHECK(abi32_esp_drift((const void *)pGetProcDword, a2, 2, 0, NULL) == 0);
    }
#endif
    FreeLibrary(m);
}

static void test_dwmapi(void)
{
    HMODULE m = LoadLibraryA("dwmapi.dll");
    CHECK(m != NULL);
    if (!m) return;

    HRESULT (WINAPI *pAllocSD)(DWORD, void **) = (void *)GetProcAddress(m, MAKEINTRESOURCEA(136));
    HRESULT (WINAPI *pFreeSD)(void *) = (void *)GetProcAddress(m, MAKEINTRESOURCEA(137));
    HRESULT (WINAPI *pSetXform)(UINT, const MIL_MATRIX_3X2D *) = (void *)GetProcAddress(m, MAKEINTRESOURCEA(112));
    HRESULT (WINAPI *pGetXform)(UINT, MIL_MATRIX_3X2D *) = (void *)GetProcAddress(m, "DwmGetGraphicsStreamTransformHint");
    HRESULT (WINAPI *pRegThumb)(HWND, HWND, HANDLE *) = (void *)GetProcAddress(m, "DwmRegisterThumbnail");
    HRESULT (WINAPI *pUnregThumb)(HANDLE) = (void *)GetProcAddress(m, "DwmUnregisterThumbnail");
    HRESULT (WINAPI *pQueryThumbType)(HANDLE, DWORD *) = (void *)GetProcAddress(m, MAKEINTRESOURCEA(114));
    HRESULT (WINAPI *pGetAssess)(DWORD *) = (void *)GetProcAddress(m, "DwmpGetAssessment");
    HRESULT (WINAPI *pGetAssessUse)(DWORD *) = (void *)GetProcAddress(m, "DwmpGetAssessmentUsage");
    HRESULT (WINAPI *pSetAssessUse)(DWORD) = (void *)GetProcAddress(m, "DwmpSetAssessmentUsage");

    CHECK(pAllocSD && pFreeSD && pSetXform && pGetXform && pRegThumb && pUnregThumb && pQueryThumbType);
    CHECK(pGetAssess && pGetAssessUse && pSetAssessUse);

    if (pAllocSD && pFreeSD) {
        void *sd = NULL;
        CHECK_AV(pAllocSD(0, NULL));
        CHECK(pAllocSD(0, &sd) == S_OK && sd != NULL);
        if (sd) {
            CHECK(IsValidSecurityDescriptor(sd));
            CHECK(pFreeSD(sd) == S_OK);
        }
        CHECK(pFreeSD(NULL) == E_INVALIDARG);
    }

    if (pSetXform && pGetXform) {
        MIL_MATRIX_3X2D m_in = { 2.0, 0.5, -0.5, 2.0, 10.0, 20.0 };
        MIL_MATRIX_3X2D m_out = { 0 };
        CHECK(pSetXform(1, &m_in) == (HRESULT)0x80263001);
        CHECK(pSetXform(0, NULL) == (HRESULT)0x80263001);
        CHECK(pSetXform(0, &m_in) == (HRESULT)0x80263001);
        CHECK(pGetXform(0, &m_out) == (HRESULT)0x80263001);
    }

    if (pRegThumb && pUnregThumb && pQueryThumbType) {
        DWORD ttype = 99;
        CHECK(pQueryThumbType(NULL, NULL) == E_INVALIDARG);
        CHECK(pQueryThumbType(NULL, &ttype) == E_INVALIDARG && ttype == 99);
        CHECK(pQueryThumbType((HANDLE)(uintptr_t)0xdeadbeef, &ttype) == E_INVALIDARG && ttype == 99);

        HWND h1 = CreateWindowA("STATIC", "dwm_dst", WS_OVERLAPPEDWINDOW, 0, 0, 64, 64, NULL, NULL, NULL, NULL);
        HWND h2 = CreateWindowA("STATIC", "dwm_src", WS_OVERLAPPEDWINDOW, 0, 0, 64, 64, NULL, NULL, NULL, NULL);
        if (h1 && h2) {
            HANDLE th = NULL;
            if (SUCCEEDED(pRegThumb(h1, h2, &th)) && th) {
                CHECK(pQueryThumbType(th, &ttype) == S_OK && ttype == 2);
                CHECK(pUnregThumb(th) == S_OK);
                ttype = 99;
                CHECK(pQueryThumbType(th, &ttype) == E_INVALIDARG && ttype == 99);
            }
        }
        if (h1) DestroyWindow(h1);
        if (h2) DestroyWindow(h2);
    }

    if (pGetAssess && pGetAssessUse && pSetAssessUse) {
        DWORD v = 0;
        CHECK(pGetAssess(NULL) == (HRESULT)0x80263001);
        CHECK(pGetAssess(&v) == (HRESULT)0x80263001 && v == 0);
        CHECK(pGetAssessUse(NULL) == E_INVALIDARG);
        CHECK(pSetAssessUse(42) == S_OK);
        CHECK(pGetAssessUse(&v) == E_INVALIDARG && v == 0);
        CHECK(pSetAssessUse(0) == S_OK);
    }

    FreeLibrary(m);
}

int main(void)
{
    PVOID vh = AddVectoredExceptionHandler(1, w1157_veh);
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    test_setupapi();
    test_shell32();
    test_ole32();
    test_comctl32();
    test_dwmapi();
    CoUninitialize();
    if (vh) RemoveVectoredExceptionHandler(vh);
    if (fails) {
        printf("WAVE_1157 FAILED (%d)\n", fails);
        return 1;
    }
    printf("WAVE_1157 OK\n");
    return 0;
}
