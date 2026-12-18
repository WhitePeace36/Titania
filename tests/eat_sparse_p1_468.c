/*
 * Topic 468: Sparse Satellite Synthetic PE EAT Parity Sweep #2
 * Verifies 100% Wine .spec export coverage (manual PE EAT walk + GetProcAddress),
 * functional behavior, size queries, bad-pointer probing, and i386/x64 ABI across
 * all 15 isolated satellites:
 *   ktmw32, wer, faultrep, wimgapi, mstask, credui, httpapi, fwpuclnt,
 *   pdh, propsys, msisip, newdev, cryptdlg, cryptui, cryptnet.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: %s (gle=%lu)\n", __FILE__, __LINE__, (msg), (unsigned long)GetLastError()); \
        g_fails++; \
    } \
} while (0)

/* Walk in-memory PE Export Address Table and verify export count & presence */
static DWORD count_pe_eat(HMODULE mod)
{
    if (!mod) return 0;
    const BYTE *base = (const BYTE *)mod;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return 0;
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return 0;
    DWORD rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    if (!rva) return 0;
    const IMAGE_EXPORT_DIRECTORY *ed = (const IMAGE_EXPORT_DIRECTORY *)(base + rva);
    return ed->NumberOfNames;
}

static int eat_has_name(HMODULE mod, const char *target)
{
    if (!mod) return 0;
    const BYTE *base = (const BYTE *)mod;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)base;
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
    DWORD rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    if (!rva) return 0;
    const IMAGE_EXPORT_DIRECTORY *ed = (const IMAGE_EXPORT_DIRECTORY *)(base + rva);
    const DWORD *names = (const DWORD *)(base + ed->AddressOfNames);
    for (DWORD i = 0; i < ed->NumberOfNames; i++) {
        const char *nm = (const char *)(base + names[i]);
        if (strcmp(nm, target) == 0) return 1;
    }
    return 0;
}

static HMODULE check_dll_exports(const char *dll, DWORD min_exports, const char *const *must_have)
{
    HMODULE m = LoadLibraryA(dll);
    CHECK(m != NULL, dll);
    if (!m) return NULL;
    DWORD cnt = count_pe_eat(m);
    if (cnt < min_exports) {
        fprintf(stderr, "FAIL: %s EAT count=%lu < expected %lu\n", dll, (unsigned long)cnt, (unsigned long)min_exports);
        g_fails++;
    }
    for (int i = 0; must_have[i]; i++) {
        int in_eat = eat_has_name(m, must_have[i]);
        FARPROC fp = GetProcAddress(m, must_have[i]);
        if (!in_eat || !fp) {
            fprintf(stderr, "FAIL: %s missing export %s (eat=%d gpa=%p)\n", dll, must_have[i], in_eat, (void *)fp);
            g_fails++;
        }
    }
    return m;
}

/* 1. ktmw32.dll */
static void test_ktmw32(void)
{
    static const char *const must[] = {
        "CreateTransactionManager", "OpenTransactionManager", "OpenTransactionManagerById",
        "GetTransactionManagerId", "GetCurrentClockTransactionManager", "RecoverTransactionManager",
        "RollforwardTransactionManager", "RenameTransactionManager",
        "CreateResourceManager", "OpenResourceManager", "RecoverResourceManager",
        "GetNotificationResourceManager", "GetNotificationResourceManagerAsync", "SetResourceManagerCompletionPort",
        "CreateTransaction", "OpenTransaction", "GetTransactionId", "SetTransactionInformation", "GetTransactionInformation",
        "CommitTransaction", "CommitTransactionAsync", "RollbackTransaction", "RollbackTransactionAsync",
        "CreateEnlistment", "OpenEnlistment", "GetEnlistmentId", "RecoverEnlistment",
        "GetEnlistmentRecoveryInformation", "SetEnlistmentRecoveryInformation",
        "PrePrepareEnlistment", "PrepareEnlistment", "CommitEnlistment", "RollbackEnlistment", "ReadOnlyEnlistment",
        "PrePrepareComplete", "PrepareComplete", "CommitComplete", "RollbackComplete", "SinglePhaseReject",
        "PrivCreateTransaction", "PrivIsLogWritableTransactionManager",
        "PrivPropagationComplete", "PrivPropagationFailed", "PrivRegisterProtocolAddressInformation",
        NULL
    };
    HMODULE m = check_dll_exports("ktmw32.dll", 44, must);
    if (!m) return;

    typedef HANDLE (WINAPI *ctm_t)(void *, LPWSTR, ULONG, ULONG);
    typedef BOOL   (WINAPI *gtmid_t)(HANDLE, GUID *);
    typedef HANDLE (WINAPI *otmbi_t)(GUID *, DWORD, ULONG);
    typedef BOOL   (WINAPI *gclk_t)(HANDLE, LARGE_INTEGER *);
    typedef BOOL   (WINAPI *rf_t)(HANDLE, LARGE_INTEGER *);
    typedef BOOL   (WINAPI *rec_t)(HANDLE);
    typedef HANDLE (WINAPI *crm_t)(void *, GUID *, DWORD, HANDLE, LPWSTR);
    typedef HANDLE (WINAPI *orm_t)(DWORD, HANDLE, GUID *);
    typedef HANDLE (WINAPI *ctx_t)(void *, GUID *, DWORD, DWORD, DWORD, DWORD, LPWSTR);
    typedef HANDLE (WINAPI *otx_t)(DWORD, GUID *);
    typedef BOOL   (WINAPI *stxi_t)(HANDLE, DWORD, DWORD, DWORD, LPWSTR);
    typedef BOOL   (WINAPI *gtxi_t)(HANDLE, DWORD *, DWORD *, DWORD *, DWORD *, DWORD, LPWSTR);
    typedef HANDLE (WINAPI *cen_t)(void *, HANDLE, HANDLE, DWORD, DWORD, void *);
    typedef BOOL   (WINAPI *seri_t)(HANDLE, ULONG, void *);
    typedef BOOL   (WINAPI *geri_t)(HANDLE, ULONG, void *, ULONG *);
    typedef BOOL   (WINAPI *eop_t)(HANDLE, LARGE_INTEGER *);
    typedef BOOL   (WINAPI *ct_t)(HANDLE);

    ctm_t  pCreateTM  = (ctm_t)GetProcAddress(m, "CreateTransactionManager");
    gtmid_t pGetTMId  = (gtmid_t)GetProcAddress(m, "GetTransactionManagerId");
    otmbi_t pOpenTMId = (otmbi_t)GetProcAddress(m, "OpenTransactionManagerById");
    gclk_t pGetClk    = (gclk_t)GetProcAddress(m, "GetCurrentClockTransactionManager");
    rf_t   pRollfwd   = (rf_t)GetProcAddress(m, "RollforwardTransactionManager");
    rec_t  pRecTM     = (rec_t)GetProcAddress(m, "RecoverTransactionManager");
    crm_t  pCreateRM  = (crm_t)GetProcAddress(m, "CreateResourceManager");
    orm_t  pOpenRM    = (orm_t)GetProcAddress(m, "OpenResourceManager");
    ctx_t  pCreateTx  = (ctx_t)GetProcAddress(m, "CreateTransaction");
    gtmid_t pGetTxId  = (gtmid_t)GetProcAddress(m, "GetTransactionId");
    otx_t  pOpenTx    = (otx_t)GetProcAddress(m, "OpenTransaction");
    stxi_t pSetTxInfo = (stxi_t)GetProcAddress(m, "SetTransactionInformation");
    gtxi_t pGetTxInfo = (gtxi_t)GetProcAddress(m, "GetTransactionInformation");
    cen_t  pCreateEn  = (cen_t)GetProcAddress(m, "CreateEnlistment");
    seri_t pSetRec    = (seri_t)GetProcAddress(m, "SetEnlistmentRecoveryInformation");
    geri_t pGetRec    = (geri_t)GetProcAddress(m, "GetEnlistmentRecoveryInformation");
    eop_t  pPrepCmp   = (eop_t)GetProcAddress(m, "PrepareComplete");
    eop_t  pCommCmp   = (eop_t)GetProcAddress(m, "CommitComplete");
    ct_t   pCommitTx  = (ct_t)GetProcAddress(m, "CommitTransaction");

    HANDLE hTM = pCreateTM(NULL, NULL, 1, 0);
    CHECK(hTM != INVALID_HANDLE_VALUE && hTM != NULL, "CreateTransactionManager");
    GUID tmId = {0};
    CHECK(pGetTMId(hTM, &tmId), "GetTransactionManagerId");
    CHECK(!pGetTMId(hTM, (GUID *)(uintptr_t)0x10), "GetTransactionManagerId bad ptr");

    HANDLE hTM2 = pOpenTMId(&tmId, 0x001F003F, 0);
    CHECK(hTM2 != INVALID_HANDLE_VALUE && hTM2 != NULL, "OpenTransactionManagerById");
    CloseHandle(hTM2);

    LARGE_INTEGER clk = {0};
    CHECK(pGetClk(hTM, &clk) && clk.QuadPart >= 1, "GetCurrentClockTransactionManager");
    LARGE_INTEGER target = {0}; target.QuadPart = 42;
    CHECK(pRollfwd(hTM, &target), "RollforwardTransactionManager");
    CHECK(pGetClk(hTM, &clk) && clk.QuadPart == 42, "Rollforward updated vclock");
    SetLastError(0);
    CHECK(!pRecTM(hTM) && GetLastError() == 6712, "RecoverTransactionManager volatile -> ERROR_TM_VOLATILE");

    GUID rmId = { 0x11223344, 0x5566, 0x7788, {1,2,3,4,5,6,7,8} };
    HANDLE hRM = pCreateRM(NULL, &rmId, 0, hTM, (LPWSTR)L"TestRM");
    CHECK(hRM != INVALID_HANDLE_VALUE && hRM != NULL, "CreateResourceManager");
    HANDLE hRM2 = pOpenRM(0x001F007F, hTM, &rmId);
    CHECK(hRM2 != INVALID_HANDLE_VALUE && hRM2 != NULL, "OpenResourceManager");
    CloseHandle(hRM2);

    HANDLE hTx = pCreateTx(NULL, NULL, 0, 0, 0, 1000, (LPWSTR)L"Tx1");
    CHECK(hTx != INVALID_HANDLE_VALUE && hTx != NULL, "CreateTransaction");
    GUID txId = {0};
    CHECK(pGetTxId(hTx, &txId), "GetTransactionId");
    HANDLE hTx2 = pOpenTx(0x001F003F, &txId);
    CHECK(hTx2 != INVALID_HANDLE_VALUE && hTx2 != NULL, "OpenTransaction");
    CloseHandle(hTx2);

    CHECK(!pSetTxInfo(hTx, 7, 3, 5000, (LPWSTR)L"") && GetLastError() == ERROR_BAD_LENGTH, "SetTransactionInformation empty desc -> ERROR_BAD_LENGTH");
    CHECK(pSetTxInfo(hTx, 7, 3, 5000, (LPWSTR)L"UpdatedDesc"), "SetTransactionInformation");
    DWORD outcome = 0, iso = 0, isof = 0, to = 0;
    WCHAR desc[64] = {0};
    CHECK(pGetTxInfo(hTx, &outcome, &iso, &isof, &to, 64, desc), "GetTransactionInformation");
    CHECK(outcome == 1 && iso == 7 && isof == 3 && to == 5000 && wcscmp(desc, L"UpdatedDesc") == 0, "TxInfo roundtrip");

    HANDLE hEn = pCreateEn(NULL, hRM, hTx, 0xFF, 0, (void *)(uintptr_t)0x1234);
    CHECK(hEn != INVALID_HANDLE_VALUE && hEn != NULL, "CreateEnlistment");
    const BYTE recData[6] = { 10, 20, 30, 40, 50, 60 };
    CHECK(pSetRec(hEn, sizeof(recData), (void *)recData), "SetEnlistmentRecoveryInformation");
    ULONG used = 0;
    CHECK(!pGetRec(hEn, 0, NULL, &used) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && used == 6, "GetEnlistmentRecoveryInformation size query");
    BYTE recOut[8] = {0};
    CHECK(pGetRec(hEn, sizeof(recOut), recOut, &used) && used == 6 && memcmp(recOut, recData, 6) == 0, "GetEnlistmentRecoveryInformation read");
    CHECK(pPrepCmp(hEn, NULL) && pCommCmp(hEn, NULL), "PrepareComplete/CommitComplete");
    CHECK(pCommitTx(hTx), "CommitTransaction");
    CHECK(!pSetTxInfo(hTx, 0, 0, 1000, (LPWSTR)L"AfterCommit") && GetLastError() == 6701, "SetTransactionInformation after commit -> ERROR_TRANSACTION_NOT_ACTIVE");

    /* H1: duplicate UOW GUID rejected while live, reusable after close */
    HANDLE hTxDup = pCreateTx(NULL, &txId, 0, 0, 0, 0, NULL);
    CHECK(hTxDup == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ALREADY_EXISTS, "CreateTransaction dup GUID rejected");

    /* H1: RenameTransactionManager + OpenTransactionManager */
    typedef BOOL   (WINAPI *rentm_t)(LPWSTR, GUID *);
    typedef HANDLE (WINAPI *opentm_t)(LPWSTR, DWORD, ULONG);
    typedef BOOL   (WINAPI *gnrm_t)(HANDLE, void *, ULONG, DWORD, ULONG *);
    typedef BOOL   (WINAPI *gnrma_t)(HANDLE, void *, ULONG, ULONG *, void *);
    rentm_t  pRenTM   = (rentm_t)GetProcAddress(m, "RenameTransactionManager");
    opentm_t pOpenTM  = (opentm_t)GetProcAddress(m, "OpenTransactionManager");
    gnrm_t   pGetNot  = (gnrm_t)GetProcAddress(m, "GetNotificationResourceManager");
    gnrma_t  pGetNotA = (gnrma_t)GetProcAddress(m, "GetNotificationResourceManagerAsync");
    CHECK(pRenTM((LPWSTR)L"C:\\ktm_log_468.blf", &tmId), "RenameTransactionManager");
    HANDLE hTMByName = pOpenTM((LPWSTR)L"C:\\ktm_log_468.blf", 0x001F003F, 0);
    CHECK(hTMByName != INVALID_HANDLE_VALUE && hTMByName != NULL, "OpenTransactionManager after rename");
    CloseHandle(hTMByName);

    /* M5: TRANSACTION_NOTIFICATION exact size (32 x64 / 24 i386) + OVERLAPPED full probe */
    ULONG nret = 0;
    CHECK(!pGetNot(hRM, NULL, 0, 0, &nret) && GetLastError() == ERROR_INSUFFICIENT_BUFFER &&
          nret == (sizeof(void *) == 8 ? 32u : 24u), "M5 TRANSACTION_NOTIFICATION ABI size");
    {
        BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (pages) {
            DWORD oldp = 0;
            VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp);
            BYTE notifBuf[32] = {0};
            /* Place OVERLAPPED 4 bytes short of full sizeof(OVERLAPPED) before guard page */
            void *shortOv = pages + 4096 - (sizeof(OVERLAPPED) - 4);
            CHECK(!pGetNotA(hRM, notifBuf, sizeof(notifBuf), &nret, shortOv) &&
                  GetLastError() == ERROR_INVALID_PARAMETER, "M5 OVERLAPPED guard-page probe");
            VirtualFree(pages, 0, MEM_RELEASE);
        }
    }

    CloseHandle(hEn);
    CloseHandle(hTx);
    CloseHandle(hRM);
    CloseHandle(hTM);

    /* After closing hTx, same txId can be created again cleanly */
    HANDLE hTxReuse = pCreateTx(NULL, &txId, 0, 0, 0, 0, NULL);
    CHECK(hTxReuse != INVALID_HANDLE_VALUE && hTxReuse != NULL, "H1 CreateTransaction GUID reuse after close");
    if (hTxReuse != INVALID_HANDLE_VALUE && hTxReuse != NULL) CloseHandle(hTxReuse);
}

/* 2. wer.dll */
static void test_wer(void)
{
    static const char *const must[] = {
        "WerReportCreate", "WerReportCloseHandle",
        "WerSysprepCleanup", "WerSysprepGeneralize", "WerSysprepSpecialize", "WerUnattendedSetup",
        "WerpAddFile", "WerpAddSecondaryParameter", "WerpAddTextToReport", "WerpGetTextFromReport",
        "WerpGetEventType", "WerpSetEventName", "WerpGetNumFiles", "WerpGetNumSecParams", "WerpGetNumSigParams",
        "WerpGetSigParamByIndex", "WerpGetSecParamByIndex", "WerpGetWerStringData", "WerpDestroyWerString",
        "WerpOpenUserArchive", "WerpOpenMachineQueue", "WerpCloseStore", "WerpGetStoreType", "WerpGetStoreLocation",
        "WerpEnumerateStoreStart", "WerpEnumerateStoreNext", "WerpIsDisabled", "WerpIsTransportAvailable",
        "WerpSetDynamicParameter", "WerpGetDynamicParameter", "WerpSetReportFlags", "WerpGetReportFlags",
        "WerpSetReportUploadContextToken", "WerpPromtUser",
        NULL
    };
    HMODULE m = check_dll_exports("wer.dll", 77, must);
    if (!m) return;

    typedef HRESULT (WINAPI *create_t)(PCWSTR, int, void *, HANDLE *);
    typedef HRESULT (WINAPI *setp_t)(HANDLE, DWORD, PCWSTR, PCWSTR);
    typedef HRESULT (WINAPI *close_t)(HANDLE);
    typedef HRESULT (WINAPI *addsp_t)(HANDLE, PCWSTR, PCWSTR);
    typedef HRESULT (WINAPI *getcnt_t)(HANDLE, DWORD *);
    typedef HRESULT (WINAPI *getsp_t)(HANDLE, DWORD, HANDLE *, HANDLE *);
    typedef const WCHAR *(WINAPI *strdata_t)(HANDLE);
    typedef HRESULT (WINAPI *openst_t)(DWORD, HANDLE *);
    typedef HRESULT (WINAPI *getloc_t)(HANDLE, WCHAR *, DWORD *);
    typedef HRESULT (WINAPI *setdp_t)(HANDLE, PCWSTR, PCWSTR, DWORD);
    typedef HRESULT (WINAPI *getdp_t)(HANDLE, PCWSTR, WCHAR *, DWORD *);
    typedef HRESULT (WINAPI *isdis_t)(DWORD *, void *);
    typedef BOOL    (WINAPI *istrans_t)(void);
    typedef HRESULT (WINAPI *setfl_t)(HANDLE, DWORD);

    create_t  pCreate  = (create_t)GetProcAddress(m, "WerReportCreate");
    setp_t    pSetP    = (setp_t)GetProcAddress(m, "WerReportSetParameter");
    close_t   pClose   = (close_t)GetProcAddress(m, "WerReportCloseHandle");
    addsp_t   pAddSec  = (addsp_t)GetProcAddress(m, "WerpAddSecondaryParameter");
    getcnt_t  pNumSig  = (getcnt_t)GetProcAddress(m, "WerpGetNumSigParams");
    getcnt_t  pNumSec  = (getcnt_t)GetProcAddress(m, "WerpGetNumSecParams");
    getsp_t   pGetSig  = (getsp_t)GetProcAddress(m, "WerpGetSigParamByIndex");
    strdata_t pStrData = (strdata_t)GetProcAddress(m, "WerpGetWerStringData");
    close_t   pStrFree = (close_t)GetProcAddress(m, "WerpDestroyWerString");
    openst_t  pOpenUA  = (openst_t)GetProcAddress(m, "WerpOpenUserArchive");
    close_t   pCloseSt = (close_t)GetProcAddress(m, "WerpCloseStore");
    getcnt_t  pGetStTp = (getcnt_t)GetProcAddress(m, "WerpGetStoreType");
    getloc_t  pGetLoc  = (getloc_t)GetProcAddress(m, "WerpGetStoreLocation");
    setdp_t   pSetDyn  = (setdp_t)GetProcAddress(m, "WerpSetDynamicParameter");
    getdp_t   pGetDyn  = (getdp_t)GetProcAddress(m, "WerpGetDynamicParameter");
    isdis_t   pIsDis   = (isdis_t)GetProcAddress(m, "WerpIsDisabled");
    istrans_t pIsTr    = (istrans_t)GetProcAddress(m, "WerpIsTransportAvailable");
    setfl_t   pSetFl   = (setfl_t)GetProcAddress(m, "WerpSetReportFlags");
    getcnt_t  pGetFl   = (getcnt_t)GetProcAddress(m, "WerpGetReportFlags");

    HANDLE hRep = NULL;
    CHECK(SUCCEEDED(pCreate(L"TestEvent468", 2, NULL, &hRep)) && hRep != NULL, "WerReportCreate");
    CHECK(SUCCEEDED(pSetP(hRep, 0, L"AppName", L"demo.exe")), "WerReportSetParameter");
    CHECK(SUCCEEDED(pAddSec(hRep, L"SecKey", L"SecVal")), "WerpAddSecondaryParameter");
    DWORD nsig = 0, nsec = 0;
    CHECK(SUCCEEDED(pNumSig(hRep, &nsig)) && nsig == 1, "WerpGetNumSigParams");
    CHECK(SUCCEEDED(pNumSec(hRep, &nsec)) && nsec == 1, "WerpGetNumSecParams");

    HANDLE hName = NULL, hVal = NULL;
    CHECK(SUCCEEDED(pGetSig(hRep, 0, &hName, &hVal)) && hName && hVal, "WerpGetSigParamByIndex");
    CHECK(wcscmp(pStrData(hName), L"AppName") == 0 && wcscmp(pStrData(hVal), L"demo.exe") == 0, "WerpGetWerStringData");
    CHECK(SUCCEEDED(pStrFree(hName)) && SUCCEEDED(pStrFree(hVal)), "WerpDestroyWerString");

    CHECK(SUCCEEDED(pSetDyn(hRep, L"DynKey", L"DynVal", 0)), "WerpSetDynamicParameter");
    DWORD cch = 0;
    CHECK(FAILED(pGetDyn(hRep, L"DynKey", NULL, &cch)) && cch == 7, "WerpGetDynamicParameter size query");
    WCHAR dbuf[32] = {0};
    cch = 32;
    CHECK(SUCCEEDED(pGetDyn(hRep, L"DynKey", dbuf, &cch)) && wcscmp(dbuf, L"DynVal") == 0, "WerpGetDynamicParameter read");

    CHECK(SUCCEEDED(pSetFl(hRep, 0x55)), "WerpSetReportFlags");
    DWORD fl = 0;
    CHECK(SUCCEEDED(pGetFl(hRep, &fl)) && fl == 0x55, "WerpGetReportFlags");
    CHECK(SUCCEEDED(pClose(hRep)), "WerReportCloseHandle");

    HANDLE hSt = NULL;
    CHECK(SUCCEEDED(pOpenUA(0, &hSt)) && hSt != NULL, "WerpOpenUserArchive");
    DWORD stType = 99;
    CHECK(SUCCEEDED(pGetStTp(hSt, &stType)) && stType == 1, "WerpGetStoreType");
    cch = 0;
    CHECK(FAILED(pGetLoc(hSt, NULL, &cch)) && cch > 10, "WerpGetStoreLocation size query");
    WCHAR lbuf[260] = {0};
    cch = 260;
    CHECK(SUCCEEDED(pGetLoc(hSt, lbuf, &cch)) && wcsstr(lbuf, L"WER") != NULL, "WerpGetStoreLocation read");
    CHECK(SUCCEEDED(pCloseSt(hSt)), "WerpCloseStore");

    DWORD dis = 0;
    CHECK(SUCCEEDED(pIsDis(&dis, NULL)) && dis == 1, "WerpIsDisabled");
    CHECK(pIsTr() == FALSE, "WerpIsTransportAvailable");
}

/* 3. faultrep.dll, wimgapi.dll, mstask.dll */
static void test_p2_inst(void)
{
    static const char *const fr_must[] = {
        "AddERExcludedApplicationA", "AddERExcludedApplicationW", "ReportFault",
        "CreateMinidumpA", "CreateMinidumpW", "ReportEREvent", "ReportEREventDW",
        "ReportFaultDWM", "ReportFaultFromQueue", "ReportFaultToQueue", "ReportHang",
        "ReportKernelFaultA", "ReportKernelFaultDWW", "ReportKernelFaultW", NULL
    };
    HMODULE fr = check_dll_exports("faultrep.dll", 14, fr_must);
    if (fr) {
        typedef HRESULT (WINAPI *hang_t)(DWORD, DWORD, DWORD, HANDLE);
        typedef BOOL (WINAPI *md_t)(DWORD, const char *, void *);
        hang_t pHang = (hang_t)GetProcAddress(fr, "ReportHang");
        md_t   pMdA  = (md_t)GetProcAddress(fr, "CreateMinidumpA");
        CHECK(SUCCEEDED(pHang(GetCurrentProcessId(), GetCurrentThreadId(), 0, NULL)), "ReportHang valid");
        CHECK(FAILED(pHang(0, 0, 0, NULL)), "ReportHang pid=0");
        /* Win11 faultrep!CreateMinidumpA/W are legacy compatibility stubs returning TRUE. */
        CHECK(pMdA(0, NULL, NULL) == TRUE, "CreateMinidumpA returns TRUE (Win11)");
    }

    static const char *const wim_must[] = {
        "WIMCreateFile", "WIMCloseHandle", "WIMGetAttributes", "WIMSetImageInformation",
        "WIMGetImageInformation", "WIMSetReferenceFile", "WIMSetTemporaryFile", "WIMSetTemporaryPath",
        "WIMGetMountedImageInfo", "WIMGetMountedImageInfoFromFile", "WIMGetMountedImageHandle",
        "WIMDeleteImageMounts", "WIMApplyImage", "WIMCaptureImage", "WIMLoadImage",
        "WIMMountImage", "WIMMountImageHandle", "WIMUmountImage", "WIMUmountImageHandle",
        "WIMUnmountImage", "WIMUnmountImageHandle", "WIMRegisterLogFile", "WIMUnregisterLogFile",
        "WIMSplitFile", "WIMInitFileIOCallbacks", NULL
    };
    HMODULE wim = check_dll_exports("wimgapi.dll", 40, wim_must);
    if (wim) {
        typedef HANDLE (WINAPI *wcf_t)(PCWSTR, DWORD, DWORD, DWORD, DWORD, DWORD *);
        typedef BOOL   (WINAPI *wch_t)(HANDLE);
        typedef BOOL   (WINAPI *wga_t)(HANDLE, void *, DWORD);
        typedef BOOL   (WINAPI *wsi_t)(HANDLE, void *, DWORD);
        typedef BOOL   (WINAPI *wgi_t)(HANDLE, void **, DWORD *);
        typedef BOOL   (WINAPI *wgmi_t)(int, DWORD *, void *, DWORD, DWORD *);
        wcf_t  pCreate = (wcf_t)GetProcAddress(wim, "WIMCreateFile");
        wch_t  pClose  = (wch_t)GetProcAddress(wim, "WIMCloseHandle");
        wga_t  pAttr   = (wga_t)GetProcAddress(wim, "WIMGetAttributes");
        wsi_t  pSetInf = (wsi_t)GetProcAddress(wim, "WIMSetImageInformation");
        wgi_t  pGetInf = (wgi_t)GetProcAddress(wim, "WIMGetImageInformation");
        wgmi_t pMntInf = (wgmi_t)GetProcAddress(wim, "WIMGetMountedImageInfo");

        DWORD mcnt = 99, mret = 99;
        CHECK(pMntInf(0, &mcnt, NULL, 0, &mret) && mcnt == 0 && mret == 0, "WIMGetMountedImageInfo");

        /* WIMDeleteImageMounts: 0 (stale mounts) or WIM_DELETE_MOUNTS_ALL; nothing is mounted, so nothing to remove */
        typedef BOOL (WINAPI *wdm_t)(DWORD);
        wdm_t pDelMnt = (wdm_t)GetProcAddress(wim, "WIMDeleteImageMounts");
        CHECK(pDelMnt(0), "WIMDeleteImageMounts(0)");
        CHECK(pDelMnt(1 /* WIM_DELETE_MOUNTS_ALL */), "WIMDeleteImageMounts(ALL)");
        SetLastError(0xdeadbeef);
        CHECK(!pDelMnt(2) && GetLastError() == ERROR_INVALID_PARAMETER, "WIMDeleteImageMounts(bad flag)");
        SetLastError(0xdeadbeef);
        CHECK(!pDelMnt(0x80000001u) && GetLastError() == ERROR_INVALID_PARAMETER, "WIMDeleteImageMounts(ALL|high bit)");
        mcnt = 99; mret = 99;
        CHECK(pMntInf(0, &mcnt, NULL, 0, &mret) && mcnt == 0, "no mounts after WIMDeleteImageMounts");

        WCHAR tmp[MAX_PATH] = {0};
        GetTempPathW(MAX_PATH, tmp);
        wcscat(tmp, L"test468.wim");
        DWORD cres = 99;
        HANDLE hw = pCreate(tmp, GENERIC_READ | GENERIC_WRITE, CREATE_ALWAYS, 0, 0, &cres);
        CHECK(hw != NULL, "WIMCreateFile");
        if (hw) {
            BYTE info[560] = {0};
            CHECK(pAttr(hw, info, sizeof(info)), "WIMGetAttributes");
            CHECK(!pAttr(hw, info, 100) && GetLastError() == ERROR_INVALID_PARAMETER, "WIMGetAttributes small buf");
            const WCHAR xml[] = L"<WIM><TEST>468</TEST></WIM>";
            CHECK(!pSetInf(hw, (void *)xml, 3) && GetLastError() == ERROR_INVALID_PARAMETER, "L2 WIMSetImageInformation odd length rejected");
            CHECK(pSetInf(hw, (void *)xml, sizeof(xml)), "WIMSetImageInformation");
            void *outXml = NULL; DWORD outSz = 0;
            CHECK(pGetInf(hw, &outXml, &outSz) && outXml && outSz >= sizeof(xml), "WIMGetImageInformation roundtrip");
            if (outXml) LocalFree(outXml);
            CHECK(pClose(hw), "WIMCloseHandle");
        }
        DeleteFileW(tmp);
    }

    static const char *const ms_must[] = {
        "ConvertAtJobsToTasks", "_ConvertAtJobsToTasks@0",
        "GetNetScheduleAccountInformation", "_GetNetScheduleAccountInformation@12",
        "SetNetScheduleAccountInformation", "_SetNetScheduleAccountInformation@12",
        "SAGetAccountInformation", "_SAGetAccountInformation@16",
        "SASetAccountInformation", "_SASetAccountInformation@20",
        "SAGetNSAccountInformation", "_SAGetNSAccountInformation@12",
        "SASetNSAccountInformation", "_SASetNSAccountInformation@12",
        NULL
    };
    HMODULE ms = check_dll_exports("mstask.dll", 24, ms_must);
    if (ms) {
        typedef HRESULT (WINAPI *conv_t)(void);
        typedef HRESULT (WINAPI *setns_t)(PCWSTR, PCWSTR, PCWSTR);
        typedef HRESULT (WINAPI *getns_t)(PCWSTR, DWORD, PWSTR);
        typedef HRESULT (WINAPI *setacc_t)(PCWSTR, PCWSTR, PCWSTR, PCWSTR, DWORD);
        typedef HRESULT (WINAPI *getacc_t)(PCWSTR, PCWSTR, DWORD, PWSTR);
        conv_t   pConv    = (conv_t)GetProcAddress(ms, "ConvertAtJobsToTasks");
        setns_t  pSetNS   = (setns_t)GetProcAddress(ms, "SetNetScheduleAccountInformation");
        getns_t  pGetNS   = (getns_t)GetProcAddress(ms, "GetNetScheduleAccountInformation");
        setns_t  pSetNSAt = (setns_t)GetProcAddress(ms, "_SASetNSAccountInformation@12");
        getns_t  pGetNSAt = (getns_t)GetProcAddress(ms, "_SAGetNSAccountInformation@12");
        setacc_t pSetAcc  = (setacc_t)GetProcAddress(ms, "SASetAccountInformation");
        getacc_t pGetAcc  = (getacc_t)GetProcAddress(ms, "SAGetAccountInformation");

        CHECK(SUCCEEDED(pConv()), "ConvertAtJobsToTasks");
        CHECK(SUCCEEDED(pSetNS(NULL, L"DOMAIN\\svc", L"secret")), "SetNetScheduleAccountInformation");
        WCHAR buf[64] = {0};
        CHECK(SUCCEEDED(pGetNS(NULL, 64, buf)) && wcscmp(buf, L"DOMAIN\\svc") == 0, "GetNetScheduleAccountInformation roundtrip");
        CHECK(FAILED(pGetNS(NULL, 3, buf)), "GetNetScheduleAccountInformation small buf");
        /* C2: verify _SASetNSAccountInformation@12 routes to Set (not Get!) */
        CHECK(SUCCEEDED(pSetNSAt(NULL, L"CORP\\ns468", L"readonly_pw")), "C2 _SASetNSAccountInformation@12");
        memset(buf, 0, sizeof(buf));
        CHECK(SUCCEEDED(pGetNSAt(NULL, 64, buf)) && wcscmp(buf, L"CORP\\ns468") == 0, "C2 _SAGetNSAccountInformation@12 roundtrip");
        /* L2: case-insensitive + .job suffix canonicalization */
        CHECK(SUCCEEDED(pSetAcc(NULL, L"Job468.JOB", L"user468", L"pw", 0)), "SASetAccountInformation");
        CHECK(SUCCEEDED(pGetAcc(NULL, L"job468", 64, buf)) && wcscmp(buf, L"user468") == 0, "L2 SAGetAccountInformation canonical roundtrip");
    }
}

/* 4. credui.dll */
static void test_credui(void)
{
    static const char *const must[] = {
        "CredUIParseUserNameA", "CredUIParseUserNameW",
        "CredUIConfirmCredentialsA", "CredUIConfirmCredentialsW",
        "CredUIPromptForCredentialsA", "CredUIPromptForCredentialsW",
        "CredUICmdLinePromptForCredentialsA", "CredUICmdLinePromptForCredentialsW",
        NULL
    };
    HMODULE m = check_dll_exports("credui.dll", 17, must);
    if (!m) return;

    typedef DWORD (WINAPI *parsea_t)(const char *, char *, ULONG, char *, ULONG);
    typedef DWORD (WINAPI *confa_t)(const char *, BOOL);
    typedef DWORD (WINAPI *cmda_t)(const char *, void *, DWORD, char *, ULONG, char *, ULONG, BOOL *, DWORD);
    parsea_t pParseA = (parsea_t)GetProcAddress(m, "CredUIParseUserNameA");
    confa_t  pConfA  = (confa_t)GetProcAddress(m, "CredUIConfirmCredentialsA");
    cmda_t   pCmdA   = (cmda_t)GetProcAddress(m, "CredUICmdLinePromptForCredentialsA");

    char u[64] = {0}, d[64] = {0};
    CHECK(pParseA("CORP\\alice", u, 64, d, 64) == ERROR_SUCCESS && strcmp(u, "alice") == 0 && strcmp(d, "CORP") == 0, "CredUIParseUserNameA backslash");
    CHECK(pParseA("bob@example.com", u, 64, d, 64) == ERROR_SUCCESS && strcmp(u, "bob") == 0 && strcmp(d, "example.com") == 0, "CredUIParseUserNameA upn");
    CHECK(pParseA("CORP\\alice", u, 3, d, 64) == ERROR_INSUFFICIENT_BUFFER, "CredUIParseUserNameA small buf");
    CHECK(pConfA("nonexistent_target", TRUE) == ERROR_NOT_FOUND, "CredUIConfirmCredentialsA missing");
    BOOL save = TRUE;
    CHECK(pCmdA("target", NULL, 0, u, 64, d, 64, &save, 0) == ERROR_CANCELLED && save == FALSE, "CredUICmdLinePromptForCredentialsA");
}

/* 5. httpapi.dll */
static void test_httpapi(void)
{
    static const char *const must[] = {
        "HttpAddFragmentToCache", "HttpReadFragmentFromCache", "HttpFlushResponseCache",
        "HttpQueryRequestQueueProperty", "HttpQueryServerSessionProperty", "HttpQueryUrlGroupProperty",
        "HttpReceiveClientCertificate", "HttpWaitForDemandStart", "HttpWaitForDisconnect",
        "HttpWaitForDisconnectEx", "HttpControlService", "HttpGetCounters", NULL
    };
    HMODULE m = check_dll_exports("httpapi.dll", 37, must);
    if (!m) return;

    struct VER { USHORT maj; USHORT min; };
    struct STATE_INFO { ULONG Flags; ULONG State; };
    struct DATA_CHUNK {
        ULONG Type;
        ULONG Pad;
        void *pBuffer;
        ULONG BufferLength;
        BYTE  Rest[16];
    };
    typedef ULONG (WINAPI *init_t)(struct VER, ULONG, void *);
    typedef ULONG (WINAPI *term_t)(ULONG, void *);
    typedef ULONG (WINAPI *csess_t)(struct VER, uint64_t *, ULONG);
    typedef ULONG (WINAPI *clsid_t)(uint64_t);
    typedef ULONG (WINAPI *ssprop_t)(uint64_t, ULONG, void *, ULONG);
    typedef ULONG (WINAPI *qsprop_t)(uint64_t, ULONG, void *, ULONG, ULONG *);
    typedef ULONG (WINAPI *cug_t)(uint64_t, uint64_t *, ULONG);
    typedef ULONG (WINAPI *crq_t)(struct VER, PCWSTR, void *, ULONG, HANDLE *);
    typedef ULONG (WINAPI *clrq_t)(HANDLE);
    typedef ULONG (WINAPI *srqp_t)(HANDLE, ULONG, void *, ULONG, ULONG, void *);
    typedef ULONG (WINAPI *qrqp_t)(HANDLE, ULONG, void *, ULONG, ULONG, ULONG *, void *);
    typedef ULONG (WINAPI *addf_t)(HANDLE, PCWSTR, void *, void *, void *);
    typedef ULONG (WINAPI *readf_t)(HANDLE, PCWSTR, void *, void *, ULONG, ULONG *, void *);
    typedef ULONG (WINAPI *flushf_t)(HANDLE, PCWSTR, ULONG, void *);
    typedef ULONG (WINAPI *cnt_t)(HANDLE, ULONG, ULONG *, void *, ULONG, ULONG *);

    init_t   pInit   = (init_t)GetProcAddress(m, "HttpInitialize");
    term_t   pTerm   = (term_t)GetProcAddress(m, "HttpTerminate");
    csess_t  pCSess  = (csess_t)GetProcAddress(m, "HttpCreateServerSession");
    clsid_t  pClSess = (clsid_t)GetProcAddress(m, "HttpCloseServerSession");
    ssprop_t pSSProp = (ssprop_t)GetProcAddress(m, "HttpSetServerSessionProperty");
    qsprop_t pQSProp = (qsprop_t)GetProcAddress(m, "HttpQueryServerSessionProperty");
    cug_t    pCUg    = (cug_t)GetProcAddress(m, "HttpCreateUrlGroup");
    clsid_t  pClUg   = (clsid_t)GetProcAddress(m, "HttpCloseUrlGroup");
    qsprop_t pQUgP   = (qsprop_t)GetProcAddress(m, "HttpQueryUrlGroupProperty");
    crq_t    pCRq    = (crq_t)GetProcAddress(m, "HttpCreateRequestQueue");
    clrq_t   pClRq   = (clrq_t)GetProcAddress(m, "HttpCloseRequestQueue");
    srqp_t   pSRqP   = (srqp_t)GetProcAddress(m, "HttpSetRequestQueueProperty");
    qrqp_t   pQRqP   = (qrqp_t)GetProcAddress(m, "HttpQueryRequestQueueProperty");
    addf_t   pAddF   = (addf_t)GetProcAddress(m, "HttpAddFragmentToCache");
    readf_t  pReadF  = (readf_t)GetProcAddress(m, "HttpReadFragmentFromCache");
    flushf_t pFlushF = (flushf_t)GetProcAddress(m, "HttpFlushResponseCache");
    cnt_t    pCnt    = (cnt_t)GetProcAddress(m, "HttpGetCounters");

    struct VER v2 = { 2, 0 };
    CHECK(pInit(v2, 1, NULL) == NO_ERROR, "HttpInitialize");
    uint64_t sess = 0, ug = 0;
    CHECK(pCSess(v2, &sess, 0) == NO_ERROR && sess != 0, "HttpCreateServerSession");
    struct STATE_INFO si = { 1, 1 }; /* inactive */
    CHECK(pSSProp(sess, 5 /* PropState */, &si, sizeof(si)) == NO_ERROR, "HttpSetServerSessionProperty");
    struct STATE_INFO siOut = {0}; ULONG rlen = 0;
    CHECK(pQSProp(sess, 5, NULL, 0, &rlen) == ERROR_MORE_DATA && rlen == sizeof(siOut), "HttpQueryServerSessionProperty size query");
    CHECK(pQSProp(sess, 5, &siOut, sizeof(siOut), &rlen) == NO_ERROR && siOut.State == 1, "HttpQueryServerSessionProperty read");

    CHECK(pCUg(sess, &ug, 0) == NO_ERROR && ug != 0, "HttpCreateUrlGroup");
    CHECK(pQUgP(ug, 5, &siOut, sizeof(siOut), &rlen) == NO_ERROR && siOut.State == 0, "HttpQueryUrlGroupProperty");

    HANDLE hQ = NULL;
    CHECK(pCRq(v2, NULL, NULL, 0, &hQ) == NO_ERROR && hQ != NULL, "HttpCreateRequestQueue");
    ULONG qlen = 2048, qlenOut = 0;
    CHECK(pSRqP(hQ, 4 /* PropQueueLength */, &qlen, sizeof(qlen), 0, NULL) == NO_ERROR, "HttpSetRequestQueueProperty");
    CHECK(pQRqP(hQ, 4, &qlenOut, sizeof(qlenOut), 0, &rlen, NULL) == NO_ERROR && qlenOut == 2048, "HttpQueryRequestQueueProperty");

    const char payload[] = "HelloFragmentCache468";
    struct DATA_CHUNK ch = {0};
    ch.Type = 0; /* HttpDataChunkFromMemory */
    ch.pBuffer = (void *)payload;
    ch.BufferLength = (ULONG)strlen(payload);
    CHECK(pAddF(hQ, L"http://localhost:8080/frag", &ch, NULL, NULL) == NO_ERROR, "HttpAddFragmentToCache");
    char outBuf[64] = {0}; ULONG br = 0;
    CHECK(pReadF(hQ, L"http://localhost:8080/frag", NULL, NULL, 0, &br, NULL) == ERROR_MORE_DATA && br == strlen(payload), "HttpReadFragmentFromCache size query");
    CHECK(pReadF(hQ, L"http://localhost:8080/frag", NULL, outBuf, sizeof(outBuf), &br, NULL) == NO_ERROR &&
          br == strlen(payload) && memcmp(outBuf, payload, br) == 0, "HttpReadFragmentFromCache read");
    CHECK(pFlushF(hQ, L"http://localhost:8080/", 1 /* recursive */, NULL) == NO_ERROR, "HttpFlushResponseCache");
    CHECK(pReadF(hQ, L"http://localhost:8080/frag", NULL, outBuf, sizeof(outBuf), &br, NULL) == ERROR_FILE_NOT_FOUND, "HttpReadFragmentFromCache after flush");

    ULONG blocks = 99;
    CHECK(pCnt(NULL, 0, &blocks, NULL, 0, &rlen) == NO_ERROR && blocks == 0, "HttpGetCounters");

    pClRq(hQ);
    pClUg(ug);
    pClSess(sess);
    pTerm(1, NULL);
}

/* 6. fwpuclnt.dll */
static void test_fwpuclnt(void)
{
    static const char *const must[] = {
        "FwpmDiagnoseNetFailure0", "FwpmEventProviderCreate0", "FwpmEventProviderDestroy0",
        "FwpsClassifyUser0", "FwpsFreeMemory0",
        "IPsecSaContextExpire0", "IPsecSaContextGetById0", "IPsecSaContextGetSpi0",
        "IPsecSaCreateEnumHandle0", "IPsecSaEnum0", "IPsecSaDestroyEnumHandle0",
        "IPsecSaDbGetSecurityInfo0", "IPsecSaDbSetSecurityInfo0",
        "IkeextGetStatistics0", "IkeextSaCreateEnumHandle0", "IkeextSaEnum0", "IkeextSaDestroyEnumHandle0",
        "IkeextSaGetById0", "IkeextSaDeleteById0",
        "WSASetSocketSecurity", "WSAQuerySocketSecurity", "WSASetSocketPeerTargetName",
        "WSADeleteSocketPeerTargetName", "WSAImpersonateSocketPeer", "WSARevertImpersonation",
        NULL
    };
    HMODULE m = check_dll_exports("fwpuclnt.dll", 146, must);
    if (!m) return;

    typedef DWORD (WINAPI *open_t)(PCWSTR, UINT32, void *, void *, HANDLE *);
    typedef DWORD (WINAPI *close_t)(HANDLE);
    typedef DWORD (WINAPI *cenum_t)(HANDLE, const void *, HANDLE *);
    typedef DWORD (WINAPI *enum_t)(HANDLE, HANDLE, UINT32, void ***, UINT32 *);
    typedef DWORD (WINAPI *denum_t)(HANDLE, HANDLE);
    typedef DWORD (WINAPI *ikest_t)(HANDLE, void *);
    typedef int   (WINAPI *wsaq_t)(uintptr_t, const void *, ULONG, void *, ULONG *, void *, void *);
    typedef int   (WINAPI *wsarev_t)(void);

    open_t   pOpen   = (open_t)GetProcAddress(m, "FwpmEngineOpen0");
    close_t  pClose  = (close_t)GetProcAddress(m, "FwpmEngineClose0");
    cenum_t  pCEnum  = (cenum_t)GetProcAddress(m, "IkeextSaCreateEnumHandle0");
    enum_t   pEnum   = (enum_t)GetProcAddress(m, "IkeextSaEnum0");
    denum_t  pDEnum  = (denum_t)GetProcAddress(m, "IkeextSaDestroyEnumHandle0");
    ikest_t  pIkeSt  = (ikest_t)GetProcAddress(m, "IkeextGetStatistics0");
    wsaq_t   pWsaQ   = (wsaq_t)GetProcAddress(m, "WSAQuerySocketSecurity");
    wsarev_t pWsaRev = (wsarev_t)GetProcAddress(m, "WSARevertImpersonation");

    HANDLE hEng = NULL;
    CHECK(pOpen(NULL, 10 /* RPC_C_AUTHN_WINNT */, NULL, NULL, &hEng) == 0 && hEng != NULL, "FwpmEngineOpen0");
    /* M4: IKEEXT_STATISTICS0 full 1116 bytes zeroed */
    BYTE ikeStats[1116]; memset(ikeStats, 0xAA, sizeof(ikeStats));
    CHECK(pIkeSt(hEng, ikeStats) == 0 && ikeStats[0] == 0 && ikeStats[1115] == 0, "M4 IkeextGetStatistics0 1116B");

    /* M4: FWPS_CLASSIFY_OUT0 full 32 bytes zeroed */
    typedef DWORD (WINAPI *cls_t)(HANDLE, UINT16, const void *, const void *, void *, const void *, void *);
    cls_t pCls = (cls_t)GetProcAddress(m, "FwpsClassifyUser0");
    DWORD fakeIn[4] = { 0 };
    BYTE clsOut[32]; memset(clsOut, 0xAA, sizeof(clsOut));
    CHECK(pCls(hEng, 0, fakeIn, NULL, NULL, NULL, clsOut) == 0 &&
          *(UINT32 *)clsOut == 0x00001002u && clsOut[31] == 0, "M4 FwpsClassifyUser0 32B");

    HANDLE hEnum = NULL;
    CHECK(pCEnum(hEng, NULL, &hEnum) == 0 && hEnum != NULL, "IkeextSaCreateEnumHandle0");
    void **ents = NULL; UINT32 got = 99;
    CHECK(pEnum(hEng, hEnum, 10, &ents, &got) == 0 && got == 0, "IkeextSaEnum0");
    CHECK(pDEnum(hEng, hEnum) == 0, "IkeextSaDestroyEnumHandle0");
    pClose(hEng);

    /* M4: SOCKET_SECURITY_QUERY_INFO full 24 bytes */
    ULONG ilen = 0;
    CHECK(pWsaQ(1, NULL, 0, NULL, &ilen, NULL, NULL) == -1 && ilen == 24, "M4 WSAQuerySocketSecurity size query 24B");
    BYTE qbuf[32]; memset(qbuf, 0xAA, sizeof(qbuf)); ilen = sizeof(qbuf);
    CHECK(pWsaQ(1, NULL, 0, qbuf, &ilen, NULL, NULL) == 0 && ilen == 24 && qbuf[0] == 0 && qbuf[23] == 0, "M4 WSAQuerySocketSecurity read 24B");
    CHECK(pWsaRev() == 0, "WSARevertImpersonation");
}

/* 7. pdh.dll */
static void test_pdh(void)
{
    static const char *const must[] = {
        "PdhOpenQueryH", "PdhIsRealTimeQuery", "PdhAdd009CounterA", "PdhAdd009CounterW",
        "PdhEnumMachinesA", "PdhEnumMachinesW", "PdhEnumMachinesHA", "PdhEnumMachinesHW",
        "PdhEnumObjectsHA", "PdhEnumObjectsHW", "PdhEnumObjectItemsHA", "PdhEnumObjectItemsHW",
        "PdhExpandWildCardPathHA", "PdhExpandWildCardPathHW",
        "PdhFormatFromRawValue", "PdhParseInstanceNameA", "PdhParseInstanceNameW",
        "PdhTranslate009CounterA", "PdhTranslate009CounterW",
        "PdhOpenLogA", "PdhOpenLogW", "PdhCloseLog", "PdhUpdateLogA", "PdhGetLogFileSize",
        "PdhReadRawLogRecord", "PdhBrowseCountersA", "PdhSelectDataSourceW",
        "PdhVbIsGoodStatus", "PdhVbOpenQuery", "PdhPlaCreateW", "PdhiPlaGetVersion", NULL
    };
    HMODULE m = check_dll_exports("pdh.dll", 163, must);
    if (!m) return;

    typedef LONG (WINAPI *openqh_t)(void *, DWORD_PTR, void **);
    typedef BOOL (WINAPI *isrt_t)(void *);
    typedef LONG (WINAPI *closeq_t)(void *);
    typedef LONG (WINAPI *enumm_t)(const char *, char *, DWORD *);
    typedef LONG (WINAPI *parsei_t)(const char *, char *, DWORD *, char *, DWORD *, DWORD *);
    typedef LONG (WINAPI *openlog_t)(const char *, DWORD, DWORD *, void *, DWORD, const char *, void **);
    typedef LONG (WINAPI *updlog_t)(void *, const char *);
    typedef LONG (WINAPI *logsz_t)(void *, LONGLONG *);
    typedef LONG (WINAPI *closelog_t)(void *, DWORD);
    typedef BOOL (WINAPI *vbgood_t)(LONG);

    openqh_t   pOpenH    = (openqh_t)GetProcAddress(m, "PdhOpenQueryH");
    isrt_t     pIsRT     = (isrt_t)GetProcAddress(m, "PdhIsRealTimeQuery");
    closeq_t   pCloseQ   = (closeq_t)GetProcAddress(m, "PdhCloseQuery");
    enumm_t    pEnumM    = (enumm_t)GetProcAddress(m, "PdhEnumMachinesA");
    parsei_t   pParseI   = (parsei_t)GetProcAddress(m, "PdhParseInstanceNameA");
    openlog_t  pOpenLog  = (openlog_t)GetProcAddress(m, "PdhOpenLogA");
    updlog_t   pUpdLog   = (updlog_t)GetProcAddress(m, "PdhUpdateLogA");
    logsz_t    pLogSz    = (logsz_t)GetProcAddress(m, "PdhGetLogFileSize");
    closelog_t pCloseLog = (closelog_t)GetProcAddress(m, "PdhCloseLog");
    vbgood_t   pVbGood   = (vbgood_t)GetProcAddress(m, "PdhVbIsGoodStatus");

    void *hq = NULL;
    CHECK(pOpenH(NULL, 0, &hq) == 0 && hq != NULL, "PdhOpenQueryH");
    CHECK(pIsRT(hq) == TRUE, "PdhIsRealTimeQuery");

    DWORD cch = 0;
    CHECK(pEnumM(NULL, NULL, &cch) == (LONG)0x800007D2 && cch >= 4, "PdhEnumMachinesA size query");
    char mbuf[256] = {0}; cch = sizeof(mbuf);
    CHECK(pEnumM(NULL, mbuf, &cch) == 0 && mbuf[0] == '\\' && mbuf[1] == '\\', "PdhEnumMachinesA read");

    char inst[64] = {0}, par[64] = {0};
    DWORD ci = 64, cp = 64, idx = 99;
    CHECK(pParseI("ParentObj/MyInst#3", inst, &ci, par, &cp, &idx) == 0 &&
          strcmp(inst, "MyInst") == 0 && strcmp(par, "ParentObj") == 0 && idx == 3, "PdhParseInstanceNameA");

    DWORD ltype = 0; void *hlog = NULL;
    CHECK(pOpenLog("test468.csv", 1, &ltype, hq, 0, NULL, &hlog) == 0 && hlog != NULL, "PdhOpenLogA");
    CHECK(pUpdLog(hlog, "sample") == 0, "PdhUpdateLogA");
    LONGLONG lsz = 0;
    CHECK(pLogSz(hlog, &lsz) == 0 && lsz > 0, "PdhGetLogFileSize");
    CHECK(pCloseLog(hlog, 0) == 0, "PdhCloseLog");

    CHECK(pVbGood(0) == TRUE && pVbGood((LONG)0xC0000BBC) == FALSE, "PdhVbIsGoodStatus");

    /* M6: PdhFormatFromRawValue overflow/clamping safety */
    typedef struct { DWORD CStatus; DWORD Low; DWORD High; LONGLONG First; LONGLONG Second; DWORD Multi; } RAW_T;
    typedef struct { DWORD CStatus; union { LONG l; double d; LONGLONG ll; }; } FMT_T;
    typedef LONG (WINAPI *fmtraw_t)(DWORD, DWORD, LONGLONG *, RAW_T *, RAW_T *, FMT_T *);
    fmtraw_t pFmtRaw = (fmtraw_t)GetProcAddress(m, "PdhFormatFromRawValue");
    RAW_T r1 = { 0, 0, 0, (LONGLONG)0x7FFFFFFFFFFFFFFFLL, 100, 1 };
    RAW_T r2 = { 0, 0, 0, (LONGLONG)(-0x7FFFFFFFFFFFFFFFLL - 1LL), 1, 1 };
    FMT_T fv = { 0 };
    CHECK(pFmtRaw(0x10410400, 0x0100 /* PDH_FMT_LONG */, NULL, &r1, &r2, &fv) == 0 && fv.l == INT32_MAX, "M6 PdhFormatFromRawValue clamp LONG");
    CHECK(pFmtRaw(0x10410400, 0x0400 /* PDH_FMT_LARGE */, NULL, &r1, &r2, &fv) == 0 && fv.ll == INT64_MAX, "M6 PdhFormatFromRawValue clamp LARGE");

    CHECK(pCloseQ(hq) == 0, "PdhCloseQuery");
}

/* 8. propsys.dll */
typedef struct {
    USHORT vt, r1, r2, r3;
    union {
        LONG     lVal;
        ULONG    ulVal;
        int64_t  llVal;
        uint64_t ullVal;
        double   dblVal;
        SHORT    boolVal;
        void    *ptrVal;
        struct { ULONG cElems; void *pElems; } ca;
    };
} PV_T;

typedef struct {
    USHORT vt, r1, r2, r3;
    union {
        LONG     lVal;
        int64_t  llVal;
        double   dblVal;
        void    *byref;
    };
} VAR_T;

static void test_propsys(void)
{
    static const char *const must[] = {
        "GetProxyDllInfo", "ClearPropVariantArray", "ClearVariantArray",
        "InitPropVariantFromBooleanVector", "InitPropVariantFromInt32Vector", "InitPropVariantFromUInt64Vector",
        "InitPropVariantFromDoubleVector", "InitPropVariantFromFileTime", "InitPropVariantFromStringAsVector",
        "InitPropVariantFromPropVariantVectorElem", "InitPropVariantVectorFromPropVariant",
        "InitVariantFromInt32Array", "InitVariantFromStringArray", "InitVariantFromBooleanArray",
        "PropVariantGetInt32Elem", "PropVariantGetDoubleElem", "PropVariantGetBooleanElem",
        "PropVariantToInt32Vector", "PropVariantToInt32VectorAlloc", "PropVariantToBooleanVector",
        "PropVariantToInt64WithDefault", "PropVariantToDoubleWithDefault", "PropVariantToStrRet",
        "VariantGetElementCount", "VariantGetInt32Elem", "VariantToInt32", "VariantToInt64WithDefault",
        "VariantToDoubleWithDefault", "VariantToInt32Array", "VariantToInt32ArrayAlloc", "VariantToStringArrayAlloc",
        "StgSerializePropVariant", "StgDeserializePropVariant",
        "PSCoerceToCanonicalValue", "PSCreateMultiplexPropertyStore",
        "PSCreateSimplePropertyChange", "PSCreatePropertyChangeArray",
        "PSEnumeratePropertyDescriptions", "PSFormatForDisplay", "PSFormatForDisplayAlloc",
        "PSLookupPropertyHandlerCLSID", NULL
    };
    HMODULE m = check_dll_exports("propsys.dll", 183, must);
    if (!m) return;

    typedef HRESULT  (WINAPI *init_i32v_t)(const LONG *, ULONG, PV_T *);
    typedef HRESULT  (WINAPI *get_i32e_t)(const PV_T *, ULONG, LONG *);
    typedef HRESULT  (WINAPI *to_i32v_t)(const PV_T *, LONG *, ULONG, ULONG *);
    typedef HRESULT  (WINAPI *to_i32va_t)(const PV_T *, LONG **, ULONG *);
    typedef HRESULT  (WINAPI *init_sav_t)(PCWSTR, PV_T *);
    typedef ULONG    (WINAPI *getcnt_t)(const void *);
    typedef int64_t  (WINAPI *pv_i64def_t)(const PV_T *, int64_t);
    typedef double   (WINAPI *pv_dbldef_t)(const PV_T *, double);
    typedef HRESULT  (WINAPI *init_vi32a_t)(const LONG *, ULONG, VAR_T *);
    typedef HRESULT  (WINAPI *var_to_i32a_t)(const VAR_T *, LONG *, ULONG, ULONG *);
    typedef int64_t  (WINAPI *var_i64def_t)(const VAR_T *, int64_t);
    typedef double   (WINAPI *var_dbldef_t)(const VAR_T *, double);
    typedef HRESULT  (WINAPI *ser_t)(const PV_T *, void **, ULONG *);
    typedef HRESULT  (WINAPI *deser_t)(const void *, ULONG, PV_T *);
    typedef void     (WINAPI *clear_t)(void *, UINT);
    typedef HRESULT  (WINAPI *lookup_clsid_t)(PCWSTR, GUID *);
    typedef void     (WINAPI *cotaskfree_t)(void *);

    HMODULE ole32 = LoadLibraryA("ole32.dll");
    cotaskfree_t pCoFree = (cotaskfree_t)GetProcAddress(ole32, "CoTaskMemFree");

    init_i32v_t   pInitI32V  = (init_i32v_t)GetProcAddress(m, "InitPropVariantFromInt32Vector");
    get_i32e_t    pGetI32E   = (get_i32e_t)GetProcAddress(m, "PropVariantGetInt32Elem");
    to_i32v_t     pToI32V    = (to_i32v_t)GetProcAddress(m, "PropVariantToInt32Vector");
    to_i32va_t    pToI32VA   = (to_i32va_t)GetProcAddress(m, "PropVariantToInt32VectorAlloc");
    init_sav_t    pInitSAV   = (init_sav_t)GetProcAddress(m, "InitPropVariantFromStringAsVector");
    getcnt_t      pPvCnt     = (getcnt_t)GetProcAddress(m, "PropVariantGetElementCount");
    pv_i64def_t   pPvI64Def  = (pv_i64def_t)GetProcAddress(m, "PropVariantToInt64WithDefault");
    pv_dbldef_t   pPvDblDef  = (pv_dbldef_t)GetProcAddress(m, "PropVariantToDoubleWithDefault");
    init_vi32a_t  pInitVI32A = (init_vi32a_t)GetProcAddress(m, "InitVariantFromInt32Array");
    getcnt_t      pVarCnt    = (getcnt_t)GetProcAddress(m, "VariantGetElementCount");
    var_to_i32a_t pVarToI32A = (var_to_i32a_t)GetProcAddress(m, "VariantToInt32Array");
    var_i64def_t  pVarI64Def = (var_i64def_t)GetProcAddress(m, "VariantToInt64WithDefault");
    var_dbldef_t  pVarDblDef = (var_dbldef_t)GetProcAddress(m, "VariantToDoubleWithDefault");
    ser_t         pSer       = (ser_t)GetProcAddress(m, "StgSerializePropVariant");
    deser_t       pDeser     = (deser_t)GetProcAddress(m, "StgDeserializePropVariant");
    clear_t       pClearPV   = (clear_t)GetProcAddress(m, "ClearPropVariantArray");
    clear_t       pClearV    = (clear_t)GetProcAddress(m, "ClearVariantArray");
    lookup_clsid_t pLookup   = (lookup_clsid_t)GetProcAddress(m, "PSLookupPropertyHandlerCLSID");

    LONG nums[3] = { -10, 42, 999 };
    PV_T pvs[2]; memset(pvs, 0, sizeof(pvs));
    CHECK(SUCCEEDED(pInitI32V(nums, 3, &pvs[0])), "InitPropVariantFromInt32Vector");
    LONG elem = 0;
    CHECK(SUCCEEDED(pGetI32E(&pvs[0], 1, &elem)) && elem == 42, "PropVariantGetInt32Elem");
    LONG outNums[3] = {0}; ULONG cnt = 0;
    CHECK(SUCCEEDED(pToI32V(&pvs[0], outNums, 3, &cnt)) && cnt == 3 && outNums[0] == -10 && outNums[2] == 999, "PropVariantToInt32Vector");
    LONG *allocNums = NULL;
    CHECK(SUCCEEDED(pToI32VA(&pvs[0], &allocNums, &cnt)) && cnt == 3 && allocNums[1] == 42, "PropVariantToInt32VectorAlloc");
    if (allocNums && pCoFree) pCoFree(allocNums);

    CHECK(SUCCEEDED(pInitSAV(L"alpha; beta ; gamma", &pvs[1])), "InitPropVariantFromStringAsVector");
    CHECK(pPvCnt(&pvs[1]) == 3, "InitPropVariantFromStringAsVector count");

    /* 64-bit / double stack ABI check (critical on i386!) */
    PV_T emptyPv; memset(&emptyPv, 0, sizeof(emptyPv));
    CHECK(pPvI64Def(&emptyPv, 0x123456789ABCLL) == 0x123456789ABCLL, "PropVariantToInt64WithDefault 64-bit ABI");
    CHECK(pPvDblDef(&emptyPv, 3.25) == 3.25, "PropVariantToDoubleWithDefault double ABI");

    /* Variant arrays & 64-bit defaults */
    VAR_T vars[1]; memset(vars, 0, sizeof(vars));
    CHECK(SUCCEEDED(pInitVI32A(nums, 3, &vars[0])), "InitVariantFromInt32Array");
    CHECK(pVarCnt(&vars[0]) == 3, "VariantGetElementCount");
    memset(outNums, 0, sizeof(outNums));
    CHECK(SUCCEEDED(pVarToI32A(&vars[0], outNums, 3, &cnt)) && cnt == 3 && outNums[1] == 42, "VariantToInt32Array");
    VAR_T emptyV; memset(&emptyV, 0, sizeof(emptyV));
    CHECK(pVarI64Def(&emptyV, -987654321012LL) == -987654321012LL, "VariantToInt64WithDefault 64-bit ABI");
    CHECK(pVarDblDef(&emptyV, 6.5) == 6.5, "VariantToDoubleWithDefault double ABI");

    /* StgSerializePropVariant / StgDeserializePropVariant round-trip */
    PV_T srcPv; memset(&srcPv, 0, sizeof(srcPv));
    srcPv.vt = 20 /* VT_I8 */; srcPv.llVal = 0x1122334455667788LL;
    void *blob = NULL; ULONG blobSz = 0;
    CHECK(SUCCEEDED(pSer(&srcPv, &blob, &blobSz)) && blob && blobSz >= 12, "StgSerializePropVariant");
    PV_T dstPv; memset(&dstPv, 0, sizeof(dstPv));
    CHECK(SUCCEEDED(pDeser(blob, blobSz, &dstPv)) && dstPv.vt == 20 && dstPv.llVal == 0x1122334455667788LL, "StgDeserializePropVariant");
    if (blob && pCoFree) pCoFree(blob);

    pClearPV(pvs, 2);
    pClearV(vars, 1);

    GUID g = { 1, 2, 3, {4} };
    CHECK(pLookup(L"C:\\test.xyz", &g) == (HRESULT)0x80040154 && g.Data1 == 0, "PSLookupPropertyHandlerCLSID");

    /* H2: overflow count in InitPropVariantFromBooleanVector / InitVariantFromBooleanArray */
    typedef HRESULT (WINAPI *init_bv_t)(const BOOL *, ULONG, PV_T *);
    typedef HRESULT (WINAPI *init_ba_t)(const BOOL *, ULONG, VAR_T *);
    init_bv_t pInitBV = (init_bv_t)GetProcAddress(m, "InitPropVariantFromBooleanVector");
    init_ba_t pInitBA = (init_ba_t)GetProcAddress(m, "InitVariantFromBooleanArray");
    BOOL dummyBool = TRUE;
    PV_T ovPv; memset(&ovPv, 0, sizeof(ovPv));
    VAR_T ovVar; memset(&ovVar, 0, sizeof(ovVar));
    CHECK(FAILED(pInitBV(&dummyBool, 0x40000001u, &ovPv)), "H2 InitPropVariantFromBooleanVector overflow count");
    CHECK(FAILED(pInitBA(&dummyBool, 0x40000001u, &ovVar)), "H2 InitVariantFromBooleanArray overflow count");

    /* H3: STRRET_ps full header probe (16B on x64, 8B on i386) + roundtrip */
    typedef HRESULT (WINAPI *pv_to_sr_t)(const PV_T *, void *);
    typedef HRESULT (WINAPI *sr_to_pv_t)(void *, const void *, PV_T *);
    pv_to_sr_t pPvToSr = (pv_to_sr_t)GetProcAddress(m, "PropVariantToStrRet");
    sr_to_pv_t pSrToPv = (sr_to_pv_t)GetProcAddress(m, "InitPropVariantFromStrRet");
    {
        PV_T strPv; memset(&strPv, 0, sizeof(strPv));
        strPv.vt = 31 /* VT_LPWSTR */; strPv.ptrVal = (void *)L"StrRet468";
        struct { UINT uType; union { WCHAR *pOleStr; char cStr[260]; }; } sr;
        memset(&sr, 0, sizeof(sr));
        CHECK(SUCCEEDED(pPvToSr(&strPv, &sr)) && sr.uType == 0 && sr.pOleStr && wcscmp(sr.pOleStr, L"StrRet468") == 0, "H3 PropVariantToStrRet");
        PV_T rtPv; memset(&rtPv, 0, sizeof(rtPv));
        CHECK(SUCCEEDED(pSrToPv(&sr, NULL, &rtPv)) && rtPv.vt == 31 && wcscmp((const WCHAR *)rtPv.ptrVal, L"StrRet468") == 0, "H3 InitPropVariantFromStrRet");
        if (sr.pOleStr && pCoFree) pCoFree(sr.pOleStr);
        pClearPV(&rtPv, 1);

        BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (pages) {
            DWORD oldp = 0;
            VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp);
            size_t hdr_sz = (sizeof(void *) == 8) ? 16u : 8u;
            void *shortSr = pages + 4096 - (hdr_sz - 4);
            CHECK(FAILED(pPvToSr(&strPv, shortSr)), "H3 PropVariantToStrRet guard-page probe");
            CHECK(FAILED(pSrToPv(shortSr, NULL, &rtPv)), "H3 InitPropVariantFromStrRet guard-page probe");
            VirtualFree(pages, 0, MEM_RELEASE);
        }
    }

    /* H5: VT_VECTOR | VT_BSTR element extraction rejects unprobed bad BSTR */
    typedef HRESULT (WINAPI *vecelem_t)(const PV_T *, ULONG, PV_T *);
    vecelem_t pVecElem = (vecelem_t)GetProcAddress(m, "InitPropVariantFromPropVariantVectorElem");
    {
        void *badBstr = (void *)(uintptr_t)0x100;
        PV_T bvec; memset(&bvec, 0, sizeof(bvec));
        bvec.vt = 0x1000 | 8; /* VT_VECTOR | VT_BSTR */
        bvec.ca.cElems = 1;
        bvec.ca.pElems = &badBstr;
        PV_T outB; memset(&outB, 0, sizeof(outB));
        CHECK(pVecElem(&bvec, 0, &outB) == E_INVALIDARG, "H5 bad BSTR prefix safely rejected");
    }

    /* M2: 2-byte VT_I2 StgSerialize/DeserializePropVariant does not leak upper padding bytes */
    {
        PV_T i2Pv; memset(&i2Pv, 0xCC, sizeof(i2Pv));
        i2Pv.vt = 2 /* VT_I2 */;
        *(SHORT *)&i2Pv.lVal = -123;
        void *b2 = NULL; ULONG b2sz = 0;
        CHECK(SUCCEEDED(pSer(&i2Pv, &b2, &b2sz)) && b2 && b2sz == 8, "M2 StgSerializePropVariant VT_I2");
        if (b2) {
            CHECK(((const BYTE *)b2)[6] == 0 && ((const BYTE *)b2)[7] == 0, "M2 VT_I2 upper padding zeroed");
            PV_T i2Out; memset(&i2Out, 0, sizeof(i2Out));
            CHECK(SUCCEEDED(pDeser(b2, b2sz, &i2Out)) && i2Out.vt == 2 && *(SHORT *)&i2Out.lVal == -123, "M2 StgDeserializePropVariant VT_I2");
            if (pCoFree) pCoFree(b2);
        }
    }

    /* M1 & M3: SimplePropertyChange PKA_SET == 0, PKA_DELETE == 2, and QI/GetAt probes */
    {
        typedef struct { GUID fmtid; DWORD pid; } PKEY_T;
        typedef HRESULT (WINAPI *mkchg_t)(DWORD, const PKEY_T *, const PV_T *, const GUID *, void **);
        typedef HRESULT (WINAPI *mkarr_t)(const PKEY_T *, const DWORD *, const PV_T *, UINT, const GUID *, void **);
        mkchg_t pMkChg = (mkchg_t)GetProcAddress(m, "PSCreateSimplePropertyChange");
        mkarr_t pMkArr = (mkarr_t)GetProcAddress(m, "PSCreatePropertyChangeArray");
        static const GUID IID_IPC  = { 0xF917BC8A, 0x1BBA, 0x4478, {0xA2,0x45,0x1B,0xDE,0x03,0xEB,0x94,0x31} };
        static const GUID IID_IPCA = { 0x380F5CAD, 0x1B5E, 0x42F2, {0x80,0x5D,0x63,0x7F,0xD3,0x92,0xD3,0x1E} };
        PKEY_T pk = { { 1, 2, 3, {4,5,6,7,8,9,10,11} }, 42 };
        PV_T inPv, setPv, outPv;
        memset(&inPv, 0, sizeof(inPv)); inPv.vt = 3 /* VT_I4 */; inPv.lVal = 111;
        memset(&setPv, 0, sizeof(setPv)); setPv.vt = 3 /* VT_I4 */; setPv.lVal = 777;
        memset(&outPv, 0, sizeof(outPv));
        void *pChg = NULL;
        CHECK(SUCCEEDED(pMkChg(0 /* PKA_SET */, &pk, &setPv, &IID_IPC, &pChg)) && pChg != NULL, "M1 PSCreateSimplePropertyChange PKA_SET");
        if (pChg) {
            typedef HRESULT (WINAPI *qi_t)(void *, const GUID *, void **);
            typedef ULONG   (WINAPI *rel_t)(void *);
            typedef HRESULT (WINAPI *apply_t)(void *, const PV_T *, PV_T *);
            void **vtbl = *(void ***)pChg;
            CHECK(SUCCEEDED(((apply_t)vtbl[5])(pChg, &inPv, &outPv)) && outPv.vt == 3 && outPv.lVal == 777, "M1 PKA_SET applies new value");
            CHECK(((qi_t)vtbl[0])(pChg, &IID_IPC, (void **)(uintptr_t)0x10) == E_POINTER, "M3 SimplePropertyChange QI bad ppv");
            ((rel_t)vtbl[2])(pChg);
        }
        void *pDel = NULL;
        CHECK(SUCCEEDED(pMkChg(2 /* PKA_DELETE */, &pk, &setPv, &IID_IPC, &pDel)) && pDel != NULL, "M1 PSCreateSimplePropertyChange PKA_DELETE");
        if (pDel) {
            typedef ULONG   (WINAPI *rel_t)(void *);
            typedef HRESULT (WINAPI *apply_t)(void *, const PV_T *, PV_T *);
            void **vtbl = *(void ***)pDel;
            CHECK(SUCCEEDED(((apply_t)vtbl[5])(pDel, &inPv, &outPv)) && outPv.vt == 0, "M1 PKA_DELETE clears to VT_EMPTY");
            ((rel_t)vtbl[2])(pDel);
        }
        void *pArr = NULL;
        DWORD fl = 0;
        CHECK(SUCCEEDED(pMkArr(&pk, &fl, &setPv, 1, &IID_IPCA, &pArr)) && pArr != NULL, "PSCreatePropertyChangeArray");
        if (pArr) {
            typedef ULONG   (WINAPI *rel_t)(void *);
            typedef HRESULT (WINAPI *getat_t)(void *, UINT, const GUID *, void **);
            void **vtbl = *(void ***)pArr;
            void *tmp = NULL;
            CHECK(((getat_t)vtbl[4])(pArr, 0, (const GUID *)(uintptr_t)0x10, &tmp) == E_INVALIDARG, "M3 PropertyChangeArray GetAt bad riid");
            ((rel_t)vtbl[2])(pArr);
        }
    }
}

/* 9 & 10. msisip, newdev, cryptdlg, cryptnet, cryptui */
static void test_misc_and_crypt(void)
{
    static const char *const msisip_must[] = {
        "MsiSIPIsMyTypeOfFile", "MsiSIPGetSignedDataMsg",
        "MsiSIPPutSignedDataMsg", "MsiSIPRemoveSignedDataMsg",
        "MsiSIPCreateIndirectData", "MsiSIPVerifyIndirectData", NULL
    };
    HMODULE msi = check_dll_exports("msisip.dll", 6, msisip_must);
    if (msi) {
        typedef BOOL (WINAPI *rem_t)(void *, DWORD);
        rem_t pRem = (rem_t)GetProcAddress(msi, "MsiSIPRemoveSignedDataMsg");
        CHECK(!pRem(NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "MsiSIPRemoveSignedDataMsg null");
    }

    static const char *const nd_must[] = {
        "DeviceInternetSettingUiW", "InstallWindowsUpdateDriver", "SetInternetPolicies",
        "pDiDeviceInstallActionW", "pDiDeviceInstallNotificationW",
        "pDiDoDeviceInstallAsAdmin", "pDiDoFinishInstallAsAdmin", "pDiDoNullDriverInstall", NULL
    };
    check_dll_exports("newdev.dll", 18, nd_must);

    static const char *const cdlg_must[] = {
        "CertConfigureTrustA", "CertConfigureTrustW", "CertSelectCertificateA", "CertSelectCertificateW",
        "CertModifyCertificatesToTrust", "EncodeAttrSequence", "DecodeAttrSequence",
        "EncodeRecipientID", "DecodeRecipientID", "FormatPKIXEmailProtection", NULL
    };
    HMODULE cdlg = check_dll_exports("cryptdlg.dll", 19, cdlg_must);
    if (cdlg) {
        typedef BOOL (WINAPI *fmt_t)(DWORD, DWORD, DWORD, void *, const char *, const BYTE *, DWORD, void *, DWORD *);
        typedef BOOL (WINAPI *dec_t)(DWORD, const char *, const BYTE *, DWORD, DWORD, void *, DWORD *);
        typedef LONG (WINAPI *mod_t)(int, void *, const char *, HWND, void *);
        fmt_t pFmt = (fmt_t)GetProcAddress(cdlg, "FormatPKIXEmailProtection");
        dec_t pDecAttr = (dec_t)GetProcAddress(cdlg, "DecodeAttrSequence");
        dec_t pDecRec  = (dec_t)GetProcAddress(cdlg, "DecodeRecipientID");
        mod_t pMod     = (mod_t)GetProcAddress(cdlg, "CertModifyCertificatesToTrust");
        const BYTE der[2] = { 0x30, 0x00 };
        DWORD cb = 0;
        CHECK(pFmt(1, 0, 0, NULL, NULL, der, sizeof(der), NULL, &cb) && cb > 2, "FormatPKIXEmailProtection size query");
        WCHAR buf[64] = {0}; cb = sizeof(buf);
        CHECK(pFmt(1, 0, 0, NULL, NULL, der, sizeof(der), buf, &cb) && wcscmp(buf, L"Secure Email") == 0, "FormatPKIXEmailProtection read");
        /* H4: CRYPT_ATTRIBUTES (16/8B) and CERT_ID (40/20B) exact sizes & full zeroing */
        DWORD expectedAttr = (sizeof(void *) == 8) ? 16u : 8u;
        DWORD expectedCertId = (sizeof(void *) == 8) ? 40u : 20u;
        cb = 0;
        CHECK(pDecAttr(1, NULL, der, sizeof(der), 0, NULL, &cb) && cb == expectedAttr, "H4 DecodeAttrSequence size");
        BYTE abuf[32]; memset(abuf, 0xCC, sizeof(abuf)); cb = sizeof(abuf);
        CHECK(pDecAttr(1, NULL, der, sizeof(der), 0, abuf, &cb) && cb == expectedAttr && abuf[expectedAttr - 1] == 0, "H4 DecodeAttrSequence full zero");
        cb = 0;
        CHECK(pDecRec(1, NULL, der, sizeof(der), 0, NULL, &cb) && cb == expectedCertId, "H4 DecodeRecipientID size");
        BYTE rbuf[64]; memset(rbuf, 0xCC, sizeof(rbuf)); cb = sizeof(rbuf);
        CHECK(pDecRec(1, NULL, der, sizeof(der), 0, rbuf, &cb) && cb == expectedCertId && rbuf[expectedCertId - 1] == 0, "H4 DecodeRecipientID full zero");
        /* H2: CertModifyCertificatesToTrust overflow count rejected */
        void *dummyPtr = NULL;
        CHECK(pMod(0x40000001, &dummyPtr, NULL, NULL, NULL) == (LONG)E_INVALIDARG, "H2 CertModifyCertificatesToTrust overflow count");
    }

    static const char *const cnet_must[] = {
        "CertDllVerifyCTLUsage", "CryptnetWlxLogoffEvent", "LdapProvOpenStore",
        "I_CryptNetEnumUrlCacheEntry", "I_CryptNetGetHostNameFromUrl",
        "I_CryptNetGetUserDsStoreUrl", "I_CryptNetIsConnected", NULL
    };
    HMODULE cnet = check_dll_exports("cryptnet.dll", 16, cnet_must);
    if (cnet) {
        typedef BOOL (WINAPI *isconn_t)(void);
        typedef BOOL (WINAPI *gethost_t)(PCWSTR, DWORD, PWSTR);
        isconn_t  pConn = (isconn_t)GetProcAddress(cnet, "I_CryptNetIsConnected");
        gethost_t pHost = (gethost_t)GetProcAddress(cnet, "I_CryptNetGetHostNameFromUrl");
        CHECK(pConn() == TRUE, "I_CryptNetIsConnected");
        WCHAR host[64] = {0};
        CHECK(pHost(L"https://user@example.com:8443/crl", 64, host) && wcscmp(host, L"example.com") == 0, "I_CryptNetGetHostNameFromUrl");
        /* H6: '?' / '#' authority delimiters and IPv6 bracket handling */
        CHECK(pHost(L"http://example.com#frag", 64, host) && wcscmp(host, L"example.com") == 0, "H6 URL # fragment delimiter");
        CHECK(pHost(L"http://example.com?email=a@b.com", 64, host) && wcscmp(host, L"example.com") == 0, "H6 URL ? query with @");
        CHECK(pHost(L"http://[::1]:8080/crl", 64, host) && wcscmp(host, L"::1") == 0, "H6 URL IPv6 bracket");
        CHECK(!pHost(L"http://[::1", 64, host) && GetLastError() == ERROR_INVALID_PARAMETER, "H6 URL unclosed IPv6 rejected");
        CHECK(!pHost(L"https://example.com/crl", 4, host) && GetLastError() == ERROR_INSUFFICIENT_BUFFER, "I_CryptNetGetHostNameFromUrl small buf");
    }

    static const char *const cui_must[] = {
        "ACUIProviderInvokeUI", "CryptUIDlgFreeCAContext", "CryptUIDlgSelectCA",
        "CryptUIDlgViewCRLA", "CryptUIDlgViewCRLW", "CryptUIDlgViewCTLA", "CryptUIDlgViewCTLW",
        "CryptUIDlgViewCertificatePropertiesA", "CryptUIDlgViewCertificatePropertiesW",
        "CryptUIGetCertificatePropertiesPagesA", "CryptUIFreeCertificatePropertiesPagesW",
        "CryptUIGetViewSignaturesPagesW", "CryptUIFreeViewSignaturesPagesA",
        "CryptUIStartCertMgr", "CryptUIWizBuildCTL", "CryptUIWizCertRequest",
        "CryptUIWizCreateCertRequestNoDS", "CryptUIWizFreeCertRequestNoDS",
        "CryptUIWizQueryCertRequestNoDS", "CryptUIWizSubmitCertRequestNoDS",
        "EnrollmentCOMObjectFactory_getInstance", "I_CryptUIProtect", "I_CryptUIProtectFailure",
        "LocalEnroll", "LocalEnrollNoDS", "RetrievePKCS7FromCA", "WizardFree", NULL
    };
    HMODULE cui = check_dll_exports("cryptui.dll", 46, cui_must);
    if (cui) {
        typedef HRESULT (WINAPI *fact_t)(const GUID *, const GUID *, void **);
        typedef BOOL (WINAPI *view_t)(const void *, BOOL *);
        typedef HRESULT (WINAPI *retp7_t)(PCWSTR, PCWSTR, PCWSTR, void *);
        fact_t  pFact  = (fact_t)GetProcAddress(cui, "EnrollmentCOMObjectFactory_getInstance");
        view_t  pView  = (view_t)GetProcAddress(cui, "CryptUIDlgViewCertificatePropertiesW");
        retp7_t pRetP7 = (retp7_t)GetProcAddress(cui, "RetrievePKCS7FromCA");
        void *pv = (void *)(uintptr_t)1;
        CHECK(pFact(NULL, NULL, &pv) == (HRESULT)0x80040111 && pv == NULL, "EnrollmentCOMObjectFactory_getInstance");
        BOOL changed = TRUE;
        DWORD fakeStruct[8] = { sizeof(DWORD) * 8, 0 };
        CHECK(!pView(fakeStruct, &changed) && GetLastError() == ERROR_CANCELLED && changed == FALSE, "CryptUIDlgViewCertificatePropertiesW");
        /* M7: CRYPTOAPI_BLOB full probe (16B on x64, 8B on i386) */
        BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (pages) {
            DWORD oldp = 0;
            VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp);
            size_t blob_sz = (sizeof(void *) == 8) ? 16u : 8u;
            CHECK(pRetP7(NULL, NULL, NULL, pages + 4096 - (blob_sz - 4)) == (HRESULT)0x80070057, "M7 RetrievePKCS7FromCA guard-page probe");
            CHECK(pRetP7(NULL, NULL, NULL, pages + 4096 - blob_sz) == (HRESULT)0x80004001, "M7 RetrievePKCS7FromCA valid blob");
            VirtualFree(pages, 0, MEM_RELEASE);
        }
    }
}

int main(void)
{
    test_ktmw32();
    test_wer();
    test_p2_inst();
    test_credui();
    test_httpapi();
    test_fwpuclnt();
    test_pdh();
    test_propsys();
    test_misc_and_crypt();

    if (g_fails) {
        fprintf(stderr, "EAT_SPARSE_P1_468 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("EAT_SPARSE_P1_468 OK\n");
    return 0;
}
