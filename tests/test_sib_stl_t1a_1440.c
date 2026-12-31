/*
 * Regression test for sib-h69-locked-stl Tier 1 Part A (23 core runtime files):
 * exercises guarded locked STL mutations across actctx, apphelp, console_input/output,
 * crt_locale, file_map, fltlib, formatmsg, kernel32_win10_txf, kernelbase_appmodel_ext,
 * kernelbase_nls_ext, kernelbase_p3_ext, loadperf, ntdll, ntdll_ktm_syscalls,
 * ntdll_proc_rtl, ntdll_propset, ntdll_syscalls_ext, ntdll_sysinfo, and ntdll_vm.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <locale.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: %s (gle=%lu)\n", __FILE__, __LINE__, (msg), (unsigned long)GetLastError()); \
        g_fail++; \
    } \
} while (0)

typedef LONG NTSTATUS;
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } USTR;
typedef struct { ULONG Length; HANDLE RootDirectory; USTR *ObjectName; ULONG Attributes; PVOID SecurityDescriptor; PVOID SecurityQualityOfService; } OA;
typedef struct { union { NTSTATUS Status; PVOID Pointer; }; ULONG_PTR Information; } IOSB;

static void test_actctx(void)
{
    WCHAR tmpdir[MAX_PATH], mpath[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmpdir);
    CHECK(n > 0 && n < MAX_PATH - 40, "GetTempPathW");
    swprintf(mpath, MAX_PATH, L"%lsstl_t1a_actctx_%lu.manifest", tmpdir, (unsigned long)GetCurrentProcessId());
    const char *xml =
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n"
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\r\n"
        "  <assemblyIdentity type=\"win32\" name=\"StlT1aTest\" version=\"1.0.0.0\"/>\r\n"
        "</assembly>\r\n";
    HANDLE hf = CreateFileW(mpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create manifest");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, xml, (DWORD)strlen(xml), &wr, NULL);
        CloseHandle(hf);
        HANDLE hs[16];
        for (int i = 0; i < 16; i++) {
            ACTCTXW ac;
            memset(&ac, 0, sizeof ac);
            ac.cbSize = sizeof ac;
            ac.lpSource = mpath;
            hs[i] = CreateActCtxW(&ac);
            CHECK(hs[i] != INVALID_HANDLE_VALUE, "CreateActCtxW");
        }
        for (int i = 0; i < 16; i++) {
            if (hs[i] != INVALID_HANDLE_VALUE) ReleaseActCtx(hs[i]);
        }
        DeleteFileW(mpath);
    }
}

static void test_apphelp(void)
{
    HMODULE ah = LoadLibraryW(L"apphelp.dll");
    CHECK(ah != NULL, "LoadLibrary apphelp");
    if (!ah) return;

    typedef PVOID (WINAPI *pSdbCreateDatabase)(LPCWSTR, DWORD);
    typedef BOOL  (WINAPI *pSdbDeclareIndex)(PVOID, WORD, WORD, DWORD, BOOL, DWORD *);
    typedef BOOL  (WINAPI *pSdbStartIndexing)(PVOID, DWORD);
    typedef DWORD (WINAPI *pSdbBeginWriteListTag)(PVOID, WORD);
    typedef BOOL  (WINAPI *pSdbEndWriteListTag)(PVOID, DWORD);
    typedef BOOL  (WINAPI *pSdbWriteStringTag)(PVOID, WORD, LPCWSTR);
    typedef BOOL  (WINAPI *pSdbWriteDWORDTag)(PVOID, WORD, DWORD);
    typedef void  (WINAPI *pSdbCloseDatabaseWrite)(PVOID);
    typedef PVOID (WINAPI *pSdbOpenDatabase)(LPCWSTR, DWORD);
    typedef BOOL  (WINAPI *pSdbGetDatabaseInformation)(PVOID, PVOID);
    typedef void  (WINAPI *pSdbFreeDatabaseInformation)(PVOID);
    typedef void  (WINAPI *pSdbCloseDatabase)(PVOID);
    typedef BOOL  (WINAPI *pSetPermLayerState)(LPCWSTR, LPCWSTR, DWORD, BOOL, BOOL);

    pSdbCreateDatabase fnCreate = (pSdbCreateDatabase)GetProcAddress(ah, "SdbCreateDatabase");
    pSdbDeclareIndex fnDeclIdx = (pSdbDeclareIndex)GetProcAddress(ah, "SdbDeclareIndex");
    pSdbStartIndexing fnStartIdx = (pSdbStartIndexing)GetProcAddress(ah, "SdbStartIndexing");
    pSdbBeginWriteListTag fnBeginList = (pSdbBeginWriteListTag)GetProcAddress(ah, "SdbBeginWriteListTag");
    pSdbEndWriteListTag fnEndList = (pSdbEndWriteListTag)GetProcAddress(ah, "SdbEndWriteListTag");
    pSdbWriteStringTag fnWriteStr = (pSdbWriteStringTag)GetProcAddress(ah, "SdbWriteStringTag");
    pSdbWriteDWORDTag fnWriteDw = (pSdbWriteDWORDTag)GetProcAddress(ah, "SdbWriteDWORDTag");
    pSdbCloseDatabaseWrite fnCloseWr = (pSdbCloseDatabaseWrite)GetProcAddress(ah, "SdbCloseDatabaseWrite");
    pSdbOpenDatabase fnOpen = (pSdbOpenDatabase)GetProcAddress(ah, "SdbOpenDatabase");
    pSdbGetDatabaseInformation fnGetInfo = (pSdbGetDatabaseInformation)GetProcAddress(ah, "SdbGetDatabaseInformation");
    pSdbFreeDatabaseInformation fnFreeInfo = (pSdbFreeDatabaseInformation)GetProcAddress(ah, "SdbFreeDatabaseInformation");
    pSdbCloseDatabase fnClose = (pSdbCloseDatabase)GetProcAddress(ah, "SdbCloseDatabase");
    pSetPermLayerState fnSetPerm = (pSetPermLayerState)GetProcAddress(ah, "SetPermLayerState");

    CHECK(fnCreate && fnDeclIdx && fnStartIdx && fnBeginList && fnEndList && fnWriteStr && fnWriteDw && fnCloseWr, "apphelp write exports");
    WCHAR tmpdir[MAX_PATH], sdbpath[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    swprintf(sdbpath, MAX_PATH, L"%lsstl_t1a_%lu.sdb", tmpdir, (unsigned long)GetCurrentProcessId());

    if (fnCreate && fnDeclIdx && fnStartIdx && fnBeginList && fnEndList && fnWriteStr && fnWriteDw && fnCloseWr) {
        PVOID pdb = fnCreate(sdbpath, 0 /* DOS_PATH */);
        CHECK(pdb != NULL, "SdbCreateDatabase");
        if (pdb) {
            DWORD idx = 0;
            CHECK(fnDeclIdx(pdb, 0x7007 /* TAG_EXE */, 0x6001 /* TAG_NAME */, 16, FALSE, &idx), "SdbDeclareIndex");
            CHECK(fnStartIdx(pdb, idx), "SdbStartIndexing");
            DWORD tiDb = fnBeginList(pdb, 0x7001 /* TAG_DATABASE */);
            CHECK(tiDb != 0, "SdbBeginWriteListTag DB");
            CHECK(fnWriteStr(pdb, 0x6001 /* TAG_NAME */, L"StlT1aDB"), "SdbWriteStringTag DB");
            DWORD tiExe = fnBeginList(pdb, 0x7007 /* TAG_EXE */);
            CHECK(tiExe != 0, "SdbBeginWriteListTag EXE");
            CHECK(fnWriteStr(pdb, 0x6001 /* TAG_NAME */, L"app_test.exe"), "SdbWriteStringTag EXE");
            CHECK(fnWriteDw(pdb, 0x4001 /* TAG_SIZE */, 4096), "SdbWriteDWORDTag");
            CHECK(fnEndList(pdb, tiExe), "SdbEndWriteListTag EXE");
            CHECK(fnEndList(pdb, tiDb), "SdbEndWriteListTag DB");
            fnCloseWr(pdb);
        }
        if (fnOpen && fnGetInfo && fnFreeInfo && fnClose) {
            PVOID rp = fnOpen(sdbpath, 0);
            CHECK(rp != NULL, "SdbOpenDatabase");
            if (rp) {
                BYTE info_buf[128];
                memset(info_buf, 0, sizeof info_buf);
                CHECK(fnGetInfo(rp, info_buf), "SdbGetDatabaseInformation");
                fnFreeInfo(info_buf);
                fnClose(rp);
            }
        }
        DeleteFileW(sdbpath);
    }

    if (fnSetPerm) {
        WCHAR fake_exe[MAX_PATH];
        swprintf(fake_exe, MAX_PATH, L"C:\\stl_t1a_perm_%lu.exe", (unsigned long)GetCurrentProcessId());
        CHECK(fnSetPerm(fake_exe, L"WIN8RTM", 1, FALSE, TRUE), "SetPermLayerState set");
        CHECK(fnSetPerm(fake_exe, L"WIN8RTM", 1, FALSE, FALSE), "SetPermLayerState unset");
    }
    FreeLibrary(ah);
}

static void test_console_and_locale(void)
{
    HANDLE hBuf = CreateConsoleScreenBuffer(GENERIC_READ | GENERIC_WRITE, 0, NULL, CONSOLE_TEXTMODE_BUFFER, NULL);
    if (hBuf != INVALID_HANDLE_VALUE) {
        SetConsoleActiveScreenBuffer(hBuf);
        CloseHandle(hBuf);
    }
    SetConsoleTitleW(L"StlT1aConsoleTitleTest");

    HANDLE hIn = GetStdHandle(STD_INPUT_HANDLE);
    if (hIn && hIn != INVALID_HANDLE_VALUE) {
        INPUT_RECORD recs[12];
        memset(recs, 0, sizeof recs);
        for (int i = 0; i < 12; i++) {
            recs[i].EventType = KEY_EVENT;
            recs[i].Event.KeyEvent.bKeyDown = TRUE;
            recs[i].Event.KeyEvent.wRepeatCount = 1;
            recs[i].Event.KeyEvent.uChar.UnicodeChar = (WCHAR)('A' + i);
        }
        DWORD wr = 0, rd = 0;
        if (WriteConsoleInputW(hIn, recs, 12, &wr) && wr == 12) {
            INPUT_RECORD got[12];
            CHECK(PeekConsoleInputA(hIn, got, 12, &rd) && rd >= 12, "PeekConsoleInputA >8");
            CHECK(ReadConsoleInputA(hIn, got, 12, &rd) && rd == 12, "ReadConsoleInputA >8");
        }
    }

    const char *loc = setlocale(LC_ALL, "C");
    CHECK(loc != NULL, "setlocale C");
    setlocale(LC_NUMERIC, "English");
    setlocale(LC_TIME, "C");
    loc = setlocale(LC_ALL, NULL);
    CHECK(loc != NULL && loc[0] != 0, "setlocale composite");
    setlocale(LC_ALL, "C");
}

static void test_file_map_and_formatmsg(void)
{
    WCHAR exe[MAX_PATH];
    DWORD n = GetModuleFileNameW(NULL, exe, MAX_PATH);
    CHECK(n > 0 && n < MAX_PATH, "GetModuleFileNameW");
    HANDLE hf = CreateFileW(exe, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "open self exe");
    if (hf != INVALID_HANDLE_VALUE) {
        HANDLE hm = CreateFileMappingW(hf, NULL, PAGE_READONLY | SEC_IMAGE, 0, 0, NULL);
        CHECK(hm != NULL, "CreateFileMappingW SEC_IMAGE");
        if (hm) {
            void *v = MapViewOfFile(hm, FILE_MAP_READ, 0, 0, 0);
            CHECK(v != NULL, "MapViewOfFile SEC_IMAGE");
            if (v) CHECK(UnmapViewOfFile(v), "UnmapViewOfFile SEC_IMAGE");
            CloseHandle(hm);
        }
        CloseHandle(hf);
    }

    WCHAR msg[256];
    for (DWORD id = 1; id <= 8; id++) {
        DWORD mlen = FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
                                    NULL, id, 0, msg, 256, NULL);
        CHECK(mlen > 0, "FormatMessageW builtin cache");
    }
}

static void test_fltlib(void)
{
    HMODULE flt = LoadLibraryW(L"fltlib.dll");
    CHECK(flt != NULL, "LoadLibrary fltlib");
    if (!flt) return;
    typedef HRESULT (WINAPI *pFilterVolumeFindFirst)(DWORD, LPVOID, DWORD, DWORD *, HANDLE *);
    typedef HRESULT (WINAPI *pFilterVolumeFindClose)(HANDLE);
    pFilterVolumeFindFirst fnVFF = (pFilterVolumeFindFirst)GetProcAddress(flt, "FilterVolumeFindFirst");
    pFilterVolumeFindClose fnVFC = (pFilterVolumeFindClose)GetProcAddress(flt, "FilterVolumeFindClose");
    CHECK(fnVFF && fnVFC, "fltlib exports");
    if (fnVFF && fnVFC) {
        BYTE buf[512];
        DWORD ret = 0;
        HANDLE h = INVALID_HANDLE_VALUE;
        HRESULT hr = fnVFF(0, buf, sizeof buf, &ret, &h);
        CHECK(SUCCEEDED(hr) && h != INVALID_HANDLE_VALUE, "FilterVolumeFindFirst");
        if (SUCCEEDED(hr) && h != INVALID_HANDLE_VALUE)
            CHECK(SUCCEEDED(fnVFC(h)), "FilterVolumeFindClose");
    }
    FreeLibrary(flt);
}

static void test_kernel_ext_and_loadperf(void)
{
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    HMODULE kb = GetModuleHandleW(L"kernelbase.dll");

    /* kernel32_win10_txf: SetFileShortNameW */
    WCHAR tmpdir[MAX_PATH], fpath[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    swprintf(fpath, MAX_PATH, L"%lsstl_t1a_sn_%lu.tmp", tmpdir, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileW(fpath, GENERIC_WRITE | DELETE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        typedef BOOL (WINAPI *pSetFileShortNameW)(HANDLE, LPCWSTR);
        pSetFileShortNameW fnSN = (pSetFileShortNameW)GetProcAddress(k32, "SetFileShortNameW");
        if (fnSN) {
            CHECK(fnSN(hf, L"STLT1A01.TMP"), "SetFileShortNameW set");
            CHECK(fnSN(hf, L""), "SetFileShortNameW clear");
        }
        CloseHandle(hf);
        DeleteFileW(fpath);
    }

    /* kernelbase_appmodel_ext: UpdatePackageStatus / UpdatePackageStatusForUser */
    if (kb) {
        typedef LONG (WINAPI *pUpdatePkg)(LPCWSTR, UINT32, UINT32);
        typedef LONG (WINAPI *pUpdatePkgUser)(PVOID, LPCWSTR, UINT32, UINT32);
        typedef LONG (WINAPI *pRemovePkg)(LPCWSTR);
        pUpdatePkg fnUP = (pUpdatePkg)GetProcAddress(kb, "UpdatePackageStatus");
        pUpdatePkgUser fnUPU = (pUpdatePkgUser)GetProcAddress(kb, "UpdatePackageStatusForUser");
        pRemovePkg fnRP = (pRemovePkg)GetProcAddress(kb, "RemovePackageStatus");
        const WCHAR *pkg = L"StlT1aPkg_1.0.0.0_x64__8wekyb3d8bbwe";
        if (fnUP && fnRP) {
            CHECK(fnUP(pkg, 1, 1) == ERROR_SUCCESS, "UpdatePackageStatus");
            CHECK(fnRP(pkg) == ERROR_SUCCESS, "RemovePackageStatus");
        }
        if (fnUPU) {
            CHECK(fnUPU(NULL, pkg, 2, 2) == ERROR_SUCCESS, "UpdatePackageStatusForUser");
        }

        /* kernelbase_nls_ext: WER registrations */
        typedef HRESULT (WINAPI *pWerRegProc)(DWORD, DWORD);
        typedef HRESULT (WINAPI *pWerUnregProc)(DWORD);
        typedef HRESULT (WINAPI *pWerRegExcl)(const void *, DWORD);
        typedef HRESULT (WINAPI *pWerUnregExcl)(const void *);
        pWerRegProc fnWRP = (pWerRegProc)GetProcAddress(kb, "WerRegisterAdditionalProcess");
        pWerUnregProc fnWUP = (pWerUnregProc)GetProcAddress(kb, "WerUnregisterAdditionalProcess");
        pWerRegExcl fnWRE = (pWerRegExcl)GetProcAddress(kb, "WerRegisterExcludedMemoryBlock");
        pWerUnregExcl fnWUE = (pWerUnregExcl)GetProcAddress(kb, "WerUnregisterExcludedMemoryBlock");
        if (fnWRP && fnWUP) {
            CHECK(fnWRP(GetCurrentProcessId(), GetCurrentThreadId()) == S_OK, "WerRegisterAdditionalProcess");
            CHECK(fnWUP(GetCurrentProcessId()) == S_OK, "WerUnregisterAdditionalProcess");
        }
        if (fnWRE && fnWUE) {
            static char block[64];
            CHECK(fnWRE(block, sizeof block) == S_OK, "WerRegisterExcludedMemoryBlock");
            CHECK(fnWUE(block) == S_OK, "WerUnregisterExcludedMemoryBlock");
        }

        /* kernelbase_p3_ext: NlsValidateLocale & SetCalendarInfoW */
        typedef const void *(WINAPI *pNlsVal)(DWORD *, ULONG);
        pNlsVal fnNV = (pNlsVal)GetProcAddress(kb, "NlsValidateLocale");
        if (fnNV) {
            DWORD lcid = 0x0409;
            CHECK(fnNV(&lcid, 0) != NULL, "NlsValidateLocale");
        }
        CHECK(SetCalendarInfoW(0x0409, 1 /* CAL_GREGORIAN */, 0x00000002 /* CAL_ITWODIGITYEARMAX */, L"2099") != 0,
              "SetCalendarInfoW");
    }

    /* loadperf: BackupPerfRegistryToFileW */
    HMODULE lp = LoadLibraryW(L"loadperf.dll");
    CHECK(lp != NULL, "LoadLibrary loadperf");
    if (lp) {
        typedef DWORD (WINAPI *pBackupPerf)(LPCWSTR, LPCWSTR);
        pBackupPerf fnBP = (pBackupPerf)GetProcAddress(lp, "BackupPerfRegistryToFileW");
        if (fnBP) {
            WCHAR bpath[MAX_PATH];
            swprintf(bpath, MAX_PATH, L"%lsstl_t1a_perf_%lu.bak", tmpdir, (unsigned long)GetCurrentProcessId());
            CHECK(fnBP(bpath, L"stl-t1a-test") == ERROR_SUCCESS, "BackupPerfRegistryToFileW");
            DeleteFileW(bpath);
        }
        FreeLibrary(lp);
    }
}

static void test_ntdll_suite(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    CHECK(nt != NULL, "GetModuleHandle ntdll");
    if (!nt) return;

    /* ntdll.cpp: NtQueryDirectoryFile + NtQuerySystemInformation(5) */
    WCHAR tmpdir[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    HANDLE hDir = CreateFileW(tmpdir, FILE_LIST_DIRECTORY | SYNCHRONIZE,
                              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                              NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (hDir != INVALID_HANDLE_VALUE) {
        typedef NTSTATUS (WINAPI *pNtQDF)(HANDLE, HANDLE, PVOID, PVOID, IOSB *, PVOID, ULONG, ULONG, BOOLEAN, USTR *, BOOLEAN);
        pNtQDF fnQDF = (pNtQDF)GetProcAddress(nt, "NtQueryDirectoryFile");
        if (fnQDF) {
            IOSB iosb = { { 0 }, 0 };
            BYTE buf[2048];
            NTSTATUS st = fnQDF(hDir, NULL, NULL, NULL, &iosb, buf, sizeof buf, 3 /* FileBothDirectoryInformation */, FALSE, NULL, TRUE);
            CHECK(st == 0 || st == (NTSTATUS)0x80000005, "NtQueryDirectoryFile");
        }
        CloseHandle(hDir);
    }

    typedef NTSTATUS (WINAPI *pNtQSI)(ULONG, PVOID, ULONG, ULONG *);
    pNtQSI fnQSI = (pNtQSI)GetProcAddress(nt, "NtQuerySystemInformation");
    if (fnQSI) {
        ULONG need = 0;
        BYTE *buf = (BYTE *)HeapAlloc(GetProcessHeap(), 0, 262144);
        if (buf) {
            NTSTATUS st = fnQSI(5 /* SystemProcessInformation */, buf, 262144, &need);
            CHECK(st == 0 || st == (NTSTATUS)0xC0000004, "NtQuerySystemInformation(5)");
            HeapFree(GetProcessHeap(), 0, buf);
        }
    }

    /* ntdll_syscalls_ext: NtSetIntervalProfile / NtQueryIntervalProfile */
    typedef NTSTATUS (WINAPI *pNtSetProf)(ULONG, ULONG);
    typedef NTSTATUS (WINAPI *pNtQryProf)(ULONG, ULONG *);
    pNtSetProf fnSP = (pNtSetProf)GetProcAddress(nt, "NtSetIntervalProfile");
    pNtQryProf fnQP = (pNtQryProf)GetProcAddress(nt, "NtQueryIntervalProfile");
    if (fnSP && fnQP) {
        ULONG iv = 0;
        CHECK(fnSP(12345, 0) == 0, "NtSetIntervalProfile");
        CHECK(fnQP(0, &iv) == 0 && iv == 12345, "NtQueryIntervalProfile");
    }

    /* ntdll_sysinfo: SetThreadSelectedCpuSets / GetThreadSelectedCpuSets */
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    typedef BOOL (WINAPI *pSetCpu)(HANDLE, const ULONG *, ULONG);
    typedef BOOL (WINAPI *pGetCpu)(HANDLE, ULONG *, ULONG, ULONG *);
    pSetCpu fnSC = (pSetCpu)GetProcAddress(k32, "SetThreadSelectedCpuSets");
    pGetCpu fnGC = (pGetCpu)GetProcAddress(k32, "GetThreadSelectedCpuSets");
    if (fnSC && fnGC) {
        ULONG id = 0x100, out_id = 0, req = 0;
        CHECK(fnSC(GetCurrentThread(), &id, 1), "SetThreadSelectedCpuSets set");
        CHECK(fnGC(GetCurrentThread(), &out_id, 1, &req) && req == 1 && out_id == 0x100, "GetThreadSelectedCpuSets");
        CHECK(fnSC(GetCurrentThread(), NULL, 0), "SetThreadSelectedCpuSets clear");
    }

    /* ntdll_proc_rtl: RtlCreateHeap + RtlCreateTagHeap + RtlDestroyHeap */
    typedef PVOID (WINAPI *pRtlCreateHeap)(ULONG, PVOID, SIZE_T, SIZE_T, PVOID, PVOID);
    typedef ULONG (WINAPI *pRtlCreateTagHeap)(PVOID, ULONG, PWSTR, PWSTR);
    typedef PVOID (WINAPI *pRtlDestroyHeap)(PVOID);
    pRtlCreateHeap fnCH = (pRtlCreateHeap)GetProcAddress(nt, "RtlCreateHeap");
    pRtlCreateTagHeap fnCTH = (pRtlCreateTagHeap)GetProcAddress(nt, "RtlCreateTagHeap");
    pRtlDestroyHeap fnDH = (pRtlDestroyHeap)GetProcAddress(nt, "RtlDestroyHeap");
    if (fnCH && fnCTH && fnDH) {
        PVOID h = fnCH(0x00000002 /* HEAP_GROWABLE */, NULL, 0, 0, NULL, NULL);
        CHECK(h != NULL, "RtlCreateHeap");
        if (h) {
            fnCTH(h, 0, L"StlTag!", L"TagOne\0TagTwo\0");
            CHECK(fnDH(h) == NULL, "RtlDestroyHeap with tags");
        }
    }

    /* ntdll_ktm_syscalls: TM + RM + TX + Enlistment + Commit + GetNotification */
    typedef NTSTATUS (WINAPI *pNtCreateTM)(HANDLE *, ACCESS_MASK, OA *, USTR *, ULONG, ULONG);
    typedef NTSTATUS (WINAPI *pNtRecoverTM)(HANDLE);
    typedef NTSTATUS (WINAPI *pNtCreateRM)(HANDLE *, ACCESS_MASK, HANDLE, GUID *, OA *, ULONG, USTR *);
    typedef NTSTATUS (WINAPI *pNtRecoverRM)(HANDLE);
    typedef NTSTATUS (WINAPI *pNtCreateTx)(HANDLE *, ACCESS_MASK, OA *, GUID *, HANDLE, ULONG, ULONG, ULONG, LARGE_INTEGER *, USTR *);
    typedef NTSTATUS (WINAPI *pNtCreateEn)(HANDLE *, ACCESS_MASK, HANDLE, HANDLE, OA *, ULONG, ULONG, PVOID);
    typedef NTSTATUS (WINAPI *pNtCommitTx)(HANDLE, BOOLEAN);
    typedef NTSTATUS (WINAPI *pNtGetNotif)(HANDLE, PVOID, ULONG, LARGE_INTEGER *, ULONG *, ULONG, ULONG_PTR);
    pNtCreateTM fnCTM = (pNtCreateTM)GetProcAddress(nt, "NtCreateTransactionManager");
    pNtRecoverTM fnRTM = (pNtRecoverTM)GetProcAddress(nt, "NtRecoverTransactionManager");
    pNtCreateRM fnCRM = (pNtCreateRM)GetProcAddress(nt, "NtCreateResourceManager");
    pNtRecoverRM fnRRM = (pNtRecoverRM)GetProcAddress(nt, "NtRecoverResourceManager");
    pNtCreateTx fnCTX = (pNtCreateTx)GetProcAddress(nt, "NtCreateTransaction");
    pNtCreateEn fnCEN = (pNtCreateEn)GetProcAddress(nt, "NtCreateEnlistment");
    pNtCommitTx fnCMT = (pNtCommitTx)GetProcAddress(nt, "NtCommitTransaction");
    pNtGetNotif fnGN = (pNtGetNotif)GetProcAddress(nt, "NtGetNotificationResourceManager");
    if (fnCTM && fnRTM && fnCRM && fnRRM && fnCTX && fnCEN && fnCMT && fnGN) {
        HANDLE hTm = NULL, hRm = NULL, hTx = NULL, hEn = NULL;
        NTSTATUS st = fnCTM(&hTm, 0x000F003Fu, NULL, NULL, 1 /* TRANSACTION_MANAGER_VOLATILE */, 0);
        CHECK(st == 0 && hTm != NULL, "NtCreateTransactionManager");
        if (st == 0) {
            CHECK(fnRTM(hTm) == 0, "NtRecoverTransactionManager");
            st = fnCRM(&hRm, 0x001F007Fu, hTm, NULL, NULL, 1 /* RESOURCE_MANAGER_VOLATILE */, NULL);
            CHECK(st == 0 && hRm != NULL, "NtCreateResourceManager");
            if (st == 0) {
                CHECK(fnRRM(hRm) == 0, "NtRecoverResourceManager");
                st = fnCTX(&hTx, 0x001F003Fu, NULL, NULL, hTm, 0, 0, 0, NULL, NULL);
                CHECK(st == 0 && hTx != NULL, "NtCreateTransaction");
                if (st == 0) {
                    st = fnCEN(&hEn, 0x001F001Fu, hRm, hTx, NULL, 0, 0x00000004 /* TRANSACTION_NOTIFY_COMMIT */, (PVOID)0x1234);
                    CHECK(st == 0 && hEn != NULL, "NtCreateEnlistment");
                    if (st == 0) {
                        fnCMT(hTx, FALSE);
                        BYTE nbuf[128];
                        ULONG rlen = 0;
                        LARGE_INTEGER to; to.QuadPart = 0;
                        st = fnGN(hRm, nbuf, sizeof nbuf, &to, &rlen, 0, 0);
                        CHECK(st == 0, "NtGetNotificationResourceManager");
                        CloseHandle(hEn);
                    }
                    CloseHandle(hTx);
                }
                CloseHandle(hRm);
            }
            CloseHandle(hTm);
        }
    }

    /* ntdll_vm: AWE AllocateUserPhysicalPages + MapUserPhysicalPages */
    typedef BOOL (WINAPI *pAllocPhys)(HANDLE, PULONG_PTR, PULONG_PTR);
    typedef BOOL (WINAPI *pMapPhys)(PVOID, ULONG_PTR, PULONG_PTR);
    typedef BOOL (WINAPI *pFreePhys)(HANDLE, PULONG_PTR, PULONG_PTR);
    pAllocPhys fnAP = (pAllocPhys)GetProcAddress(k32, "AllocateUserPhysicalPages");
    pMapPhys fnMP = (pMapPhys)GetProcAddress(k32, "MapUserPhysicalPages");
    pFreePhys fnFP = (pFreePhys)GetProcAddress(k32, "FreeUserPhysicalPages");
    if (fnAP && fnMP && fnFP) {
        ULONG_PTR npages = 2, pfns[2] = { 0, 0 };
        void *va = VirtualAlloc(NULL, 2 * 4096, MEM_RESERVE | MEM_PHYSICAL, PAGE_READWRITE);
        if (va) {
            if (fnAP(GetCurrentProcess(), &npages, pfns) && npages == 2) {
                CHECK(fnMP(va, 2, pfns), "MapUserPhysicalPages bind");
                *(volatile DWORD *)va = 0x5A5A1440u;
                CHECK(*(volatile DWORD *)va == 0x5A5A1440u, "AWE readback");
                CHECK(fnMP(va, 2, NULL), "MapUserPhysicalPages unbind");
                CHECK(fnFP(GetCurrentProcess(), &npages, pfns), "FreeUserPhysicalPages");
            }
            VirtualFree(va, 0, MEM_RELEASE);
        }
    }
}

int main(void)
{
    test_actctx();
    test_apphelp();
    test_console_and_locale();
    test_file_map_and_formatmsg();
    test_fltlib();
    test_kernel_ext_and_loadperf();
    test_ntdll_suite();

    if (g_fail) {
        fprintf(stderr, "TEST_SIB_STL_T1A_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_SIB_STL_T1A_1440 OK\n");
    return 0;
}
