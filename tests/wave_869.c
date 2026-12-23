/*
 * Wave 869 regression test:
 *  - Part B: cross-process DuplicateHandle for IOCP & Job handles + Job handle
 *    inheritance + Loader TEB.LastStatusValue parity.
 *  - Part A: Win11 26100 Matrix error-code & GLE parity across oleaut32,
 *    shell32, windows.storage, usp10, spoolss, and rpcrt4.
 */
#include <windows.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL [wave_869:%d]: " fmt " (gle=0x%lx)\n", __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        g_fails++; \
    } \
} while (0)

#define SENTINEL 0x13572468u

/* ---- Child entry point for Part B handle duplication & inheritance ---- */
static int run_child(int argc, char **argv)
{
    if (argc < 6) return 10;
    HANDLE hJob = (HANDLE)(uintptr_t)strtoull(argv[2], NULL, 16);
    HANDLE hDataRd = (HANDLE)(uintptr_t)strtoull(argv[3], NULL, 16);
    int expect_inherit = atoi(argv[4]);
    const char *ev_name = argv[5];

    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION info;
    memset(&info, 0, sizeof(info));
    DWORD retlen = 0;
    BOOL ok = QueryInformationJobObject(hJob, JobObjectBasicAccountingInformation, &info, sizeof(info), &retlen);
    DWORD gle = GetLastError();
    if (expect_inherit) {
        if (!ok) {
            fprintf(stderr, "child: expected inherited job to succeed, gle=%lu\n", (unsigned long)gle);
            return 11;
        }
        /* rev-869 #1: verify inherited pipe fd was not corrupted/stolen by inherited Job/IOCP */
        char tok[16] = { 0 };
        DWORD got = 0;
        if (!ReadFile(hDataRd, tok, 5, &got, NULL) || got != 5 || memcmp(tok, "FD_OK", 5) != 0) {
            fprintf(stderr, "child: inherited pipe fd corrupted (got=%lu tok='%.5s' gle=%lu)\n",
                    (unsigned long)got, tok, (unsigned long)GetLastError());
            return 15;
        }
    } else {
        if (ok || gle != ERROR_INVALID_HANDLE) {
            fprintf(stderr, "child: expected non-inherited job to fail with INVALID_HANDLE, ok=%d gle=%lu\n", ok, (unsigned long)gle);
            return 12;
        }
    }

    HANDLE child_iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
    HANDLE child_job = CreateJobObjectW(NULL, NULL);
    if (!child_iocp || !child_job) return 13;

    printf("%llx %llx\n", (unsigned long long)(uintptr_t)child_iocp, (unsigned long long)(uintptr_t)child_job);
    fflush(stdout);

    HANDLE ev = OpenEventA(SYNCHRONIZE, FALSE, ev_name);
    if (!ev) return 14;
    WaitForSingleObject(ev, 5000);
    CloseHandle(ev);
    CloseHandle(child_iocp);
    CloseHandle(child_job);
    return 0;
}

/* ---- Part B.1: cross-process IOCP & Job handle duplication + inheritance ---- */
static void test_xproc_iocp_job(void)
{
    WCHAR exe[MAX_PATH];
    DWORD n = GetModuleFileNameW(NULL, exe, MAX_PATH);
    CHECK(n > 0 && n < MAX_PATH, "GetModuleFileNameW");
    if (!n) return;

    for (int inherit = 0; inherit <= 1; inherit++) {
        SECURITY_ATTRIBUTES sa_inh = { sizeof(sa_inh), NULL, TRUE };
        HANDLE job = CreateJobObjectW(&sa_inh, NULL);
        HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
        CHECK(job != NULL && iocp != NULL, "create parent job/iocp (inherit=%d)", inherit);

        HANDLE rd = NULL, wr = NULL;
        HANDLE data_rd = NULL, data_wr = NULL;
        CHECK(CreatePipe(&rd, &wr, &sa_inh, 0), "CreatePipe");
        CHECK(CreatePipe(&data_rd, &data_wr, &sa_inh, 0), "CreatePipe data");
        SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
        SetHandleInformation(data_wr, HANDLE_FLAG_INHERIT, 0);
        /* Also mark iocp inheritable before spawning to verify both Job+IOCP skip fd slots */
        SetHandleInformation(iocp, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
        DWORD written = 0;
        if (inherit) CHECK(WriteFile(data_wr, "FD_OK", 5, &written, NULL) && written == 5, "WriteFile data pipe");

        char ev_name[64];
        snprintf(ev_name, sizeof(ev_name), "Local\\wave869_done_%lu_%d", (unsigned long)GetCurrentProcessId(), inherit);
        HANDLE ev = CreateEventA(NULL, TRUE, FALSE, ev_name);
        CHECK(ev != NULL, "CreateEventA");

        WCHAR ev_w[64];
        MultiByteToWideChar(CP_ACP, 0, ev_name, -1, ev_w, 64);
        WCHAR cmd[MAX_PATH + 160];
        swprintf(cmd, MAX_PATH + 160, L"\"%ls\" --child %llx %llx %d %ls",
                 exe, (unsigned long long)(uintptr_t)job, (unsigned long long)(uintptr_t)data_rd, inherit, ev_w);

        STARTUPINFOW si;
        PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof(si));
        memset(&pi, 0, sizeof(pi));
        si.cb = sizeof(si);
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdOutput = wr;
        si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
        si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);

        SetLastError(SENTINEL);
        BOOL cp = CreateProcessW(NULL, cmd, NULL, NULL, inherit ? TRUE : FALSE, 0, NULL, NULL, &si, &pi);
        DWORD cp_gle = GetLastError();
        CHECK(cp && cp_gle == 0, "CreateProcessW inherit=%d cp=%d gle=0x%lx", inherit, cp, (unsigned long)cp_gle);
        CloseHandle(wr);
        CloseHandle(data_rd);

        if (cp) {
            if (inherit) {
                char buf[128];
                DWORD got = 0;
                memset(buf, 0, sizeof(buf));
                /* Read child's IOCP and Job handles from pipe */
                DWORD total = 0;
                while (total + 1 < sizeof(buf)) {
                    if (!ReadFile(rd, buf + total, 1, &got, NULL) || got == 0) break;
                    total += got;
                    if (buf[total - 1] == '\n') break;
                }
                unsigned long long ci_val = 0, cj_val = 0;
                int parsed = sscanf(buf, "%llx %llx", &ci_val, &cj_val);
                CHECK(parsed == 2 && ci_val && cj_val, "parse child handles: '%s'", buf);

                if (parsed == 2) {
                    HANDLE cur = GetCurrentProcess();
                    /* Duplicate FROM child: IOCP */
                    HANDLE dup_iocp = NULL;
                    BOOL ok = DuplicateHandle(pi.hProcess, (HANDLE)(uintptr_t)ci_val, cur, &dup_iocp, 0, FALSE, DUPLICATE_SAME_ACCESS);
                    CHECK(ok && dup_iocp != NULL, "DuplicateHandle from_child iocp");
                    if (ok && dup_iocp) {
                        CHECK(PostQueuedCompletionStatus(dup_iocp, 42, 0x1234, NULL), "PQCS on dup iocp");
                        DWORD bytes = 0;
                        ULONG_PTR key = 0;
                        LPOVERLAPPED ov = NULL;
                        CHECK(GetQueuedCompletionStatus(dup_iocp, &bytes, &key, &ov, 1000) && bytes == 42 && key == 0x1234,
                              "GQCS on dup iocp");
                        CloseHandle(dup_iocp);
                    }

                    /* Duplicate FROM child: Job (rev-869 #2: must not collide with local job id) */
                    HANDLE dup_job = NULL;
                    ok = DuplicateHandle(pi.hProcess, (HANDLE)(uintptr_t)cj_val, cur, &dup_job, 0, FALSE, DUPLICATE_SAME_ACCESS);
                    CHECK(ok && dup_job != NULL, "DuplicateHandle from_child job");
                    if (ok && dup_job) {
                        JOBOBJECT_BASIC_ACCOUNTING_INFORMATION ji;
                        DWORD rlen = 0;
                        CHECK(QueryInformationJobObject(dup_job, JobObjectBasicAccountingInformation, &ji, sizeof(ji), &rlen),
                              "QueryInformationJobObject on dup job");
                        BOOL in_job = TRUE;
                        CHECK(IsProcessInJob(cur, dup_job, &in_job) && !in_job, "IsProcessInJob on imported dup_job");
                        CloseHandle(dup_job);
                    }

                    /* Duplicate TO child: IOCP & Job */
                    HANDLE to_iocp = NULL, to_job = NULL;
                    ok = DuplicateHandle(cur, iocp, pi.hProcess, &to_iocp, 0, FALSE, DUPLICATE_SAME_ACCESS);
                    CHECK(ok && to_iocp != NULL, "DuplicateHandle to_child iocp");
                    ok = DuplicateHandle(cur, job, pi.hProcess, &to_job, 0, FALSE, DUPLICATE_SAME_ACCESS);
                    CHECK(ok && to_job != NULL, "DuplicateHandle to_child job");
                }
            }

            SetEvent(ev);
            CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0, "wait child inherit=%d", inherit);
            DWORD ec = 99;
            GetExitCodeProcess(pi.hProcess, &ec);
            CHECK(ec == 0, "child exit code inherit=%d ec=%lu", inherit, (unsigned long)ec);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }

        CloseHandle(rd);
        CloseHandle(data_wr);
        CloseHandle(ev);
        CloseHandle(iocp);
        CloseHandle(job);
    }
}

/* ---- Part B.2: Loader TEB.LastStatusValue parity ---- */
typedef struct { USHORT Length; USHORT MaximumLength; WCHAR *Buffer; } UNI_STR;
typedef struct { USHORT Length; USHORT MaximumLength; char *Buffer; } ANSI_STR;

static void test_loader_lsv(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "ntdll handle");
    if (!nt) return;

    typedef LONG (WINAPI *fn_RtlGetLastNtStatus)(void);
    typedef LONG (WINAPI *fn_LdrLoadDll)(LPCWSTR, ULONG *, UNI_STR *, HANDLE *);
    typedef LONG (WINAPI *fn_LdrGetDllHandle)(LPCWSTR, ULONG *, UNI_STR *, HANDLE *);
    typedef LONG (WINAPI *fn_LdrGetProcedureAddress)(HANDLE, ANSI_STR *, ULONG, void **);
    typedef LONG (WINAPI *fn_LdrUnloadDll)(HANDLE);

    fn_RtlGetLastNtStatus pGetLsv = (fn_RtlGetLastNtStatus)GetProcAddress(nt, "RtlGetLastNtStatus");
    fn_LdrLoadDll pLdrLoad = (fn_LdrLoadDll)GetProcAddress(nt, "LdrLoadDll");
    fn_LdrGetDllHandle pLdrGetH = (fn_LdrGetDllHandle)GetProcAddress(nt, "LdrGetDllHandle");
    fn_LdrGetProcedureAddress pLdrGpa = (fn_LdrGetProcedureAddress)GetProcAddress(nt, "LdrGetProcedureAddress");
    fn_LdrUnloadDll pLdrUnload = (fn_LdrUnloadDll)GetProcAddress(nt, "LdrUnloadDll");
    CHECK(pGetLsv && pLdrLoad && pLdrGetH && pLdrGpa && pLdrUnload, "resolve ntdll ldr funcs");
    if (!pGetLsv || !pLdrLoad || !pLdrGetH || !pLdrGpa || !pLdrUnload) return;

    /* LoadLibraryW missing -> STATUS_DLL_NOT_FOUND (0xC0000135) */
    HMODULE hm = LoadLibraryW(L"__wave869_no_such_dll__.dll");
    CHECK(hm == NULL && GetLastError() == ERROR_MOD_NOT_FOUND && (DWORD)pGetLsv() == 0xC0000135u,
          "LoadLibraryW missing lsv=0x%lx", (unsigned long)(DWORD)pGetLsv());

    /* LdrGetProcedureAddress preserves TEB.LastStatusValue */
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    char bad_proc[] = "__wave869_no_such_proc__";
    ANSI_STR as = { (USHORT)strlen(bad_proc), (USHORT)(strlen(bad_proc) + 1), bad_proc };
    void *fn = NULL;
    LONG st = pLdrGpa(k32, &as, 0, &fn);
    CHECK((DWORD)st == 0xC0000139u && (DWORD)pGetLsv() == 0xC0000135u,
          "LdrGetProcedureAddress preserves lsv (st=0x%lx lsv=0x%lx)", (unsigned long)(DWORD)st, (unsigned long)(DWORD)pGetLsv());

    /* GetProcAddress missing name -> STATUS_ENTRYPOINT_NOT_FOUND (0xC0000139) */
    CHECK(GetProcAddress(k32, "__wave869_no_such_proc__") == NULL &&
          GetLastError() == ERROR_PROC_NOT_FOUND && (DWORD)pGetLsv() == 0xC0000139u,
          "GetProcAddress missing name lsv=0x%lx", (unsigned long)(DWORD)pGetLsv());

    /* LdrLoadDll & LdrGetDllHandle preserve TEB.LastStatusValue (0xC0000139) */
    WCHAR miss[] = L"__wave869_no_such_dll__.dll";
    UNI_STR us = { (USHORT)(wcslen(miss) * 2), (USHORT)((wcslen(miss) + 1) * 2), miss };
    HANDLE lh = NULL;
    st = pLdrLoad(NULL, NULL, &us, &lh);
    CHECK((DWORD)st == 0xC0000135u && (DWORD)pGetLsv() == 0xC0000139u,
          "LdrLoadDll preserves lsv (st=0x%lx lsv=0x%lx)", (unsigned long)(DWORD)st, (unsigned long)(DWORD)pGetLsv());
    st = pLdrGetH(NULL, NULL, &us, &lh);
    CHECK((DWORD)st == 0xC0000135u && (DWORD)pGetLsv() == 0xC0000139u,
          "LdrGetDllHandle preserves lsv (st=0x%lx lsv=0x%lx)", (unsigned long)(DWORD)st, (unsigned long)(DWORD)pGetLsv());

    /* GetProcAddress missing ordinal -> STATUS_ORDINAL_NOT_FOUND (0xC0000138) */
    CHECK(GetProcAddress(k32, (LPCSTR)(uintptr_t)65530) == NULL &&
          GetLastError() == ERROR_INVALID_ORDINAL && (DWORD)pGetLsv() == 0xC0000138u,
          "GetProcAddress missing ordinal lsv=0x%lx", (unsigned long)(DWORD)pGetLsv());

    /* LdrUnloadDll preserves TEB.LastStatusValue */
    st = pLdrUnload((HANDLE)(uintptr_t)0x123456);
    CHECK((DWORD)st == 0xC0000135u && (DWORD)pGetLsv() == 0xC0000138u,
          "LdrUnloadDll preserves lsv (st=0x%lx lsv=0x%lx)", (unsigned long)(DWORD)st, (unsigned long)(DWORD)pGetLsv());
}

/* ---- Part A.1: oleaut32.dll ---- */
static void test_oleaut32(void)
{
    HMODULE hm = LoadLibraryA("oleaut32.dll");
    CHECK(hm != NULL, "load oleaut32.dll");
    if (!hm) return;

    typedef ULONG (WINAPI *fn_OaBuildVersion)(void);
    typedef HRESULT (WINAPI *fn_VarI4FromStr)(const WCHAR *, LCID, ULONG, LONG *);
    typedef HRESULT (WINAPI *fn_VarBoolFromStr)(const WCHAR *, LCID, ULONG, SHORT *);
    typedef HRESULT (WINAPI *fn_VarI4FromDisp)(void *, LCID, LONG *);
    typedef HRESULT (WINAPI *fn_VarBstrFromI4)(LONG, LCID, ULONG, WCHAR **);
    typedef HRESULT (WINAPI *fn_SafeArrayDestroyData)(void *);
    typedef HRESULT (WINAPI *fn_RevokeActiveObject)(DWORD, void *);

    fn_OaBuildVersion pOaVer = (fn_OaBuildVersion)GetProcAddress(hm, "OaBuildVersion");
    fn_VarI4FromStr pI4Str = (fn_VarI4FromStr)GetProcAddress(hm, "VarI4FromStr");
    fn_VarBoolFromStr pBoolStr = (fn_VarBoolFromStr)GetProcAddress(hm, "VarBoolFromStr");
    fn_VarI4FromDisp pI4Disp = (fn_VarI4FromDisp)GetProcAddress(hm, "VarI4FromDisp");
    fn_VarBstrFromI4 pBstrI4 = (fn_VarBstrFromI4)GetProcAddress(hm, "VarBstrFromI4");
    fn_SafeArrayDestroyData pSaDD = (fn_SafeArrayDestroyData)GetProcAddress(hm, "SafeArrayDestroyData");
    fn_RevokeActiveObject pRevoke = (fn_RevokeActiveObject)GetProcAddress(hm, "RevokeActiveObject");

    CHECK(pOaVer && pOaVer() == 0x00321396u, "OaBuildVersion");
    LONG i4 = 0;
    CHECK(pI4Str && pI4Str(NULL, 0, 0, &i4) == DISP_E_TYPEMISMATCH, "VarI4FromStr(NULL)");
    CHECK(pBoolStr && pBoolStr(NULL, 0, 0, NULL) == E_INVALIDARG, "VarBoolFromStr(NULL, NULL)");
    CHECK(pI4Disp && pI4Disp(NULL, 0, &i4) == DISP_E_TYPEMISMATCH, "VarI4FromDisp(NULL)");
    WCHAR *bstr = NULL;
    SetLastError(SENTINEL);
    HRESULT hr = pBstrI4 ? pBstrI4(1, 0x409, 0xFFFF0000u, &bstr) : E_FAIL;
    CHECK(hr == E_INVALIDARG && GetLastError() == ERROR_INVALID_PARAMETER, "VarBstrFromI4 bad flags hr=0x%lx", (unsigned long)hr);
    /* rev-869 #4: LOCALE_USE_NLS (0x10000000) & VAR_CALENDAR_GREGORIAN (0x100) must be accepted */
    bstr = NULL;
    hr = pBstrI4 ? pBstrI4(42, 0x409, 0x10000000u | 0x100u, &bstr) : E_FAIL;
    CHECK(hr == S_OK && bstr && wcscmp(bstr, L"42") == 0, "VarBstrFromI4 LOCALE_USE_NLS hr=0x%lx", (unsigned long)hr);
    typedef void (WINAPI *fn_SysFreeString)(WCHAR *);
    fn_SysFreeString pSysFree = (fn_SysFreeString)GetProcAddress(hm, "SysFreeString");
    if (bstr && pSysFree) pSysFree(bstr);
    /* rev-869 #5: OleCreatePictureIndirect supports IID_IMarshal (Wave 864 FTM parity) */
    typedef HRESULT (WINAPI *fn_OleCreatePictureIndirect)(void *, const GUID *, BOOL, void **);
    fn_OleCreatePictureIndirect pPicInd = (fn_OleCreatePictureIndirect)GetProcAddress(hm, "OleCreatePictureIndirect");
    static const GUID kIID_IMarshal = { 0x00000003, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
    IUnknown *pic_m = NULL;
    hr = pPicInd ? pPicInd(NULL, &kIID_IMarshal, TRUE, (void **)&pic_m) : E_FAIL;
    CHECK(hr == S_OK && pic_m != NULL, "OleCreatePictureIndirect(IID_IMarshal) hr=0x%lx", (unsigned long)hr);
    if (pic_m) pic_m->lpVtbl->Release(pic_m);
    CHECK(pSaDD && pSaDD(NULL) == S_OK, "SafeArrayDestroyData(NULL)");
    CHECK(pRevoke && pRevoke(1, NULL) == CO_E_NOTINITIALIZED, "RevokeActiveObject without CoInit");
}

/* ---- Part A.2: usp10.dll ---- */
static void test_usp10(void)
{
    HMODULE hm = LoadLibraryA("usp10.dll");
    CHECK(hm != NULL, "load usp10.dll");
    if (!hm) return;

    typedef BOOL (WINAPI *fn_LpkPresent)(void);
    typedef HRESULT (WINAPI *fn_ScriptCacheGetHeight)(HDC, void **, LONG *);
    typedef HRESULT (WINAPI *fn_ScriptLayout)(int, const BYTE *, int *, int *);
    typedef HRESULT (WINAPI *fn_ScriptPlaceOpenType)(HDC, void **, void *, ULONG, ULONG, int *, void **, int, const WCHAR *, WORD *, void *, int, const WORD *, const void *, int, int *, void *, void *);

    fn_LpkPresent pLpk = (fn_LpkPresent)GetProcAddress(hm, "LpkPresent");
    fn_ScriptCacheGetHeight pHeight = (fn_ScriptCacheGetHeight)GetProcAddress(hm, "ScriptCacheGetHeight");
    fn_ScriptLayout pLayout = (fn_ScriptLayout)GetProcAddress(hm, "ScriptLayout");
    fn_ScriptPlaceOpenType pPlaceOT = (fn_ScriptPlaceOpenType)GetProcAddress(hm, "ScriptPlaceOpenType");

    CHECK(pLpk && pLpk() == FALSE, "LpkPresent() == FALSE");

    void *sc = NULL;
    LONG h = 0;
    SetLastError(SENTINEL);
    HRESULT hr = pHeight ? pHeight((HDC)(uintptr_t)0xDEAD, &sc, &h) : S_OK;
    CHECK(hr == E_FAIL && GetLastError() == 0, "ScriptCacheGetHeight invalid HDC hr=0x%lx", (unsigned long)hr);

    SetLastError(SENTINEL);
    BYTE lv = 0;
    int v2l = 0;
    hr = pLayout ? pLayout(0, &lv, &v2l, NULL) : S_OK;
    CHECK(hr == E_INVALIDARG, "ScriptLayout(0) -> E_INVALIDARG");
    hr = pLayout ? pLayout(-1, &lv, &v2l, NULL) : E_FAIL;
    CHECK(hr == S_OK && GetLastError() == 0, "ScriptLayout(-1) sets GLE=0");

    SetLastError(SENTINEL);
    hr = pPlaceOT ? pPlaceOT(NULL, NULL, NULL, 0, 0, NULL, NULL, 0, NULL, NULL, NULL, 0, NULL, NULL, 0, NULL, NULL, NULL) : S_OK;
    CHECK(hr == E_INVALIDARG && GetLastError() == SENTINEL, "ScriptPlaceOpenType(NULL psc) preserves GLE");
}

/* ---- Part A.3: spoolss.dll ---- */
#ifdef _WIN64
static jmp_buf spl_jmp;
static LONG CALLBACK spl_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) longjmp(spl_jmp, 1);
    return EXCEPTION_CONTINUE_SEARCH;
}
#endif
static void test_spoolss(void)
{
    HMODULE hm = LoadLibraryA("spoolss.dll");
    CHECK(hm != NULL, "load spoolss.dll");
    if (!hm) return;

    typedef BOOL (WINAPI *fn_InitializeRouter)(void *);
    typedef HANDLE (WINAPI *fn_RevertToPrinterSelf)(void);
    typedef BOOL (WINAPI *fn_ImpersonatePrinterClient)(HANDLE);
    typedef BOOL (WINAPI *fn_SpoolerInit)(void);
    typedef BOOL (WINAPI *fn_SpoolerHasInitialized)(void);
    typedef BOOL (WINAPI *fn_SplIsUpgrade)(void);

    fn_InitializeRouter pInitR = (fn_InitializeRouter)GetProcAddress(hm, "InitializeRouter");
    fn_RevertToPrinterSelf pRev = (fn_RevertToPrinterSelf)GetProcAddress(hm, "RevertToPrinterSelf");
    fn_ImpersonatePrinterClient pImp = (fn_ImpersonatePrinterClient)GetProcAddress(hm, "ImpersonatePrinterClient");
    fn_SpoolerInit pSInit = (fn_SpoolerInit)GetProcAddress(hm, "SpoolerInit");
    fn_SpoolerHasInitialized pSHas = (fn_SpoolerHasInitialized)GetProcAddress(hm, "SpoolerHasInitialized");
    fn_SplIsUpgrade pUpg = (fn_SplIsUpgrade)GetProcAddress(hm, "SplIsUpgrade");

    SetLastError(SENTINEL);
    CHECK(pInitR && pInitR(NULL) == TRUE && GetLastError() == 0, "InitializeRouter sets GLE=0");

    SetLastError(SENTINEL);
    HANDLE tok = pRev ? pRev() : NULL;
    CHECK(tok != NULL && GetLastError() == ERROR_NO_TOKEN, "RevertToPrinterSelf token + ERROR_NO_TOKEN");
    CHECK(pImp && pImp(tok) == TRUE, "ImpersonatePrinterClient(valid)");

    SetLastError(SENTINEL);
    CHECK(pImp && pImp((HANDLE)(uintptr_t)1) == FALSE && GetLastError() == ERROR_INVALID_HANDLE,
          "ImpersonatePrinterClient(bad) -> ERROR_INVALID_HANDLE");

    SetLastError(SENTINEL);
    CHECK(pSInit && pSInit() == FALSE && GetLastError() == ERROR_NOT_SUPPORTED, "SpoolerInit");
    SetLastError(SENTINEL);
    CHECK(pSHas && pSHas() == FALSE && GetLastError() == ERROR_NOT_SUPPORTED, "SpoolerHasInitialized");
    SetLastError(SENTINEL);
    CHECK(pUpg && pUpg() == TRUE && GetLastError() == ERROR_NOT_SUPPORTED, "SplIsUpgrade");

    /* rev-869 #3: unmapped server pointer in GetPrinterDriverDirectoryW must not crash */
    typedef BOOL (WINAPI *fn_GetPrinterDriverDirectoryW)(LPWSTR, LPWSTR, DWORD, BYTE *, DWORD, DWORD *);
    fn_GetPrinterDriverDirectoryW pDrvDir = (fn_GetPrinterDriverDirectoryW)GetProcAddress(hm, "GetPrinterDriverDirectoryW");
    DWORD needed = 0;
    SetLastError(SENTINEL);
#ifdef _WIN64
    /* Windows reads the name: an access violation for the program, from RPCRT4 (own-tests wave_869:398, x64) */
    void *veh = AddVectoredExceptionHandler(1, spl_veh);
    volatile int raised = 0;
    if (setjmp(spl_jmp)) raised = 1;
    else if (pDrvDir) pDrvDir((LPWSTR)(uintptr_t)0xDEAD, NULL, 1, NULL, 0, &needed);
    RemoveVectoredExceptionHandler(veh);
    CHECK(pDrvDir && raised && GetLastError() == SENTINEL && needed == 0, "GetPrinterDriverDirectoryW(unmapped server) raises %d needed %lu", raised, needed);
#else
    CHECK(pDrvDir && pDrvDir((LPWSTR)(uintptr_t)0xDEAD, NULL, 1, NULL, 0, &needed) == FALSE &&
          GetLastError() == 1801 /* ERROR_INVALID_PRINTER_NAME */,
          "GetPrinterDriverDirectoryW(unmapped server) safe");
#endif
}

/* ---- Part A.4: rpcrt4.dll ---- */
static void test_rpcrt4(void)
{
    HMODULE hm = LoadLibraryA("rpcrt4.dll");
    CHECK(hm != NULL, "load rpcrt4.dll");
    if (!hm) return;

    typedef LONG (WINAPI *fn_RpcCancelThread)(HANDLE);
    typedef LONG (WINAPI *fn_RpcMgmtSetServerStackSize)(ULONG);
    typedef LONG (WINAPI *fn_RpcStringFreeA)(char **);
    typedef LONG (WINAPI *fn_RpcStringBindingComposeA)(const char *, const char *, const char *, const char *, const char *, char **);
    typedef LONG (WINAPI *fn_RpcBindingInqObject)(void *, GUID *);
    typedef LONG (WINAPI *fn_RpcServerUseProtseqA)(const char *, unsigned, void *);
    typedef LONG (WINAPI *fn_RpcBindingFromStringBindingA)(const char *, void **);
    typedef LONG (WINAPI *fn_RpcEpRegisterA)(void *, void *, void *, const char *);
    typedef LONG (WINAPI *fn_I_RpcMapWin32Status)(LONG);
    typedef HRESULT (WINAPI *fn_NdrProxyErrorHandler)(DWORD);
    typedef LONG (WINAPI *fn_MesDecodeBufferHandleCreate)(char *, ULONG, void **);

    fn_RpcCancelThread pCancel = (fn_RpcCancelThread)GetProcAddress(hm, "RpcCancelThread");
    fn_RpcMgmtSetServerStackSize pStack = (fn_RpcMgmtSetServerStackSize)GetProcAddress(hm, "RpcMgmtSetServerStackSize");
    fn_RpcStringFreeA pStrFree = (fn_RpcStringFreeA)GetProcAddress(hm, "RpcStringFreeA");
    fn_RpcStringBindingComposeA pComp = (fn_RpcStringBindingComposeA)GetProcAddress(hm, "RpcStringBindingComposeA");
    fn_RpcBindingInqObject pInqObj = (fn_RpcBindingInqObject)GetProcAddress(hm, "RpcBindingInqObject");
    fn_RpcServerUseProtseqA pUsePs = (fn_RpcServerUseProtseqA)GetProcAddress(hm, "RpcServerUseProtseqA");
    fn_RpcBindingFromStringBindingA pFromSb = (fn_RpcBindingFromStringBindingA)GetProcAddress(hm, "RpcBindingFromStringBindingA");
    fn_RpcEpRegisterA pEpReg = (fn_RpcEpRegisterA)GetProcAddress(hm, "RpcEpRegisterA");
    fn_I_RpcMapWin32Status pMap = (fn_I_RpcMapWin32Status)GetProcAddress(hm, "I_RpcMapWin32Status");
    fn_NdrProxyErrorHandler pProxyErr = (fn_NdrProxyErrorHandler)GetProcAddress(hm, "NdrProxyErrorHandler");
    fn_MesDecodeBufferHandleCreate pMes = (fn_MesDecodeBufferHandleCreate)GetProcAddress(hm, "MesDecodeBufferHandleCreate");

    SetLastError(SENTINEL);
    CHECK(pCancel && pCancel((HANDLE)(uintptr_t)0xDEAD) == ERROR_ACCESS_DENIED && GetLastError() == ERROR_INVALID_HANDLE,
          "RpcCancelThread(bogus)");
    /* no server endpoint yet (Windows 11, wave_869:437 and sweep165 RpcMgmtSetServerStackSize.first_rpc_call_of_the_process.0x10000) */
    CHECK(pStack && pStack(0x10000) == 0, "RpcMgmtSetServerStackSize");
    CHECK(pStrFree && pStrFree(NULL) == 87, "RpcStringFreeA(NULL)");
    CHECK(pComp && pComp(NULL, NULL, NULL, NULL, NULL, NULL) == 0, "RpcStringBindingComposeA(out=NULL)");
    GUID g;
    CHECK(pInqObj && pInqObj(NULL, &g) == 1725 /* RPC_S_NO_CALL_ACTIVE */, "RpcBindingInqObject(NULL)");
    SetLastError(SENTINEL);
    CHECK(pUsePs && pUsePs("", 1, NULL) == 1703 /* RPC_S_PROTSEQ_NOT_SUPPORTED */ && GetLastError() == 0,
          "RpcServerUseProtseqA('')");
    /* rev-869 #6: unmapped SecurityDescriptor in RpcServerUseProtseqA & RpcServerRegisterIf3 must not crash */
    SetLastError(SENTINEL);
    CHECK(pUsePs && pUsePs("bogus", 1, (void *)(uintptr_t)0xDEAD) == 1703 &&
          GetLastError() == 1305 /* ERROR_UNKNOWN_REVISION */,
          "RpcServerUseProtseqA(unmapped sd) safe");
    typedef LONG (WINAPI *fn_RpcServerRegisterIf3)(void *, void *, void *, unsigned, unsigned, unsigned, void *, void *);
    fn_RpcServerRegisterIf3 pRegIf3 = (fn_RpcServerRegisterIf3)GetProcAddress(hm, "RpcServerRegisterIf3");
    SetLastError(SENTINEL);
    CHECK(pRegIf3 && pRegIf3(NULL, NULL, NULL, 0, 0, 0, NULL, (void *)(uintptr_t)0xDEAD) == 87 &&
          GetLastError() == 1338 /* ERROR_INVALID_SECURITY_DESCR */,
          "RpcServerRegisterIf3(unmapped sd) safe");
    /* rev-869 #8: truncated BindingVector at page boundary must not crash RpcEpRegisterA / RpcEpUnregister */
    typedef LONG (WINAPI *fn_RpcEpUnregister)(void *, void *, void *);
    fn_RpcEpUnregister pEpUnreg = (fn_RpcEpUnregister)GetProcAddress(hm, "RpcEpUnregister");
    BYTE *guard_mem = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (guard_mem) {
        DWORD oldp = 0;
        VirtualProtect(guard_mem + 4096, 4096, PAGE_NOACCESS, &oldp);
        ULONG *bad_vec = (ULONG *)(guard_mem + 4096 - sizeof(void *));
        *bad_vec = 2; /* Count=2 readable, BindingH[0..1] in PAGE_NOACCESS */
        struct { ULONG Length; BYTE pad[sizeof(void *) == 8 ? 92 : 64]; } fake_if;
        memset(&fake_if, 0, sizeof(fake_if));
        fake_if.Length = (ULONG)sizeof(fake_if);
        CHECK(pEpReg && pEpReg(&fake_if, bad_vec, NULL, NULL) == 87, "RpcEpRegisterA(truncated BindingVector)");
        CHECK(pEpUnreg && pEpUnreg(&fake_if, bad_vec, NULL) == 87, "RpcEpUnregister(truncated BindingVector)");
        VirtualFree(guard_mem, 0, MEM_RELEASE);
    }
    void *bh = NULL;
    CHECK(pFromSb && pFromSb("bogus:[1]", &bh) == 1704 /* RPC_S_INVALID_RPC_PROTSEQ */, "RpcBindingFromStringBindingA(bogus)");
    CHECK(pEpReg && pEpReg(NULL, NULL, NULL, NULL) == 1718 /* RPC_S_NO_BINDINGS */, "RpcEpRegisterA(NULL)");
    CHECK(pMap && pMap(1) == 1 && (DWORD)pMap(0x123456) == 0xC0000001u, "I_RpcMapWin32Status");
    CHECK(pProxyErr && pProxyErr(0) == S_OK, "NdrProxyErrorHandler(0)");
    char small_buf[24] = { 0 };
    void *mh = NULL;
    CHECK(pMes && pMes(small_buf, 4, &mh) == ERROR_INVALID_PARAMETER, "MesDecodeBufferHandleCreate(size=4)");
    char *unaligned = (char *)(((uintptr_t)small_buf + 7u) & ~(uintptr_t)7u) + 1;
    CHECK(pMes && pMes(unaligned, 8, &mh) == ERROR_INVALID_USER_BUFFER, "MesDecodeBufferHandleCreate(unaligned)");
}

/* ---- Part A.5 & A.6: shell32.dll & windows.storage.dll ---- */
static void test_shell_and_storage(void)
{
    HMODULE sh = LoadLibraryA("shell32.dll");
    HMODULE ws = LoadLibraryA("windows.storage.dll");
    CHECK(sh != NULL && ws != NULL, "load shell32 + windows.storage");
    if (!sh || !ws) return;

    typedef HRESULT (WINAPI *fn_SHGetFolderPathAndSubDirW)(HWND, int, HANDLE, DWORD, LPCWSTR, LPWSTR);
    typedef HRESULT (WINAPI *fn_SHGetFolderPathW)(HWND, int, HANDLE, DWORD, LPWSTR);
    typedef BOOL (WINAPI *fn_ILIsEqual)(const void *, const void *);
    typedef BOOL (WINAPI *fn_DAD_DragEnterEx)(HWND, POINT);
    typedef DWORD (WINAPI *fn_IsNetDrive)(int);
    typedef UINT (WINAPI *fn_ExtractIconExW)(LPCWSTR, int, HICON *, HICON *, UINT);
    typedef void *(WINAPI *fn_OpenRegStream)(HKEY, LPCSTR, LPCSTR, DWORD);

    fn_SHGetFolderPathAndSubDirW pSubW = (fn_SHGetFolderPathAndSubDirW)GetProcAddress(sh, "SHGetFolderPathAndSubDirW");
    fn_SHGetFolderPathW pWsFpW = (fn_SHGetFolderPathW)GetProcAddress(ws, "SHGetFolderPathW");
    fn_ILIsEqual pIlEq = (fn_ILIsEqual)GetProcAddress(sh, "ILIsEqual");
    fn_DAD_DragEnterEx pDad = (fn_DAD_DragEnterEx)GetProcAddress(sh, "DAD_DragEnterEx");
    fn_IsNetDrive pNet = (fn_IsNetDrive)GetProcAddress(sh, "IsNetDrive");
    fn_ExtractIconExW pExtEx = (fn_ExtractIconExW)GetProcAddress(sh, "ExtractIconExW");
    fn_OpenRegStream pOpenReg = (fn_OpenRegStream)GetProcAddress(sh, "OpenRegStream");

    WCHAR wbuf[MAX_PATH];
    SetLastError(SENTINEL);
    HRESULT hr = pSubW ? pSubW(NULL, 0, (HANDLE)(uintptr_t)0xDEAD, 0, NULL, wbuf) : S_OK;
    CHECK((DWORD)hr == 0x80070006u && GetLastError() == ERROR_INVALID_HANDLE,
          "SHGetFolderPathAndSubDirW bad token hr=0x%lx", (unsigned long)(DWORD)hr);
    CHECK(pSubW && pSubW(NULL, 0, NULL, 0, NULL, NULL) == E_INVALIDARG, "SHGetFolderPathAndSubDirW(NULL path)");

    SetLastError(SENTINEL);
    hr = pWsFpW ? pWsFpW(NULL, 0, (HANDLE)(uintptr_t)0xDEAD, 0, wbuf) : S_OK;
    CHECK((DWORD)hr == 0x80070006u && GetLastError() == ERROR_INVALID_HANDLE,
          "windows.storage!SHGetFolderPathW bad token hr=0x%lx", (unsigned long)(DWORD)hr);

    CHECK(pIlEq && pIlEq(NULL, NULL) == TRUE, "ILIsEqual(NULL, NULL)");
    POINT pt = { 0, 0 };
    CHECK(pDad && pDad(NULL, pt) == TRUE, "DAD_DragEnterEx");
    SetLastError(SENTINEL);
    CHECK(pNet && pNet(25) == 0 && GetLastError() == 2250, "IsNetDrive GLE=2250");
    CHECK(pExtEx && pExtEx(L"C:\\__wave869_missing__.exe", 0, NULL, NULL, 1) == 0xFFFFFFFFu,
          "ExtractIconExW missing file");
    CHECK(pOpenReg && pOpenReg((HKEY)(uintptr_t)0xDEAD, NULL, NULL, 0) == NULL, "OpenRegStream invalid hkey");
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "--child") == 0)
        return run_child(argc, argv);

    test_oleaut32();
    test_xproc_iocp_job();
    test_loader_lsv();
    test_usp10();
    test_spoolss();
    test_rpcrt4();
    test_shell_and_storage();

    if (g_fails) {
        printf("WAVE_869 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("WAVE_869 OK\n");
    return 0;
}
