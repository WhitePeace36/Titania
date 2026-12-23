/*
 * Wave 749: Comprehensive Win26100 Windows Error-Code Coverage Tests
 *
 * Dual-arch (x86_64 + i386) standalone test exercising error-code paths
 * (NULL/invalid pointers, invalid handles, invalid flags, invalid parameters,
 * buffer-too-small / size-query, not-found / access-denied / not-implemented,
 * boundary cases) across core Win26100 subsystems:
 *   1. ntdll & kernelbase/kernel32
 *   2. netapi32 / logoncli / samcli / srvcli / wkscli
 *   3. bcrypt / ncrypt / crypt32 / wintrust / secur32
 *   4. ole32 / propsys / d3dcompiler_47 / cabinet / msacm32 / version / credui / virtdisk / wevtapi
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>

static volatile LONG g_749_av_armed = 0;
static volatile DWORD g_749_av_code = 0;
static DWORD g_749_tid = 0;
static jmp_buf g_749_jb;

static LONG CALLBACK w749_veh(EXCEPTION_POINTERS *ep)
{
    if (!g_749_av_armed || GetCurrentThreadId() != g_749_tid) return EXCEPTION_CONTINUE_SEARCH;
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION) return EXCEPTION_CONTINUE_SEARCH;
    g_749_av_armed = 0;
    g_749_av_code = ep->ExceptionRecord->ExceptionCode;
    longjmp(g_749_jb, 1);
}

static void *gpa(HMODULE m, const char *s) { return (void *)GetProcAddress(m, s); }

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
    } \
} while (0)

/* ---- Common NTSTATUS / HRESULT / Security / ACM / FDI constants ---- */
typedef LONG NTSTATUS;
#define ST_SUCCESS                   ((NTSTATUS)0x00000000)
#define ST_INVALID_INFO_CLASS        ((NTSTATUS)0xC0000003)
#define ST_INFO_LENGTH_MISMATCH      ((NTSTATUS)0xC0000004)
#define ST_ACCESS_VIOLATION          ((NTSTATUS)0xC0000005)
#define ST_INVALID_HANDLE            ((NTSTATUS)0xC0000008)
#define ST_INVALID_PARAMETER         ((NTSTATUS)0xC000000D)
#define ST_ACCESS_DENIED             ((NTSTATUS)0xC0000022)
#define ST_BUFFER_TOO_SMALL          ((NTSTATUS)0xC0000023)
#define ST_OBJECT_TYPE_MISMATCH      ((NTSTATUS)0xC0000024)
#define ST_OBJECT_NAME_INVALID       ((NTSTATUS)0xC0000033)
#define ST_OBJECT_NAME_NOT_FOUND     ((NTSTATUS)0xC0000034)
#define ST_OBJECT_NAME_COLLISION     ((NTSTATUS)0xC0000035)
#define ST_OBJECT_PATH_SYNTAX_BAD    ((NTSTATUS)0xC000003B)
#define ST_BUFFER_OVERFLOW           ((NTSTATUS)0x80000005)

#define HR_OK                        ((HRESULT)0x00000000)
#define HR_FALSE                     ((HRESULT)0x00000001)
#define HR_NOTIMPL                   ((HRESULT)0x80004001)
#define HR_POINTER                   ((HRESULT)0x80004003)
#define HR_FAIL                      ((HRESULT)0x80004005)
#define HR_INVALIDARG                ((HRESULT)0x80070057)
#define HR_CO_E_NOTINITIALIZED       ((HRESULT)0x800401F0)
#define HR_DISP_E_TYPEMISMATCH       ((HRESULT)0x80020005)
#define HR_STG_E_INVALIDFUNCTION     ((HRESULT)0x80030001)
#define HR_STG_E_SEEKERROR           ((HRESULT)0x80030019)
#define HR_MK_E_NOPREFIX             ((HRESULT)0x800401EE)
#define HR_D3DERR_INVALIDCALL        ((HRESULT)0x8876086C)

#define NTE_BAD_DATA_                ((DWORD)0x80090005)
#define NTE_BAD_LEN_                 ((DWORD)0x80090004)
#define NTE_BAD_ALGID_               ((DWORD)0x80090008)
#define NTE_BAD_FLAGS_               ((DWORD)0x80090009)
#define NTE_INVALID_HANDLE_          ((DWORD)0x80090026)
#define NTE_INVALID_PARAMETER_       ((DWORD)0x80090027)
#define NTE_NOT_SUPPORTED_           ((DWORD)0x80090029)

#define SEC_E_OK_                    ((LONG)0x00000000)
#define SEC_E_INVALID_HANDLE_        ((LONG)0x80090301)
#define SEC_E_UNSUPPORTED_FUNCTION_  ((LONG)0x80090302)
#define SEC_E_SECPKG_NOT_FOUND_      ((LONG)0x80090305)

#define MMSYSERR_INVALHANDLE_        5u
#define MMSYSERR_INVALFLAG_          10u
#define MMSYSERR_INVALPARAM_         11u
#define ACMERR_NOTPOSSIBLE_          512u

typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } USTR_;
typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    USTR_ *ObjectName;
    ULONG Attributes;
    void *SecurityDescriptor;
    void *SecurityQualityOfService;
} OA_;
typedef struct {
    union { NTSTATUS Status; void *Pointer; };
    ULONG_PTR Information;
} IOSB_;

static void init_ustr(USTR_ *u, const WCHAR *s)
{
    size_t n = wcslen(s);
    u->Length = (USHORT)(n * sizeof(WCHAR));
    u->MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
    u->Buffer = (WCHAR *)s;
}

/* ============================================================================
 * Group 1: ntdll & kernelbase / kernel32
 * ============================================================================ */
static volatile LONG g_apc_ran = 0;
static void WINAPI test_apc_cb(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3)
{
    (void)a2; (void)a3;
    if (a1 == 0x749Au) InterlockedIncrement(&g_apc_ran);
}

typedef BOOLEAN (WINAPI *RtlTryAcquirePebLock_fn)(void);
typedef void (WINAPI *RtlAcquirePebLock_fn)(void);
typedef void (WINAPI *RtlReleasePebLock_fn)(void);

typedef struct {
    RtlTryAcquirePebLock_fn pTry;
    BOOLEAN got;
} peb_thread_ctx;

static DWORD WINAPI peb_lock_contend_thread(void *arg)
{
    peb_thread_ctx *ctx = (peb_thread_ctx *)arg;
    ctx->got = ctx->pTry();
    return 0;
}

static void test_group1_ntdll_kernelbase(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    CHECK(nt && kb && k32, "base handles missing");
    if (!nt || !kb || !k32) return;

    /* 1a. NtQuerySystemInformation (classes 44, 102, invalid, NULL ptr) */
    typedef NTSTATUS (WINAPI *NtQSI_fn)(ULONG, void *, ULONG, ULONG *);
    NtQSI_fn pNtQSI = (NtQSI_fn)gpa(nt, "NtQuerySystemInformation");
    CHECK(pNtQSI != NULL, "NtQuerySystemInformation missing");
    if (pNtQSI) {
        BYTE tiny[4] = {0};
        ULONG retlen = 0;
        NTSTATUS st = pNtQSI(44, tiny, sizeof(tiny), &retlen);
        CHECK(st == ST_INFO_LENGTH_MISMATCH || st == ST_BUFFER_TOO_SMALL || st == ST_INVALID_INFO_CLASS,
              "NtQSI(44, tiny) got 0x%08lx", (unsigned long)st);

        retlen = 0;
        st = pNtQSI(102, tiny, sizeof(tiny), &retlen);
        CHECK(st == ST_INFO_LENGTH_MISMATCH || st == ST_BUFFER_TOO_SMALL,
              "NtQSI(102, tiny) got 0x%08lx (ret=%lu)", (unsigned long)st, (unsigned long)retlen);

        char brand[1024] = {0};
        retlen = 0;
        st = pNtQSI(102, brand, sizeof(brand), &retlen);
        CHECK(st == ST_SUCCESS && retlen > 0, "NtQSI(102, 1024) got 0x%08lx ret=%lu",
              (unsigned long)st, (unsigned long)retlen);

        st = pNtQSI(0x7FFF, brand, sizeof(brand), &retlen);
        CHECK(st == ST_INVALID_INFO_CLASS, "NtQSI(0x7FFF) got 0x%08lx", (unsigned long)st);

        st = pNtQSI(0 /* SystemBasicInformation */, NULL, 64, &retlen);
        CHECK(st == ST_ACCESS_VIOLATION || st == ST_INVALID_PARAMETER || st == ST_INFO_LENGTH_MISMATCH,
              "NtQSI(0, NULL, 64) got 0x%08lx", (unsigned long)st);
    }

    /* 1b. NtCreateDirectoryObject / NtOpenDirectoryObject / NtQueryObject */
    typedef NTSTATUS (WINAPI *NtCreateDir_fn)(HANDLE *, ACCESS_MASK, OA_ *);
    typedef NTSTATUS (WINAPI *NtOpenDir_fn)(HANDLE *, ACCESS_MASK, OA_ *);
    typedef NTSTATUS (WINAPI *NtQueryObj_fn)(HANDLE, ULONG, void *, ULONG, ULONG *);
    typedef NTSTATUS (WINAPI *NtClose_fn)(HANDLE);
    NtCreateDir_fn pCreateDir = (NtCreateDir_fn)gpa(nt, "NtCreateDirectoryObject");
    NtOpenDir_fn pOpenDir = (NtOpenDir_fn)gpa(nt, "NtOpenDirectoryObject");
    NtQueryObj_fn pQueryObj = (NtQueryObj_fn)gpa(nt, "NtQueryObject");
    NtClose_fn pNtClose = (NtClose_fn)gpa(nt, "NtClose");
    CHECK(pCreateDir && pOpenDir && pQueryObj && pNtClose, "Nt*DirectoryObject/NtQueryObject missing");
    if (pCreateDir && pOpenDir && pQueryObj && pNtClose) {
        HANDLE h = NULL;
        NTSTATUS st = pCreateDir(NULL, 0x000F000F, NULL);
        CHECK(st == ST_ACCESS_VIOLATION || st == ST_INVALID_PARAMETER,
              "NtCreateDirectoryObject(NULL,NULL) got 0x%08lx", (unsigned long)st);

        /* oa=NULL creates an unnamed directory object on Windows */
        h = NULL;
        st = pCreateDir(&h, 0x000F000F, NULL);
        CHECK(st == ST_SUCCESS && h != NULL, "NtCreateDirectoryObject(oa=NULL) got 0x%08lx", (unsigned long)st);
        if (h) pNtClose(h);

        /* Bad object name (missing leading backslash without RootDirectory) */
        USTR_ bad_nm;
        init_ustr(&bad_nm, L"no_leading_slash_749");
        OA_ oa = { sizeof(oa), NULL, &bad_nm, 0, NULL, NULL };
        st = pCreateDir(&h, 0x000F000F, &oa);
        CHECK(st == ST_OBJECT_PATH_SYNTAX_BAD || st == ST_OBJECT_NAME_INVALID,
              "NtCreateDirectoryObject(bad name) got 0x%08lx", (unsigned long)st);

        /* Nonexistent open */
        USTR_ miss_nm;
        init_ustr(&miss_nm, L"\\BaseNamedObjects\\tt_does_not_exist_749");
        oa.ObjectName = &miss_nm;
        st = pOpenDir(&h, 0x0001 /* DIRECTORY_QUERY */, &oa);
        CHECK(st == ST_OBJECT_NAME_NOT_FOUND, "NtOpenDirectoryObject(missing) got 0x%08lx", (unsigned long)st);

        /* Create valid directory object */
        WCHAR dname[96];
        swprintf(dname, 96, L"\\BaseNamedObjects\\tt_err749_dir_%lu", (unsigned long)GetCurrentProcessId());
        USTR_ ok_nm;
        init_ustr(&ok_nm, dname);
        oa.ObjectName = &ok_nm;
        HANDLE hdir = NULL;
        st = pCreateDir(&hdir, 0x000F000F, &oa);
        CHECK(st == ST_SUCCESS && hdir != NULL, "NtCreateDirectoryObject(valid) got 0x%08lx", (unsigned long)st);

        /* Duplicate create -> STATUS_OBJECT_NAME_COLLISION */
        HANDLE hdup = NULL;
        st = pCreateDir(&hdup, 0x000F000F, &oa);
        CHECK(st == ST_OBJECT_NAME_COLLISION, "NtCreateDirectoryObject(dup) got 0x%08lx", (unsigned long)st);

        /* Using an Event handle as RootDirectory -> STATUS_OBJECT_TYPE_MISMATCH */
        HANDLE hev = CreateEventW(NULL, TRUE, FALSE, NULL);
        CHECK(hev != NULL, "CreateEventW failed");
        if (hev) {
            USTR_ rel_u;
            init_ustr(&rel_u, L"sub749");
            OA_ ev_oa = { sizeof(ev_oa), hev, &rel_u, 0, NULL, NULL };
            HANDLE hwrong = NULL;
            st = pOpenDir(&hwrong, 0x0001, &ev_oa);
            CHECK(st == ST_OBJECT_TYPE_MISMATCH, "NtOpenDirectoryObject(event root) got 0x%08lx", (unsigned long)st);
            if (hwrong) pNtClose(hwrong);
            st = pCreateDir(&hwrong, 0x000F000F, &ev_oa);
            CHECK(st == ST_OBJECT_TYPE_MISMATCH, "NtCreateDirectoryObject(event root) got 0x%08lx", (unsigned long)st);
            if (hwrong) pNtClose(hwrong);
            CloseHandle(hev);
        }

        /* NtQueryDirectoryObject without DIRECTORY_QUERY access -> STATUS_ACCESS_DENIED */
        typedef NTSTATUS (WINAPI *NtQueryDirObj_fn)(HANDLE, void *, ULONG, BOOLEAN, BOOLEAN, ULONG *, ULONG *);
        NtQueryDirObj_fn pQDir = (NtQueryDirObj_fn)gpa(nt, "NtQueryDirectoryObject");
        HANDLE hnoq = NULL;
        st = pOpenDir(&hnoq, 0x0004 /* DIRECTORY_CREATE_SUBDIRECTORY, no DIRECTORY_QUERY */, &oa);
        CHECK(st == ST_SUCCESS && hnoq != NULL, "NtOpenDirectoryObject(no query) got 0x%08lx", (unsigned long)st);
        if (hnoq && pQDir) {
            BYTE dbuf[128] = {0};
            ULONG ctx = 0, dret = 0;
            st = pQDir(hnoq, dbuf, sizeof(dbuf), TRUE, TRUE, &ctx, &dret);
            CHECK(st == ST_ACCESS_DENIED, "NtQueryDirectoryObject(no DIRECTORY_QUERY) got 0x%08lx", (unsigned long)st);
        }
        if (hnoq) pNtClose(hnoq);

        /* Open with DIRECTORY_QUERY only, create child under it -> STATUS_SUCCESS on Win11 10.0.26100 (Pass 29). */
        HANDLE hro = NULL;
        st = pOpenDir(&hro, 0x0001 /* DIRECTORY_QUERY only */, &oa);
        CHECK(st == ST_SUCCESS && hro != NULL, "NtOpenDirectoryObject(readonly) got 0x%08lx", (unsigned long)st);
        if (hro) {
            USTR_ sub_u;
            init_ustr(&sub_u, L"child749");
            OA_ sub_oa = { sizeof(sub_oa), hro, &sub_u, 0, NULL, NULL };
            HANDLE hchild = NULL;
            st = pCreateDir(&hchild, 0x000F000F, &sub_oa);
            CHECK(st == ST_SUCCESS && hchild != NULL, "NtCreateDirectoryObject(ro root) got 0x%08lx", (unsigned long)st);
            if (hchild) pNtClose(hchild);
            pNtClose(hro);
        }

        /* NtQueryObject error codes */
        BYTE qbuf[8] = {0};
        ULONG qret = 0;
        st = pQueryObj((HANDLE)(uintptr_t)0xDEADBEEF, 0 /* ObjectBasicInformation */, qbuf, sizeof(qbuf), &qret);
        CHECK(st == ST_INVALID_HANDLE, "NtQueryObject(bad handle) got 0x%08lx", (unsigned long)st);
        if (hdir) {
            st = pQueryObj(hdir, 0 /* ObjectBasicInformation */, qbuf, 4, &qret);
            CHECK(st == ST_INFO_LENGTH_MISMATCH, "NtQueryObject(basic, 4) got 0x%08lx", (unsigned long)st);

            st = pQueryObj(hdir, 1 /* ObjectNameInformation */, qbuf, 4, &qret);
            CHECK(st == ST_INFO_LENGTH_MISMATCH || st == ST_BUFFER_OVERFLOW || st == ST_BUFFER_TOO_SMALL,
                  "NtQueryObject(name, 4) got 0x%08lx", (unsigned long)st);

            st = pQueryObj(hdir, 2 /* ObjectTypeInformation */, qbuf, 4, &qret);
            CHECK(st == ST_INFO_LENGTH_MISMATCH || st == ST_BUFFER_OVERFLOW || st == ST_BUFFER_TOO_SMALL,
                  "NtQueryObject(type, 4) got 0x%08lx", (unsigned long)st);

            st = pQueryObj(hdir, 99, qbuf, sizeof(qbuf), &qret);
            CHECK(st == ST_INVALID_INFO_CLASS, "NtQueryObject(cls=99) got 0x%08lx", (unsigned long)st);
            pNtClose(hdir);
        }
    }

    /* 1c. NtNotifyChangeDirectoryFile */
    typedef NTSTATUS (WINAPI *NtNCDF_fn)(HANDLE, HANDLE, void *, void *, IOSB_ *, void *, ULONG, ULONG, BOOLEAN);
    NtNCDF_fn pNCDF = (NtNCDF_fn)gpa(nt, "NtNotifyChangeDirectoryFile");
    CHECK(pNCDF != NULL, "NtNotifyChangeDirectoryFile missing");
    if (pNCDF) {
        IOSB_ iosb = { {0}, 0 };
        BYTE nbuf[64] = {0};
        NTSTATUS st = pNCDF((HANDLE)(uintptr_t)0xBAD0BEEF, NULL, NULL, NULL, &iosb, nbuf, sizeof(nbuf),
                            FILE_NOTIFY_CHANGE_FILE_NAME, FALSE);
        CHECK(st == ST_INVALID_HANDLE, "NtNotifyChangeDirectoryFile(bad h) got 0x%08lx", (unsigned long)st);

        WCHAR tmp[MAX_PATH];
        GetTempPathW(MAX_PATH, tmp);
        HANDLE hd = CreateFileW(tmp, FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
        if (hd != INVALID_HANDLE_VALUE) {
            st = pNCDF(hd, NULL, NULL, NULL, NULL, nbuf, sizeof(nbuf), FILE_NOTIFY_CHANGE_FILE_NAME, FALSE);
            CHECK(st == ST_ACCESS_VIOLATION || st == ST_INVALID_PARAMETER,
                  "NtNotifyChangeDirectoryFile(NULL iosb) got 0x%08lx", (unsigned long)st);
            st = pNCDF(hd, NULL, NULL, NULL, &iosb, NULL, 64, FILE_NOTIFY_CHANGE_FILE_NAME, FALSE);
            CHECK(st == ST_ACCESS_VIOLATION || st == ST_INVALID_PARAMETER,
                  "NtNotifyChangeDirectoryFile(NULL buf, 64) got 0x%08lx", (unsigned long)st);
            CloseHandle(hd);
        }
    }

    /* 1d. NtQueueApcThreadEx */
    typedef NTSTATUS (WINAPI *NtQApcEx_fn)(HANDLE, HANDLE, void *, ULONG_PTR, ULONG_PTR, ULONG_PTR);
    NtQApcEx_fn pQApcEx = (NtQApcEx_fn)gpa(nt, "NtQueueApcThreadEx");
    CHECK(pQApcEx != NULL, "NtQueueApcThreadEx missing");
    if (pQApcEx) {
        NTSTATUS st = pQApcEx((HANDLE)(uintptr_t)0xDEADBEEF, NULL, (void *)test_apc_cb, 0, 0, 0);
        CHECK(st == ST_INVALID_HANDLE, "NtQueueApcThreadEx(bad h) got 0x%08lx", (unsigned long)st);

        st = pQApcEx(GetCurrentThread(), NULL, NULL, 0, 0, 0);
        CHECK(st == ST_INVALID_PARAMETER || st == ST_SUCCESS,
              "NtQueueApcThreadEx(NULL fn) got 0x%08lx", (unsigned long)st);

        /* Special user APC (reserve == (HANDLE)1): supported on x64; WOW64 takes the 1 for a handle
         * (q1440.apcex.NtQueueApcThreadEx.reserve_1, x86) */
        g_apc_ran = 0;
        st = pQApcEx(GetCurrentThread(), (HANDLE)(uintptr_t)1, (void *)test_apc_cb, 0x749Au, 0, 0);
#ifdef _WIN64
        CHECK(st == ST_SUCCESS, "NtQueueApcThreadEx(special) got 0x%08lx", (unsigned long)st);
        SleepEx(10, TRUE);
        CHECK(g_apc_ran == 1, "NtQueueApcThreadEx(special) callback ran %ld times", (long)g_apc_ran);
#else
        CHECK(st == ST_INVALID_HANDLE, "NtQueueApcThreadEx(special x86) got 0x%08lx", (unsigned long)st);
        SleepEx(10, TRUE);
        CHECK(g_apc_ran == 0, "NtQueueApcThreadEx(special x86) callback ran %ld times", (long)g_apc_ran);
#endif
    }

    /* 1e. ConvertAuxiliaryCounterToPerformanceCounter / ConvertPerformanceCounterToAuxiliaryCounter */
    typedef HRESULT (WINAPI *ConvCounter_fn)(ULONGLONG, ULONGLONG *, ULONGLONG *);
    ConvCounter_fn pA2P = (ConvCounter_fn)gpa(kb, "ConvertAuxiliaryCounterToPerformanceCounter");
    ConvCounter_fn pP2A = (ConvCounter_fn)gpa(kb, "ConvertPerformanceCounterToAuxiliaryCounter");
    CHECK(pA2P != NULL && pP2A != NULL, "Convert*Counter missing from kernelbase");
    if (pA2P && pP2A) {
        ULONGLONG out = 0x55AAULL, err = 0x1234ULL;
        HRESULT hr = pA2P(1, NULL, NULL);
        CHECK(hr == HR_POINTER, "ConvA2P(NULL) got 0x%08lx", (unsigned long)hr);
        hr = pP2A(1, NULL, NULL);
        CHECK(hr == HR_POINTER, "ConvP2A(NULL) got 0x%08lx", (unsigned long)hr);
        hr = pA2P(1, &out, &err);
        CHECK(hr == HR_NOTIMPL && out == 0x55AAULL && err == 0x1234ULL, "ConvA2P(valid) got 0x%08lx", (unsigned long)hr);
        hr = pP2A(1, &out, &err);
        CHECK(hr == HR_NOTIMPL && out == 0x55AAULL && err == 0x1234ULL, "ConvP2A(valid) got 0x%08lx", (unsigned long)hr);
    }

    /* 1f. RtlTryAcquirePebLock / RtlAcquirePebLock / RtlReleasePebLock */
    RtlTryAcquirePebLock_fn pTryPeb = (RtlTryAcquirePebLock_fn)gpa(nt, "RtlTryAcquirePebLock");
    RtlAcquirePebLock_fn pAcqPeb = (RtlAcquirePebLock_fn)gpa(nt, "RtlAcquirePebLock");
    RtlReleasePebLock_fn pRelPeb = (RtlReleasePebLock_fn)gpa(nt, "RtlReleasePebLock");
    CHECK(pTryPeb && pAcqPeb && pRelPeb, "Rtl*PebLock missing");
    if (pTryPeb && pAcqPeb && pRelPeb) {
        pAcqPeb();
        CHECK(pTryPeb() != FALSE, "recursive RtlTryAcquirePebLock failed");
        peb_thread_ctx ctx = { pTryPeb, TRUE };
        HANDLE th = CreateThread(NULL, 0, peb_lock_contend_thread, &ctx, 0, NULL);
        CHECK(th != NULL, "CreateThread failed");
        if (th) {
            WaitForSingleObject(th, 5000);
            CloseHandle(th);
            CHECK(ctx.got == FALSE, "cross-thread RtlTryAcquirePebLock succeeded while locked");
        }
        pRelPeb();
        pRelPeb();
    }

    /* 1g. kernelbase-only export isolation (present on kernelbase.dll, absent on kernel32.dll) */
    const char *kb_only[] = {
        "ConvertAuxiliaryCounterToPerformanceCounter",
        "ConvertPerformanceCounterToAuxiliaryCounter",
        "AccessCheck",
        "AddAce",
    };
    for (size_t i = 0; i < sizeof(kb_only) / sizeof(kb_only[0]); i++) {
        CHECK(GetProcAddress(kb, kb_only[i]) != NULL, "kernelbase missing %s", kb_only[i]);
        CHECK(GetProcAddress(k32, kb_only[i]) == NULL, "kernel32 leaked kernelbase-only %s", kb_only[i]);
    }
}

/* ============================================================================
 * Group 2: netapi32 / logoncli / samcli / srvcli / wkscli
 * ============================================================================ */
static void test_group2_netapi(void)
{
    const struct { const char *dll; const char *sym; } net_dlls[] = {
        { "netapi32.dll", "NetApiBufferFree" },
        { "logoncli.dll", "DsGetDcNameW" },
        { "samcli.dll",   "NetUserEnum" },
        { "srvcli.dll",   "NetServerGetInfo" },
        { "wkscli.dll",   "NetWkstaGetInfo" },
    };
    for (size_t i = 0; i < sizeof(net_dlls) / sizeof(net_dlls[0]); i++) {
        HMODULE m = LoadLibraryA(net_dlls[i].dll);
        CHECK(m != NULL, "LoadLibraryA(%s) failed err=%lu", net_dlls[i].dll, (unsigned long)GetLastError());
        if (m) {
            CHECK(GetProcAddress(m, net_dlls[i].sym) != NULL, "%s missing %s", net_dlls[i].dll, net_dlls[i].sym);
            FreeLibrary(m);
        }
    }

    HMODULE net = LoadLibraryA("netapi32.dll");
    CHECK(net != NULL, "LoadLibraryA(netapi32.dll) failed");
    if (!net) return;

    typedef DWORD (WINAPI *DsRoleGet_fn)(const WCHAR *, int, BYTE **);
    typedef void  (WINAPI *DsRoleFree_fn)(void *);
    typedef DWORD (WINAPI *NetBufFree_fn)(void *);
    typedef DWORD (WINAPI *NetGetInfo_fn)(const WCHAR *, DWORD, BYTE **);
    typedef DWORD (WINAPI *NetUserEnum_fn)(const WCHAR *, DWORD, DWORD, BYTE **, DWORD, DWORD *, DWORD *, DWORD *);
    typedef DWORD (WINAPI *NetLocalGroupEnum_fn)(const WCHAR *, DWORD, BYTE **, DWORD, DWORD *, DWORD *, DWORD_PTR *);

    DsRoleGet_fn pDsRole = (DsRoleGet_fn)gpa(net, "DsRoleGetPrimaryDomainInformation");
    DsRoleFree_fn pDsFree = (DsRoleFree_fn)gpa(net, "DsRoleFreeMemory");
    NetBufFree_fn pFree = (NetBufFree_fn)gpa(net, "NetApiBufferFree");
    NetGetInfo_fn pWksta = (NetGetInfo_fn)gpa(net, "NetWkstaGetInfo");
    NetGetInfo_fn pSrv = (NetGetInfo_fn)gpa(net, "NetServerGetInfo");
    NetUserEnum_fn pUserEnum = (NetUserEnum_fn)gpa(net, "NetUserEnum");
    NetLocalGroupEnum_fn pGrpEnum = (NetLocalGroupEnum_fn)gpa(net, "NetLocalGroupEnum");
    CHECK(pDsRole && pDsFree && pFree && pWksta && pSrv && pUserEnum && pGrpEnum, "netapi32 exports missing");

    if (pDsRole && pDsFree) {
        BYTE *buf = NULL;
        CHECK(pDsRole(NULL, 1, NULL) == ERROR_INVALID_PARAMETER, "DsRole(NULL buf)");
        CHECK(pDsRole(NULL, 0, &buf) == ERROR_INVALID_PARAMETER, "DsRole(level=0)");
        CHECK(pDsRole(NULL, 99, &buf) == ERROR_INVALID_PARAMETER, "DsRole(level=99)");
        for (int lvl = 1; lvl <= 3; lvl++) {
            buf = NULL;
            DWORD r = pDsRole(NULL, lvl, &buf);
            CHECK(r == ERROR_SUCCESS && buf != NULL, "DsRole(level=%d) got %lu", lvl, (unsigned long)r);
            if (buf) pDsFree(buf);
        }
    }

    if (pWksta && pFree) {
        BYTE *buf = NULL;
        CHECK(pWksta(NULL, 100, NULL) == ERROR_INVALID_PARAMETER, "NetWkstaGetInfo(NULL buf)");
        CHECK(pWksta(NULL, 999, &buf) == ERROR_INVALID_LEVEL, "NetWkstaGetInfo(level=999)");
        DWORD r = pWksta(L"\\\\nonexistent_srv_749_xyz", 100, &buf);
        CHECK(r != ERROR_SUCCESS, "NetWkstaGetInfo(bad server) unexpectedly succeeded");
        if (buf) { pFree(buf); buf = NULL; }
        r = pWksta(NULL, 100, &buf);
        CHECK(r == ERROR_SUCCESS && buf != NULL, "NetWkstaGetInfo(100) got %lu", (unsigned long)r);
        if (buf) pFree(buf);
    }

    if (pSrv && pFree) {
        BYTE *buf = NULL;
        CHECK(pSrv(NULL, 100, NULL) == ERROR_INVALID_PARAMETER, "NetServerGetInfo(NULL buf)");
        CHECK(pSrv(NULL, 999, &buf) == ERROR_INVALID_LEVEL, "NetServerGetInfo(level=999)");
        DWORD r = pSrv(L"\\\\nonexistent_srv_749_xyz", 100, &buf);
        CHECK(r != ERROR_SUCCESS, "NetServerGetInfo(bad server) unexpectedly succeeded");
        if (buf) { pFree(buf); buf = NULL; }
        r = pSrv(NULL, 101, &buf);
        CHECK(r == ERROR_SUCCESS && buf != NULL, "NetServerGetInfo(101) got %lu", (unsigned long)r);
        if (buf) pFree(buf);
    }

    if (pUserEnum && pFree) {
        BYTE *buf = NULL;
        DWORD rd = 0, tot = 0;
        CHECK(pUserEnum(NULL, 0, 0, NULL, (DWORD)-1, &rd, &tot, NULL) == ERROR_INVALID_PARAMETER,
              "NetUserEnum(NULL buf)");
        CHECK(pUserEnum(NULL, 999, 0, &buf, (DWORD)-1, &rd, &tot, NULL) == ERROR_INVALID_LEVEL,
              "NetUserEnum(level=999)");
        DWORD r = pUserEnum(NULL, 0, 0, &buf, (DWORD)-1, &rd, &tot, NULL);
        CHECK(r == ERROR_SUCCESS && buf != NULL, "NetUserEnum(0) got %lu", (unsigned long)r);
        if (buf) pFree(buf);
    }

    if (pGrpEnum && pFree) {
        BYTE *buf = NULL;
        DWORD rd = 0, tot = 0;
        CHECK(pGrpEnum(NULL, 0, NULL, (DWORD)-1, &rd, &tot, NULL) == ERROR_INVALID_PARAMETER,
              "NetLocalGroupEnum(NULL buf)");
        CHECK(pGrpEnum(NULL, 999, &buf, (DWORD)-1, &rd, &tot, NULL) == ERROR_INVALID_LEVEL,
              "NetLocalGroupEnum(level=999)");
        DWORD r = pGrpEnum(NULL, 0, &buf, (DWORD)-1, &rd, &tot, NULL);
        CHECK(r == ERROR_SUCCESS && buf != NULL, "NetLocalGroupEnum(0) got %lu", (unsigned long)r);
        if (buf) pFree(buf);
    }
    FreeLibrary(net);
}

/* ============================================================================
 * Group 3: bcrypt / ncrypt / crypt32 / wintrust / secur32
 * ============================================================================ */
typedef struct { ULONG_PTR dwLower, dwUpper; } SECHANDLE_;
typedef struct {
    DWORD cbStruct;
    void *pWintrustData;
    BOOL fOpenedFile;
    HWND hWndParent;
    GUID *pgActionID;
    ULONG_PTR hProv;
    DWORD dwError;
    DWORD dwRegSecuritySettings;
    DWORD dwRegPolicySettings;
    void *psPfns;
    DWORD cdwTrustStepErrors;
    DWORD *padwTrustStepErrors;
    DWORD chStores;
    void *pahStores;
    DWORD dwEncoding;
    void *hMsg;
    DWORD csSigners;
    void *pasSigners;
    DWORD csProvPrivData;
    void *pasProvPrivData;
    DWORD dwSubjectChoice;
    void *pPDSip;
    char *pszUsageOID;
    BOOL fRecallWithState;
    FILETIME sftSystemTime;
    char *pszCTLSignerUsageOID;
    DWORD dwProvFlags;
    DWORD dwFinalError;
    void *pRequestUsage;
    DWORD dwTrustPubSettings;
    DWORD dwUIStateFlags;
} PROV_DATA_749;

static void test_group3_crypto_security(void)
{
    /* 3a. BCryptEncrypt OAEP NULL padding */
    HMODULE bc = LoadLibraryA("bcrypt.dll");
    CHECK(bc != NULL, "LoadLibraryA(bcrypt.dll) failed");
    if (bc) {
        typedef NTSTATUS (WINAPI *BOpen_fn)(void **, const WCHAR *, const WCHAR *, ULONG);
        typedef NTSTATUS (WINAPI *BClose_fn)(void *, ULONG);
        typedef NTSTATUS (WINAPI *BGenPair_fn)(void *, void **, ULONG, ULONG);
        typedef NTSTATUS (WINAPI *BFinPair_fn)(void *, ULONG);
        typedef NTSTATUS (WINAPI *BDestKey_fn)(void *);
        typedef NTSTATUS (WINAPI *BEnc_fn)(void *, BYTE *, ULONG, void *, BYTE *, ULONG, BYTE *, ULONG, ULONG *, ULONG);

        BOpen_fn pOpen = (BOpen_fn)gpa(bc, "BCryptOpenAlgorithmProvider");
        BClose_fn pClose = (BClose_fn)gpa(bc, "BCryptCloseAlgorithmProvider");
        BGenPair_fn pGen = (BGenPair_fn)gpa(bc, "BCryptGenerateKeyPair");
        BFinPair_fn pFin = (BFinPair_fn)gpa(bc, "BCryptFinalizeKeyPair");
        BDestKey_fn pDest = (BDestKey_fn)gpa(bc, "BCryptDestroyKey");
        BEnc_fn pEnc = (BEnc_fn)gpa(bc, "BCryptEncrypt");
        CHECK(pOpen && pClose && pGen && pFin && pDest && pEnc, "bcrypt exports missing");
        if (pOpen && pClose && pGen && pFin && pDest && pEnc) {
            BYTE in[16] = {1,2,3,4}, out[256] = {0};
            ULONG cb = 0;
            CHECK(pEnc(NULL, in, sizeof(in), NULL, NULL, 0, out, sizeof(out), &cb, 0) == ST_INVALID_HANDLE,
                  "BCryptEncrypt(NULL key)");

            void *alg = NULL, *key = NULL;
            NTSTATUS st = pOpen(&alg, L"RSA", NULL, 0);
            CHECK(st == ST_SUCCESS && alg, "BCryptOpenAlgorithmProvider(RSA) 0x%08lx", (unsigned long)st);
            if (alg) {
                st = pGen(alg, &key, 1024, 0);
                CHECK(st == ST_SUCCESS && key, "BCryptGenerateKeyPair(1024) 0x%08lx", (unsigned long)st);
                if (key) {
                    st = pFin(key, 0);
                    CHECK(st == ST_SUCCESS, "BCryptFinalizeKeyPair 0x%08lx", (unsigned long)st);
                    /* OAEP (flag=4) with NULL padding: size query succeeds, actual encrypt -> INVALID_PARAMETER */
                    cb = 0;
                    st = pEnc(key, in, sizeof(in), NULL, NULL, 0, NULL, 0, &cb, 4 /* BCRYPT_PAD_OAEP */);
                    CHECK(st == ST_SUCCESS && cb == 128, "BCryptEncrypt OAEP NULL pad size-query got 0x%08lx cb=%lu",
                          (unsigned long)st, (unsigned long)cb);
                    st = pEnc(key, in, sizeof(in), NULL, NULL, 0, out, sizeof(out), &cb, 4 /* BCRYPT_PAD_OAEP */);
                    CHECK(st == ST_INVALID_PARAMETER, "BCryptEncrypt OAEP NULL pad encrypt got 0x%08lx", (unsigned long)st);
                    pDest(key);
                }
                pClose(alg, 0);
            }
        }
        FreeLibrary(bc);
    }

    /* 3b. NCryptCreatePersistedKey */
    HMODULE nc = LoadLibraryA("ncrypt.dll");
    CHECK(nc != NULL, "LoadLibraryA(ncrypt.dll) failed");
    if (nc) {
        typedef LONG (WINAPI *NOpen_fn)(ULONG_PTR *, const WCHAR *, DWORD);
        typedef LONG (WINAPI *NCreate_fn)(ULONG_PTR, ULONG_PTR *, const WCHAR *, const WCHAR *, DWORD, DWORD);
        typedef LONG (WINAPI *NFree_fn)(ULONG_PTR);
        NOpen_fn pOpen = (NOpen_fn)gpa(nc, "NCryptOpenStorageProvider");
        NCreate_fn pCreate = (NCreate_fn)gpa(nc, "NCryptCreatePersistedKey");
        NFree_fn pFree = (NFree_fn)gpa(nc, "NCryptFreeObject");
        CHECK(pOpen && pCreate && pFree, "ncrypt exports missing");
        if (pOpen && pCreate && pFree) {
            ULONG_PTR prov = 0, key = 0;
            CHECK(pCreate(0, &key, L"AES", NULL, 0, 0) == (LONG)NTE_INVALID_HANDLE_, "NCryptCreate(prov=0)");
            LONG st = pOpen(&prov, L"Microsoft Software Key Storage Provider", 0);
            CHECK(st == ERROR_SUCCESS && prov, "NCryptOpenStorageProvider 0x%08lx", (unsigned long)st);
            if (prov) {
                /* Windows NCryptCreatePersistedKey returns HRESULT_FROM_WIN32(RPC_X_NULL_REF_POINTER) = 0x800706F4 for NULL ref params */
                CHECK(pCreate(prov, NULL, L"AES", NULL, 0, 0) == (LONG)0x800706F4, "NCryptCreate(NULL out)");
                CHECK(pCreate(prov, &key, NULL, NULL, 0, 0) == (LONG)0x800706F4, "NCryptCreate(NULL alg)");
                CHECK(pCreate(prov, &key, L"BOGUS_ALG_749", NULL, 0, 0) == (LONG)NTE_NOT_SUPPORTED_, "NCryptCreate(bogus alg)");
                CHECK(pCreate(prov, &key, L"AES", NULL, 0, 0x00010000) == (LONG)NTE_BAD_FLAGS_, "NCryptCreate(bad flags)");
                key = 0;
                st = pCreate(prov, &key, L"AES", NULL, 0, 0);
                CHECK(st == ERROR_SUCCESS && key, "NCryptCreate(AES) 0x%08lx", (unsigned long)st);
                if (key) pFree(key);
                key = 0;
                st = pCreate(prov, &key, L"3DES", NULL, 0, 0);
                CHECK(st == ERROR_SUCCESS && key, "NCryptCreate(3DES) 0x%08lx", (unsigned long)st);
                if (key) pFree(key);
                pFree(prov);
            }
        }
        FreeLibrary(nc);
    }

    /* 3c. wintrust: CryptCATAdminAcquireContext(2), WintrustRemoveActionID, SoftpubInitialize */
    HMODULE wt = LoadLibraryA("wintrust.dll");
    CHECK(wt != NULL, "LoadLibraryA(wintrust.dll) failed");
    if (wt) {
        typedef BOOL (WINAPI *CatAcq_fn)(void **, const GUID *, DWORD);
        typedef BOOL (WINAPI *CatAcq2_fn)(void **, const GUID *, const WCHAR *, const void *, DWORD);
        typedef BOOL (WINAPI *CatRel_fn)(void *, DWORD);
        typedef BOOL (WINAPI *WtRem_fn)(GUID *);
        typedef LONG (WINAPI *SoftInit_fn)(PROV_DATA_749 *);

        CatAcq_fn pCat = (CatAcq_fn)gpa(wt, "CryptCATAdminAcquireContext");
        CatAcq2_fn pCat2 = (CatAcq2_fn)gpa(wt, "CryptCATAdminAcquireContext2");
        CatRel_fn pCatRel = (CatRel_fn)gpa(wt, "CryptCATAdminReleaseContext");
        WtRem_fn pRem = (WtRem_fn)gpa(wt, "WintrustRemoveActionID");
        SoftInit_fn pSoft = (SoftInit_fn)gpa(wt, "SoftpubInitialize");
        CHECK(pCat && pCat2 && pCatRel && pRem && pSoft, "wintrust exports missing");
        if (pCat && pCat2 && pCatRel) {
            void *hcat = NULL;
            SetLastError(0);
            CHECK(!pCat(NULL, NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "CatAcq(NULL)");
            SetLastError(0);
            CHECK(!pCat(&hcat, NULL, 1) && GetLastError() == ERROR_INVALID_PARAMETER, "CatAcq(bad flags)");
            SetLastError(0);
            CHECK(!pCat2(&hcat, NULL, L"BOGUS_HASH_749", NULL, 0) && GetLastError() == NTE_BAD_ALGID_,
                  "CatAcq2(bad alg) err=0x%08lx", (unsigned long)GetLastError());
            CHECK(pCat(&hcat, NULL, 0) && hcat != NULL, "CatAcq(valid)");
            if (hcat) pCatRel(hcat, 0);
        }
        if (pRem) {
            /* Windows WintrustRemoveActionID(NULL) returns TRUE with LastError == ERROR_INVALID_PARAMETER */
            SetLastError(0);
            CHECK(pRem(NULL) == TRUE && GetLastError() == ERROR_INVALID_PARAMETER,
                  "WintrustRemoveActionID(NULL) err=%lu", (unsigned long)GetLastError());
        }
        if (pSoft) {
            g_749_tid = GetCurrentThreadId();
            PVOID veh749 = AddVectoredExceptionHandler(1, w749_veh);
            g_749_av_code = 0;
            if (setjmp(g_749_jb) == 0) { g_749_av_armed = 1; (void)pSoft(NULL); g_749_av_armed = 0; }
            if (veh749) RemoveVectoredExceptionHandler(veh749);
            CHECK(g_749_av_code == EXCEPTION_ACCESS_VIOLATION, "SoftpubInitialize(NULL) -> AV");
            PROV_DATA_749 pd;
            memset(&pd, 0, sizeof(pd));
            pd.cbStruct = sizeof(pd);
            CHECK(pSoft(&pd) == HR_FALSE, "SoftpubInitialize(NULL errs) got 0x%08lx", (unsigned long)pSoft(&pd));
            DWORD errs[40];
            memset(errs, 0, sizeof(errs));
            pd.cdwTrustStepErrors = 40;
            pd.padwTrustStepErrors = errs;
            CHECK(pSoft(&pd) == HR_OK, "SoftpubInitialize(zero errs) got 0x%08lx", (unsigned long)pSoft(&pd));
            errs[30 /* TRUSTERROR_STEP_FINAL_WVTINIT */] = 1;
            CHECK(pSoft(&pd) == HR_FALSE, "SoftpubInitialize(nonzero init err)");
        }
        FreeLibrary(wt);
    }

    /* 3d. secur32: QuerySecurityPackageInfoA & QueryCredentialsAttributesA on Kerberos */
    HMODULE sec = LoadLibraryA("secur32.dll");
    CHECK(sec != NULL, "LoadLibraryA(secur32.dll) failed");
    if (sec) {
        typedef LONG (WINAPI *QSP_fn)(char *, void **);
        typedef LONG (WINAPI *FCB_fn)(void *);
        typedef LONG (WINAPI *Acq_fn)(char *, char *, ULONG, void *, void *, void *, void *, SECHANDLE_ *, LARGE_INTEGER *);
        typedef LONG (WINAPI *QCA_fn)(SECHANDLE_ *, ULONG, void *);
        typedef LONG (WINAPI *FreeC_fn)(SECHANDLE_ *);

        QSP_fn pQSP = (QSP_fn)gpa(sec, "QuerySecurityPackageInfoA");
        FCB_fn pFCB = (FCB_fn)gpa(sec, "FreeContextBuffer");
        Acq_fn pAcq = (Acq_fn)gpa(sec, "AcquireCredentialsHandleA");
        QCA_fn pQCA = (QCA_fn)gpa(sec, "QueryCredentialsAttributesA");
        FreeC_fn pFreeC = (FreeC_fn)gpa(sec, "FreeCredentialsHandle");
        CHECK(pQSP && pFCB && pAcq && pQCA && pFreeC, "secur32 exports missing");
        if (pQSP && pFCB) {
            void *info = NULL;
            LONG st = pQSP((char *)"Kerberos", &info);
            CHECK(st == SEC_E_OK_ && info != NULL, "QuerySecurityPackageInfoA(Kerberos) 0x%08lx", (unsigned long)st);
            if (info) pFCB(info);
            info = NULL;
            st = pQSP((char *)"NoSuchPackage749", &info);
            CHECK(st == SEC_E_SECPKG_NOT_FOUND_, "QuerySecurityPackageInfoA(unknown) 0x%08lx", (unsigned long)st);
        }
        if (pAcq && pQCA && pFreeC) {
            SECHANDLE_ bad = { 0, 0 };
            DWORD prot = 0;
            CHECK(pQCA(&bad, 0x58, &prot) == SEC_E_INVALID_HANDLE_, "QCA(bad handle)");
            SECHANDLE_ cred = { 0, 0 };
            LARGE_INTEGER exp;
            LONG st = pAcq(NULL, (char *)"Kerberos", 2 /* SECPKG_CRED_OUTBOUND */, NULL, NULL, NULL, NULL, &cred, &exp);
            CHECK(st == SEC_E_OK_, "AcquireCredentialsHandleA(Kerberos) 0x%08lx", (unsigned long)st);
            if (st == SEC_E_OK_) {
                st = pQCA(&cred, 0x58 /* SECPKG_ATTR_SUPPORTED_PROTOCOLS */, &prot);
                CHECK(st == SEC_E_UNSUPPORTED_FUNCTION_, "QCA(Kerberos, SUPPORTED_PROTOCOLS) got 0x%08lx", (unsigned long)st);
                pFreeC(&cred);
            }
        }
        FreeLibrary(sec);
    }

    /* 3e. advapi32: CryptImportKey RC2 key length errors */
    HMODULE adv = LoadLibraryA("advapi32.dll");
    CHECK(adv != NULL, "LoadLibraryA(advapi32.dll) failed");
    if (adv) {
        typedef BOOL (WINAPI *CAcq_fn)(ULONG_PTR *, const WCHAR *, const WCHAR *, DWORD, DWORD);
        typedef BOOL (WINAPI *CRel_fn)(ULONG_PTR, DWORD);
        typedef BOOL (WINAPI *CImp_fn)(ULONG_PTR, const BYTE *, DWORD, ULONG_PTR, DWORD, ULONG_PTR *);
        typedef BOOL (WINAPI *CDest_fn)(ULONG_PTR);
        CAcq_fn pAcq = (CAcq_fn)gpa(adv, "CryptAcquireContextW");
        CRel_fn pRel = (CRel_fn)gpa(adv, "CryptReleaseContext");
        CImp_fn pImp = (CImp_fn)gpa(adv, "CryptImportKey");
        CDest_fn pDest = (CDest_fn)gpa(adv, "CryptDestroyKey");
        CHECK(pAcq && pRel && pImp && pDest, "advapi32 CryptoAPI exports missing");
        if (pAcq && pRel && pImp && pDest) {
            ULONG_PTR prov = 0, hkey = 0;
            CHECK(pAcq(&prov, NULL, NULL, 24 /* PROV_RSA_AES */, 0xF0000000u /* CRYPT_VERIFYCONTEXT */),
                  "CryptAcquireContextW failed err=0x%08lx", (unsigned long)GetLastError());
            if (prov) {
                /* PLAINTEXTKEYBLOB header: bType=8, bVersion=2, reserved=0, aiKeyAlg=CALG_RC2(0x6602), dwKeySize */
                BYTE blob[12 + 20];
                memset(blob, 0, sizeof(blob));
                blob[0] = 8; blob[1] = 2;
                DWORD alg = 0x00006602; /* CALG_RC2 */
                memcpy(blob + 4, &alg, 4);
                /* Truncated blob (< 12 bytes) -> ERROR_INVALID_PARAMETER / NTE_BAD_DATA */
                SetLastError(0);
                CHECK(!pImp(prov, blob, 8, 0, 0, &hkey) &&
                      (GetLastError() == ERROR_INVALID_PARAMETER || GetLastError() == NTE_BAD_DATA_ || GetLastError() == NTE_BAD_LEN_),
                      "CryptImportKey(truncated RC2) err=0x%08lx", (unsigned long)GetLastError());
                /* Invalid RC2 key length (17 bytes > 128-bit max without CRYPT_IPSEC_HMAC_KEY) -> NTE_BAD_DATA / NTE_BAD_LEN */
                DWORD klen = 17;
                memcpy(blob + 8, &klen, 4);
                SetLastError(0);
                CHECK(!pImp(prov, blob, 12 + 17, 0, 0, &hkey) &&
                      (GetLastError() == NTE_BAD_DATA_ || GetLastError() == NTE_BAD_LEN_),
                      "CryptImportKey(17-byte RC2) err=0x%08lx", (unsigned long)GetLastError());
                /* Valid 16-byte RC2 key succeeds */
                klen = 16;
                memcpy(blob + 8, &klen, 4);
                hkey = 0;
                CHECK(pImp(prov, blob, 12 + 16, 0, 0, &hkey) && hkey != 0,
                      "CryptImportKey(16-byte RC2) err=0x%08lx", (unsigned long)GetLastError());
                if (hkey) pDest(hkey);
                pRel(prov, 0);
            }
        }
        FreeLibrary(adv);
    }
}

/* ============================================================================
 * Group 4: ole32 / propsys / d3dcompiler_47 / cabinet / msacm32 / version /
 *          credui / virtdisk / wevtapi
 * ============================================================================ */
typedef struct IStream_v {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Read)(void *, void *, ULONG, ULONG *);
    HRESULT (WINAPI *Write)(void *, const void *, ULONG, ULONG *);
    HRESULT (WINAPI *Seek)(void *, LARGE_INTEGER, DWORD, ULARGE_INTEGER *);
    HRESULT (WINAPI *SetSize)(void *, ULARGE_INTEGER);
    HRESULT (WINAPI *CopyTo)(void *, void *, ULARGE_INTEGER, ULARGE_INTEGER *, ULARGE_INTEGER *);
} IStream_v;
typedef struct { const IStream_v *lpVtbl; } IStream_c;

typedef struct IMoniker_v {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *GetClassID, *IsDirty, *Load, *Save, *GetSizeMax;
    void *BindToObject, *BindToStorage, *Reduce, *ComposeWith, *Enum, *IsEqual, *Hash, *IsRunning, *GetTimeOfLastChange, *Inverse;
    HRESULT (WINAPI *CommonPrefixWith)(void *, void *, void **);
} IMoniker_v;
typedef struct { const IMoniker_v *lpVtbl; } IMoniker_c;

typedef struct {
    WORD vt;
    WORD r1, r2, r3;
    union {
        SHORT boolVal;
        WCHAR *pwszVal;
        struct { ULONG cbSize; BYTE *pBlobData; } blob;
    };
} PV_749;

typedef struct { int erfOper, erfType; BOOL fError; } ERF_749;
static void * __cdecl fdi_alloc(ULONG cb) { return malloc(cb); }
static void   __cdecl fdi_free(void *p)   { free(p); }

typedef struct {
    WORD wFormatTag, nChannels;
    DWORD nSamplesPerSec, nAvgBytesPerSec;
    WORD nBlockAlign, wBitsPerSample, cbSize;
} WFX_749;

static void test_group4_com_media_storage(void)
{
    /* 4a. ole32: CreateStreamOnHGlobal + MonikerCommonPrefixWith + PSRefreshPropertySchema (uninit vs init) */
    HMODULE ole = LoadLibraryA("ole32.dll");
    HMODULE ps = LoadLibraryA("propsys.dll");
    CHECK(ole && ps, "ole32/propsys load failed");
    if (ole && ps) {
        typedef HRESULT (WINAPI *CoInitEx_fn)(void *, DWORD);
        typedef void    (WINAPI *CoUninit_fn)(void);
        typedef HRESULT (WINAPI *CreateStm_fn)(HGLOBAL, BOOL, IStream_c **);
        typedef HRESULT (WINAPI *CreateItemMk_fn)(const WCHAR *, const WCHAR *, IMoniker_c **);
        typedef HRESULT (WINAPI *PSRefresh_fn)(void);
        typedef HRESULT (WINAPI *PSFromObj_fn)(void *, DWORD, const GUID *, void **);
        typedef HRESULT (WINAPI *PVToBool_fn)(const PV_749 *, BOOL *);

        CoInitEx_fn pCoInit = (CoInitEx_fn)gpa(ole, "CoInitializeEx");
        CoUninit_fn pCoUninit = (CoUninit_fn)gpa(ole, "CoUninitialize");
        CreateStm_fn pCreateStm = (CreateStm_fn)gpa(ole, "CreateStreamOnHGlobal");
        CreateItemMk_fn pItemMk = (CreateItemMk_fn)gpa(ole, "CreateItemMoniker");
        PSRefresh_fn pPSRef = (PSRefresh_fn)gpa(ps, "PSRefreshPropertySchema");
        PSFromObj_fn pPSObj = (PSFromObj_fn)gpa(ps, "PSCreatePropertyStoreFromObject");
        PVToBool_fn pPVBool = (PVToBool_fn)gpa(ps, "PropVariantToBoolean");
        CHECK(pCoInit && pCoUninit && pCreateStm && pItemMk && pPSRef && pPSObj && pPVBool, "ole32/propsys exports missing");

        /* PSRefreshPropertySchema before CoInitializeEx -> CO_E_NOTINITIALIZED */
        if (pPSRef) {
            HRESULT hr = pPSRef();
            CHECK(hr == HR_CO_E_NOTINITIALIZED, "PSRefreshPropertySchema(uninit) got 0x%08lx", (unsigned long)hr);
        }

        if (pCoInit) CHECK(pCoInit(NULL, 0 /* COINIT_MULTITHREADED */) == HR_OK, "CoInitializeEx failed");

        if (pPSRef) {
            HRESULT hr = pPSRef();
            CHECK(hr == HR_OK, "PSRefreshPropertySchema(init) got 0x%08lx", (unsigned long)hr);
        }
        if (pPSObj) {
            static const GUID IID_IUnk = { 0, 0, 0, { 0xC0,0,0,0,0,0,0,0x46 } };
            void *out = (void *)(uintptr_t)0x1234;
            HRESULT hr = pPSObj(NULL, 0, &IID_IUnk, &out);
            CHECK(hr == HR_POINTER && out == NULL, "PSCreatePropertyStoreFromObject(NULL) got 0x%08lx out=%p",
                  (unsigned long)hr, out);
        }
        if (pPVBool) {
            PV_749 pv;
            memset(&pv, 0, sizeof(pv));
            pv.vt = 31 /* VT_LPWSTR */;
            pv.pwszVal = (WCHAR *)L"not_a_bool_749";
            BOOL b = TRUE;
            HRESULT hr = pPVBool(&pv, &b);
            CHECK(hr == HR_DISP_E_TYPEMISMATCH && b == FALSE, "PropVariantToBoolean(bad str) got 0x%08lx", (unsigned long)hr);
            pv.vt = 11 /* VT_BOOL */;
            pv.boolVal = -1;
            CHECK(pPVBool(&pv, &b) == HR_OK && b == TRUE, "PropVariantToBoolean(TRUE)");
        }

        if (pCreateStm) {
            CHECK(pCreateStm(NULL, TRUE, NULL) == HR_INVALIDARG, "CreateStreamOnHGlobal(NULL out)");
            IStream_c *stm = NULL;
            CHECK(pCreateStm(NULL, TRUE, &stm) == HR_OK && stm != NULL, "CreateStreamOnHGlobal(valid)");
            if (stm) {
                LARGE_INTEGER li;
                ULARGE_INTEGER pos, rd, wr;
                li.QuadPart = -1;
                HRESULT hr = stm->lpVtbl->Seek(stm, li, 0 /* STREAM_SEEK_SET */, &pos);
                CHECK(hr == HR_STG_E_SEEKERROR, "Stream::Seek(-1, SET) got 0x%08lx", (unsigned long)hr);
                li.QuadPart = 0;
                hr = stm->lpVtbl->Seek(stm, li, 99, &pos);
                CHECK(hr == HR_STG_E_INVALIDFUNCTION || hr == HR_STG_E_SEEKERROR,
                      "Stream::Seek(origin=99) got 0x%08lx", (unsigned long)hr);
                /* at EOF (an empty stream) Windows 26100 copies nothing before it looks at the target: S_OK (Sweep Pack 15 stm.copyto.null_dst) */
                ULARGE_INTEGER cb; cb.QuadPart = 16;
                rd.QuadPart = wr.QuadPart = 0xDEADBEEF;
                hr = stm->lpVtbl->CopyTo(stm, NULL, cb, &rd, &wr);
                CHECK(hr == HR_OK && rd.QuadPart == 0 && wr.QuadPart == 0, "Stream::CopyTo(NULL) at EOF got 0x%08lx", (unsigned long)hr);
                stm->lpVtbl->Release(stm);
            }
        }

        if (pItemMk) {
            IMoniker_c *m1 = NULL, *m2 = NULL;
            CHECK(pItemMk(L"!", L"alpha", &m1) == HR_OK && m1, "CreateItemMoniker(alpha)");
            CHECK(pItemMk(L"!", L"beta", &m2) == HR_OK && m2, "CreateItemMoniker(beta)");
            if (m1 && m2) {
                void *pfx = (void *)(uintptr_t)0x1234;
                HRESULT hr = m1->lpVtbl->CommonPrefixWith(m1, NULL, &pfx);
                CHECK((hr == HR_INVALIDARG || hr == HR_MK_E_NOPREFIX) && pfx == NULL,
                      "CommonPrefixWith(NULL) got 0x%08lx", (unsigned long)hr);
                pfx = (void *)(uintptr_t)0x1234;
                hr = m1->lpVtbl->CommonPrefixWith(m1, m2, &pfx);
                CHECK(hr == HR_MK_E_NOPREFIX && pfx == NULL, "CommonPrefixWith(disjoint) got 0x%08lx", (unsigned long)hr);
            }
            if (m1) m1->lpVtbl->Release(m1);
            if (m2) m2->lpVtbl->Release(m2);
        }

        if (pCoUninit) pCoUninit();
    }
    if (ps) FreeLibrary(ps);
    if (ole) FreeLibrary(ole);

    /* 4b. d3dcompiler_47: D3DCreateBlob, D3DGetBlobPart, D3DStripShader, D3DReflect */
    HMODULE d3dc = LoadLibraryA("d3dcompiler_47.dll");
    CHECK(d3dc != NULL, "LoadLibraryA(d3dcompiler_47.dll) failed");
    if (d3dc) {
        typedef HRESULT (WINAPI *CreateBlob_fn)(SIZE_T, void **);
        typedef HRESULT (WINAPI *GetPart_fn)(const void *, SIZE_T, UINT, UINT, void **);
        typedef HRESULT (WINAPI *Strip_fn)(const void *, SIZE_T, UINT, void **);
        typedef HRESULT (WINAPI *Reflect_fn)(const void *, SIZE_T, const GUID *, void **);

        CreateBlob_fn pBlob = (CreateBlob_fn)gpa(d3dc, "D3DCreateBlob");
        GetPart_fn pPart = (GetPart_fn)gpa(d3dc, "D3DGetBlobPart");
        Strip_fn pStrip = (Strip_fn)gpa(d3dc, "D3DStripShader");
        Reflect_fn pRefl = (Reflect_fn)gpa(d3dc, "D3DReflect");
        CHECK(pBlob && pPart && pStrip && pRefl, "d3dcompiler_47 exports missing");
        if (pBlob) {
            HRESULT hr = pBlob(16, NULL);
            CHECK(hr == HR_D3DERR_INVALIDCALL || hr == HR_INVALIDARG, "D3DCreateBlob(NULL) got 0x%08lx", (unsigned long)hr);
            IStream_c *b = NULL;
            hr = pBlob(32, (void **)&b);
            CHECK(hr == HR_OK && b != NULL, "D3DCreateBlob(32) got 0x%08lx", (unsigned long)hr);
            if (b) b->lpVtbl->Release(b);
        }
        static const BYTE junk[16] = { 'B','A','D','!', 0 };
        void *out = NULL;
        if (pPart) {
            HRESULT hr = pPart(NULL, 0, 0, 0, &out);
            CHECK(hr == HR_D3DERR_INVALIDCALL || hr == HR_INVALIDARG || hr == HR_FAIL,
                  "D3DGetBlobPart(NULL) got 0x%08lx", (unsigned long)hr);
            hr = pPart(junk, sizeof(junk), 0, 0, &out);
            CHECK(hr == HR_D3DERR_INVALIDCALL || hr == HR_FAIL || hr == HR_INVALIDARG,
                  "D3DGetBlobPart(junk) got 0x%08lx", (unsigned long)hr);
        }
        if (pStrip) {
            HRESULT hr = pStrip(NULL, 0, 0, &out);
            CHECK(hr == HR_D3DERR_INVALIDCALL || hr == HR_INVALIDARG || hr == HR_FAIL,
                  "D3DStripShader(NULL) got 0x%08lx", (unsigned long)hr);
            hr = pStrip(junk, sizeof(junk), 0, &out);
            CHECK(hr == HR_D3DERR_INVALIDCALL || hr == HR_FAIL || hr == HR_INVALIDARG,
                  "D3DStripShader(junk) got 0x%08lx", (unsigned long)hr);
        }
        if (pRefl) {
            static const GUID IID_Refl = { 0x8d536ca1, 0x0cca, 0x4956, { 0xa8,0x37,0x78,0x69,0x63,0x75,0x55,0x84 } };
            HRESULT hr = pRefl(NULL, 0, &IID_Refl, &out);
            CHECK(hr == HR_D3DERR_INVALIDCALL || hr == HR_INVALIDARG || hr == HR_FAIL,
                  "D3DReflect(NULL) got 0x%08lx", (unsigned long)hr);
            hr = pRefl(junk, sizeof(junk), &IID_Refl, &out);
            CHECK(hr == HR_D3DERR_INVALIDCALL || hr == HR_FAIL || hr == HR_INVALIDARG,
                  "D3DReflect(junk) got 0x%08lx", (unsigned long)hr);
        }
        FreeLibrary(d3dc);
    }

    /* 4c. cabinet: FDICreate (__cdecl!) */
    HMODULE cab = LoadLibraryA("cabinet.dll");
    CHECK(cab != NULL, "LoadLibraryA(cabinet.dll) failed");
    if (cab) {
        typedef void * (__cdecl *FDICreate_fn)(void *, void *, void *, void *, void *, void *, void *, int, ERF_749 *);
        typedef BOOL   (__cdecl *FDIDestroy_fn)(void *);
        FDICreate_fn pFdiCreate = (FDICreate_fn)gpa(cab, "FDICreate");
        FDIDestroy_fn pFdiDestroy = (FDIDestroy_fn)gpa(cab, "FDIDestroy");
        CHECK(pFdiCreate && pFdiDestroy, "cabinet FDI exports missing");
        if (pFdiCreate && pFdiDestroy) {
            ERF_749 erf;
            memset(&erf, 0, sizeof(erf));
            CHECK(pFdiCreate(NULL, (void *)fdi_free, NULL, NULL, NULL, NULL, NULL, -1, &erf) == NULL,
                  "FDICreate(NULL alloc) should fail");
            CHECK(pFdiCreate((void *)fdi_alloc, NULL, NULL, NULL, NULL, NULL, NULL, -1, &erf) == NULL,
                  "FDICreate(NULL free) should fail");
            void *hfdi = pFdiCreate((void *)fdi_alloc, (void *)fdi_free, NULL, NULL, NULL, NULL, NULL, -1, &erf);
            CHECK(hfdi != NULL, "FDICreate(valid alloc/free, NULL I/O) should succeed");
            if (hfdi) CHECK(pFdiDestroy(hfdi) != FALSE, "FDIDestroy failed");
        }
        FreeLibrary(cab);
    }

    /* 4d. credui: CredUIPromptForCredentialsW */
    HMODULE cui = LoadLibraryA("credui.dll");
    CHECK(cui != NULL, "LoadLibraryA(credui.dll) failed");
    if (cui) {
        typedef DWORD (WINAPI *Prompt_fn)(void *, const WCHAR *, void *, DWORD, WCHAR *, ULONG, WCHAR *, ULONG, BOOL *, DWORD);
        Prompt_fn pPrompt = (Prompt_fn)gpa(cui, "CredUIPromptForCredentialsW");
        CHECK(pPrompt != NULL, "CredUIPromptForCredentialsW missing");
        if (pPrompt) {
            WCHAR user[32] = {0}, pass[32] = {0};
            DWORD r = pPrompt(NULL, NULL, NULL, 0, user, 32, pass, 32, NULL, 0);
            CHECK(r == ERROR_INVALID_PARAMETER, "CredUIPrompt(NULL target) got %lu", (unsigned long)r);
            /* CREDUI_FLAGS_ALWAYS_SHOW_UI (0x80) without CREDUI_FLAGS_GENERIC_CREDENTIALS (0x40000) -> ERROR_INVALID_FLAGS */
            r = pPrompt(NULL, L"target749", NULL, 0, user, 32, pass, 32, NULL, 0x80u);
            CHECK(r == ERROR_INVALID_FLAGS, "CredUIPrompt(ALWAYS_SHOW_UI only) got %lu", (unsigned long)r);
            /* CREDUI_FLAGS_SHOW_SAVE_CHECK_BOX (0x40) with NULL pfSave -> ERROR_INVALID_PARAMETER */
            r = pPrompt(NULL, L"target749", NULL, 0, user, 32, pass, 32, NULL, 0x40u);
            CHECK(r == ERROR_INVALID_PARAMETER, "CredUIPrompt(SAVE_CHECK_BOX, NULL pfSave) got %lu", (unsigned long)r);
            r = pPrompt(NULL, L"target749", NULL, 0, NULL, 32, pass, 32, NULL, 0);
            CHECK(r == ERROR_INVALID_PARAMETER, "CredUIPrompt(NULL user) got %lu", (unsigned long)r);
        }
        FreeLibrary(cui);
    }

    /* 4e. virtdisk: OpenVirtualDisk / GetStorageDependencyInformation */
    HMODULE vd = LoadLibraryA("virtdisk.dll");
    CHECK(vd != NULL, "LoadLibraryA(virtdisk.dll) failed");
    if (vd) {
        typedef DWORD (WINAPI *OpenVD_fn)(void *, const WCHAR *, DWORD, DWORD, void *, HANDLE *);
        typedef DWORD (WINAPI *GetDep_fn)(HANDLE, DWORD, ULONG, void *, ULONG *);
        OpenVD_fn pOpenVD = (OpenVD_fn)gpa(vd, "OpenVirtualDisk");
        GetDep_fn pGetDep = (GetDep_fn)gpa(vd, "GetStorageDependencyInformation");
        CHECK(pOpenVD && pGetDep, "virtdisk exports missing");
        if (pOpenVD) {
            HANDLE h = NULL;
            DWORD r = pOpenVD(NULL, NULL, 0, 0, NULL, &h);
            CHECK(r == ERROR_INVALID_PARAMETER, "OpenVirtualDisk(NULL) got %lu", (unsigned long)r);
        }
        if (pGetDep) {
            BYTE buf[64] = {0};
            ULONG used = 0;
            DWORD r = pGetDep(NULL, 0, sizeof(buf), buf, &used);
            CHECK(r == ERROR_INVALID_PARAMETER || r == ERROR_INVALID_HANDLE,
                  "GetStorageDependencyInformation(NULL h) got %lu", (unsigned long)r);
            r = pGetDep(INVALID_HANDLE_VALUE, 0, 0, NULL, &used);
            CHECK(r == ERROR_INVALID_PARAMETER || r == ERROR_INVALID_HANDLE,
                  "GetStorageDependencyInformation(NULL buf) got %lu", (unsigned long)r);
        }
        FreeLibrary(vd);
    }

    /* 4f. msacm32: acmFormatSuggest */
    HMODULE acm = LoadLibraryA("msacm32.dll");
    CHECK(acm != NULL, "LoadLibraryA(msacm32.dll) failed");
    if (acm) {
        typedef DWORD (WINAPI *AcmSug_fn)(HANDLE, void *, void *, DWORD, DWORD);
        AcmSug_fn pSug = (AcmSug_fn)gpa(acm, "acmFormatSuggest");
        CHECK(pSug != NULL, "acmFormatSuggest missing");
        if (pSug) {
            WFX_749 src, dst;
            memset(&src, 0, sizeof(src));
            memset(&dst, 0, sizeof(dst));
            src.wFormatTag = 1; src.nChannels = 2; src.nSamplesPerSec = 44100;
            src.wBitsPerSample = 16; src.nBlockAlign = 4; src.nAvgBytesPerSec = 176400;
            CHECK(pSug(NULL, NULL, &dst, sizeof(dst), 0) == MMSYSERR_INVALPARAM_, "acmFormatSuggest(NULL src)");
            CHECK(pSug(NULL, &src, NULL, sizeof(dst), 0) == MMSYSERR_INVALPARAM_, "acmFormatSuggest(NULL dst)");
            CHECK(pSug((HANDLE)(uintptr_t)0xDEADBEEF, &src, &dst, sizeof(dst), 0) == MMSYSERR_INVALHANDLE_,
                  "acmFormatSuggest(bad handle)");
            CHECK(pSug(NULL, &src, &dst, sizeof(dst), 0x80000000u) == MMSYSERR_INVALFLAG_,
                  "acmFormatSuggest(bad flags)");
            dst.wFormatTag = 0x7777; /* unknown tag with ACM_FORMATSUGGESTF_WFORMATTAG(0x10000) -> MMSYSERR_NODRIVER(6) */
            DWORD r = pSug(NULL, &src, &dst, sizeof(dst), 0x00010000u);
            CHECK(r == 6u /* MMSYSERR_NODRIVER */ || r == ACMERR_NOTPOSSIBLE_,
                  "acmFormatSuggest(unknown tag) got %lu", (unsigned long)r);
            /* Impossible channel count (5ch PCM) with ACM_FORMATSUGGESTF_NCHANNELS(0x20000) -> ACMERR_NOTPOSSIBLE(512) */
            dst = src;
            dst.nChannels = 5;
            r = pSug(NULL, &src, &dst, sizeof(dst), 0x00020000u);
            CHECK(r == ACMERR_NOTPOSSIBLE_, "acmFormatSuggest(5ch PCM) got %lu", (unsigned long)r);
        }
        FreeLibrary(acm);
    }

    /* 4g. version & wevtapi */
    HMODULE ver = LoadLibraryA("version.dll");
    if (ver) {
        typedef DWORD (WINAPI *VerSize_fn)(const WCHAR *, DWORD *);
        VerSize_fn pVS = (VerSize_fn)gpa(ver, "GetFileVersionInfoSizeW");
        CHECK(pVS != NULL, "GetFileVersionInfoSizeW missing");
        if (pVS) {
            DWORD h = 0x55;
            SetLastError(0);
            DWORD sz = pVS(L"C:\\nonexistent_file_749.dll", &h);
            CHECK(sz == 0 && h == 0 && GetLastError() != 0, "GetFileVersionInfoSizeW(missing) sz=%lu err=%lu",
                  (unsigned long)sz, (unsigned long)GetLastError());
        }
        FreeLibrary(ver);
    }
    HMODULE wev = LoadLibraryA("wevtapi.dll");
    if (wev) {
        typedef BOOL (WINAPI *EvtClose_fn)(HANDLE);
        typedef HANDLE (WINAPI *EvtOpenCh_fn)(HANDLE, const WCHAR *, DWORD);
        EvtClose_fn pClose = (EvtClose_fn)gpa(wev, "EvtClose");
        EvtOpenCh_fn pOpenCh = (EvtOpenCh_fn)gpa(wev, "EvtOpenChannelConfig");
        CHECK(pClose && pOpenCh, "wevtapi exports missing");
        if (pClose) {
            SetLastError(0);
            CHECK(!pClose(NULL) && GetLastError() == ERROR_INVALID_HANDLE,
                  "EvtClose(NULL) err=%lu", (unsigned long)GetLastError());
        }
        if (pOpenCh) {
            SetLastError(0);
            HANDLE hc = pOpenCh(NULL, L"NoSuchChannel_749_XYZ", 0);
            CHECK(hc == NULL && GetLastError() != 0, "EvtOpenChannelConfig(missing) err=%lu",
                  (unsigned long)GetLastError());
        }
        FreeLibrary(wev);
    }
}

int main(void)
{
    test_group1_ntdll_kernelbase();
    test_group2_netapi();
    test_group3_crypto_security();
    test_group4_com_media_storage();

    if (g_fails) {
        fprintf(stderr, "WIN26100_ERRCODES_749 FAILED: %d/%d checks failed\n", g_fails, g_checks);
        return 1;
    }
    printf("WIN26100_ERRCODES_749 OK (%d checks)\n", g_checks);
    return 0;
}
