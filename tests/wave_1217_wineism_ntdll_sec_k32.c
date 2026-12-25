/*
 * Wave 1217: Win11 26100 Wineism burn-down regression test (ntdll, secur32, kernel32).
 * Pins every behavioral Wineism fixed against tests/conformance/windows-26100-x86_64.tsv:
 *   1. ntdll:om (34 lines): NtCreate/NtOpen/NtDuplicateToken probe *out for writeability
 *      (STATUS_ACCESS_VIOLATION on bad ptr) but leave *out untouched on failure.
 *   2. ntdll:pipe (5 lines) & kernel32:pipe (3 lines):
 *      - NtCreateNamedPipeFile without FILE_READ_DATA|FILE_WRITE_DATA is not auto-listening
 *        until FSCTL_PIPE_LISTEN (client open -> ERROR_PIPE_BUSY).
 *      - Overlapped server named pipes start non-signaled until an I/O completes.
 *   3. ntdll:directory (1 line): NtQueryDirectoryFile on a regular file writes io.Status.
 *   4. ntdll:virtual (1 line): NtAllocateVirtualMemory(zero_bits=20, MEM_TOP_DOWN) -> STATUS_CONFLICTING_ADDRESSES.
 *   5. secur32:schannel (34 lines): TLS 1.0/1.1/SSL3 disabled by default (SEC_E_ALGORITHM_MISMATCH);
 *      SCH_CRED_V3 -> SEC_E_UNKNOWN_CREDENTIALS; TLS 1.2/1.3 & TLS1_X still succeed.
 *   6. kernel32:console (4 lines): CreateFileW("CON", ..., TRUNCATE_EXISTING) fails with
 *      ERROR_INVALID_PARAMETER; VerifyConsoleIoHandle returns FALSE without touching LastError;
 *      GetConsoleFontSize ignores out-of-range font index without touching LastError.
 *   7. kernel32:loader (1 line + 2 BUG fixes): NtQuerySection(SectionImageInformation) sets
 *      ImageDynamicallyRelocated when IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE is set.
 */
#define SECURITY_WIN32
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <winternl.h>
#include <security.h>
#include <schannel.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); g_fail++; } \
} while (0)

#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS ((NTSTATUS)0x00000000L)
#endif
#ifndef STATUS_ACCESS_VIOLATION
#define STATUS_ACCESS_VIOLATION ((NTSTATUS)0xC0000005L)
#endif
#ifndef STATUS_INVALID_HANDLE
#define STATUS_INVALID_HANDLE ((NTSTATUS)0xC0000008L)
#endif
#ifndef STATUS_INVALID_PARAMETER
#define STATUS_INVALID_PARAMETER ((NTSTATUS)0xC000000DL)
#endif
#ifndef STATUS_CONFLICTING_ADDRESSES
#define STATUS_CONFLICTING_ADDRESSES ((NTSTATUS)0xC0000018L)
#endif
#ifndef STATUS_NO_MEMORY
#define STATUS_NO_MEMORY ((NTSTATUS)0xC0000017L)
#endif
#ifndef STATUS_INVALID_CID
#define STATUS_INVALID_CID ((NTSTATUS)0xC000000BL)
#endif
#ifndef STATUS_OBJECT_NAME_NOT_FOUND
#define STATUS_OBJECT_NAME_NOT_FOUND ((NTSTATUS)0xC0000034L)
#endif
#ifndef SP_PROT_TLS1_0_CLIENT
#define SP_PROT_TLS1_0_CLIENT 0x00000080
#endif
#ifndef SP_PROT_TLS1_0_SERVER
#define SP_PROT_TLS1_0_SERVER 0x00000040
#endif
#ifndef SP_PROT_TLS1_1_CLIENT
#define SP_PROT_TLS1_1_CLIENT 0x00000200
#endif
#ifndef SP_PROT_TLS1_1_SERVER
#define SP_PROT_TLS1_1_SERVER 0x00000100
#endif
#ifndef SP_PROT_TLS1_2_CLIENT
#define SP_PROT_TLS1_2_CLIENT 0x00000800
#endif
#ifndef SP_PROT_TLS1_2_SERVER
#define SP_PROT_TLS1_2_SERVER 0x00000400
#endif
#ifndef SP_PROT_TLS1_3_CLIENT
#define SP_PROT_TLS1_3_CLIENT 0x00002000
#endif
#ifndef SP_PROT_SSL3_CLIENT
#define SP_PROT_SSL3_CLIENT 0x00000020
#endif
#ifndef SCH_CRED_V3
#define SCH_CRED_V3 3
#endif
#ifndef FSCTL_PIPE_LISTEN
#define FSCTL_PIPE_LISTEN 0x00110008
#endif

typedef struct { ULONG_PTR UniqueProcess; ULONG_PTR UniqueThread; } CID_;

typedef NTSTATUS (WINAPI *pNtCreateEvent_t)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, ULONG, BOOLEAN);
typedef NTSTATUS (WINAPI *pNtOpenEvent_t)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES);
typedef NTSTATUS (WINAPI *pNtCreateMutant_t)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, BOOLEAN);
typedef NTSTATUS (WINAPI *pNtOpenMutant_t)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES);
typedef NTSTATUS (WINAPI *pNtCreateSemaphore_t)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, LONG, LONG);
typedef NTSTATUS (WINAPI *pNtOpenSemaphore_t)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES);
typedef NTSTATUS (WINAPI *pNtCreateTimer_t)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, ULONG);
typedef NTSTATUS (WINAPI *pNtOpenTimer_t)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES);
typedef NTSTATUS (WINAPI *pNtCreateIoCompletion_t)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, ULONG);
typedef NTSTATUS (WINAPI *pNtOpenIoCompletion_t)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES);
typedef NTSTATUS (WINAPI *pNtOpenJobObject_t)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES);
typedef NTSTATUS (WINAPI *pNtCreateDirectoryObject_t)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES);
typedef NTSTATUS (WINAPI *pNtCreateSymbolicLinkObject_t)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PUNICODE_STRING);
typedef NTSTATUS (WINAPI *pNtCreateSection_t)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PLARGE_INTEGER, ULONG, ULONG, HANDLE);
typedef NTSTATUS (WINAPI *pNtCreateNamedPipeFile_t)(PHANDLE, ULONG, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK, ULONG, ULONG, ULONG, ULONG, ULONG, ULONG, ULONG, ULONG, ULONG, PLARGE_INTEGER);
typedef NTSTATUS (WINAPI *pNtOpenFile_t)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK, ULONG, ULONG);
typedef NTSTATUS (WINAPI *pNtOpenProcess_t)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, CID_ *);
typedef NTSTATUS (WINAPI *pNtOpenProcessToken_t)(HANDLE, ACCESS_MASK, PHANDLE);
typedef NTSTATUS (WINAPI *pNtOpenThreadToken_t)(HANDLE, ACCESS_MASK, BOOLEAN, PHANDLE);
typedef NTSTATUS (WINAPI *pNtDuplicateToken_t)(HANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, BOOLEAN, TOKEN_TYPE, PHANDLE);
typedef NTSTATUS (WINAPI *pNtQueryDirectoryFile_t)(HANDLE, HANDLE, PVOID, PVOID, PIO_STATUS_BLOCK, PVOID, ULONG, ULONG, BOOLEAN, PUNICODE_STRING, BOOLEAN);
typedef NTSTATUS (WINAPI *pNtAllocateVirtualMemory_t)(HANDLE, PVOID *, ULONG_PTR, PSIZE_T, ULONG, ULONG);
typedef NTSTATUS (WINAPI *pNtQuerySection_t)(HANDLE, ULONG, PVOID, SIZE_T, PSIZE_T);
typedef NTSTATUS (WINAPI *pNtFsControlFile_t)(HANDLE, HANDLE, PVOID, PVOID, PIO_STATUS_BLOCK, ULONG, PVOID, ULONG, PVOID, ULONG);
typedef NTSTATUS (WINAPI *pNtClose_t)(HANDLE);
typedef VOID (WINAPI *pRtlInitUnicodeString_t)(PUNICODE_STRING, PCWSTR);

static void test_ntdll_om_out_handle_untouched(HMODULE nt)
{
    pNtCreateEvent_t pCE = (pNtCreateEvent_t)(void *)GetProcAddress(nt, "NtCreateEvent");
    pNtOpenEvent_t pOE = (pNtOpenEvent_t)(void *)GetProcAddress(nt, "NtOpenEvent");
    pNtCreateMutant_t pCM = (pNtCreateMutant_t)(void *)GetProcAddress(nt, "NtCreateMutant");
    pNtOpenMutant_t pOM = (pNtOpenMutant_t)(void *)GetProcAddress(nt, "NtOpenMutant");
    pNtCreateSemaphore_t pCS = (pNtCreateSemaphore_t)(void *)GetProcAddress(nt, "NtCreateSemaphore");
    pNtOpenSemaphore_t pOS = (pNtOpenSemaphore_t)(void *)GetProcAddress(nt, "NtOpenSemaphore");
    pNtCreateTimer_t pCT = (pNtCreateTimer_t)(void *)GetProcAddress(nt, "NtCreateTimer");
    pNtOpenTimer_t pOT = (pNtOpenTimer_t)(void *)GetProcAddress(nt, "NtOpenTimer");
    pNtCreateIoCompletion_t pCI = (pNtCreateIoCompletion_t)(void *)GetProcAddress(nt, "NtCreateIoCompletion");
    pNtOpenIoCompletion_t pOI = (pNtOpenIoCompletion_t)(void *)GetProcAddress(nt, "NtOpenIoCompletion");
    pNtOpenJobObject_t pOJ = (pNtOpenJobObject_t)(void *)GetProcAddress(nt, "NtOpenJobObject");
    pNtCreateDirectoryObject_t pCD = (pNtCreateDirectoryObject_t)(void *)GetProcAddress(nt, "NtCreateDirectoryObject");
    pNtCreateSymbolicLinkObject_t pCL = (pNtCreateSymbolicLinkObject_t)(void *)GetProcAddress(nt, "NtCreateSymbolicLinkObject");
    pNtCreateSection_t pCSec = (pNtCreateSection_t)(void *)GetProcAddress(nt, "NtCreateSection");
    pNtCreateNamedPipeFile_t pCNP = (pNtCreateNamedPipeFile_t)(void *)GetProcAddress(nt, "NtCreateNamedPipeFile");
    pNtOpenFile_t pOF = (pNtOpenFile_t)(void *)GetProcAddress(nt, "NtOpenFile");
    pNtOpenProcess_t pOP = (pNtOpenProcess_t)(void *)GetProcAddress(nt, "NtOpenProcess");
    pNtOpenProcessToken_t pOPT = (pNtOpenProcessToken_t)(void *)GetProcAddress(nt, "NtOpenProcessToken");
    pNtOpenThreadToken_t pOTT = (pNtOpenThreadToken_t)(void *)GetProcAddress(nt, "NtOpenThreadToken");
    pNtDuplicateToken_t pDT = (pNtDuplicateToken_t)(void *)GetProcAddress(nt, "NtDuplicateToken");
    pRtlInitUnicodeString_t pInitUS = (pRtlInitUnicodeString_t)(void *)GetProcAddress(nt, "RtlInitUnicodeString");
    pNtClose_t pClose = (pNtClose_t)(void *)GetProcAddress(nt, "NtClose");

    const HANDLE SENTINEL = (HANDLE)(ULONG_PTR)0xdeadbeef;
    HANDLE *BAD_PTR = (HANDLE *)(ULONG_PTR)0xdeadbee0;
    HANDLE h;
    NTSTATUS st;
    UNICODE_STRING us, target;
    OBJECT_ATTRIBUTES oa;
    IO_STATUS_BLOCK iosb;
    LARGE_INTEGER sz, to;

    /* Bad output pointers must still probe and return STATUS_ACCESS_VIOLATION */
    CHECK(pCE(BAD_PTR, GENERIC_ALL, NULL, 1, FALSE) == STATUS_ACCESS_VIOLATION, "NtCreateEvent bad out");
    CHECK(pOE(BAD_PTR, GENERIC_ALL, NULL) == STATUS_ACCESS_VIOLATION, "NtOpenEvent bad out");
    CHECK(pCM(BAD_PTR, GENERIC_ALL, NULL, FALSE) == STATUS_ACCESS_VIOLATION, "NtCreateMutant bad out");
    CHECK(pOM(BAD_PTR, GENERIC_ALL, NULL) == STATUS_ACCESS_VIOLATION, "NtOpenMutant bad out");
    CHECK(pCS(BAD_PTR, GENERIC_ALL, NULL, 1, 2) == STATUS_ACCESS_VIOLATION, "NtCreateSemaphore bad out");
    CHECK(pOS(BAD_PTR, GENERIC_ALL, NULL) == STATUS_ACCESS_VIOLATION, "NtOpenSemaphore bad out");
    CHECK(pCT(BAD_PTR, GENERIC_ALL, NULL, 0) == STATUS_ACCESS_VIOLATION, "NtCreateTimer bad out");
    CHECK(pOT(BAD_PTR, GENERIC_ALL, NULL) == STATUS_ACCESS_VIOLATION, "NtOpenTimer bad out");
    CHECK(pCI(BAD_PTR, GENERIC_ALL, NULL, 0) == STATUS_ACCESS_VIOLATION, "NtCreateIoCompletion bad out");
    CHECK(pOI(BAD_PTR, GENERIC_ALL, NULL) == STATUS_ACCESS_VIOLATION, "NtOpenIoCompletion bad out");
    CHECK(pOJ(BAD_PTR, GENERIC_ALL, NULL) == STATUS_ACCESS_VIOLATION, "NtOpenJobObject bad out");
    CHECK(pOPT(GetCurrentProcess(), TOKEN_QUERY, BAD_PTR) == STATUS_ACCESS_VIOLATION, "NtOpenProcessToken bad out");
    CHECK(pDT((HANDLE)(ULONG_PTR)0xdead, TOKEN_QUERY, NULL, FALSE, TokenPrimary, BAD_PTR) == STATUS_ACCESS_VIOLATION, "NtDuplicateToken bad out");

    /* A failing call keeps *out on x64. WoW64 writes its own handle back, 0 when the call failed; only attributes it cannot
     * convert keep *out (Windows 11 26100 x86: own-tests of these lines) */
    const HANDLE failed = sizeof(void *) == 8 ? SENTINEL : NULL;
    h = SENTINEL; st = pCE(&h, GENERIC_ALL, NULL, 2, FALSE);
    CHECK(st == STATUS_INVALID_PARAMETER && h == failed, "NtCreateEvent st=%lx h=%p", (unsigned long)st, h);

    h = SENTINEL; st = pOE(&h, GENERIC_ALL, NULL);
    CHECK(st == STATUS_INVALID_PARAMETER && h == failed, "NtOpenEvent st=%lx h=%p", (unsigned long)st, h);

    h = SENTINEL; st = pOM(&h, GENERIC_ALL, NULL);
    CHECK(st == STATUS_INVALID_PARAMETER && h == failed, "NtOpenMutant st=%lx h=%p", (unsigned long)st, h);

    h = SENTINEL; st = pCS(&h, GENERIC_ALL, NULL, 2, 1);
    CHECK(st == STATUS_INVALID_PARAMETER && h == failed, "NtCreateSemaphore st=%lx h=%p", (unsigned long)st, h);

    h = SENTINEL; st = pOS(&h, GENERIC_ALL, NULL);
    CHECK(st == STATUS_INVALID_PARAMETER && h == failed, "NtOpenSemaphore st=%lx h=%p", (unsigned long)st, h);

    h = SENTINEL; st = pCT(&h, GENERIC_ALL, NULL, 2);
    CHECK(st != STATUS_SUCCESS && h == failed, "NtCreateTimer st=%lx h=%p", (unsigned long)st, h);

    h = SENTINEL; st = pOT(&h, GENERIC_ALL, NULL);
    CHECK(st == STATUS_INVALID_PARAMETER && h == failed, "NtOpenTimer st=%lx h=%p", (unsigned long)st, h);

    h = SENTINEL; st = pOI(&h, GENERIC_ALL, NULL);
    CHECK(st == STATUS_INVALID_PARAMETER && h == failed, "NtOpenIoCompletion st=%lx h=%p", (unsigned long)st, h);

    h = SENTINEL; st = pOJ(&h, GENERIC_ALL, NULL);
    CHECK(st == STATUS_INVALID_PARAMETER && h == failed, "NtOpenJobObject st=%lx h=%p", (unsigned long)st, h);

    pInitUS(&us, L"\\NonExistentDir1217\\Item");
    InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, NULL, NULL);

    h = SENTINEL; st = pCM(&h, GENERIC_ALL, &oa, FALSE);
    CHECK(st != STATUS_SUCCESS && h == failed, "NtCreateMutant bad path st=%lx h=%p", (unsigned long)st, h);

    OBJECT_ATTRIBUTES bad_oa;
    memset(&bad_oa, 0, sizeof bad_oa);
    bad_oa.Length = 1;
    h = SENTINEL; st = pCI(&h, GENERIC_ALL, &bad_oa, 0);
    CHECK(st == STATUS_INVALID_PARAMETER && h == SENTINEL, "NtCreateIoCompletion bad oa st=%lx h=%p", (unsigned long)st, h);

    h = SENTINEL; st = pCD(&h, GENERIC_ALL, &oa);
    CHECK(st != STATUS_SUCCESS && h == NULL, "NtCreateDirectoryObject bad path st=%lx h=%p", (unsigned long)st, h);   /* on x64 too */

    pInitUS(&target, L"\\Target");
    target.MaximumLength = 0;
    h = SENTINEL; st = pCL(&h, GENERIC_ALL, &oa, &target);
    CHECK(st != STATUS_SUCCESS && h == failed, "NtCreateSymbolicLinkObject st=%lx h=%p", (unsigned long)st, h);

    sz.QuadPart = 4096;
    h = SENTINEL; st = pCSec(&h, SECTION_MAP_WRITE, NULL, &sz, 0x1234, SEC_COMMIT, NULL);
    CHECK(st != STATUS_SUCCESS && h == failed, "NtCreateSection bad prot st=%lx h=%p", (unsigned long)st, h);

    pInitUS(&us, L"\\??\\pipe\\wave_1217_no_such_pipe");
    InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, NULL, NULL);
    h = SENTINEL; st = pOF(&h, GENERIC_READ, &oa, &iosb, FILE_SHARE_READ | FILE_SHARE_WRITE, 0);
    CHECK(st != STATUS_SUCCESS && h == failed, "NtOpenFile missing st=%lx h=%p", (unsigned long)st, h);

    to.QuadPart = -10000000LL;
    pInitUS(&us, L"\\??\\pipe\\wave_1217_bad_np");
    InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, NULL, NULL);
    h = SENTINEL;
    st = pCNP(&h, GENERIC_READ | GENERIC_WRITE, &oa, &iosb, 0 /* invalid share */, 2, 0, 0, 0, 0, 1, 256, 256, &to);
    CHECK(st != STATUS_SUCCESS && h == failed, "NtCreateNamedPipeFile fail st=%lx h=%p", (unsigned long)st, h);

    CID_ cid = { (ULONG_PTR)0xdeadbeef, (ULONG_PTR)0xdeadbeef };
    InitializeObjectAttributes(&oa, NULL, 0, NULL, NULL);
    h = SENTINEL; st = pOP(&h, PROCESS_QUERY_LIMITED_INFORMATION, &oa, &cid);
    CHECK(st == STATUS_INVALID_CID && h == failed, "NtOpenProcess invalid cid st=%lx h=%p", (unsigned long)st, h);

    h = SENTINEL; st = pOPT((HANDLE)(ULONG_PTR)0xdead, TOKEN_QUERY, &h);
    CHECK(st == STATUS_INVALID_HANDLE && h == failed, "NtOpenProcessToken bad h st=%lx h=%p", (unsigned long)st, h);

    h = SENTINEL; st = pOTT((HANDLE)(ULONG_PTR)0xdead, TOKEN_QUERY, TRUE, &h);
    CHECK(st == STATUS_INVALID_HANDLE && h == failed, "NtOpenThreadToken bad h st=%lx h=%p", (unsigned long)st, h);

    h = SENTINEL; st = pDT((HANDLE)(ULONG_PTR)0xdead, TOKEN_QUERY, NULL, FALSE, TokenPrimary, &h);
    CHECK(st == STATUS_INVALID_HANDLE && h == failed, "NtDuplicateToken bad h st=%lx h=%p", (unsigned long)st, h);

    /* Sanity: valid creation still writes a real handle */
    h = SENTINEL; st = pCE(&h, GENERIC_ALL, NULL, 1, FALSE);
    CHECK(st == STATUS_SUCCESS && h != NULL && h != SENTINEL, "NtCreateEvent valid st=%lx h=%p", (unsigned long)st, h);
    if (st == STATUS_SUCCESS) pClose(h);
}

static void test_pipe_wineisms(HMODULE nt)
{
    pNtCreateNamedPipeFile_t pCNP = (pNtCreateNamedPipeFile_t)(void *)GetProcAddress(nt, "NtCreateNamedPipeFile");
    pNtFsControlFile_t pFsctl = (pNtFsControlFile_t)(void *)GetProcAddress(nt, "NtFsControlFile");
    pRtlInitUnicodeString_t pInitUS = (pRtlInitUnicodeString_t)(void *)GetProcAddress(nt, "RtlInitUnicodeString");

    /* 1. Metadata-only NtCreateNamedPipeFile (no FILE_READ_DATA|FILE_WRITE_DATA): not listening until FSCTL_PIPE_LISTEN */
    WCHAR nt_name[128], dos_name[128];
    DWORD pid = GetCurrentProcessId();
    swprintf(nt_name, 128, L"\\??\\pipe\\wave_1217_meta_%lu", (unsigned long)pid);
    swprintf(dos_name, 128, L"\\\\.\\pipe\\wave_1217_meta_%lu", (unsigned long)pid);

    UNICODE_STRING us;
    OBJECT_ATTRIBUTES oa;
    IO_STATUS_BLOCK iosb;
    LARGE_INTEGER to;
    to.QuadPart = -100000000LL;
    pInitUS(&us, nt_name);
    InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, NULL, NULL);

    HANDLE hSrv = NULL;
    NTSTATUS st = pCNP(&hSrv, FILE_READ_ATTRIBUTES | SYNCHRONIZE, &oa, &iosb,
                       FILE_SHARE_READ | FILE_SHARE_WRITE, 2 /* FILE_CREATE */,
                       0 /* overlapped */, 0, 0, 0, 0xFFFFFFFFu, 500, 500, &to);
    CHECK(st == STATUS_SUCCESS && hSrv != NULL, "meta NtCreateNamedPipeFile st=%lx", (unsigned long)st);

    SetLastError(0);
    HANDLE hCli = CreateFileW(dos_name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hCli == INVALID_HANDLE_VALUE && GetLastError() == ERROR_PIPE_BUSY,
          "meta pipe open without listen: h=%p err=%lu", hCli, (unsigned long)GetLastError());
    if (hCli != INVALID_HANDLE_VALUE) CloseHandle(hCli);

    /* Calling FSCTL_PIPE_LISTEN transitions it to listening so client open succeeds */
    HANDLE hEv = CreateEventW(NULL, TRUE, FALSE, NULL);
    IO_STATUS_BLOCK liosb = {0};
    st = pFsctl(hSrv, hEv, NULL, NULL, &liosb, FSCTL_PIPE_LISTEN, NULL, 0, NULL, 0);
    CHECK(st == STATUS_PENDING, "FSCTL_PIPE_LISTEN st=%lx", (unsigned long)st);
    hCli = CreateFileW(dos_name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hCli != INVALID_HANDLE_VALUE, "meta pipe open after listen err=%lu", (unsigned long)GetLastError());
    if (hCli != INVALID_HANDLE_VALUE) {
        CHECK(WaitForSingleObject(hEv, 2000) == WAIT_OBJECT_0, "listen event signaled");
        CloseHandle(hCli);
    }
    CloseHandle(hEv);
    CloseHandle(hSrv);

    /* 2. Overlapped server named pipe starts non-signaled; sync server named pipe starts signaled */
    char ov_name[128], sync_name[128];
    snprintf(ov_name, sizeof ov_name, "\\\\.\\pipe\\wave_1217_ov_%lu", (unsigned long)pid);
    snprintf(sync_name, sizeof sync_name, "\\\\.\\pipe\\wave_1217_sync_%lu", (unsigned long)pid);

    HANDLE hOv = CreateNamedPipeA(ov_name, FILE_FLAG_OVERLAPPED | PIPE_ACCESS_DUPLEX,
                                  PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                  1, 4096, 4096, 0, NULL);
    CHECK(hOv != INVALID_HANDLE_VALUE, "CreateNamedPipeA overlapped err=%lu", (unsigned long)GetLastError());
    CHECK(WaitForSingleObject(hOv, 0) == WAIT_TIMEOUT, "overlapped server pipe must start non-signaled");

    /* After client connects and a sync ReadFile completes on hOv, hOv becomes signaled */
    HANDLE hOvCli = CreateFileA(ov_name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hOvCli != INVALID_HANDLE_VALUE, "open overlapped pipe client err=%lu", (unsigned long)GetLastError());
    if (hOvCli != INVALID_HANDLE_VALUE) {
        DWORD nw = 0, nr = 0;
        char b = 'X', r = 0;
        CHECK(WriteFile(hOvCli, &b, 1, &nw, NULL) && nw == 1, "client write");
        CHECK(WaitForSingleObject(hOv, 0) == WAIT_TIMEOUT, "overlapped server pipe still non-signaled before I/O");
        CHECK(ReadFile(hOv, &r, 1, &nr, NULL) && nr == 1 && r == 'X', "server sync read on overlapped pipe");
        CHECK(WaitForSingleObject(hOv, 0) == WAIT_OBJECT_0, "overlapped server pipe signaled after I/O completion");
        CloseHandle(hOvCli);
    }
    CloseHandle(hOv);

    HANDLE hSync = CreateNamedPipeA(sync_name, PIPE_ACCESS_DUPLEX,
                                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                    1, 4096, 4096, 0, NULL);
    CHECK(hSync != INVALID_HANDLE_VALUE, "CreateNamedPipeA sync err=%lu", (unsigned long)GetLastError());
    CHECK(WaitForSingleObject(hSync, 0) == WAIT_OBJECT_0, "sync server pipe must start signaled");
    CloseHandle(hSync);
}

static void test_ntdll_directory_and_virtual(HMODULE nt)
{
    pNtQueryDirectoryFile_t pQDF = (pNtQueryDirectoryFile_t)(void *)GetProcAddress(nt, "NtQueryDirectoryFile");
    pNtAllocateVirtualMemory_t pAVM = (pNtAllocateVirtualMemory_t)(void *)GetProcAddress(nt, "NtAllocateVirtualMemory");

    /* 1. NtQueryDirectoryFile on a regular file writes io.Status = STATUS_INVALID_PARAMETER */
    char exe[MAX_PATH];
    DWORD n = GetModuleFileNameA(NULL, exe, sizeof exe);
    CHECK(n > 0, "GetModuleFileNameA");
    HANDLE hf = CreateFileA(exe, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "open exe err=%lu", (unsigned long)GetLastError());
    if (hf != INVALID_HANDLE_VALUE) {
        IO_STATUS_BLOCK iosb;
        iosb.Status = (NTSTATUS)0xdeadbeef;
        iosb.Information = 0x1234;
        char buf[512];
        NTSTATUS st = pQDF(hf, NULL, NULL, NULL, &iosb, buf, sizeof buf, 3 /* FileBothDirectoryInformation */, TRUE, NULL, TRUE);
        CHECK(st == STATUS_INVALID_PARAMETER, "NtQueryDirectoryFile regular file st=%lx", (unsigned long)st);
        CHECK(iosb.Status == STATUS_INVALID_PARAMETER, "NtQueryDirectoryFile regular file iosb.Status=%lx", (unsigned long)iosb.Status);
        CloseHandle(hf);
    }

    /* 2. NtAllocateVirtualMemory zero_bits=20 MEM_TOP_DOWN -> STATUS_CONFLICTING_ADDRESSES; zb=19 & zb=21 -> STATUS_NO_MEMORY */
    void *base = NULL;
    SIZE_T sz = 0x1000;
    NTSTATUS st = pAVM(GetCurrentProcess(), &base, 19, &sz, MEM_RESERVE | MEM_COMMIT | MEM_TOP_DOWN, PAGE_READWRITE);
    CHECK(st == STATUS_NO_MEMORY, "NtAllocateVirtualMemory zb=19 TOP_DOWN st=%lx", (unsigned long)st);

    base = NULL;
    sz = 0x1000;
    st = pAVM(GetCurrentProcess(), &base, 20, &sz, MEM_RESERVE | MEM_COMMIT | MEM_TOP_DOWN, PAGE_READWRITE);
    CHECK(st == STATUS_CONFLICTING_ADDRESSES, "NtAllocateVirtualMemory zb=20 TOP_DOWN st=%lx", (unsigned long)st);

    base = NULL;
    sz = 0x1000;
    st = pAVM(GetCurrentProcess(), &base, 21, &sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(st == STATUS_NO_MEMORY || st == STATUS_INVALID_PARAMETER, "NtAllocateVirtualMemory zb=21 st=%lx", (unsigned long)st);
}

static void test_secur32_schannel(void)
{
    SCHANNEL_CRED sc;
    CredHandle cred;
    SECURITY_STATUS st;

    /* SCH_CRED_V3 -> SEC_E_UNKNOWN_CREDENTIALS */
    memset(&sc, 0, sizeof sc);
    sc.dwVersion = SCH_CRED_V3;
    st = AcquireCredentialsHandleA(NULL, (SEC_CHAR *)UNISP_NAME_A, SECPKG_CRED_OUTBOUND, NULL, &sc, NULL, NULL, &cred, NULL);
    CHECK(st == SEC_E_UNKNOWN_CREDENTIALS, "SCH_CRED_V3 outbound st=%lx", (unsigned long)st);
    st = AcquireCredentialsHandleA(NULL, (SEC_CHAR *)UNISP_NAME_A, SECPKG_CRED_INBOUND, NULL, &sc, NULL, NULL, &cred, NULL);
    CHECK(st == SEC_E_UNKNOWN_CREDENTIALS, "SCH_CRED_V3 inbound st=%lx", (unsigned long)st);

    /* TLS 1.0 / 1.1 / SSL 3.0 disabled by default on Win11 24H2 (26100) */
    const DWORD disabled_cli[] = { SP_PROT_SSL3_CLIENT, SP_PROT_TLS1_0_CLIENT, SP_PROT_TLS1_1_CLIENT };
    for (size_t i = 0; i < sizeof(disabled_cli) / sizeof(disabled_cli[0]); i++) {
        memset(&sc, 0, sizeof sc);
        sc.dwVersion = SCHANNEL_CRED_VERSION;
        sc.grbitEnabledProtocols = disabled_cli[i];
        st = AcquireCredentialsHandleA(NULL, (SEC_CHAR *)UNISP_NAME_A, SECPKG_CRED_OUTBOUND, NULL, &sc, NULL, NULL, &cred, NULL);
        CHECK(st == SEC_E_ALGORITHM_MISMATCH, "disabled client proto 0x%lx st=%lx", (unsigned long)disabled_cli[i], (unsigned long)st);
    }
    const DWORD disabled_srv[] = { SP_PROT_TLS1_0_SERVER, SP_PROT_TLS1_1_SERVER };
    for (size_t i = 0; i < sizeof(disabled_srv) / sizeof(disabled_srv[0]); i++) {
        memset(&sc, 0, sizeof sc);
        sc.dwVersion = SCHANNEL_CRED_VERSION;
        sc.grbitEnabledProtocols = disabled_srv[i];
        st = AcquireCredentialsHandleA(NULL, (SEC_CHAR *)UNISP_NAME_A, SECPKG_CRED_INBOUND, NULL, &sc, NULL, NULL, &cred, NULL);
        CHECK(st == SEC_E_ALGORITHM_MISMATCH, "disabled server proto 0x%lx st=%lx", (unsigned long)disabled_srv[i], (unsigned long)st);
    }

    /* SP_PROT_TLS1_X_CLIENT (1.0|1.1|1.2) succeeds and resolves to enabled TLS 1.2 */
    memset(&sc, 0, sizeof sc);
    sc.dwVersion = SCHANNEL_CRED_VERSION;
    sc.grbitEnabledProtocols = SP_PROT_TLS1_0_CLIENT | SP_PROT_TLS1_1_CLIENT | SP_PROT_TLS1_2_CLIENT;
    st = AcquireCredentialsHandleA(NULL, (SEC_CHAR *)UNISP_NAME_A, SECPKG_CRED_OUTBOUND, NULL, &sc, NULL, NULL, &cred, NULL);
    CHECK(st == SEC_E_OK, "TLS1_X_CLIENT st=%lx", (unsigned long)st);
    if (st == SEC_E_OK) {
        SecPkgCred_SupportedProtocols sp = {0};
        CHECK(QueryCredentialsAttributesA(&cred, SECPKG_ATTR_SUPPORTED_PROTOCOLS, &sp) == SEC_E_OK &&
              sp.grbitProtocol == SP_PROT_TLS1_2_CLIENT, "TLS1_X supported=0x%lx", (unsigned long)sp.grbitProtocol);
        FreeCredentialsHandle(&cred);
    }

    /* System default (grbitEnabledProtocols == 0) excludes TLS 1.0 & 1.1 */
    memset(&sc, 0, sizeof sc);
    sc.dwVersion = SCHANNEL_CRED_VERSION;
    st = AcquireCredentialsHandleA(NULL, (SEC_CHAR *)UNISP_NAME_A, SECPKG_CRED_OUTBOUND, NULL, &sc, NULL, NULL, &cred, NULL);
    CHECK(st == SEC_E_OK, "default cred st=%lx", (unsigned long)st);
    CredHandle saved_cred = { 0, 0 };
    if (st == SEC_E_OK) {
        SecPkgCred_SupportedProtocols sp = {0};
        CHECK(QueryCredentialsAttributesA(&cred, SECPKG_ATTR_SUPPORTED_PROTOCOLS, &sp) == SEC_E_OK &&
              (sp.grbitProtocol & SP_PROT_TLS1_2_CLIENT) != 0 &&
              (sp.grbitProtocol & (SP_PROT_TLS1_0_CLIENT | SP_PROT_TLS1_1_CLIENT | SP_PROT_SSL3_CLIENT)) == 0,
              "default supported=0x%lx", (unsigned long)sp.grbitProtocol);
        saved_cred = cred;
        /* Win11 26100 (run16/p8_sweep174 L279): known credential handle + NULL desc -> SEC_E_INTERNAL_ERROR */
        CHECK(ApplyControlToken(&cred, NULL) == SEC_E_INTERNAL_ERROR, "ApplyControlToken(&cred, NULL)");
        FreeCredentialsHandle(&cred);
    }

    /* Win11 26100 (run16/p8_sweep174 L265/L125): ApplyControlToken(..., NULL) returns
     * SEC_E_INVALID_HANDLE for NULL or invented handles, and SEC_E_INTERNAL_ERROR for known/deleted handles */
    CtxtHandle bogus = { 0xdeadbeef, 0xdeadbeef };
    CHECK(ApplyControlToken(NULL, NULL) == SEC_E_INVALID_HANDLE, "ApplyControlToken(NULL, NULL)");
    CHECK(ApplyControlToken(&bogus, NULL) == SEC_E_INVALID_HANDLE, "ApplyControlToken(&bogus, NULL)");
    if (st == SEC_E_OK) {
        CHECK(ApplyControlToken(&saved_cred, NULL) == SEC_E_INTERNAL_ERROR, "ApplyControlToken(&saved_cred, NULL)");
    }
}

static void test_kernel32_console_and_loader(HMODULE nt)
{
    /* 1. CreateFileW("CON", ..., TRUNCATE_EXISTING) fails with ERROR_INVALID_PARAMETER */
    SetLastError(0);
    HANDLE h = CreateFileW(L"CON", GENERIC_WRITE, 0, NULL, TRUNCATE_EXISTING, 0, NULL);
    CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_PARAMETER,
          "CON WRITE TRUNCATE_EXISTING h=%p err=%lu", h, (unsigned long)GetLastError());
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);

    SetLastError(0);
    h = CreateFileW(L"CON", GENERIC_READ, 0, NULL, TRUNCATE_EXISTING, 0, NULL);
    CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_PARAMETER,
          "CON READ TRUNCATE_EXISTING h=%p err=%lu", h, (unsigned long)GetLastError());
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);

    /* 2. VerifyConsoleIoHandle returns FALSE without touching LastError even for a valid console handle */
    typedef BOOL (WINAPI *pVerify_t)(HANDLE);
    pVerify_t pVerify = (pVerify_t)(void *)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "VerifyConsoleIoHandle");
    CHECK(pVerify != NULL, "VerifyConsoleIoHandle export");
    HANDLE sb = CreateConsoleScreenBuffer(GENERIC_READ | GENERIC_WRITE, 0, NULL, CONSOLE_TEXTMODE_BUFFER, NULL);
    CHECK(sb != INVALID_HANDLE_VALUE, "CreateConsoleScreenBuffer err=%lu", (unsigned long)GetLastError());
    if (sb != INVALID_HANDLE_VALUE) {
        if (pVerify) {
            SetLastError(0xdeadbeef);
            BOOL v = pVerify(sb);
            CHECK(!v && GetLastError() == 0xdeadbeef, "VerifyConsoleIoHandle v=%d err=%lx", v, (unsigned long)GetLastError());
        }
        /* 3. GetConsoleFontSize ignores font index and leaves LastError untouched */
        SetLastError(0xdeadbeef);
        COORD c = GetConsoleFontSize(sb, 99);
        CHECK(c.X > 0 && c.Y > 0 && GetLastError() == 0xdeadbeef,
              "GetConsoleFontSize(sb, 99) = {%d,%d} err=%lx", c.X, c.Y, (unsigned long)GetLastError());
        CloseHandle(sb);
    }

    /* 4. NtQuerySection(SectionImageInformation) sets ImageDynamicallyRelocated for DYNAMIC_BASE images */
    pNtQuerySection_t pQS = (pNtQuerySection_t)(void *)GetProcAddress(nt, "NtQuerySection");
    char exe[MAX_PATH];
    GetModuleFileNameA(NULL, exe, sizeof exe);
    HANDLE hf = CreateFileA(exe, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "open self exe");
    if (hf != INVALID_HANDLE_VALUE) {
        HANDLE hm = CreateFileMappingA(hf, NULL, PAGE_READONLY | SEC_IMAGE, 0, 0, NULL);
        CHECK(hm != NULL, "CreateFileMapping(SEC_IMAGE) err=%lu", (unsigned long)GetLastError());
        if (hm) {
            struct {
                void *TransferAddress;
                ULONG ZeroBits;
                SIZE_T MaximumStackSize, CommittedStackSize;
                ULONG SubSystemType;
                USHORT MinorSub, MajorSub, MajorOS, MinorOS;
                USHORT ImageChars, DllChars, Machine;
                BYTE ImageContainsCode, ImageFlags;
                ULONG LoaderFlags, ImageFileSize, CheckSum;
            } sii;
            memset(&sii, 0, sizeof sii);
            SIZE_T rlen = 0;
            NTSTATUS st = pQS(hm, 1 /* SectionImageInformation */, &sii, sizeof sii, &rlen);
            CHECK(st == STATUS_SUCCESS, "NtQuerySection st=%lx", (unsigned long)st);
            if (st == STATUS_SUCCESS) {
                BOOL expect_dyn = (sii.DllChars & IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE) != 0;
                BOOL got_dyn = (sii.ImageFlags & 0x04) != 0;
                CHECK(got_dyn == expect_dyn, "ImageDynamicallyRelocated got=%d expect=%d (DllChars=%#x Flags=%#x)",
                      got_dyn, expect_dyn, sii.DllChars, sii.ImageFlags);
            }
            CloseHandle(hm);
        }
        CloseHandle(hf);
    }
}

int main(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    test_ntdll_om_out_handle_untouched(nt);
    test_pipe_wineisms(nt);
    test_ntdll_directory_and_virtual(nt);
    test_secur32_schannel();
    test_kernel32_console_and_loader(nt);
    if (g_fail) {
        printf("WAVE_1217 FAIL (%d failures)\n", g_fail);
        return 1;
    }
    printf("WAVE_1217 OK\n");
    return 0;
}
