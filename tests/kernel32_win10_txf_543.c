/*
 * Topic 543 (K32-1) regression test: 48 kernel32-only Win7/Win10 exports.
 * Covers:
 *   - Resolution & PE image residency on kernel32.dll (and non-leakage on kernelbase.dll) for all 48 exports
 *   - AddSecureMemoryCacheCallback / RemoveSecureMemoryCacheCallback (wired to RtlFlushSecureMemoryCache)
 *   - MapUserPhysicalPagesScatter (wired to AWE + NtMapUserPhysicalPagesScatter)
 *   - All 14 TxF Transacted APIs (active TX, NULL/INVALID_HANDLE_VALUE/non-TX -> 6700, committed/aborted -> 6701, bad ptrs)
 *   - Thread Profiling (Enable/Disable/Query/ReadThreadProfilingData, LastError preservation, PERFORMANCE_DATA)
 *   - CreateFileMappingNumaA, FindNextVolumeMountPointA/W, Get/SetFileBandwidthReservation, SetFileShortNameA/W
 *   - GetUmsSystemThreadInformation
 *   - All 19 Undocumented & P1-6 exports (CancelDeviceWakeupRequest, CloseSystemHandle, CreateJobSet,
 *     CreateKernelThread, CreateProcessInternalWSecure, Get/SetProcessUserModeExceptionPolicy,
 *     K32Thk1632Prolog/Epilog, NumaVirtualQueryNode, OpenDataFile, PrivMoveFileIdentityW,
 *     ReplacePartitionUnit, SetMessageWaitingIndicator, SetNamedPipeAttribute, SetTimerQueueTimer,
 *     _DebugOut, _DebugPrintf, dprintf)
 *   - i386 stdcall & cdecl stack-drift checks via abi32_esp_drift
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "abi32.h"

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: " #c " ", __LINE__); printf("" __VA_ARGS__); printf("\n"); fails++; } } while (0)

#define ERR_INVALID_TRANSACTION_     6700u
#define ERR_TRANSACTION_NOT_ACTIVE_  6701u
#define LAST_ERR_SENTINEL            0x13572468u

static int in_module_image(HMODULE mod, FARPROC p)
{
    if (!mod || !p) return 0;
    const BYTE *b = (const BYTE *)mod;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)b;
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(b + dos->e_lfanew);
    uintptr_t lo = (uintptr_t)b;
    uintptr_t hi = lo + nt->OptionalHeader.SizeOfImage;
    uintptr_t a = (uintptr_t)p;
    return a >= lo && a < hi;
}

/* ---- Structs matching Win32 ABI ---- */
typedef struct {
    DWORD Type;
    DWORD Reserved;
    UINT64 Value;
} HW_CTR_DATA_T;

typedef struct {
    WORD  Size;
    BYTE  Version;
    BYTE  HwCountersCount;
    DWORD ContextSwitchCount;
    UINT64 WaitReasonBitMap;
    UINT64 CycleTime;
    DWORD RetryCount;
    DWORD Reserved;
    HW_CTR_DATA_T HwCounters[16];
} PERF_DATA_T;

typedef struct {
    ULONG UmsVersion;
    ULONG ThreadUmsFlags;
} UMS_SYS_INFO_T;

typedef struct {
    HANDLE JobHandle;
    DWORD  MemberLevel;
    DWORD  Flags;
} JOB_SET_ARRAY_T;

typedef struct {
    LARGE_INTEGER StreamSize;
    WCHAR cStreamName[260 + 36];
} FIND_STREAM_DATA_T;

/* ---- Function pointer typedefs ---- */
typedef BOOLEAN (WINAPI *PSEC_CB_T)(PVOID, SIZE_T);
typedef BOOL    (WINAPI *PFN_AddSecCb)(PSEC_CB_T);
typedef BOOL    (WINAPI *PFN_RemSecCb)(PSEC_CB_T);
typedef BOOLEAN (WINAPI *PFN_RtlFlushSec)(PVOID, SIZE_T);

typedef BOOL    (WINAPI *PFN_MapScatter)(PVOID *, ULONG_PTR, PULONG_PTR);
typedef BOOL    (WINAPI *PFN_AllocPhys)(HANDLE, PULONG_PTR, PULONG_PTR);
typedef BOOL    (WINAPI *PFN_FreePhys)(HANDLE, PULONG_PTR, PULONG_PTR);

typedef HANDLE  (WINAPI *PFN_CreateTx)(void *, void *, DWORD, DWORD, DWORD, DWORD, LPWSTR);
typedef BOOL    (WINAPI *PFN_CommitTx)(HANDLE);
typedef BOOL    (WINAPI *PFN_RollbackTx)(HANDLE);

typedef BOOL    (WINAPI *PFN_CopyTxW)(LPCWSTR, LPCWSTR, void *, void *, LPBOOL, DWORD, HANDLE);
typedef BOOL    (WINAPI *PFN_CopyTxA)(LPCSTR, LPCSTR, void *, void *, LPBOOL, DWORD, HANDLE);
typedef BOOLEAN (WINAPI *PFN_SymlinkTxW)(LPCWSTR, LPCWSTR, DWORD, HANDLE);
typedef BOOLEAN (WINAPI *PFN_SymlinkTxA)(LPCSTR, LPCSTR, DWORD, HANDLE);
typedef HANDLE  (WINAPI *PFN_FindFirstFileNameTxW)(LPCWSTR, DWORD, LPDWORD, PWSTR, HANDLE);
typedef HANDLE  (WINAPI *PFN_FindFirstStreamTxW)(LPCWSTR, DWORD, LPVOID, DWORD, HANDLE);
typedef DWORD   (WINAPI *PFN_GetCompSizeTxW)(LPCWSTR, LPDWORD, HANDLE);
typedef DWORD   (WINAPI *PFN_GetCompSizeTxA)(LPCSTR, LPDWORD, HANDLE);
typedef DWORD   (WINAPI *PFN_GetFullPathTxW)(LPCWSTR, DWORD, LPWSTR, LPWSTR *, HANDLE);
typedef DWORD   (WINAPI *PFN_GetFullPathTxA)(LPCSTR, DWORD, LPSTR, LPSTR *, HANDLE);
typedef DWORD   (WINAPI *PFN_GetLongPathTxW)(LPCWSTR, LPWSTR, DWORD, HANDLE);
typedef DWORD   (WINAPI *PFN_GetLongPathTxA)(LPCSTR, LPSTR, DWORD, HANDLE);
typedef BOOL    (WINAPI *PFN_SetAttrTxW)(LPCWSTR, DWORD, HANDLE);
typedef BOOL    (WINAPI *PFN_SetAttrTxA)(LPCSTR, DWORD, HANDLE);

typedef DWORD   (WINAPI *PFN_EnableProf)(HANDLE, DWORD, UINT64, HANDLE *);
typedef DWORD   (WINAPI *PFN_DisableProf)(HANDLE);
typedef DWORD   (WINAPI *PFN_QueryProf)(HANDLE, BOOLEAN *);
typedef DWORD   (WINAPI *PFN_ReadProf)(HANDLE, DWORD, PERF_DATA_T *);

typedef HANDLE  (WINAPI *PFN_CreateMapNumaA)(HANDLE, LPSECURITY_ATTRIBUTES, DWORD, DWORD, DWORD, LPCSTR, DWORD);
typedef BOOL    (WINAPI *PFN_SetVolMountW)(LPCWSTR, LPCWSTR);
typedef BOOL    (WINAPI *PFN_DelVolMountW)(LPCWSTR);
typedef HANDLE  (WINAPI *PFN_FindFirstVolMountW)(LPCWSTR, LPWSTR, DWORD);
typedef HANDLE  (WINAPI *PFN_FindFirstVolMountA)(LPCSTR, LPSTR, DWORD);
typedef BOOL    (WINAPI *PFN_FindNextVolMountW)(HANDLE, LPWSTR, DWORD);
typedef BOOL    (WINAPI *PFN_FindNextVolMountA)(HANDLE, LPSTR, DWORD);
typedef BOOL    (WINAPI *PFN_FindVolMountClose)(HANDLE);

typedef BOOL    (WINAPI *PFN_SetBwRes)(HANDLE, DWORD, DWORD, BOOL, LPDWORD, LPDWORD);
typedef BOOL    (WINAPI *PFN_GetBwRes)(HANDLE, LPDWORD, LPDWORD, LPBOOL, LPDWORD, LPDWORD);
typedef BOOL    (WINAPI *PFN_SetShortW)(HANDLE, LPCWSTR);
typedef BOOL    (WINAPI *PFN_SetShortA)(HANDLE, LPCSTR);
typedef BOOL    (WINAPI *PFN_GetUmsSys)(HANDLE, UMS_SYS_INFO_T *);

typedef BOOL    (WINAPI *PFN_CancelWake)(HANDLE);
typedef BOOL    (WINAPI *PFN_CloseSysH)(HANDLE);
typedef BOOL    (WINAPI *PFN_CreateJobSet)(ULONG, JOB_SET_ARRAY_T *, ULONG);
typedef HANDLE  (WINAPI *PFN_CreateKThread)(LPSECURITY_ATTRIBUTES, SIZE_T, LPTHREAD_START_ROUTINE, LPVOID, DWORD, LPDWORD);
typedef BOOL    (WINAPI *PFN_CreateProcIntSec)(void);
typedef BOOL    (WINAPI *PFN_GetUmPolicy)(LPDWORD);
typedef BOOL    (WINAPI *PFN_SetUmPolicy)(DWORD);
typedef void    (WINAPI *PFN_ThkVoid)(void);
typedef UINT64  (WINAPI *PFN_NumaQueryNode)(ULONG, const ULONG_PTR *, ULONG_PTR *, SIZE_T);
typedef HANDLE  (WINAPI *PFN_OpenDataFile)(HANDLE, DWORD);
typedef BOOL    (WINAPI *PFN_PrivMoveIdW)(LPCWSTR, LPCWSTR, DWORD);
typedef BOOL    (WINAPI *PFN_ReplacePart)(LPWSTR, LPWSTR, ULONG);
typedef BOOL    (WINAPI *PFN_SetMsgWait)(HANDLE, ULONG);
typedef BOOL    (WINAPI *PFN_SetPipeAttr)(HANDLE, DWORD, LPSTR, PVOID, SIZE_T);
typedef HANDLE  (WINAPI *PFN_SetTimerQ)(HANDLE, WAITORTIMERCALLBACK, PVOID, DWORD, DWORD, BOOL);
typedef void    (__cdecl *PFN_DebugOut)(DWORD, LPCSTR, ...);
typedef void    (__cdecl *PFN_DebugPrintf)(LPCSTR, ...);
typedef int     (__cdecl *PFN_dprintf)(LPCSTR, ...);

static HMODULE g_k32;
static HMODULE g_kb;
static HMODULE g_nt;

static void test_resolution_all_48(void)
{
    printf("1. Resolution & PE image residency for all 48 K32-1 exports\n");
    static const char *const kAll48[] = {
        /* Documented (29) */
        "AddSecureMemoryCacheCallback", "CopyFileTransactedA", "CopyFileTransactedW",
        "CreateFileMappingNumaA", "CreateSymbolicLinkTransactedA", "CreateSymbolicLinkTransactedW",
        "DisableThreadProfiling", "EnableThreadProfiling", "FindFirstFileNameTransactedW",
        "FindFirstStreamTransactedW", "FindNextVolumeMountPointA", "FindNextVolumeMountPointW",
        "GetCompressedFileSizeTransactedA", "GetCompressedFileSizeTransactedW",
        "GetFileBandwidthReservation", "GetFullPathNameTransactedA", "GetFullPathNameTransactedW",
        "GetLongPathNameTransactedA", "GetLongPathNameTransactedW", "GetUmsSystemThreadInformation",
        "MapUserPhysicalPagesScatter", "QueryThreadProfiling", "ReadThreadProfilingData",
        "RemoveSecureMemoryCacheCallback", "SetFileAttributesTransactedA", "SetFileAttributesTransactedW",
        "SetFileBandwidthReservation", "SetFileShortNameA", "SetFileShortNameW",
        /* Undocumented & P1-6 (19) */
        "CancelDeviceWakeupRequest", "CloseSystemHandle", "CreateJobSet", "CreateKernelThread",
        "CreateProcessInternalWSecure", "GetProcessUserModeExceptionPolicy", "K32Thk1632Epilog",
        "K32Thk1632Prolog", "NumaVirtualQueryNode", "OpenDataFile", "PrivMoveFileIdentityW",
        "ReplacePartitionUnit", "SetMessageWaitingIndicator", "SetNamedPipeAttribute",
        "SetProcessUserModeExceptionPolicy", "SetTimerQueueTimer", "_DebugOut", "_DebugPrintf", "dprintf"
    };
    CHECK(sizeof(kAll48) / sizeof(kAll48[0]) == 48, "expected 48 exports");
    for (size_t i = 0; i < sizeof(kAll48) / sizeof(kAll48[0]); i++) {
        FARPROC pK32 = GetProcAddress(g_k32, kAll48[i]);
        CHECK(pK32 != NULL, "kernel32!%s missing", kAll48[i]);
        CHECK(in_module_image(g_k32, pK32), "kernel32!%s not in kernel32 image", kAll48[i]);
    }
}

static volatile int g_sec_cb_hits;
static volatile SIZE_T g_sec_cb_last_len;
static BOOLEAN WINAPI my_sec_mem_cb(PVOID addr, SIZE_T range)
{
    (void)addr;
    g_sec_cb_hits++;
    g_sec_cb_last_len = range;
    return TRUE;
}

static volatile int g_sec_cb_false_hits;
static BOOLEAN WINAPI my_sec_mem_cb_false(PVOID addr, SIZE_T range)
{
    (void)addr; (void)range;
    g_sec_cb_false_hits++;
    return FALSE;
}

static void test_secure_mem_cache(void)
{
    printf("2. AddSecureMemoryCacheCallback / RemoveSecureMemoryCacheCallback\n");
    PFN_AddSecCb pAdd = (PFN_AddSecCb)GetProcAddress(g_k32, "AddSecureMemoryCacheCallback");
    PFN_RemSecCb pRem = (PFN_RemSecCb)GetProcAddress(g_k32, "RemoveSecureMemoryCacheCallback");
    PFN_RtlFlushSec pFlush = (PFN_RtlFlushSec)GetProcAddress(g_nt, "RtlFlushSecureMemoryCache");
    CHECK(pAdd && pRem && pFlush, "resolve secure mem cache APIs");
    if (!pAdd || !pRem || !pFlush) return;

    SetLastError(0);
    CHECK(!pAdd(NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "Add(NULL)");
    SetLastError(0);
    CHECK(!pRem(NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "Remove(NULL)");
    SetLastError(0);
    CHECK(!pRem(my_sec_mem_cb) && GetLastError() == ERROR_INVALID_PARAMETER, "Remove(unregistered)");

    /* M3: BOOLEAN callback returning FALSE must make RtlFlushSecureMemoryCache return FALSE */
    g_sec_cb_false_hits = 0;
    CHECK(pAdd(my_sec_mem_cb_false), "Add(false cb)");
    CHECK(pFlush((PVOID)0x10000, 0x1000) == FALSE, "Flush with FALSE-returning BOOLEAN cb -> FALSE");
    CHECK(g_sec_cb_false_hits == 1, "false cb invoked once");

    /* Register TRUE-returning BOOLEAN cb -> RtlFlushSecureMemoryCache returns TRUE */
    g_sec_cb_hits = 0;
    CHECK(pAdd(my_sec_mem_cb), "Add(cb)");
    CHECK(pFlush((PVOID)0x10000, 0x2000) == TRUE, "RtlFlushSecureMemoryCache should invoke cb and return TRUE");
    CHECK(g_sec_cb_hits == 1 && g_sec_cb_last_len == 0x2000 && g_sec_cb_false_hits == 2,
          "cb hits=%d len=%zu false_hits=%d", g_sec_cb_hits, (size_t)g_sec_cb_last_len, g_sec_cb_false_hits);

    CHECK(pRem(my_sec_mem_cb_false), "Remove(false cb)");
    CHECK(pRem(my_sec_mem_cb), "Remove(cb)");
    CHECK(!pRem(my_sec_mem_cb) && GetLastError() == ERROR_INVALID_PARAMETER, "Remove(cb) twice");

    g_sec_cb_hits = 0;
    CHECK(pFlush((PVOID)0x10000, 0x3000) == FALSE, "removed cb -> FALSE");
    CHECK(g_sec_cb_hits == 0, "removed cb must not be called");
}

static void test_awe_scatter(void)
{
    printf("3. MapUserPhysicalPagesScatter\n");
    PFN_MapScatter pScatter = (PFN_MapScatter)GetProcAddress(g_k32, "MapUserPhysicalPagesScatter");
    PFN_AllocPhys  pAlloc   = (PFN_AllocPhys)GetProcAddress(g_k32, "AllocateUserPhysicalPages");
    PFN_FreePhys   pFree    = (PFN_FreePhys)GetProcAddress(g_k32, "FreeUserPhysicalPages");
    CHECK(pScatter && pAlloc && pFree, "resolve AWE APIs");
    if (!pScatter || !pAlloc || !pFree) return;

    CHECK(pScatter(NULL, 0, NULL), "scatter 0 pages succeeds");
    SetLastError(0);
    CHECK(!pScatter(NULL, 1, NULL) && GetLastError() == ERROR_NOACCESS, "scatter NULL VA with 1 page");

    BYTE *win = (BYTE *)VirtualAlloc(NULL, 2 * 4096, MEM_RESERVE | MEM_PHYSICAL, PAGE_READWRITE);
    CHECK(win != NULL, "VirtualAlloc MEM_PHYSICAL");
    ULONG_PTR pfns[2] = { 0, 0 };
    ULONG_PTR count = 2;
    BOOL alloc_ok = pAlloc(GetCurrentProcess(), &count, pfns);
    CHECK(alloc_ok && count == 2, "AllocateUserPhysicalPages count=%lu", (unsigned long)count);
    if (win && alloc_ok && count == 2) {
        PVOID vas[2] = { win, win + 4096 };
        CHECK(pScatter(vas, 2, pfns), "scatter map forward");
        *(DWORD *)vas[0] = 0x11223344u;
        *(DWORD *)vas[1] = 0x55667788u;

        /* Remap in reversed order and verify backing physical pages swapped! */
        ULONG_PTR rev[2] = { pfns[1], pfns[0] };
        CHECK(pScatter(vas, 2, rev), "scatter map reversed");
        CHECK(*(DWORD *)vas[0] == 0x55667788u && *(DWORD *)vas[1] == 0x11223344u,
              "swapped values %08x %08x", *(DWORD *)vas[0], *(DWORD *)vas[1]);

        /* Unmap all */
        CHECK(pScatter(vas, 2, NULL), "scatter unmap");
        ULONG_PTR fcnt = 2;
        CHECK(pFree(GetCurrentProcess(), &fcnt, pfns), "FreeUserPhysicalPages");
    }
    if (win) VirtualFree(win, 0, MEM_RELEASE);
}

static void test_txf_14(void)
{
    printf("4. All 14 TxF Transacted APIs\n");
    HMODULE hKtm = LoadLibraryA("ktmw32.dll");
    CHECK(hKtm != NULL, "load ktmw32.dll");
    if (!hKtm) return;

    PFN_CreateTx   pCreateTx   = (PFN_CreateTx)GetProcAddress(hKtm, "CreateTransaction");
    PFN_CommitTx   pCommitTx   = (PFN_CommitTx)GetProcAddress(hKtm, "CommitTransaction");
    PFN_RollbackTx pRollbackTx = (PFN_RollbackTx)GetProcAddress(hKtm, "RollbackTransaction");
    CHECK(pCreateTx && pCommitTx && pRollbackTx, "ktmw32 functions");
    if (!pCreateTx || !pCommitTx || !pRollbackTx) return;

    PFN_CopyTxW              pCopyW    = (PFN_CopyTxW)GetProcAddress(g_k32, "CopyFileTransactedW");
    PFN_CopyTxA              pCopyA    = (PFN_CopyTxA)GetProcAddress(g_k32, "CopyFileTransactedA");
    PFN_SymlinkTxW           pSymW     = (PFN_SymlinkTxW)GetProcAddress(g_k32, "CreateSymbolicLinkTransactedW");
    PFN_SymlinkTxA           pSymA     = (PFN_SymlinkTxA)GetProcAddress(g_k32, "CreateSymbolicLinkTransactedA");
    PFN_FindFirstFileNameTxW pFfnW     = (PFN_FindFirstFileNameTxW)GetProcAddress(g_k32, "FindFirstFileNameTransactedW");
    PFN_FindFirstStreamTxW   pFfsW     = (PFN_FindFirstStreamTxW)GetProcAddress(g_k32, "FindFirstStreamTransactedW");
    PFN_GetCompSizeTxW       pCompW    = (PFN_GetCompSizeTxW)GetProcAddress(g_k32, "GetCompressedFileSizeTransactedW");
    PFN_GetCompSizeTxA       pCompA    = (PFN_GetCompSizeTxA)GetProcAddress(g_k32, "GetCompressedFileSizeTransactedA");
    PFN_GetFullPathTxW       pFullW    = (PFN_GetFullPathTxW)GetProcAddress(g_k32, "GetFullPathNameTransactedW");
    PFN_GetFullPathTxA       pFullA    = (PFN_GetFullPathTxA)GetProcAddress(g_k32, "GetFullPathNameTransactedA");
    PFN_GetLongPathTxW       pLongW    = (PFN_GetLongPathTxW)GetProcAddress(g_k32, "GetLongPathNameTransactedW");
    PFN_GetLongPathTxA       pLongA    = (PFN_GetLongPathTxA)GetProcAddress(g_k32, "GetLongPathNameTransactedA");
    PFN_SetAttrTxW           pAttrW    = (PFN_SetAttrTxW)GetProcAddress(g_k32, "SetFileAttributesTransactedW");
    PFN_SetAttrTxA           pAttrA    = (PFN_SetAttrTxA)GetProcAddress(g_k32, "SetFileAttributesTransactedA");

    WCHAR tmpDirW[MAX_PATH];
    char  tmpDirA[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpDirW);
    GetTempPathA(MAX_PATH, tmpDirA);

    WCHAR srcW[MAX_PATH], dstW[MAX_PATH], symW[MAX_PATH];
    char  srcA[MAX_PATH], dstA[MAX_PATH], symA[MAX_PATH];
    DWORD pid = GetCurrentProcessId();
    swprintf(srcW, MAX_PATH, L"%sk32txf_%lu_src.txt", tmpDirW, (unsigned long)pid);
    swprintf(dstW, MAX_PATH, L"%sk32txf_%lu_dstw.txt", tmpDirW, (unsigned long)pid);
    swprintf(symW, MAX_PATH, L"%sk32txf_%lu_symw.txt", tmpDirW, (unsigned long)pid);
    snprintf(srcA, MAX_PATH, "%sk32txf_%lu_src.txt", tmpDirA, (unsigned long)pid);
    snprintf(dstA, MAX_PATH, "%sk32txf_%lu_dsta.txt", tmpDirA, (unsigned long)pid);
    snprintf(symA, MAX_PATH, "%sk32txf_%lu_syma.txt", tmpDirA, (unsigned long)pid);

    DeleteFileW(srcW); DeleteFileW(dstW); DeleteFileW(symW);
    DeleteFileA(dstA); DeleteFileA(symA);

    HANDLE hf = CreateFileW(srcW, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create temp src");
    DWORD bw = 0;
    const char payload[] = "hello-txf-wave-k32-1";
    WriteFile(hf, payload, (DWORD)sizeof(payload) - 1, &bw, NULL);
    CloseHandle(hf);

    HANDLE tx = pCreateTx(NULL, NULL, 0, 0, 0, 0, L"k32-1-active");
    HANDLE txCommit = pCreateTx(NULL, NULL, 0, 0, 0, 0, L"k32-1-commit");
    HANDLE txAbort  = pCreateTx(NULL, NULL, 0, 0, 0, 0, L"k32-1-abort");
    HANDLE hEv = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(tx != INVALID_HANDLE_VALUE && txCommit != INVALID_HANDLE_VALUE && txAbort != INVALID_HANDLE_VALUE, "create TXs");
    typedef LONG (WINAPI *PFN_NtRollbackTx)(HANDLE, BOOLEAN);
    PFN_NtRollbackTx pNtRollbackTx = (PFN_NtRollbackTx)GetProcAddress(g_nt, "NtRollbackTransaction");
    CHECK(pCommitTx(txCommit), "commit txCommit");
    if (pNtRollbackTx) {
        CHECK(pNtRollbackTx(txAbort, TRUE) == 0, "NtRollbackTransaction txAbort");
    } else {
        pRollbackTx(txAbort);
    }

    /* Active TX: test all 14 functions */
    CHECK(pCopyW(srcW, dstW, NULL, NULL, NULL, 0, tx), "CopyFileTransactedW");
    CHECK(pCopyA(srcA, dstA, NULL, NULL, NULL, 0, tx), "CopyFileTransactedA");
    CHECK(pSymW(symW, srcW, 0, tx), "CreateSymbolicLinkTransactedW");
    CHECK(pSymA(symA, srcA, 0, tx), "CreateSymbolicLinkTransactedA");

    DWORD linkLen = MAX_PATH;
    WCHAR linkBuf[MAX_PATH];
    HANDLE hfn = pFfnW(srcW, 0, &linkLen, linkBuf, tx);
    CHECK(hfn != INVALID_HANDLE_VALUE && linkLen > 1, "FindFirstFileNameTransactedW");
    if (hfn != INVALID_HANDLE_VALUE) FindClose(hfn);

    FIND_STREAM_DATA_T fsd;
    memset(&fsd, 0, sizeof(fsd));
    HANDLE hfs = pFfsW(srcW, 0, &fsd, 0, tx);
    CHECK(hfs != INVALID_HANDLE_VALUE && fsd.StreamSize.QuadPart == (LONGLONG)(sizeof(payload) - 1),
          "FindFirstStreamTransactedW size=%lld", (long long)fsd.StreamSize.QuadPart);
    if (hfs != INVALID_HANDLE_VALUE) FindClose(hfs);

    DWORD hi = 0xDEADBEEFu;
    DWORD lo = pCompW(srcW, &hi, tx);
    CHECK(lo == (DWORD)(sizeof(payload) - 1) && hi == 0, "GetCompressedFileSizeTransactedW");
    hi = 0xDEADBEEFu;
    lo = pCompA(srcA, &hi, tx);
    CHECK(lo == (DWORD)(sizeof(payload) - 1) && hi == 0, "GetCompressedFileSizeTransactedA");

    WCHAR fullW[MAX_PATH];
    LPWSTR fpartW = NULL;
    DWORD flw = pFullW(srcW, MAX_PATH, fullW, &fpartW, tx);
    CHECK(flw > 0 && fpartW != NULL, "GetFullPathNameTransactedW");
    char fullA[MAX_PATH];
    LPSTR fpartA = NULL;
    DWORD fla = pFullA(srcA, MAX_PATH, fullA, &fpartA, tx);
    CHECK(fla > 0 && fpartA != NULL, "GetFullPathNameTransactedA");

    WCHAR longW[MAX_PATH];
    DWORD llw = pLongW(srcW, longW, MAX_PATH, tx);
    CHECK(llw > 0, "GetLongPathNameTransactedW");
    char longA[MAX_PATH];
    DWORD lla = pLongA(srcA, longA, MAX_PATH, tx);
    CHECK(lla > 0, "GetLongPathNameTransactedA");

    CHECK(pAttrW(dstW, FILE_ATTRIBUTE_READONLY, tx), "SetFileAttributesTransactedW RO");
    CHECK(pAttrW(dstW, FILE_ATTRIBUTE_NORMAL, tx), "SetFileAttributesTransactedW NORMAL");
    CHECK(pAttrA(dstA, FILE_ATTRIBUTE_READONLY, tx), "SetFileAttributesTransactedA RO");
    CHECK(pAttrA(dstA, FILE_ATTRIBUTE_NORMAL, tx), "SetFileAttributesTransactedA NORMAL");

    /* Invalid TX (NULL, INVALID_HANDLE_VALUE, non-TX handle) -> ERROR_INVALID_TRANSACTION (6700) */
    SetLastError(0);
    CHECK(!pCopyW(srcW, dstW, NULL, NULL, NULL, 0, NULL) && GetLastError() == ERR_INVALID_TRANSACTION_, "CopyW NULL tx");
    SetLastError(0);
    CHECK(!pCopyA(srcA, dstA, NULL, NULL, NULL, 0, INVALID_HANDLE_VALUE) && GetLastError() == ERR_INVALID_TRANSACTION_, "CopyA INVALID tx");
    SetLastError(0);
    CHECK(!pSymW(symW, srcW, 0, hEv) && GetLastError() == ERR_INVALID_TRANSACTION_, "SymW event handle");
    SetLastError(0);
    CHECK(pCompW(srcW, NULL, NULL) == INVALID_FILE_SIZE && GetLastError() == ERR_INVALID_TRANSACTION_, "CompW NULL tx");
    SetLastError(0);
    CHECK(pFullW(srcW, MAX_PATH, fullW, NULL, hEv) == 0 && GetLastError() == ERR_INVALID_TRANSACTION_, "FullW event handle");
    SetLastError(0);
    CHECK(pLongA(srcA, longA, MAX_PATH, NULL) == 0 && GetLastError() == ERR_INVALID_TRANSACTION_, "LongA NULL tx");
    SetLastError(0);
    CHECK(!pAttrW(dstW, FILE_ATTRIBUTE_NORMAL, INVALID_HANDLE_VALUE) && GetLastError() == ERR_INVALID_TRANSACTION_, "AttrW INVALID tx");

    /* Committed / aborted TX -> ERROR_TRANSACTION_NOT_ACTIVE (6701) */
    SetLastError(0);
    CHECK(!pCopyW(srcW, dstW, NULL, NULL, NULL, 0, txCommit) && GetLastError() == ERR_TRANSACTION_NOT_ACTIVE_, "CopyW committed tx");
    SetLastError(0);
    CHECK(!pAttrA(dstA, FILE_ATTRIBUTE_NORMAL, txAbort) && GetLastError() == ERR_TRANSACTION_NOT_ACTIVE_, "AttrA aborted tx");
    SetLastError(0);
    CHECK(pFfsW(srcW, 0, &fsd, 0, txCommit) == INVALID_HANDLE_VALUE && GetLastError() == ERR_TRANSACTION_NOT_ACTIVE_, "FfsW committed tx");
    SetLastError(0);
    CHECK(pFfnW(srcW, 0, &linkLen, linkBuf, txAbort) == INVALID_HANDLE_VALUE && GetLastError() == ERR_TRANSACTION_NOT_ACTIVE_, "FfnW aborted tx");

    /* Bad guest pointer probing */
    SetLastError(0);
    CHECK(!pCopyW((LPCWSTR)0x1234, dstW, NULL, NULL, NULL, 0, tx) && GetLastError() == ERROR_NOACCESS, "CopyW bad ptr");
    SetLastError(0);
    CHECK(pFfsW(srcW, 0, (LPVOID)0x1234, 0, tx) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_NOACCESS, "FfsW bad data ptr");
    SetLastError(0);
    CHECK(pFullW(srcW, 64, (LPWSTR)0x1234, NULL, tx) == 0 && GetLastError() == ERROR_NOACCESS, "FullW bad out ptr");
    SetLastError(0);
    CHECK(pLongW((LPCWSTR)0x1234, longW, MAX_PATH, tx) == 0 && GetLastError() == ERROR_NOACCESS, "LongW bad src ptr");

    CloseHandle(tx); CloseHandle(txCommit); CloseHandle(txAbort); CloseHandle(hEv);
    DeleteFileW(symW); DeleteFileA(symA); DeleteFileW(dstW); DeleteFileA(dstA); DeleteFileW(srcW);
    FreeLibrary(hKtm);
}

#define HW_UNTOUCHED 0xCCCCCCCCCCCCCCCCull

/* Did the call raise an access violation? (Recorded on Windows 11 26100 for the lines that use it.) */
static void *g_av_jb[5];
static LONG CALLBACK on_av(EXCEPTION_POINTERS *e)
{
    if (e->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) __builtin_longjmp(g_av_jb, 1);
    return EXCEPTION_CONTINUE_SEARCH;
}
#define RAISES_AV(call) ({ volatile int r_ = 0; void *v_ = AddVectoredExceptionHandler(1, on_av); \
    if (!__builtin_setjmp(g_av_jb)) (void)(call); else r_ = 1; RemoveVectoredExceptionHandler(v_); r_; })

/* In a thread of its own: the call raises after profiling was turned on, and nobody has the handle to turn it off */
static DWORD WINAPI enable_null_out(void *p)
{
    PFN_EnableProf pEn = (PFN_EnableProf)p;
    HANDLE h = NULL;
    CHECK(RAISES_AV(pEn(GetCurrentThread(), 0, 0, NULL)), "Enable NULL out");
    CHECK(pEn(GetCurrentThread(), 0, 0, &h) == 4206 /* ERROR_WMI_ALREADY_ENABLED */ && h == NULL, "Enable after Enable NULL out");
    return 0;
}

static DWORD WINAPI enable_bad_out(void *p)
{
    CHECK(RAISES_AV(((PFN_EnableProf)p)(GetCurrentThread(), 0, 0, (HANDLE *)0x1234)), "Enable bad out ptr");
    return 0;
}

static void test_thread_profiling(void)
{
    printf("5. Thread Profiling (Enable/Disable/Query/Read + LastError preservation)\n");
    PFN_EnableProf  pEn  = (PFN_EnableProf)GetProcAddress(g_k32, "EnableThreadProfiling");
    PFN_DisableProf pDis = (PFN_DisableProf)GetProcAddress(g_k32, "DisableThreadProfiling");
    PFN_QueryProf   pQry = (PFN_QueryProf)GetProcAddress(g_k32, "QueryThreadProfiling");
    PFN_ReadProf    pRd  = (PFN_ReadProf)GetProcAddress(g_k32, "ReadThreadProfilingData");
    CHECK(pEn && pDis && pQry && pRd, "resolve thread profiling APIs");
    if (!pEn || !pDis || !pQry || !pRd) return;

    CHECK(sizeof(PERF_DATA_T) == 288, "sizeof(PERFORMANCE_DATA)=%zu", sizeof(PERF_DATA_T));

    SetLastError(LAST_ERR_SENTINEL);
    BOOLEAN enabled = 0xAA;
    CHECK(pQry(GetCurrentThread(), &enabled) == ERROR_SUCCESS && enabled == FALSE, "initial QueryThreadProfiling");
    CHECK(GetLastError() == LAST_ERR_SENTINEL, "Query preserved LastError");

    /* Invalid inputs preserve LastError */
    HANDLE hProf = NULL;
    CHECK(pEn(GetCurrentThread(), 0x2, 0, &hProf) == ERROR_INVALID_PARAMETER, "Enable bad flags");
    CHECK(pEn(GetCurrentThread(), 0, (UINT64)1 << 20, &hProf) == ERROR_INVALID_PARAMETER, "Enable bad hw mask");
    HANDLE hNullOut = CreateThread(NULL, 0, enable_null_out, (void *)pEn, 0, NULL);
    CHECK(hNullOut && WaitForSingleObject(hNullOut, 20000) == WAIT_OBJECT_0, "Enable NULL out thread");
    CloseHandle(hNullOut);
    /* q1440.proflines.Enable.output_1234h: EXC:C0000005 */
    HANDLE hBadOut = CreateThread(NULL, 0, enable_bad_out, (void *)pEn, 0, NULL);
    CHECK(hBadOut && WaitForSingleObject(hBadOut, 20000) == WAIT_OBJECT_0, "Enable bad out ptr thread");
    CloseHandle(hBadOut);
    CHECK(pEn(GetCurrentProcess(), 0, 0, &hProf) == ERROR_INVALID_HANDLE, "Enable process handle");
    CHECK(pQry(GetCurrentThread(), NULL) == ERROR_NOACCESS, "Query NULL");
    CHECK(pQry(GetCurrentThread(), (BOOLEAN *)0x1234) == ERROR_NOACCESS, "Query bad ptr");
    CHECK(pDis(NULL) == ERROR_NOACCESS, "Disable NULL");
    CHECK(GetLastError() == LAST_ERR_SENTINEL, "invalid calls preserved LastError");

    /* M2: read-only thread handles MUST NOT be allowed to enable profiling */
    HANDLE hRoTh = OpenThread(THREAD_QUERY_INFORMATION, FALSE, GetCurrentThreadId());
    if (hRoTh) {
        HANDLE hTmp = NULL;
        CHECK(pEn(hRoTh, 1, 0, &hTmp) == ERROR_ACCESS_DENIED && hTmp == NULL,
              "M2: EnableThreadProfiling rejects THREAD_QUERY_INFORMATION-only handle");
        CloseHandle(hRoTh);
    }
    HANDLE hRoLim = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentThreadId());
    if (hRoLim) {
        HANDLE hTmp = NULL;
        CHECK(pEn(hRoLim, 1, 0, &hTmp) == ERROR_ACCESS_DENIED && hTmp == NULL,
              "M2: EnableThreadProfiling rejects THREAD_QUERY_LIMITED_INFORMATION-only handle");
        CloseHandle(hRoLim);
    }

    /* Minor 1: EnableThreadProfiling(Flags=0, hw=0x1) counts no context switches; CycleTime counts always */
    HANDLE hNoDisp = NULL;
    CHECK(pEn(GetCurrentThread(), 0, 0x1, &hNoDisp) == ERROR_SUCCESS && hNoDisp != NULL,
          "EnableThreadProfiling(Flags=0, hw=1)");
    if (hNoDisp) {
        PERF_DATA_T pd0;
        memset(&pd0, 0, sizeof(pd0));
        pd0.Size = sizeof(pd0);
        pd0.Version = 1;
        pd0.HwCountersCount = 0xCC;
        CHECK(pRd(hNoDisp, 3, &pd0) == ERROR_SUCCESS && pd0.CycleTime > 0 &&
              pd0.ContextSwitchCount == 0 && pd0.HwCountersCount == 0,
              "Flags=0 suppresses dispatch metrics, no HW counters without a driver");
        CHECK(pDis(hNoDisp) == ERROR_SUCCESS, "Disable Flags=0 handle");
    }

    /* Real enable + query + read + protected-close + disable lifecycle */
    CHECK(pEn(GetCurrentThread(), 1, 0x5 /* 2 hw counters: bit 0 and bit 2 */, &hProf) == ERROR_SUCCESS && hProf != NULL,
          "EnableThreadProfiling");
    CHECK(GetLastError() == LAST_ERR_SENTINEL, "Enable preserved LastError");

    /* Duplicate enable fails with ERROR_WMI_ALREADY_ENABLED */
    HANDLE hDup = NULL;
    CHECK(pEn(GetCurrentThread(), 0, 0, &hDup) == 4206 && hDup == NULL, "duplicate Enable");

    /* Query via both GetCurrentThread() and OpenThread() */
    CHECK(pQry(GetCurrentThread(), &enabled) == ERROR_SUCCESS && enabled == TRUE, "Query enabled");
    HANDLE hRealTh = OpenThread(THREAD_QUERY_INFORMATION, FALSE, GetCurrentThreadId());
    if (hRealTh) {
        BOOLEAN en2 = FALSE;
        CHECK(pQry(hRealTh, &en2) == ERROR_SUCCESS && en2 == TRUE, "Query via OpenThread");
        CloseHandle(hRealTh);
    }

    /* ReadThreadProfilingData validation & real data */
    PERF_DATA_T pd;
    memset(&pd, 0, sizeof(pd));
    pd.Size = sizeof(pd);
    pd.Version = 2; /* wrong version */
    CHECK(pRd(hProf, 1, &pd) == ERROR_INVALID_PARAMETER, "Read bad version");
    pd.Version = 1;
    pd.Size = 16; /* too small */
    CHECK(pRd(hProf, 1, &pd) == ERROR_INVALID_USER_BUFFER, "Read small size");
    pd.Size = sizeof(pd);
    pd.HwCountersCount = 0xCC;
    pd.HwCounters[0].Value = pd.HwCounters[1].Value = HW_UNTOUCHED;
    CHECK(pRd(hProf, 0x8, &pd) == ERROR_INVALID_PARAMETER, "Read bad flags");
    CHECK(RAISES_AV(pRd(hProf, 3, (PERF_DATA_T *)0x1234)), "Read bad ptr");

    CHECK(pRd(hProf, 3 /* DISPATCHING | HARDWARE_COUNTERS */, &pd) == ERROR_SUCCESS, "ReadThreadProfilingData #1");
    CHECK(pd.Size == sizeof(pd) && pd.Version == 1, "Read header");
    CHECK(pd.CycleTime > 0, "CycleTime > 0");
    CHECK(pd.HwCountersCount == 0 && pd.HwCounters[0].Value == HW_UNTOUCHED && pd.HwCounters[1].Value == HW_UNTOUCHED,
          "HwCountersCount=%u", (unsigned)pd.HwCountersCount);
    UINT64 c1 = pd.CycleTime;

    PERF_DATA_T pd2;
    memset(&pd2, 0, sizeof(pd2));
    pd2.Size = sizeof(pd2);
    pd2.Version = 1;
    CHECK(pRd(hProf, 1, &pd2) == ERROR_SUCCESS && pd2.CycleTime > c1 && pd2.HwCountersCount == 0,
          "Read #2 monotonic CycleTime");

    /* M1: HANDLE_FLAG_PROTECT_FROM_CLOSE prevents DisableThreadProfiling without corrupting live session */
    if (SetHandleInformation(hProf, HANDLE_FLAG_PROTECT_FROM_CLOSE, HANDLE_FLAG_PROTECT_FROM_CLOSE)) {
        CHECK(pDis(hProf) == ERROR_INVALID_HANDLE, "M1: Disable on protected handle fails");
        CHECK(pQry(GetCurrentThread(), &enabled) == ERROR_SUCCESS && enabled == TRUE,
              "M1: session stays active after failed protected Disable");
        SetHandleInformation(hProf, HANDLE_FLAG_PROTECT_FROM_CLOSE, 0);
    }
    SetLastError(LAST_ERR_SENTINEL);
    CHECK(pDis(hProf) == ERROR_SUCCESS, "DisableThreadProfiling");
    CHECK(pDis(hProf) == 4212 /* ERROR_WMI_ALREADY_DISABLED */, "Disable twice");
    CHECK(pQry(GetCurrentThread(), &enabled) == ERROR_SUCCESS && enabled == FALSE, "Query after Disable");
    CHECK(GetLastError() == LAST_ERR_SENTINEL, "Full profiling lifecycle preserved LastError");
}

static void test_mapping_volmount_bw_shortname_ums(void)
{
    printf("6. CreateFileMappingNumaA, FindNextVolumeMountPointA/W, Bandwidth, ShortName, UMS\n");
    PFN_CreateMapNumaA pMapA = (PFN_CreateMapNumaA)GetProcAddress(g_k32, "CreateFileMappingNumaA");
    CHECK(pMapA != NULL, "CreateFileMappingNumaA");
    if (pMapA) {
        char mapName[64];
        snprintf(mapName, sizeof(mapName), "Local\\k32_numa_map_%lu", (unsigned long)GetCurrentProcessId());
        HANDLE hm = pMapA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, mapName, 0xFFFFFFFFu);
        CHECK(hm != NULL, "CreateFileMappingNumaA named");
        if (hm) {
            DWORD *v = (DWORD *)MapViewOfFile(hm, FILE_MAP_ALL_ACCESS, 0, 0, 4096);
            CHECK(v != NULL, "MapViewOfFile");
            if (v) {
                v[0] = 0xCAFEBABEu;
                HANDLE hm2 = OpenFileMappingA(FILE_MAP_READ, FALSE, mapName);
                CHECK(hm2 != NULL, "OpenFileMappingA reopened numa mapping");
                if (hm2) {
                    const DWORD *v2 = (const DWORD *)MapViewOfFile(hm2, FILE_MAP_READ, 0, 0, 4096);
                    CHECK(v2 && v2[0] == 0xCAFEBABEu, "shared data match");
                    if (v2) UnmapViewOfFile(v2);
                    CloseHandle(hm2);
                }
                UnmapViewOfFile(v);
            }
            CloseHandle(hm);
        }
        SetLastError(0);
        CHECK(pMapA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, (LPCSTR)0x1234, 0) == NULL &&
              GetLastError() == ERROR_NOACCESS, "CreateFileMappingNumaA bad name ptr");
    }

    /* FindNextVolumeMountPointW / A */
    PFN_SetVolMountW       pSetVM  = (PFN_SetVolMountW)GetProcAddress(g_k32, "SetVolumeMountPointW");
    PFN_DelVolMountW       pDelVM  = (PFN_DelVolMountW)GetProcAddress(g_k32, "DeleteVolumeMountPointW");
    PFN_FindFirstVolMountW pFstVMW = (PFN_FindFirstVolMountW)GetProcAddress(g_k32, "FindFirstVolumeMountPointW");
    PFN_FindFirstVolMountA pFstVMA = (PFN_FindFirstVolMountA)GetProcAddress(g_k32, "FindFirstVolumeMountPointA");
    PFN_FindNextVolMountW  pNxtVMW = (PFN_FindNextVolMountW)GetProcAddress(g_k32, "FindNextVolumeMountPointW");
    PFN_FindNextVolMountA  pNxtVMA = (PFN_FindNextVolMountA)GetProcAddress(g_k32, "FindNextVolumeMountPointA");
    PFN_FindVolMountClose  pClsVM  = (PFN_FindVolMountClose)GetProcAddress(g_k32, "FindVolumeMountPointClose");
    CHECK(pSetVM && pDelVM && pFstVMW && pFstVMA && pNxtVMW && pNxtVMA && pClsVM, "volume mount APIs");
    if (pSetVM && pDelVM && pFstVMW && pFstVMA && pNxtVMW && pNxtVMA && pClsVM) {
        WCHAR volName[128] = { 0 };
        if (GetVolumeNameForVolumeMountPointW(L"C:\\", volName, 128)) {
            WCHAR rootW[MAX_PATH], mp1[MAX_PATH], mp2[MAX_PATH];
            char  rootA[MAX_PATH];
            DWORD pid = GetCurrentProcessId();
            swprintf(rootW, MAX_PATH, L"C:\\k32_vmroot_%lu\\", (unsigned long)pid);
            snprintf(rootA, MAX_PATH, "C:\\k32_vmroot_%lu\\", (unsigned long)pid);
            swprintf(mp1, MAX_PATH, L"%smount_alpha\\", rootW);
            swprintf(mp2, MAX_PATH, L"%smount_beta\\", rootW);

            CreateDirectoryW(rootW, NULL);
            CreateDirectoryW(mp1, NULL);
            CreateDirectoryW(mp2, NULL);
            CHECK(pSetVM(mp1, volName) && pSetVM(mp2, volName), "register 2 volume mount points");

            WCHAR outW[MAX_PATH];
            /* only a volume's root is enumerated, a folder in it is refused (Windows 26100, sweep130 mount.*) */
            SetLastError(0);
            CHECK(pFstVMW(rootW, outW, MAX_PATH) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_PATH_NOT_FOUND, "FindFirstVolumeMountPointW of a folder");
            HANDLE hvm = pFstVMW(L"C:\\", outW, MAX_PATH);
            CHECK(hvm != INVALID_HANDLE_VALUE && outW[0] != 0, "FindFirstVolumeMountPointW");
            if (hvm != INVALID_HANDLE_VALUE) {
                /* Small buffer -> ERROR_MORE_DATA without advancing! */
                WCHAR tinyW[2];
                SetLastError(0);
                CHECK(!pNxtVMW(hvm, tinyW, 2) && GetLastError() == ERROR_MORE_DATA, "FindNextW tiny buf");
                CHECK(pNxtVMW(hvm, outW, MAX_PATH) && outW[0] != 0, "FindNextVolumeMountPointW #2");
                SetLastError(0);
                CHECK(!pNxtVMW(hvm, outW, MAX_PATH) && GetLastError() == ERROR_NO_MORE_FILES, "FindNextW EOF");
                CHECK(pClsVM(hvm), "FindVolumeMountPointClose W");
            }

            char outA[MAX_PATH];
            SetLastError(0);
            CHECK(pFstVMA(rootA, outA, MAX_PATH) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_PATH_NOT_FOUND, "FindFirstVolumeMountPointA of a folder");
            HANDLE hvma = pFstVMA("C:\\", outA, MAX_PATH);
            CHECK(hvma != INVALID_HANDLE_VALUE && outA[0] != 0, "FindFirstVolumeMountPointA");
            if (hvma != INVALID_HANDLE_VALUE) {
                char tinyA[2];
                SetLastError(0);
                CHECK(!pNxtVMA(hvma, tinyA, 2) && GetLastError() == ERROR_MORE_DATA, "FindNextA tiny buf");
                CHECK(pNxtVMA(hvma, outA, MAX_PATH) && outA[0] != 0, "FindNextVolumeMountPointA #2");
                SetLastError(0);
                CHECK(!pNxtVMA(hvma, outA, MAX_PATH) && GetLastError() == ERROR_NO_MORE_FILES, "FindNextA EOF");
                CHECK(pClsVM(hvma), "FindVolumeMountPointClose A");
            }
            pDelVM(mp1);
            pDelVM(mp2);
            RemoveDirectoryW(mp1);
            RemoveDirectoryW(mp2);
            RemoveDirectoryW(rootW);
        }
        SetLastError(0);
        WCHAR bufW[32];
        CHECK(!pNxtVMW(INVALID_HANDLE_VALUE, bufW, 32) && GetLastError() == ERROR_INVALID_HANDLE, "FindNextW bad handle");
        SetLastError(0);
        CHECK(!pNxtVMA(NULL, NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "FindNextA NULL buf");
    }

    /* Bandwidth reservation & SetFileShortName */
    PFN_SetBwRes  pSetBw = (PFN_SetBwRes)GetProcAddress(g_k32, "SetFileBandwidthReservation");
    PFN_GetBwRes  pGetBw = (PFN_GetBwRes)GetProcAddress(g_k32, "GetFileBandwidthReservation");
    PFN_SetShortW pSsnW  = (PFN_SetShortW)GetProcAddress(g_k32, "SetFileShortNameW");
    PFN_SetShortA pSsnA  = (PFN_SetShortA)GetProcAddress(g_k32, "SetFileShortNameA");
    CHECK(pSetBw && pGetBw && pSsnW && pSsnA, "resolve bw & shortname APIs");

    WCHAR tmpDirW[MAX_PATH], fpathW[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpDirW);
    swprintf(fpathW, MAX_PATH, L"%sk32_bw_%lu.dat", tmpDirW, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileW(fpathW, GENERIC_READ | GENERIC_WRITE | DELETE, FILE_SHARE_READ,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "open temp file for bw/shortname");
    if (hf != INVALID_HANDLE_VALUE && pSetBw && pGetBw && pSsnW && pSsnA) {
        DWORD per = 99, bpp = 99, xfer = 0, outs = 0;
        BOOL disc = TRUE;
        CHECK(pGetBw(hf, &per, &bpp, &disc, &xfer, &outs) && per == 0 && bpp == 0 && disc == FALSE && xfer >= 4096,
              "initial GetFileBandwidthReservation");
        CHECK(pSetBw(hf, 50, 16384, TRUE, &xfer, &outs) && xfer >= 4096 && outs >= 1, "SetFileBandwidthReservation");
        CHECK(pGetBw(hf, &per, &bpp, &disc, &xfer, &outs) && per == 50 && bpp == 16384 && disc == TRUE,
              "stored GetFileBandwidthReservation");
        /* C1 regression: near-UINT32_MAX bytes_per_period must not wrap to xfer=0 / SIGFPE */
        CHECK(pSetBw(hf, 100, 0xFFFFFFFFu, FALSE, &xfer, &outs) && xfer == 65536u && outs == 64u,
              "C1: SetFileBandwidthReservation(0xFFFFFFFF) xfer=%lu outs=%lu", (unsigned long)xfer, (unsigned long)outs);
        CHECK(pSetBw(hf, 100, 0xFFFFF001u, FALSE, &xfer, &outs) && xfer == 65536u && outs == 64u,
              "C1: SetFileBandwidthReservation(0xFFFFF001)");
        CHECK(pSetBw(hf, 100, 0xFFFF0002u, FALSE, &xfer, &outs) && xfer == 65536u && outs == 64u,
              "C1: SetFileBandwidthReservation(0xFFFF0002)");
        CHECK(pSetBw(hf, 0, 0, FALSE, &xfer, &outs), "clear bandwidth reservation");
        CHECK(pGetBw(hf, &per, &bpp, &disc, &xfer, &outs) && per == 0 && bpp == 0, "cleared GetFileBandwidthReservation");
        SetLastError(0);
        CHECK(!pSetBw(hf, 10, 0, FALSE, &xfer, &outs) && GetLastError() == ERROR_INVALID_PARAMETER, "mismatched bw");
        SetLastError(0);
        CHECK(!pGetBw(INVALID_HANDLE_VALUE, &per, &bpp, &disc, &xfer, &outs) && GetLastError() == ERROR_INVALID_HANDLE, "bad handle bw");

        CHECK(pSsnW(hf, L"TEST~1.DAT"), "SetFileShortNameW valid");
        CHECK(pSsnA(hf, "ABC~2.TXT"), "SetFileShortNameA valid");
        CHECK(pSsnW(hf, L""), "SetFileShortNameW clear");
        SetLastError(0);
        CHECK(!pSsnW(hf, L"TOOLONGFILENAME.TXT") && GetLastError() == ERROR_INVALID_PARAMETER, "SetFileShortNameW too long");
        SetLastError(0);
        CHECK(!pSsnA(hf, "BAD\\NAME") && GetLastError() == ERROR_INVALID_PARAMETER, "SetFileShortNameA slash");
        SetLastError(0);
        CHECK(!pSsnW(hf, (LPCWSTR)0x1234) && GetLastError() == ERROR_NOACCESS, "SetFileShortNameW bad ptr");

        /* Read-only and write-without-DELETE handles denied for SetFileShortName */
        HANDLE hro = CreateFileW(fpathW, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                 NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hro != INVALID_HANDLE_VALUE) {
            SetLastError(0);
            CHECK(!pSsnW(hro, L"RO~1.DAT") && GetLastError() == ERROR_ACCESS_DENIED, "SetFileShortNameW RO denied");
            CloseHandle(hro);
        }
        HANDLE hwo = CreateFileW(fpathW, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                 NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hwo != INVALID_HANDLE_VALUE) {
            SetLastError(0);
            CHECK(!pSsnW(hwo, L"WO~1.DAT") && GetLastError() == ERROR_ACCESS_DENIED, "SetFileShortNameW WRITE-without-DELETE denied");
            CloseHandle(hwo);
        }
        CloseHandle(hf);
    }
    DeleteFileW(fpathW);

    /* GetUmsSystemThreadInformation */
    PFN_GetUmsSys pUms = (PFN_GetUmsSys)GetProcAddress(g_k32, "GetUmsSystemThreadInformation");
    CHECK(pUms != NULL, "GetUmsSystemThreadInformation");
    if (pUms) {
        UMS_SYS_INFO_T ui = { 0x0100u, 0xDEADBEEFu };
        CHECK(pUms(GetCurrentThread(), &ui) && ui.ThreadUmsFlags == 0, "GetUmsSystemThreadInformation current thread");
        ui.UmsVersion = 0x9999u;
        SetLastError(0);
        CHECK(!pUms(GetCurrentThread(), &ui) && GetLastError() == ERROR_INVALID_PARAMETER, "UMS bad version");
        ui.UmsVersion = 0x0100u;
        SetLastError(0);
        CHECK(!pUms(GetCurrentProcess(), &ui) && GetLastError() == ERROR_INVALID_HANDLE, "UMS process handle");
        SetLastError(0);
        CHECK(!pUms(GetCurrentThread(), (UMS_SYS_INFO_T *)0x1234) && GetLastError() == ERROR_NOACCESS, "UMS bad ptr");
    }
}

static DWORD WINAPI kthread_worker(LPVOID param)
{
    volatile DWORD *p = (volatile DWORD *)param;
    *p = 0x54301234u;
    return 42u;
}

static volatile int g_timer_fired;
static void CALLBACK timer_q_cb(PVOID param, BOOLEAN timed_out)
{
    (void)timed_out;
    g_timer_fired = 1;
    SetEvent((HANDLE)param);
}

static void test_undocumented_19(void)
{
    printf("7. All 19 Undocumented & P1-6 kernel32 exports\n");
    PFN_CancelWake       pCancelW  = (PFN_CancelWake)GetProcAddress(g_k32, "CancelDeviceWakeupRequest");
    PFN_CloseSysH        pCloseSys = (PFN_CloseSysH)GetProcAddress(g_k32, "CloseSystemHandle");
    PFN_CreateJobSet     pJobSet   = (PFN_CreateJobSet)GetProcAddress(g_k32, "CreateJobSet");
    PFN_CreateKThread    pKThread  = (PFN_CreateKThread)GetProcAddress(g_k32, "CreateKernelThread");
    PFN_CreateProcIntSec pCpiSec   = (PFN_CreateProcIntSec)GetProcAddress(g_k32, "CreateProcessInternalWSecure");
    PFN_GetUmPolicy      pGetPol   = (PFN_GetUmPolicy)GetProcAddress(g_k32, "GetProcessUserModeExceptionPolicy");
    PFN_SetUmPolicy      pSetPol   = (PFN_SetUmPolicy)GetProcAddress(g_k32, "SetProcessUserModeExceptionPolicy");
    PFN_ThkVoid          pThkPro   = (PFN_ThkVoid)GetProcAddress(g_k32, "K32Thk1632Prolog");
    PFN_ThkVoid          pThkEpi   = (PFN_ThkVoid)GetProcAddress(g_k32, "K32Thk1632Epilog");
    PFN_NumaQueryNode    pNumaQ    = (PFN_NumaQueryNode)GetProcAddress(g_k32, "NumaVirtualQueryNode");
    PFN_OpenDataFile     pOpenData = (PFN_OpenDataFile)GetProcAddress(g_k32, "OpenDataFile");
    PFN_PrivMoveIdW      pPrivMove = (PFN_PrivMoveIdW)GetProcAddress(g_k32, "PrivMoveFileIdentityW");
    PFN_ReplacePart      pRepPart  = (PFN_ReplacePart)GetProcAddress(g_k32, "ReplacePartitionUnit");
    PFN_SetMsgWait       pMsgWait  = (PFN_SetMsgWait)GetProcAddress(g_k32, "SetMessageWaitingIndicator");
    PFN_SetPipeAttr      pPipeAttr = (PFN_SetPipeAttr)GetProcAddress(g_k32, "SetNamedPipeAttribute");
    PFN_SetTimerQ        pSetTmr   = (PFN_SetTimerQ)GetProcAddress(g_k32, "SetTimerQueueTimer");
    PFN_DebugOut         pDbgOut   = (PFN_DebugOut)GetProcAddress(g_k32, "_DebugOut");
    PFN_DebugPrintf      pDbgPrf   = (PFN_DebugPrintf)GetProcAddress(g_k32, "_DebugPrintf");
    PFN_dprintf          pDprf     = (PFN_dprintf)GetProcAddress(g_k32, "dprintf");

    /* CancelDeviceWakeupRequest + CloseSystemHandle + SetMessageWaitingIndicator */
    HANDLE hEv = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(hEv != NULL, "create event");
    CHECK(pCancelW(hEv), "CancelDeviceWakeupRequest(valid)");
    SetLastError(0);
    CHECK(!pCancelW(INVALID_HANDLE_VALUE) && GetLastError() == ERROR_INVALID_HANDLE, "CancelDeviceWakeupRequest(invalid)");
    CHECK(pMsgWait(hEv, 3) && pMsgWait(hEv, 0), "SetMessageWaitingIndicator(valid)");
    SetLastError(0);
    CHECK(!pMsgWait(NULL, 1) && GetLastError() == ERROR_INVALID_HANDLE, "SetMessageWaitingIndicator(NULL)");
    CHECK(pCloseSys(hEv), "CloseSystemHandle(valid)");
    SetLastError(0);
    CHECK(!pCloseSys(hEv) && GetLastError() == ERROR_INVALID_HANDLE, "CloseSystemHandle(already closed)");

    /* CreateJobSet */
    HANDLE j1 = CreateJobObjectW(NULL, NULL);
    HANDLE j2 = CreateJobObjectW(NULL, NULL);
    CHECK(j1 && j2, "CreateJobObjectW");
    if (j1 && j2) {
        JOB_SET_ARRAY_T arr[2] = { { j1, 1, 0 }, { j2, 2, 0 } };
        CHECK(pJobSet(2, arr, 0), "CreateJobSet valid 2 jobs");
        SetLastError(0);
        CHECK(!pJobSet(2, arr, 1) && GetLastError() == ERROR_INVALID_PARAMETER, "CreateJobSet bad flags");
        SetLastError(0);
        CHECK(!pJobSet(0, arr, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "CreateJobSet 0 count");
        SetLastError(0);
        CHECK(!pJobSet(1, (JOB_SET_ARRAY_T *)0x1234, 0) && GetLastError() == ERROR_NOACCESS, "CreateJobSet bad ptr");
        CloseHandle(j1);
        CloseHandle(j2);
    }

    /* CreateKernelThread */
    volatile DWORD kt_val = 0;
    DWORD ktid = 0;
    HANDLE hkt = pKThread(NULL, 0, kthread_worker, (LPVOID)&kt_val, 0, &ktid);
    CHECK(hkt != NULL && ktid != 0, "CreateKernelThread");
    if (hkt) {
        WaitForSingleObject(hkt, 5000);
        DWORD ec = 0;
        GetExitCodeThread(hkt, &ec);
        CHECK(kt_val == 0x54301234u && ec == 42u, "CreateKernelThread ran (val=%08lx ec=%lu)", (unsigned long)kt_val, (unsigned long)ec);
        CloseHandle(hkt);
    }
    SetLastError(0);
    CHECK(pKThread(NULL, 0, NULL, NULL, 0, NULL) == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "CreateKernelThread(NULL)");

    /* M4: CreateProcessInternalWSecure@0 */
    SetLastError(0);
    CHECK(!pCpiSec() && GetLastError() == ERROR_CALL_NOT_IMPLEMENTED, "CreateProcessInternalWSecure@0");

    /* Get/SetProcessUserModeExceptionPolicy */
    DWORD pol = 0xDEADBEEFu;
    CHECK(pGetPol(&pol) && pol == 1u, "default UM exception policy=1");
    CHECK(pSetPol(0u) && pGetPol(&pol) && pol == 0u, "set UM exception policy=0");
    CHECK(pSetPol(1u) && pGetPol(&pol) && pol == 1u, "restore UM exception policy=1");
    SetLastError(0);
    CHECK(!pSetPol(2u) && GetLastError() == ERROR_INVALID_PARAMETER, "invalid UM policy flag");
    SetLastError(0);
    CHECK(!pGetPol((LPDWORD)0x1234) && GetLastError() == ERROR_NOACCESS, "GetPolicy bad ptr");

    /* K32Thk1632Prolog / K32Thk1632Epilog */
    SetLastError(LAST_ERR_SENTINEL);
    pThkPro();
    pThkEpi();
    CHECK(GetLastError() == LAST_ERR_SENTINEL, "K32Thk1632 preserved LastError");

    /* NumaVirtualQueryNode */
    ULONG_PTR ranges[2] = { (ULONG_PTR)0x00401234u, (ULONG_PTR)0x00405678u };
    ULONG_PTR outPages[2] = { 0, 0 };
    UINT64 nq = pNumaQ(2, ranges, outPages, (ULONG)sizeof(outPages));
    CHECK(nq == 2 && outPages[0] == (ULONG_PTR)0x00401000u && outPages[1] == (ULONG_PTR)0x00405000u,
          "NumaVirtualQueryNode nq=%llu", (unsigned long long)nq);
    SetLastError(0);
    CHECK(pNumaQ(0, ranges, outPages, sizeof(outPages)) == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "NumaQ 0");
    SetLastError(0);
    CHECK(pNumaQ(1, (const ULONG_PTR *)0x1234, outPages, sizeof(outPages)) == 0 && GetLastError() == ERROR_NOACCESS, "NumaQ bad ptr");

    /* OpenDataFile(HANDLE, DWORD) + PrivMoveFileIdentityW */
    WCHAR tmpDirW[MAX_PATH], df1[MAX_PATH], df2[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpDirW);
    swprintf(df1, MAX_PATH, L"%sk32_odf_%lu.bin", tmpDirW, (unsigned long)GetCurrentProcessId());
    swprintf(df2, MAX_PATH, L"%sk32_pmv_%lu.bin", tmpDirW, (unsigned long)GetCurrentProcessId());
    DeleteFileW(df1); DeleteFileW(df2);
    HANDLE hf = CreateFileW(df1, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD bw = 0;
    WriteFile(hf, "DATA543", 7, &bw, NULL);
    SetFilePointer(hf, 0, NULL, FILE_BEGIN);

    HANDLE hdf = pOpenData(hf, 0);
    CHECK(hdf != INVALID_HANDLE_VALUE && hdf != hf, "OpenDataFile(valid file handle)");
    if (hdf != INVALID_HANDLE_VALUE) {
        char buf[16] = { 0 };
        DWORD br = 0;
        CHECK(ReadFile(hdf, buf, 7, &br, NULL) && br == 7 && memcmp(buf, "DATA543", 7) == 0, "OpenDataFile read");
        CloseHandle(hdf);
    }
    SetLastError(0);
    CHECK(pOpenData(hf, 1) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_PARAMETER, "OpenDataFile unused!=0");
    CloseHandle(hf);
    SetLastError(0);
    CHECK(pOpenData(INVALID_HANDLE_VALUE, 0) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_HANDLE, "OpenDataFile bad handle");
    HANDLE hEv2 = CreateEventW(NULL, TRUE, FALSE, NULL);
    SetLastError(0);
    CHECK(pOpenData(hEv2, 0) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_HANDLE, "OpenDataFile non-file handle");
    CloseHandle(hEv2);

    CHECK(pPrivMove(df1, df2, 1 /* MOVEFILE_REPLACE_EXISTING */), "PrivMoveFileIdentityW");
    CHECK(GetFileAttributesW(df1) == INVALID_FILE_ATTRIBUTES && GetFileAttributesW(df2) != INVALID_FILE_ATTRIBUTES,
          "PrivMoveFileIdentityW moved file");
    SetLastError(0);
    CHECK(!pPrivMove((LPCWSTR)0x1234, df2, 0) && GetLastError() == ERROR_NOACCESS, "PrivMoveFileIdentityW bad ptr");
    DeleteFileW(df2);

    /* ReplacePartitionUnit */
    SetLastError(0);
    CHECK(!pRepPart(L"\\Device\\Harddisk0", L"\\Device\\Harddisk1", 1) && GetLastError() == ERROR_INVALID_PARAMETER,
          "ReplacePartitionUnit flags!=0");
    SetLastError(0);
    CHECK(!pRepPart(L"\\Device\\Harddisk0", L"\\Device\\Harddisk1", 0) && GetLastError() == ERROR_NOT_SUPPORTED,
          "ReplacePartitionUnit valid args -> NOT_SUPPORTED");
    SetLastError(0);
    CHECK(!pRepPart((LPWSTR)0x1234, L"\\Device\\Harddisk1", 0) && GetLastError() == ERROR_NOACCESS,
          "ReplacePartitionUnit bad ptr");

    /* SetNamedPipeAttribute */
    WCHAR pipeName[128];
    swprintf(pipeName, 128, L"\\\\.\\pipe\\k32_attr_test_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE hp = CreateNamedPipeW(pipeName, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
    CHECK(hp != INVALID_HANDLE_VALUE, "CreateNamedPipeW");
    if (hp != INVALID_HANDLE_VALUE) {
        const char val[] = "k32-attr-value";
        CHECK(pPipeAttr(hp, 0, "Attr0", (PVOID)val, sizeof(val)), "SetNamedPipeAttribute type 0");
        CHECK(pPipeAttr(hp, 1, "Attr1", (PVOID)val, sizeof(val)), "SetNamedPipeAttribute type 1");
        CHECK(pPipeAttr(hp, 2, "Attr2", (PVOID)val, sizeof(val)), "SetNamedPipeAttribute type 2");
        CHECK(pPipeAttr(hp, 0, "Attr0", NULL, 0), "SetNamedPipeAttribute delete");
        SetLastError(0);
        CHECK(!pPipeAttr(hp, 3, "BadType", (PVOID)val, sizeof(val)) && GetLastError() == ERROR_INVALID_PARAMETER, "bad attr type");
        SetLastError(0);
        CHECK(!pPipeAttr(hp, 0, "BadVal", (PVOID)0x1234, 8) && GetLastError() == ERROR_NOACCESS, "bad attr val ptr");
        CloseHandle(hp);
        /* M6: recreate pipe after close (handle/object slot reuse) — attributes cleanly owned by tt_pipe */
        HANDLE hp2 = CreateNamedPipeW(pipeName, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
        CHECK(hp2 != INVALID_HANDLE_VALUE, "M6: recreate pipe after close");
        if (hp2 != INVALID_HANDLE_VALUE) {
            CHECK(pPipeAttr(hp2, 0, "FreshAttr", (PVOID)val, sizeof(val)), "M6: set attr on recreated pipe");
            CloseHandle(hp2);
        }
    }
    SetLastError(0);
    CHECK(!pPipeAttr(INVALID_HANDLE_VALUE, 0, "X", NULL, 0) && GetLastError() == ERROR_INVALID_HANDLE, "bad pipe handle");

    /* SetTimerQueueTimer */
    HANDLE hq = CreateTimerQueue();
    HANDLE hTev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(hq != NULL && hTev != NULL, "CreateTimerQueue");
    if (hq && hTev) {
        g_timer_fired = 0;
        HANDLE ht = pSetTmr(hq, timer_q_cb, hTev, 10, 0, FALSE);
        CHECK(ht != NULL, "SetTimerQueueTimer");
        if (ht) {
            DWORD w = WaitForSingleObject(hTev, 5000);
            CHECK(w == WAIT_OBJECT_0 && g_timer_fired == 1, "SetTimerQueueTimer callback fired");
            DeleteTimerQueueTimer(hq, ht, INVALID_HANDLE_VALUE);
        }
        SetLastError(0);
        CHECK(pSetTmr(hq, NULL, NULL, 10, 0, FALSE) == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "SetTimerQ NULL cb");
        DeleteTimerQueueEx(hq, INVALID_HANDLE_VALUE);
        CloseHandle(hTev);
    }

    /* _DebugOut (cdecl varargs), _DebugPrintf, dprintf (LastError preserved + safe bad ptrs) */
    SetLastError(LAST_ERR_SENTINEL);
    pDbgOut(0, "k32-1 debug out %d %s\n", 543, "ok");
    pDbgOut(0, NULL);
    pDbgOut(0, (LPCSTR)0x1234);
    pDbgPrf("k32-1 debug printf %d %s\n", 543, "ok");
    pDbgPrf(NULL);
    pDbgPrf((LPCSTR)0x1234);
    pDprf("k32-1 dprintf %u %s\n", 48u, "ok");
    pDprf(NULL);
    pDprf((LPCSTR)0x1234);
    CHECK(GetLastError() == LAST_ERR_SENTINEL, "debug prints preserved LastError");
}

#ifdef __i386__
static void test_i386_abi_stack(void)
{
    printf("8. i386 stdcall & cdecl stack-drift checks\n");
    unsigned eax = 0;

    /* EnableThreadProfiling@20: HANDLE(4) + DWORD(4) + DWORD64(8) + HANDLE*(4) = 5 words */
    HANDLE outH = NULL;
    unsigned a_en[5] = { 0, 0x2, 0, 0, (unsigned)(uintptr_t)&outH };
    CHECK(abi32_esp_drift(GetProcAddress(g_k32, "EnableThreadProfiling"), a_en, 5, 0, &eax) == 0 &&
          eax == ERROR_INVALID_PARAMETER, "i386 EnableThreadProfiling@20 drift");

    /* K32Thk1632Prolog@0 / Epilog@0 */
    CHECK(abi32_esp_drift(GetProcAddress(g_k32, "K32Thk1632Prolog"), NULL, 0, 0, NULL) == 0, "i386 K32Thk1632Prolog@0 drift");
    CHECK(abi32_esp_drift(GetProcAddress(g_k32, "K32Thk1632Epilog"), NULL, 0, 0, NULL) == 0, "i386 K32Thk1632Epilog@0 drift");

    /* _DebugPrintf (cdecl: caller pops 3 words = 12 bytes) */
    const char *fmt = "i386 abi %d %s\n";
    unsigned a_dp[3] = { (unsigned)(uintptr_t)fmt, 543u, (unsigned)(uintptr_t)"ok" };
    CHECK(abi32_esp_drift(GetProcAddress(g_k32, "_DebugPrintf"), a_dp, 3, 12, NULL) == 0, "i386 _DebugPrintf cdecl drift");
    CHECK(abi32_esp_drift(GetProcAddress(g_k32, "dprintf"), a_dp, 3, 12, NULL) == 0, "i386 dprintf cdecl drift");

    /* M5: _DebugOut (cdecl varargs: caller pops 4 words = 16 bytes) */
    unsigned a_do[4] = { 0u, (unsigned)(uintptr_t)fmt, 543u, (unsigned)(uintptr_t)"ok" };
    CHECK(abi32_esp_drift(GetProcAddress(g_k32, "_DebugOut"), a_do, 4, 16, NULL) == 0, "i386 _DebugOut cdecl drift");

    /* SetFileBandwidthReservation@24 (6 words) */
    unsigned a_bw[6] = { 0, 0, 0, 0, 0, 0 };
    CHECK(abi32_esp_drift(GetProcAddress(g_k32, "SetFileBandwidthReservation"), a_bw, 6, 0, &eax) == 0 && eax == 0,
          "i386 SetFileBandwidthReservation@24 drift");

    /* CopyFileTransactedW@28 (7 words) */
    unsigned a_cp[7] = { 0, 0, 0, 0, 0, 0, 0 };
    CHECK(abi32_esp_drift(GetProcAddress(g_k32, "CopyFileTransactedW"), a_cp, 7, 0, &eax) == 0 && eax == 0,
          "i386 CopyFileTransactedW@28 drift");

    /* M4: CreateProcessInternalWSecure@0 (0 words) */
    CHECK(abi32_esp_drift(GetProcAddress(g_k32, "CreateProcessInternalWSecure"), NULL, 0, 0, &eax) == 0 && eax == 0,
          "i386 CreateProcessInternalWSecure@0 drift");
}
#endif

int main(void)
{
    g_k32 = GetModuleHandleA("kernel32.dll");
    g_kb  = GetModuleHandleA("kernelbase.dll");
    if (!g_kb) g_kb = LoadLibraryA("kernelbase.dll");
    g_nt  = GetModuleHandleA("ntdll.dll");
    CHECK(g_k32 != NULL && g_nt != NULL, "load base modules");
    if (!g_k32 || !g_nt) return 1;

    test_resolution_all_48();
    test_secure_mem_cache();
    test_awe_scatter();
    test_txf_14();
    test_thread_profiling();
    test_mapping_volmount_bw_shortname_ums();
    test_undocumented_19();
#ifdef __i386__
    test_i386_abi_stack();
#endif

    if (fails) {
        printf("KERNEL32_WIN10_TXF_543 FAILED (%d failures)\n", fails);
        return 1;
    }
    printf("KERNEL32_WIN10_TXF_543 OK\n");
    return 0;
}
