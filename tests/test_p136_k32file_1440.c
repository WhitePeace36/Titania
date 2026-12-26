/*
 * Regression test for Push-136 core stack-frame (< 4 KiB) & artificial-limit / OOM cleanup:
 *   1. kernelbase_internal_ext.cpp: hwprintf > 4096-WCHAR formatted output & > 32768-WCHAR fmt
 *   2. dstorage.cpp: CreateStatusArray > DS_MAX_STATUS_CAP (1<<20) + OOM parity, SetRequestResults
 *                    chunked on a 64 KiB reserved-stack thread
 *   3. services.cpp: StartServiceW/A > 4096 argc (remove MAX_SVC_ARGC) + overflow/unmapped guards
 *   4. file.cpp / sync.cpp: SIB-STK64K-23 & < 4 KiB stack frames on a 64 KiB reserved-stack thread
 *      (CreateFileW, non-existent drive lookup, GetVolumeNameForVolumeMountPointW, GetFileAttributesW,
 *       RemoveDirectoryW / tt_really_in_prefix / tt_any_open_file_under)
 *   5. kernel32_heap.cpp: GetProcessHeaps with > 64 private heaps (fallible tt::Malloc path)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <wchar.h>
#include <setjmp.h>

static volatile LONG g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt " (gle=%lu)\n", \
                __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        InterlockedIncrement(&g_fails); \
    } \
} while (0)

/* ---- 1. kernelbase!hwprintf uncapped formatting ---- */
typedef int (__cdecl *PFN_hwprintf)(HANDLE, const WCHAR *, ...);

static jmp_buf g_hw_seh_jb;
static volatile LONG g_hw_seh_active = 0;
static volatile LONG g_hw_seh_caught = 0;

static LONG WINAPI hw_seh_veh(EXCEPTION_POINTERS *ep)
{
    if (InterlockedCompareExchange(&g_hw_seh_active, 0, 0) != 0 &&
        ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) {
        InterlockedExchange(&g_hw_seh_active, 0);
        InterlockedIncrement(&g_hw_seh_caught);
        longjmp(g_hw_seh_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void test_hwprintf_uncapped(void)
{
    HMODULE kb = GetModuleHandleW(L"kernelbase.dll");
    if (!kb) kb = LoadLibraryW(L"kernelbase.dll");
    CHECK(kb != NULL, "kernelbase.dll handle");
    if (!kb) return;
    PFN_hwprintf pHwprintf = (PFN_hwprintf)(void *)GetProcAddress(kb, "hwprintf");
    CHECK(pHwprintf != NULL, "GetProcAddress(kernelbase, hwprintf)");
    if (!pHwprintf) return;

    WCHAR tmpdir[MAX_PATH], fpath[MAX_PATH + 64];
    DWORD tl = GetTempPathW(MAX_PATH, tmpdir);
    CHECK(tl > 0 && tl < MAX_PATH, "GetTempPathW");
    swprintf(fpath, MAX_PATH + 64, L"%sp136_hwprintf_%lu.txt", tmpdir, (unsigned long)GetCurrentProcessId());

    HANDLE hf = CreateFileW(fpath, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW hwprintf test file");
    if (hf == INVALID_HANDLE_VALUE) return;

    /* 1a. Formatted output > 4096 WCHARs (6000 WCHARs via %ls) */
    const size_t N1 = 6000;
    WCHAR *arg1 = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, (N1 + 1) * sizeof(WCHAR));
    CHECK(arg1 != NULL, "HeapAlloc arg1");
    if (arg1) {
        for (size_t i = 0; i < N1; i++) arg1[i] = (WCHAR)(L'A' + (i % 26));
        arg1[N1] = 0;

        SetLastError(0x13572468u);
        int nw = pHwprintf(hf, L"[%ls]", arg1);
        CHECK(nw == (int)(N1 + 2), "hwprintf 6002 chars returned %d (expected %u)", nw, (unsigned)(N1 + 2));
        CHECK(GetLastError() == 0x13572468u, "hwprintf preserves LastError");

        DWORD fsz = GetFileSize(hf, NULL);
        CHECK(fsz == (DWORD)(N1 + 2), "file size=%lu expected=%u", (unsigned long)fsz, (unsigned)(N1 + 2));
        char *rbuf = (char *)HeapAlloc(GetProcessHeap(), 0, N1 + 16);
        if (rbuf) {
            DWORD got = 0;
            SetFilePointer(hf, 0, NULL, FILE_BEGIN);
            CHECK(ReadFile(hf, rbuf, (DWORD)(N1 + 2), &got, NULL) && got == (DWORD)(N1 + 2),
                  "ReadFile got=%lu", (unsigned long)got);
            CHECK(rbuf[0] == '[' && rbuf[N1 + 1] == ']', "brackets mismatch: %c .. %c", rbuf[0], rbuf[N1 + 1]);
            int bad = 0;
            for (size_t i = 0; i < N1; i++) {
                if (rbuf[i + 1] != (char)('A' + (i % 26))) { bad = 1; break; }
            }
            CHECK(!bad, "hwprintf 6000-char payload byte mismatch");
            HeapFree(GetProcessHeap(), 0, rbuf);
        }
        HeapFree(GetProcessHeap(), 0, arg1);
    }

    /* 1b. Format string > 32768 WCHARs (34000 literal chars) */
    const size_t N2 = 34000;
    WCHAR *fmt2 = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, (N2 + 1) * sizeof(WCHAR));
    CHECK(fmt2 != NULL, "HeapAlloc fmt2");
    if (fmt2) {
        for (size_t i = 0; i < N2; i++) fmt2[i] = (WCHAR)(L'0' + (i % 10));
        fmt2[N2] = 0;
        SetFilePointer(hf, 0, NULL, FILE_BEGIN);
        SetEndOfFile(hf);
        int nw2 = pHwprintf(hf, fmt2);
        CHECK(nw2 == (int)N2, "hwprintf 34000-char fmt returned %d (expected %u)", nw2, (unsigned)N2);
        DWORD fsz2 = GetFileSize(hf, NULL);
        CHECK(fsz2 == (DWORD)N2, "34000-char file size=%lu", (unsigned long)fsz2);
        HeapFree(GetProcessHeap(), 0, fmt2);
    }

    /* 1c. Empty string & invalid handle edge cases */
    CHECK(pHwprintf(hf, L"") == 0, "hwprintf empty string");
    CHECK(pHwprintf(INVALID_HANDLE_VALUE, L"hi") == -1, "hwprintf INVALID_HANDLE_VALUE");
    CHECK(pHwprintf(hf, NULL) == -1, "hwprintf NULL fmt");

    /* 1d. Surrogate pair (U+1F600 -> F0 9F 98 80) straddling the 16384-WCHAR chunk boundary + non-ASCII */
    const size_t N3 = 16390;
    WCHAR *arg3 = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, (N3 + 1) * sizeof(WCHAR));
    CHECK(arg3 != NULL, "HeapAlloc arg3");
    if (arg3) {
        for (size_t i = 0; i < N3; i++) arg3[i] = 0x00E9u; /* U+00E9 (2-byte UTF-8: C3 A9) */
        arg3[16383] = 0xD83Du; /* high surrogate at last WCHAR of chunk 0 */
        arg3[16384] = 0xDE00u; /* low surrogate at first WCHAR of chunk 1 */
        arg3[N3] = 0;
        SetFilePointer(hf, 0, NULL, FILE_BEGIN);
        SetEndOfFile(hf);
        int nw3 = pHwprintf(hf, L"%ls", arg3);
        CHECK(nw3 == (int)N3, "hwprintf surrogate-boundary returned %d expected %u", nw3, (unsigned)N3);
        const DWORD exp_u8 = (DWORD)((N3 - 2) * 2 + 4);
        DWORD fsz3 = GetFileSize(hf, NULL);
        CHECK(fsz3 == exp_u8, "hwprintf surrogate-boundary UTF-8 size=%lu expected=%lu",
              (unsigned long)fsz3, (unsigned long)exp_u8);
        unsigned char *u8 = (unsigned char *)HeapAlloc(GetProcessHeap(), 0, exp_u8 + 16);
        if (u8 && fsz3 == exp_u8) {
            DWORD got3 = 0;
            SetFilePointer(hf, 0, NULL, FILE_BEGIN);
            CHECK(ReadFile(hf, u8, exp_u8, &got3, NULL) && got3 == exp_u8, "ReadFile surrogate-boundary");
            size_t sur_off = 16383u * 2u;
            CHECK(u8[sur_off] == 0xF0u && u8[sur_off + 1] == 0x9Fu &&
                  u8[sur_off + 2] == 0x98u && u8[sur_off + 3] == 0x80u,
                  "surrogate pair UTF-8 bytes=%02x %02x %02x %02x (expected F0 9F 98 80)",
                  u8[sur_off], u8[sur_off + 1], u8[sur_off + 2], u8[sur_off + 3]);
            CHECK(u8[sur_off + 4] == 0xC3u && u8[sur_off + 5] == 0xA9u, "post-surrogate char mismatch");
            HeapFree(GetProcessHeap(), 0, u8);
        }
        HeapFree(GetProcessHeap(), 0, arg3);
    }

    /* 1e. SEH unwind during hwprintf (%ls bad ptr) recovers cleanly without crash/leak */
    {
        PVOID veh = AddVectoredExceptionHandler(1, hw_seh_veh);
        CHECK(veh != NULL, "AddVectoredExceptionHandler for hwprintf SEH");
        if (veh) {
            InterlockedExchange(&g_hw_seh_caught, 0);
            if (setjmp(g_hw_seh_jb) == 0) {
                InterlockedExchange(&g_hw_seh_active, 1);
                (void)pHwprintf(hf, L"prefix %ls", (const WCHAR *)(uintptr_t)0xDEADu);
                InterlockedExchange(&g_hw_seh_active, 0);
            }
            RemoveVectoredExceptionHandler(veh);
            CHECK(g_hw_seh_caught == 1, "hwprintf bad %%ls SEH caught=%ld", (long)g_hw_seh_caught);
            /* Verify hwprintf still functions cleanly after SEH unwind */
            CHECK(pHwprintf(hf, L"OK") == 2, "hwprintf works after SEH unwind");
        }
    }

    CloseHandle(hf);
    DeleteFileW(fpath);
}

/* ---- 2. dstorage.cpp: CreateStatusArray > 1<<20 + SetRequestResults on tight stack ---- */
typedef struct {
    UINT64 Id;
    HRESULT Result;
    UINT32 Reserved;
} DS_DECOMP_RESULT;

#define IUNK_V(T) \
    HRESULT (WINAPI *QueryInterface)(T *, const GUID *, void **); \
    ULONG   (WINAPI *AddRef)(T *); \
    ULONG   (WINAPI *Release)(T *);

typedef struct DS_StatusArray {
    const struct {
        IUNK_V(struct DS_StatusArray)
        BOOLEAN (WINAPI *IsComplete)(struct DS_StatusArray *, UINT32);
        HRESULT (WINAPI *GetHResult)(struct DS_StatusArray *, UINT32);
    } *lpVtbl;
} DS_StatusArray;

typedef struct DS_CustomDecompQ {
    const struct {
        IUNK_V(struct DS_CustomDecompQ)
        HANDLE  (WINAPI *GetEvent)(struct DS_CustomDecompQ *);
        HRESULT (WINAPI *GetRequests)(struct DS_CustomDecompQ *, UINT32, void *, UINT32 *);
        HRESULT (WINAPI *SetRequestResults)(struct DS_CustomDecompQ *, UINT32, const DS_DECOMP_RESULT *);
    } *lpVtbl;
} DS_CustomDecompQ;

typedef struct DS_Factory {
    const struct {
        IUNK_V(struct DS_Factory)
        HRESULT (WINAPI *CreateQueue)(struct DS_Factory *, const void *, const GUID *, void **);
        HRESULT (WINAPI *OpenFile)(struct DS_Factory *, const WCHAR *, const GUID *, void **);
        HRESULT (WINAPI *CreateStatusArray)(struct DS_Factory *, UINT32, const char *, const GUID *, void **);
        void    (WINAPI *SetDebugFlags)(struct DS_Factory *, UINT32);
        HRESULT (WINAPI *SetStagingBufferSize)(struct DS_Factory *, UINT32);
    } *lpVtbl;
} DS_Factory;

static const GUID kIID_DSFactory =
    { 0x6924ea0c, 0xc3cd, 0x4826, { 0xb1, 0x0a, 0xf6, 0x4f, 0x4e, 0xd9, 0x27, 0xc1 } };
static const GUID kIID_DSStatusArray =
    { 0x82397587, 0x7cd5, 0x453b, { 0xa0, 0x2e, 0x31, 0x37, 0x9b, 0xd6, 0x46, 0x56 } };
static const GUID kIID_DSCustomDecompQ =
    { 0x97179b2f, 0x2c21, 0x49ca, { 0x82, 0x91, 0x4e, 0x1b, 0xf4, 0xa1, 0x60, 0xdf } };

typedef HRESULT (WINAPI *PFN_DStorageGetFactory)(const GUID *, void **);

static void test_dstorage(void)
{
    HMODULE ds = LoadLibraryW(L"dstorage.dll");
    CHECK(ds != NULL, "LoadLibraryW(dstorage.dll)");
    if (!ds) return;
    PFN_DStorageGetFactory pGetFactory = (PFN_DStorageGetFactory)(void *)GetProcAddress(ds, "DStorageGetFactory");
    CHECK(pGetFactory != NULL, "GetProcAddress(DStorageGetFactory)");
    if (!pGetFactory) { FreeLibrary(ds); return; }

    DS_Factory *fac = NULL;
    HRESULT hr = pGetFactory(&kIID_DSFactory, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "DStorageGetFactory hr=0x%lx", (unsigned long)hr);
    if (fac) {
        /* 2a. Capacity > old 1<<20 artificial cap */
        const UINT32 big_cap = (1u << 20) + 17u;
        DS_StatusArray *sa = NULL;
        hr = fac->lpVtbl->CreateStatusArray(fac, big_cap, "p136_big", &kIID_DSStatusArray, (void **)&sa);
        CHECK(hr == S_OK && sa != NULL, "CreateStatusArray(%u) hr=0x%lx", big_cap, (unsigned long)hr);
        if (sa) {
            CHECK(sa->lpVtbl->IsComplete(sa, 0) == 1, "IsComplete(0)");
            CHECK(sa->lpVtbl->IsComplete(sa, 1u << 20) == 1, "IsComplete(1<<20)");
            CHECK(sa->lpVtbl->IsComplete(sa, big_cap - 1u) == 1, "IsComplete(big_cap-1)");
            CHECK(sa->lpVtbl->GetHResult(sa, big_cap - 1u) == S_OK, "GetHResult(big_cap-1)");
            sa->lpVtbl->Release(sa);
        }

        /* 2b. Huge capacity (0xFFFFFFFF): overflows checked_mul on i386 (-> E_OUTOFMEMORY);
         * on x64 either succeeds demand-paged via calloc (zero fault storm) or fails E_OUTOFMEMORY. */
        DS_StatusArray *sa2 = NULL;
        hr = fac->lpVtbl->CreateStatusArray(fac, 0xFFFFFFFFu, NULL, &kIID_DSStatusArray, (void **)&sa2);
#if !defined(_WIN64)
        CHECK(hr == E_OUTOFMEMORY && sa2 == NULL, "CreateStatusArray(0xFFFFFFFF) i386 hr=0x%lx", (unsigned long)hr);
#else
        if (hr == S_OK) {
            CHECK(sa2 != NULL, "CreateStatusArray(0xFFFFFFFF) x64 sa2 != NULL");
            if (sa2) {
                CHECK(sa2->lpVtbl->IsComplete(sa2, 0xFFFFFFFEu) == 1, "IsComplete(0xFFFFFFFE)");
                CHECK(sa2->lpVtbl->GetHResult(sa2, 0xFFFFFFFEu) == S_OK, "GetHResult(0xFFFFFFFE)");
                sa2->lpVtbl->Release(sa2);
            }
        } else {
            CHECK(hr == E_OUTOFMEMORY && sa2 == NULL, "CreateStatusArray(0xFFFFFFFF) x64 hr=0x%lx", (unsigned long)hr);
        }
#endif

        /* 2c. SetRequestResults across multiple 64-entry chunks */
        DS_CustomDecompQ *cdq = NULL;
        hr = fac->lpVtbl->QueryInterface(fac, &kIID_DSCustomDecompQ, (void **)&cdq);
        CHECK(hr == S_OK && cdq != NULL, "QI IDStorageCustomDecompressionQueue hr=0x%lx", (unsigned long)hr);
        if (cdq) {
            DS_DECOMP_RESULT *res = (DS_DECOMP_RESULT *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, 300 * sizeof(DS_DECOMP_RESULT));
            CHECK(res != NULL, "HeapAlloc DS_DECOMP_RESULT[300]");
            if (res) {
                for (UINT32 i = 0; i < 300; i++) { res[i].Id = i + 1; res[i].Result = S_OK; }
                hr = cdq->lpVtbl->SetRequestResults(cdq, 300, res);
                CHECK(hr == S_OK, "SetRequestResults(300) hr=0x%lx", (unsigned long)hr);
                HeapFree(GetProcessHeap(), 0, res);
            }
            cdq->lpVtbl->Release(cdq);
        }
        fac->lpVtbl->Release(fac);
    }
    FreeLibrary(ds);
}

/* ---- 3. services.cpp: StartServiceW/A > 4096 argc + overflow/unmapped checks ---- */
static void test_services_argc(void)
{
    const DWORD N = 5000;
    const WCHAR **wargv = (const WCHAR **)HeapAlloc(GetProcessHeap(), 0, N * sizeof(const WCHAR *));
    const char  **aargv = (const char  **)HeapAlloc(GetProcessHeap(), 0, N * sizeof(const char  *));
    CHECK(wargv != NULL && aargv != NULL, "HeapAlloc 5000 argv");
    if (!wargv || !aargv) return;
    for (DWORD i = 0; i < N; i++) {
        wargv[i] = L"a";
        aargv[i] = "a";
    }

    /* With MAX_SVC_ARGC removed, argc=5000 must pass arg parsing and reach handle validation -> ERROR_INVALID_HANDLE (6),
     * NOT ERROR_INVALID_PARAMETER (87). */
    SetLastError(0);
    BOOL ok = StartServiceW(NULL, N, wargv);
    DWORD gle = GetLastError();
    CHECK(!ok && gle == ERROR_INVALID_HANDLE, "StartServiceW(NULL, 5000, valid) gle=%lu expected=%lu",
          (unsigned long)gle, (unsigned long)ERROR_INVALID_HANDLE);

    SetLastError(0);
    ok = StartServiceA(NULL, N, aargv);
    gle = GetLastError();
    CHECK(!ok && gle == ERROR_INVALID_HANDLE, "StartServiceA(NULL, 5000, valid) gle=%lu expected=%lu",
          (unsigned long)gle, (unsigned long)ERROR_INVALID_HANDLE);

    /* Unmapped argv with argc=5000 -> ERROR_INVALID_ADDRESS (487) */
    SetLastError(0);
    ok = StartServiceW(NULL, N, (const WCHAR **)(uintptr_t)0x12340000u);
    gle = GetLastError();
    CHECK(!ok && gle == ERROR_INVALID_ADDRESS, "StartServiceW(NULL, 5000, unmapped) gle=%lu expected=%lu",
          (unsigned long)gle, (unsigned long)ERROR_INVALID_ADDRESS);

    /* Overflowing argc on i386 (0x40000001 * 4 wraps) -> ERROR_INVALID_ADDRESS (487), no OOM abort */
    SetLastError(0);
    ok = StartServiceW(NULL, 0x40000001u, wargv);
    gle = GetLastError();
    CHECK(!ok && gle == ERROR_INVALID_ADDRESS, "StartServiceW(NULL, 0x40000001, valid) gle=%lu expected=%lu",
          (unsigned long)gle, (unsigned long)ERROR_INVALID_ADDRESS);

    SetLastError(0);
    ok = StartServiceA(NULL, 0x40000001u, aargv);
    gle = GetLastError();
    CHECK(!ok && gle == ERROR_INVALID_ADDRESS, "StartServiceA(NULL, 0x40000001, valid) gle=%lu expected=%lu",
          (unsigned long)gle, (unsigned long)ERROR_INVALID_ADDRESS);

    /* Large readable argv of 1,000,000 NULL pointers: fallible TryBuf avoids throwing std::vector OOM abort */
    {
        const DWORD BIG_ARGC = 1000000u;
        void *big_argv = VirtualAlloc(NULL, (SIZE_T)BIG_ARGC * sizeof(void *), MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(big_argv != NULL, "VirtualAlloc 1M NULL argv");
        if (big_argv) {
            SetLastError(0);
            ok = StartServiceW(NULL, BIG_ARGC, (const WCHAR **)big_argv);
            gle = GetLastError();
            CHECK(!ok && gle == ERROR_INVALID_HANDLE, "StartServiceW(NULL, 1M NULLs) gle=%lu expected=%lu",
                  (unsigned long)gle, (unsigned long)ERROR_INVALID_HANDLE);

            SetLastError(0);
            ok = StartServiceA(NULL, BIG_ARGC, (const char **)big_argv);
            gle = GetLastError();
            CHECK(!ok && gle == ERROR_INVALID_HANDLE, "StartServiceA(NULL, 1M NULLs) gle=%lu expected=%lu",
                  (unsigned long)gle, (unsigned long)ERROR_INVALID_HANDLE);
            VirtualFree(big_argv, 0, MEM_RELEASE);
        }
    }

    HeapFree(GetProcessHeap(), 0, wargv);
    HeapFree(GetProcessHeap(), 0, aargv);
}

/* ---- 4. Tight 64 KiB reserved-stack thread: file.cpp + sync.cpp + dstorage.cpp ---- */
static DWORD WINAPI tight_stack_worker(LPVOID param)
{
    (void)param;
    WCHAR tmpdir[MAX_PATH], dir[MAX_PATH + 64], fpath[MAX_PATH + 96], vol[128];
    DWORD tl = GetTempPathW(MAX_PATH, tmpdir);
    CHECK(tl > 0 && tl < MAX_PATH, "tight_stack GetTempPathW");

    swprintf(dir, MAX_PATH + 64, L"%sp136_stk_%lu", tmpdir, (unsigned long)GetCurrentProcessId());
    CHECK(CreateDirectoryW(dir, NULL) || GetLastError() == ERROR_ALREADY_EXISTS, "tight_stack CreateDirectoryW");

    swprintf(fpath, MAX_PATH + 96, L"%s\\test.bin", dir);
    HANDLE h = CreateFileW(fpath, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "tight_stack CreateFileW");
    if (h != INVALID_HANDLE_VALUE) {
        DWORD w = 0;
        CHECK(WriteFile(h, "ok", 2, &w, NULL) && w == 2, "tight_stack WriteFile");
        CloseHandle(h);
    }

    /* Non-existent drive letter exercises has_dos_drive in create_file_impl & GetVolumeNameForVolumeMountPointW */
    SetLastError(0);
    HANDLE hq = CreateFileW(L"Q:\\nonexistent_p136.txt", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hq == INVALID_HANDLE_VALUE && GetLastError() == ERROR_PATH_NOT_FOUND, "tight_stack CreateFileW Q:");

    CHECK(GetVolumeNameForVolumeMountPointW(L"C:\\", vol, 128), "tight_stack GetVolumeNameForVolumeMountPointW C:\\");
    SetLastError(0);
    CHECK(!GetVolumeNameForVolumeMountPointW(L"Q:\\", vol, 128) && GetLastError() == ERROR_FILE_NOT_FOUND,
          "tight_stack GetVolumeNameForVolumeMountPointW Q:\\");

    DWORD attr = GetFileAttributesW(fpath);
    CHECK(attr != INVALID_FILE_ATTRIBUTES, "tight_stack GetFileAttributesW");

    CHECK(DeleteFileW(fpath), "tight_stack DeleteFileW");
    CHECK(RemoveDirectoryW(dir), "tight_stack RemoveDirectoryW (tt_really_in_prefix + tt_any_open_file_under)");

    /* DirectStorage SetRequestResults on the same 64 KiB reserved-stack thread */
    HMODULE ds = LoadLibraryW(L"dstorage.dll");
    if (ds) {
        PFN_DStorageGetFactory pGetFactory = (PFN_DStorageGetFactory)(void *)GetProcAddress(ds, "DStorageGetFactory");
        DS_Factory *fac = NULL;
        if (pGetFactory && pGetFactory(&kIID_DSFactory, (void **)&fac) == S_OK && fac) {
            DS_CustomDecompQ *cdq = NULL;
            if (fac->lpVtbl->QueryInterface(fac, &kIID_DSCustomDecompQ, (void **)&cdq) == S_OK && cdq) {
                DS_DECOMP_RESULT *res = (DS_DECOMP_RESULT *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, 150 * sizeof(DS_DECOMP_RESULT));
                if (res) {
                    for (UINT32 i = 0; i < 150; i++) { res[i].Id = i + 1000; res[i].Result = S_OK; }
                    CHECK(cdq->lpVtbl->SetRequestResults(cdq, 150, res) == S_OK, "tight_stack SetRequestResults(150)");
                    HeapFree(GetProcessHeap(), 0, res);
                }
                cdq->lpVtbl->Release(cdq);
            }
            fac->lpVtbl->Release(fac);
        }
        FreeLibrary(ds);
    }
    return 0;
}

static void test_tight_stack(void)
{
    HANDLE th = CreateThread(NULL, 65536, tight_stack_worker, NULL, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
    CHECK(th != NULL, "CreateThread 64 KiB reserved stack");
    if (th) {
        CHECK(WaitForSingleObject(th, 10000) == WAIT_OBJECT_0, "tight_stack_worker WaitForSingleObject");
        DWORD code = 99;
        CHECK(GetExitCodeThread(th, &code) && code == 0, "tight_stack_worker exit code=%lu", (unsigned long)code);
        CloseHandle(th);
    }
}

/* ---- 5. kernel32_heap.cpp: GetProcessHeaps with > 64 private heaps ---- */
static void test_process_heaps_dyn(void)
{
    enum { NHEAPS = 70 };
    HANDLE created[NHEAPS];
    int n_created = 0;
    for (int i = 0; i < NHEAPS; i++) {
        created[i] = HeapCreate(0, 4096, 0);
        if (created[i]) n_created++;
    }
    CHECK(n_created == NHEAPS, "HeapCreate %d/%d", n_created, NHEAPS);

    DWORD count = GetProcessHeaps(0, NULL);
    CHECK(count >= (DWORD)(NHEAPS + 1), "GetProcessHeaps(0, NULL) count=%lu", (unsigned long)count);

    HANDLE *buf = (HANDLE *)HeapAlloc(GetProcessHeap(), 0, (count + 8) * sizeof(HANDLE));
    CHECK(buf != NULL, "HeapAlloc heaps buf");
    if (buf) {
        DWORD got = GetProcessHeaps(count + 8, buf);
        CHECK(got == count, "GetProcessHeaps(%lu) got=%lu", (unsigned long)(count + 8), (unsigned long)got);
        int found = 0;
        for (int i = 0; i < n_created; i++) {
            for (DWORD j = 0; j < got; j++) {
                if (buf[j] == created[i]) { found++; break; }
            }
        }
        CHECK(found == n_created, "GetProcessHeaps found %d/%d created heaps", found, n_created);
        HeapFree(GetProcessHeap(), 0, buf);
    }

    for (int i = 0; i < NHEAPS; i++) {
        if (created[i]) CHECK(HeapDestroy(created[i]), "HeapDestroy[%d]", i);
    }
}

/* ---- 6. H19A-1 (kernel32_heap.cpp): TerminateThread inside RtlCreateHeap CommitRoutine ---- */
typedef struct {
    ULONG Length;
    SIZE_T SegmentReserve;
    SIZE_T SegmentCommit;
    SIZE_T DeCommitFreeBlockThreshold;
    SIZE_T DeCommitTotalFreeThreshold;
    SIZE_T MaximumAllocationSize;
    SIZE_T VirtualMemoryThreshold;
    SIZE_T InitialCommit;
    SIZE_T InitialReserve;
    LONG (WINAPI *CommitRoutine)(void *base, void **addr, SIZE_T *size);
    SIZE_T Reserved[2];
} T_RTL_HEAP_PARAMS;

typedef HANDLE (WINAPI *PFN_RtlCreateHeap)(ULONG, void *, SIZE_T, SIZE_T, void *, void *);
typedef HANDLE (WINAPI *PFN_RtlDestroyHeap)(HANDLE);

static HANDLE g_h19a1_entered = NULL;
static HANDLE g_h19a1_block = NULL;
static HANDLE g_h19a1_heap = NULL;
static volatile LONG g_h19a1_in_grow = 0;

static LONG WINAPI h19a1_commit_cb(void *base, void **addr, SIZE_T *size)
{
    (void)base;
    if (!addr || !size || !*size) return (LONG)0xC000000D;
    if (InterlockedCompareExchange(&g_h19a1_in_grow, 0, 0) != 0) {
        SetEvent(g_h19a1_entered);
        WaitForSingleObject(g_h19a1_block, INFINITE);
    }
    void *p = VirtualAlloc(*addr, *size, MEM_COMMIT, PAGE_READWRITE);
    return p ? 0 : (LONG)0xC0000017;
}

static DWORD WINAPI h19a1_victim(LPVOID param)
{
    (void)param;
    InterlockedExchange(&g_h19a1_in_grow, 1);
    (void)HeapAlloc(g_h19a1_heap, 0, 24576u);
    return 0;
}

static void test_h19a1_commit_terminate(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    PFN_RtlCreateHeap pCreate = (PFN_RtlCreateHeap)(void *)GetProcAddress(nt, "RtlCreateHeap");
    PFN_RtlDestroyHeap pDestroy = (PFN_RtlDestroyHeap)(void *)GetProcAddress(nt, "RtlDestroyHeap");
    CHECK(pCreate && pDestroy, "H19A-1 RtlCreateHeap/RtlDestroyHeap");
    if (!pCreate || !pDestroy) return;

    void *ext = VirtualAlloc(NULL, 128u * 1024u, MEM_RESERVE, PAGE_READWRITE);
    CHECK(ext != NULL, "H19A-1 VirtualAlloc");
    if (!ext) return;

    g_h19a1_entered = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_h19a1_block = CreateEventW(NULL, TRUE, FALSE, NULL);
    InterlockedExchange(&g_h19a1_in_grow, 0);

    T_RTL_HEAP_PARAMS hp;
    memset(&hp, 0, sizeof(hp));
    hp.Length = sizeof(hp);
    hp.CommitRoutine = h19a1_commit_cb;
    g_h19a1_heap = pCreate(0, ext, 128u * 1024u, 8192u, NULL, &hp);
    CHECK(g_h19a1_heap != NULL, "H19A-1 RtlCreateHeap");
    if (g_h19a1_heap) {
        HANDLE th = CreateThread(NULL, 0, h19a1_victim, NULL, 0, NULL);
        CHECK(th != NULL, "H19A-1 CreateThread");
        if (th) {
            CHECK(WaitForSingleObject(g_h19a1_entered, 5000) == WAIT_OBJECT_0, "H19A-1 victim entered CommitRoutine");
            /* TerminateThread triggers at_end=true xh_commit_undo() using PlainLock on xh_pin_lock */
            CHECK(TerminateThread(th, 0x19A1u), "H19A-1 TerminateThread");
            CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "H19A-1 victim exited");
            CloseHandle(th);
        }
        /* Destroy heap: must not deadlock on xh_pin_lock or offlock count */
        CHECK(pDestroy(g_h19a1_heap) == NULL, "H19A-1 RtlDestroyHeap after TerminateThread");
        g_h19a1_heap = NULL;
    }
    CloseHandle(g_h19a1_entered);
    CloseHandle(g_h19a1_block);
    VirtualFree(ext, 0, MEM_RELEASE);
}

/* ---- 7. H19A-2 (threadpool.cpp): waiter spawn + concurrent close/disarm fence ---- */
static void CALLBACK h19a2_wait_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WAIT wait, TP_WAIT_RESULT res)
{
    (void)inst; (void)ctx; (void)wait; (void)res;
}

typedef struct {
    PTP_WAIT w;
    HANDLE ev;
    HANDLE go;
} H19A2_RACE_ARG;

static DWORD WINAPI h19a2_armer_thread(LPVOID param)
{
    H19A2_RACE_ARG *a = (H19A2_RACE_ARG *)param;
    WaitForSingleObject(a->go, 5000);
    SetThreadpoolWait(a->w, a->ev, NULL);
    return 0;
}

static void test_h19a2_tp_wait_fence(void)
{
    /* 7a. Fill > WAITER_MAX (63) slots to force multi-waiter creation, then disarm & verify signal retention */
    enum { NW = 70 };
    HANDLE evs[NW];
    PTP_WAIT wts[NW];
    for (int i = 0; i < NW; i++) {
        evs[i] = CreateEventW(NULL, FALSE, FALSE, NULL);
        wts[i] = CreateThreadpoolWait(h19a2_wait_cb, NULL, NULL);
        CHECK(evs[i] != NULL && wts[i] != NULL, "H19A-2 create wait %d", i);
    }
    for (int i = 0; i < NW; i++) {
        if (wts[i] && evs[i]) SetThreadpoolWait(wts[i], evs[i], NULL);
    }
    /* 7b. Race waiter-spawning SetThreadpoolWait against concurrent CloseThreadpoolWait while 63+ slots are full */
    for (int round = 0; round < 16; round++) {
        HANDLE rev = CreateEventW(NULL, FALSE, FALSE, NULL);
        HANDLE go = CreateEventW(NULL, TRUE, FALSE, NULL);
        PTP_WAIT rw = CreateThreadpoolWait(h19a2_wait_cb, NULL, NULL);
        CHECK(rev && go && rw, "H19A-2 race round %d create", round);
        if (rev && go && rw) {
            /* Pre-arm onto an existing waiter first, then race a concurrent re-arm + close */
            SetThreadpoolWait(rw, rev, NULL);
            H19A2_RACE_ARG arg = { rw, rev, go };
            HANDLE th = CreateThread(NULL, 0, h19a2_armer_thread, &arg, 0, NULL);
            CHECK(th != NULL, "H19A-2 race thread %d", round);
            SetEvent(go);
            if (round & 1) Sleep(0);
            CloseThreadpoolWait(rw);
            /* Once CloseThreadpoolWait returns, the old waiter MUST be fenced: signal cannot be stolen */
            CHECK(SetEvent(rev), "H19A-2 race SetEvent %d", round);
            CHECK(WaitForSingleObject(rev, 0) == WAIT_OBJECT_0, "H19A-2 race signal not stolen %d", round);
            if (th) {
                WaitForSingleObject(th, 5000);
                CloseHandle(th);
            }
        }
        if (go) CloseHandle(go);
        if (rev) CloseHandle(rev);
    }
    /* Disarm and immediately verify auto-reset event signal is not stolen after disarm */
    for (int i = NW - 1; i >= 0; i--) {
        if (wts[i]) {
            SetThreadpoolWait(wts[i], NULL, NULL);
            WaitForThreadpoolWaitCallbacks(wts[i], TRUE);
            CHECK(SetEvent(evs[i]), "H19A-2 SetEvent %d", i);
            CHECK(WaitForSingleObject(evs[i], 0) == WAIT_OBJECT_0, "H19A-2 signal not stolen %d", i);
            CloseThreadpoolWait(wts[i]);
        }
        if (evs[i]) CloseHandle(evs[i]);
    }
}

/* ---- 8. H19A-8 (services.cpp & kernelbase_internal_ext.cpp): lifted >1024/>4096 probe caps ---- */
typedef DWORD (WINAPI *PFN_DsBindWithSpnExW)(LPCWSTR, LPCWSTR, void *, LPCWSTR, DWORD, HANDLE *);

static void test_h19a8_long_probes(void)
{
    /* 8a. kernelbase!DsBindWithSpnExW with 2000-WCHAR string -> ERROR_NO_SUCH_DOMAIN (1355), not ERROR_NOACCESS (998) */
    HMODULE kb = GetModuleHandleW(L"kernelbase.dll");
    if (kb) {
        PFN_DsBindWithSpnExW pDsBind = (PFN_DsBindWithSpnExW)(void *)GetProcAddress(kb, "DsBindWithSpnExW");
        if (pDsBind) {
            WCHAR *big = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, 2001 * sizeof(WCHAR));
            if (big) {
                for (int i = 0; i < 2000; i++) big[i] = L'x';
                big[2000] = 0;
                HANDLE hds = (HANDLE)(uintptr_t)1;
                DWORD rc = pDsBind(big, big, NULL, big, 0, &hds);
                CHECK(rc == ERROR_NO_SUCH_DOMAIN && hds == NULL, "DsBindWithSpnExW(2000 WCHAR) rc=%lu expected=%lu",
                      (unsigned long)rc, (unsigned long)ERROR_NO_SUCH_DOMAIN);
                HeapFree(GetProcessHeap(), 0, big);
            }
        }
    }

    /* 8b. advapi32!EnumServicesStatusExW with 5000-WCHAR group -> succeeds (0 services), not ERROR_INVALID_ADDRESS (487) */
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_ENUMERATE_SERVICE);
    CHECK(scm != NULL, "OpenSCManagerW");
    if (scm) {
        WCHAR *grp = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, 5001 * sizeof(WCHAR));
        if (grp) {
            for (int i = 0; i < 5000; i++) grp[i] = L'G';
            grp[5000] = 0;
            BYTE buf[64];
            DWORD need = 0, cnt = 0, resume = 0;
            SetLastError(0);
            BOOL ok = EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL,
                                            buf, sizeof(buf), &need, &cnt, &resume, grp);
            DWORD gle = GetLastError();
            CHECK(!ok && gle == ERROR_SERVICE_DOES_NOT_EXIST,
                  "EnumServicesStatusExW(5000 WCHAR group) ok=%d gle=%lu expected=%lu",
                  (int)ok, (unsigned long)gle, (unsigned long)ERROR_SERVICE_DOES_NOT_EXIST);
            HeapFree(GetProcessHeap(), 0, grp);
        }
        CloseServiceHandle(scm);
    }
}

int main(void)
{
    test_hwprintf_uncapped();
    test_dstorage();
    test_services_argc();
    test_tight_stack();
    test_process_heaps_dyn();
    test_h19a1_commit_terminate();
    test_h19a2_tp_wait_fence();
    test_h19a8_long_probes();

    if (g_fails) {
        printf("TEST_P136_K32FILE_1440 FAILED (%ld)\n", (long)g_fails);
        return 1;
    }
    printf("TEST_P136_K32FILE_1440 OK\n");
    return 0;
}
