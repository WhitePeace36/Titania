#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static volatile LONG g_stop = 0;
static volatile LONG g_started = 0;
static volatile LONG g_churn_ops = 0;
static volatile LONG g_churn_fail = 0;

static void fail(const char *msg, DWORD err)
{
    printf("FAIL: %s (err=%lu)\n", msg, (unsigned long)err);
    fflush(stdout);
    ExitProcess(1);
}

static DWORD WINAPI churn_thread(LPVOID param)
{
    int iters = (int)(intptr_t)param;
    InterlockedExchange(&g_started, 1);
    for (int i = 0; i < iters && !InterlockedCompareExchange(&g_stop, 0, 0); i++) {
        SIZE_T sz = ((i & 3) == 0) ? 4096 : ((i & 3) == 1) ? 8192 : ((i & 3) == 2) ? 16384 : 61440;
        DWORD ap = (i & 7) == 7 ? PAGE_READONLY : PAGE_READWRITE;
        unsigned char *p = (unsigned char *)VirtualAlloc(NULL, sz, MEM_COMMIT | MEM_RESERVE, ap);
        if (!p) {
            InterlockedIncrement(&g_churn_fail);
            break;
        }
        if (ap == PAGE_READWRITE) {
            if (p[0] != 0 || p[sz - 1] != 0) {
                InterlockedIncrement(&g_churn_fail);
                VirtualFree(p, 0, MEM_RELEASE);
                break;
            }
            p[0] = (unsigned char)(i & 0xFF);
            p[sz - 1] = 0x5A;
            DWORD old = 0;
            if (!VirtualProtect(p, 4096, PAGE_READONLY, &old) || old != PAGE_READWRITE) {
                InterlockedIncrement(&g_churn_fail);
                VirtualFree(p, 0, MEM_RELEASE);
                break;
            }
            if (!VirtualProtect(p, 4096, PAGE_READWRITE, &old) || old != PAGE_READONLY) {
                InterlockedIncrement(&g_churn_fail);
                VirtualFree(p, 0, MEM_RELEASE);
                break;
            }
            if (!VirtualFree(p, 4096, MEM_DECOMMIT)) {
                InterlockedIncrement(&g_churn_fail);
                VirtualFree(p, 0, MEM_RELEASE);
                break;
            }
            if (VirtualAlloc(p, 4096, MEM_COMMIT, PAGE_READWRITE) != p || p[0] != 0) {
                InterlockedIncrement(&g_churn_fail);
                VirtualFree(p, 0, MEM_RELEASE);
                break;
            }
        }
        if (!VirtualFree(p, 0, MEM_RELEASE)) {
            InterlockedIncrement(&g_churn_fail);
            break;
        }
        InterlockedIncrement(&g_churn_ops);
    }
    return 0;
}

typedef LONG (WINAPI *pNtQueryVirtualMemory)(HANDLE, const void *, int, void *, SIZE_T, SIZE_T *);

int main(int argc, char **argv)
{
    int debug_smoke = (argc > 1 && strcmp(argv[1], "--debug-smoke") == 0);

    HMODULE exe = GetModuleHandleW(NULL);
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!exe || !ntdll) fail("GetModuleHandleW failed", GetLastError());
    pNtQueryVirtualMemory pNtQvm = (pNtQueryVirtualMemory)GetProcAddress(ntdll, "NtQueryVirtualMemory");

    /* 1. Static MEM_MAPPED view + exec MEM_PRIVATE region for concurrent vm_static_gen testing */
    HANDLE hMap = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 65536, NULL);
    if (!hMap) fail("CreateFileMappingW failed", GetLastError());
    unsigned char *map_view = (unsigned char *)MapViewOfFile(hMap, FILE_MAP_ALL_ACCESS, 0, 0, 65536);
    if (!map_view) fail("MapViewOfFile failed", GetLastError());
    map_view[0] = 0xA5;

    unsigned char *exec_p = (unsigned char *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!exec_p) fail("VirtualAlloc exec failed", GetLastError());
    exec_p[0] = 0xC3;

    /* 2. Concurrent 4 KiB..60 KiB private RW alloc/protect/decommit/free flood vs static VirtualQuery */
    int churn_iters = debug_smoke ? 800 : 2500;
    HANDLE th = CreateThread(NULL, 0, churn_thread, (LPVOID)(intptr_t)churn_iters, 0, NULL);
    if (!th) fail("CreateThread failed", GetLastError());
    while (!InterlockedCompareExchange(&g_started, 0, 0)) Sleep(0);

    int q_iters = debug_smoke ? 1200 : 4000;
    int min_churn = debug_smoke ? 100 : 300;
    for (int i = 0; i < q_iters || (InterlockedCompareExchange(&g_churn_ops, 0, 0) < min_churn &&
                                    !InterlockedCompareExchange(&g_churn_fail, 0, 0) && i < 200000); i++) {
        MEMORY_BASIC_INFORMATION mbi;
        memset(&mbi, 0, sizeof(mbi));
        if (VirtualQuery((const void *)&main, &mbi, sizeof(mbi)) != sizeof(mbi))
            fail("VirtualQuery MEM_IMAGE failed", GetLastError());
        if (mbi.Type != MEM_IMAGE || mbi.State != MEM_COMMIT || mbi.AllocationBase != (void *)exe)
            fail("VirtualQuery MEM_IMAGE mismatch", 0);

        memset(&mbi, 0, sizeof(mbi));
        if (VirtualQuery(map_view + 4096, &mbi, sizeof(mbi)) != sizeof(mbi))
            fail("VirtualQuery MEM_MAPPED failed", GetLastError());
        if (mbi.Type != MEM_MAPPED || mbi.State != MEM_COMMIT || mbi.AllocationBase != map_view ||
            mbi.Protect != PAGE_READWRITE || mbi.RegionSize != 65536 - 4096)
            fail("VirtualQuery MEM_MAPPED mismatch", 0);

        memset(&mbi, 0, sizeof(mbi));
        if (VirtualQueryEx(GetCurrentProcess(), exec_p, &mbi, sizeof(mbi)) != sizeof(mbi))
            fail("VirtualQueryEx exec failed", GetLastError());
        if (mbi.Type != MEM_PRIVATE || mbi.State != MEM_COMMIT || mbi.Protect != PAGE_EXECUTE_READWRITE ||
            mbi.RegionSize != 8192)
            fail("VirtualQueryEx exec mismatch", 0);

        if (pNtQvm && (i & 15) == 0) {
            /* MemoryRegionInformation (cls=3) exercises tt_virtual_query_region static cache */
            unsigned char rbuf[64];
            SIZE_T rlen = 0;
            LONG st = pNtQvm(GetCurrentProcess(), map_view, 3, rbuf, sizeof(rbuf), &rlen);
            if (st != 0) fail("NtQueryVirtualMemory(cls=3) MEM_MAPPED failed", (DWORD)st);
            void *ab = NULL;
            memcpy(&ab, rbuf, sizeof(ab));
            if (ab != map_view) fail("NtQueryVirtualMemory(cls=3) AllocationBase mismatch", 0);
        }
    }

    InterlockedExchange(&g_stop, 1);
    WaitForSingleObject(th, INFINITE);
    CloseHandle(th);
    if (InterlockedCompareExchange(&g_churn_fail, 0, 0) != 0)
        fail("churn_thread reported failure", 0);
    if (InterlockedCompareExchange(&g_churn_ops, 0, 0) == 0)
        fail("churn_thread completed 0 ops", 0);

    /* 3. Verify vm_static_gen invalidation on exec MEM_PRIVATE & MEM_MAPPED VirtualProtect / UnmapViewOfFile */
    {
        MEMORY_BASIC_INFORMATION mbi;
        DWORD old = 0;
        /* Warm vm_vq_cache on exec_p */
        if (VirtualQuery(exec_p, &mbi, sizeof(mbi)) != sizeof(mbi) || mbi.Protect != PAGE_EXECUTE_READWRITE)
            fail("warm VirtualQuery exec_p failed", GetLastError());
        /* Transition exec -> non-exec must invalidate vm_static_gen immediately */
        if (!VirtualProtect(exec_p, 4096, PAGE_READONLY, &old) || old != PAGE_EXECUTE_READWRITE)
            fail("VirtualProtect exec->RO failed", GetLastError());
        if (VirtualQuery(exec_p, &mbi, sizeof(mbi)) != sizeof(mbi) || mbi.Protect != PAGE_READONLY || mbi.RegionSize != 4096)
            fail("VirtualQuery after exec->RO returned stale cache", mbi.Protect);
        /* Transition non-exec -> exec must invalidate immediately */
        if (!VirtualProtect(exec_p, 4096, PAGE_EXECUTE_READ, &old) || old != PAGE_READONLY)
            fail("VirtualProtect RO->RX failed", GetLastError());
        if (VirtualQuery(exec_p, &mbi, sizeof(mbi)) != sizeof(mbi) || mbi.Protect != PAGE_EXECUTE_READ || mbi.RegionSize != 4096)
            fail("VirtualQuery after RO->RX returned stale cache", mbi.Protect);
        if (!VirtualFree(exec_p, 0, MEM_RELEASE))
            fail("VirtualFree exec_p failed", GetLastError());
        if (VirtualQuery(exec_p, &mbi, sizeof(mbi)) != sizeof(mbi) || mbi.State != MEM_FREE)
            fail("VirtualQuery after exec release returned stale cache", mbi.State);

        /* Warm vm_vq_cache on MEM_MAPPED view */
        if (VirtualQuery(map_view, &mbi, sizeof(mbi)) != sizeof(mbi) ||
            mbi.Type != MEM_MAPPED || mbi.Protect != PAGE_READWRITE || mbi.RegionSize != 65536)
            fail("warm VirtualQuery map_view failed", GetLastError());
        /* Protect first page of MEM_MAPPED -> must invalidate vm_static_gen immediately */
        if (!VirtualProtect(map_view, 4096, PAGE_READONLY, &old) || old != PAGE_READWRITE)
            fail("VirtualProtect map_view failed", GetLastError());
        if (VirtualQuery(map_view, &mbi, sizeof(mbi)) != sizeof(mbi) ||
            mbi.Protect != PAGE_READONLY || mbi.RegionSize != 4096)
            fail("VirtualQuery after map_view protect returned stale cache", mbi.Protect);
        if (!UnmapViewOfFile(map_view))
            fail("UnmapViewOfFile failed", GetLastError());
        if (VirtualQuery(map_view, &mbi, sizeof(mbi)) != sizeof(mbi) || mbi.State != MEM_FREE)
            fail("VirtualQuery after UnmapViewOfFile returned stale cache", mbi.State);
    }
    CloseHandle(hMap);

    /* 4. i386 Wow64Transition < 2 GiB (H52-ABI-02) */
    if (sizeof(void *) == 4) {
        void *wt = (void *)GetProcAddress(ntdll, "Wow64Transition");
        if (!wt) fail("ntdll!Wow64Transition missing on i386", GetLastError());
        if ((uintptr_t)wt >= 0x80000000u)
            fail("ntdll!Wow64Transition >= 2 GiB on i386", (DWORD)(uintptr_t)wt);
        void *target = *(void *volatile *)wt;
        if (!target) fail("ntdll!Wow64Transition target is NULL", 0);

        HMODULE w32 = LoadLibraryW(L"win32u.dll");
        if (w32) {
            void *wt32 = (void *)GetProcAddress(w32, "Wow64Transition");
            if (!wt32) fail("win32u!Wow64Transition missing on i386", GetLastError());
            if ((uintptr_t)wt32 >= 0x80000000u)
                fail("win32u!Wow64Transition >= 2 GiB on i386", (DWORD)(uintptr_t)wt32);
            FreeLibrary(w32);
        }
    }

    /* 5. Smoke H52-PRF-01 WINAPI helpers (GDI ensure_stock, user32 queue_of, wl_monitor_count, wcslen) */
    {
        HMODULE gdi = LoadLibraryW(L"gdi32.dll");
        HMODULE u32 = LoadLibraryW(L"user32.dll");
        if (!gdi || !u32) fail("LoadLibrary gdi32/user32 failed", GetLastError());
        typedef HGDIOBJ (WINAPI *pCreateSolidBrush)(COLORREF);
        typedef BOOL (WINAPI *pDeleteObject)(HGDIOBJ);
        typedef BOOL (WINAPI *pIsWow64Message)(void);
        typedef int (WINAPI *pGetSystemMetrics)(int);
        pCreateSolidBrush fnBrush = (pCreateSolidBrush)GetProcAddress(gdi, "CreateSolidBrush");
        pDeleteObject fnDel = (pDeleteObject)GetProcAddress(gdi, "DeleteObject");
        pIsWow64Message fnWow = (pIsWow64Message)GetProcAddress(u32, "IsWow64Message");
        pGetSystemMetrics fnSm = (pGetSystemMetrics)GetProcAddress(u32, "GetSystemMetrics");
        if (!fnBrush || !fnDel || !fnWow || !fnSm) fail("GDI/USER32 GetProcAddress failed", GetLastError());
        HGDIOBJ br = fnBrush(0x00112233u);
        if (!br) fail("CreateSolidBrush failed", GetLastError());
        fnDel(br);
        (void)fnWow();
        if (fnSm(80 /* SM_CMONITORS */) < 1) fail("GetSystemMetrics(SM_CMONITORS) < 1", 0);
        FreeLibrary(u32);
        FreeLibrary(gdi);
    }

    printf("TEST_AION2_VM_PRF1_1440 OK%s\n", debug_smoke ? " (debug)" : "");
    return 0;
}
