/* Wave 1237: Core Conformance Regression Fixes (9 units, dual-arch x64 + i386).
 *
 * Single source compiled in two modes:
 *   -DW1237_HELPER_DLL -> wave_1237_helper.dll (loaded for loader shutdown & module subpath tests)
 *   (default)          -> wave_1237_conf_core_reg.exe
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef W1237_HELPER_DLL

static CRITICAL_SECTION *g_orphan_cs = NULL;
static DWORD g_fls_idx = FLS_OUT_OF_INDEXES;
static volatile LONG *g_fls_cb_ran = NULL;
static volatile LONG g_mode = 0; /* 1 = shutdown checks, 2 = orphaned CS enter */
static HMODULE g_self = NULL;

__declspec(dllexport) void w1237_set_shutdown_mode(DWORD fls_idx, volatile LONG *fls_cb_ran)
{
    g_fls_idx = fls_idx;
    g_fls_cb_ran = fls_cb_ran;
    g_mode = 1;
}

__declspec(dllexport) void w1237_set_orphan_cs(CRITICAL_SECTION *cs)
{
    g_orphan_cs = cs;
    g_mode = 2;
}

static DWORD WINAPI dummy_thread(void *p) { (void)p; return 0; }

BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID reserved)
{
    if (reason == DLL_PROCESS_ATTACH) {
        g_self = (HMODULE)hinst;
    } else if (reason == DLL_PROCESS_DETACH && reserved != NULL) {
        if (g_mode == 1) {
            /* 1. FLS callbacks ran before DLL_PROCESS_DETACH (zeroing slot), and FLS slots remain usable. */
            if (!g_fls_cb_ran || *g_fls_cb_ran != 1) {
                fprintf(stderr, "W1237_FAIL detach fls_cb_ran=%ld\n", g_fls_cb_ran ? (long)*g_fls_cb_ran : -1L);
                TerminateProcess(GetCurrentProcess(), 91);
            }
            if (g_fls_idx != FLS_OUT_OF_INDEXES) {
                if (FlsGetValue(g_fls_idx) != NULL || !FlsSetValue(g_fls_idx, (void *)(uintptr_t)0x87654321u) ||
                    FlsGetValue(g_fls_idx) != (void *)(uintptr_t)0x87654321u) {
                    fprintf(stderr, "W1237_FAIL detach FlsSet/Get failed val=%p\n", FlsGetValue(g_fls_idx));
                    TerminateProcess(GetCurrentProcess(), 92);
                }
            }
            /* 2. CreateThread during shutdown fails with ERROR_ACCESS_DENIED. */
            SetLastError(0xdeadbeef);
            HANDLE th = CreateThread(NULL, 0, dummy_thread, NULL, 0, NULL);
            DWORD gle = GetLastError();
            if (th != NULL || gle != ERROR_ACCESS_DENIED) {
                fprintf(stderr, "W1237_FAIL detach CreateThread th=%p gle=%lu\n", th, (unsigned long)gle);
                TerminateProcess(GetCurrentProcess(), 93);
            }
            /* 3. FreeLibrary during shutdown is a no-op returning TRUE. */
            if (!FreeLibrary(g_self)) {
                fprintf(stderr, "W1237_FAIL detach FreeLibrary failed gle=%lu\n", (unsigned long)GetLastError());
                TerminateProcess(GetCurrentProcess(), 94);
            }
        } else if (g_mode == 2 && g_orphan_cs) {
            /* Entering an orphaned user CS during ExitProcess(199) must terminate cleanly with 199,
             * never deadlocking and never returning into caller code. */
            EnterCriticalSection(g_orphan_cs);
            fprintf(stderr, "W1237_FAIL orphaned CS returned!\n");
            TerminateProcess(GetCurrentProcess(), 95);
        }
    }
    return TRUE;
}

#else /* main test EXE */

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } USTR_;
typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    USTR_ *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} OBJ_ATTR_;

typedef LONG (WINAPI *pNtTerminateProcess)(HANDLE, LONG);
typedef LONG (WINAPI *pLdrGetDllHandleEx)(ULONG, PWSTR, PULONG, const USTR_ *, HMODULE *);
typedef LONG (WINAPI *pLdrLoadDll)(PWSTR, PULONG, const USTR_ *, HMODULE *);
typedef LONG (WINAPI *pRtlWalkHeap)(HANDLE, void *);
typedef LONG (WINAPI *pNtCreateSection)(HANDLE *, ACCESS_MASK, OBJ_ATTR_ *, PLARGE_INTEGER, ULONG, ULONG, HANDLE);
typedef LONG (WINAPI *pNtMapViewOfSection)(HANDLE, HANDLE, PVOID *, ULONG_PTR, SIZE_T, PLARGE_INTEGER, PSIZE_T, ULONG, ULONG, ULONG);
typedef LONG (WINAPI *pNtUnmapViewOfSection)(HANDLE, PVOID);

typedef void (CALLBACK *TP_SIMPLE_CB_)(void *, void *);
typedef void (CALLBACK *TP_WAIT_CB_)(void *, void *, void *, LONG);
typedef void (CALLBACK *TP_CLEANUP_CANCEL_CB_)(void *, void *);
typedef LONG (WINAPI *pTpAllocWait)(void **, TP_WAIT_CB_, void *, void *);
typedef void (WINAPI *pTpSetWait)(void *, HANDLE, PLARGE_INTEGER);
typedef void (WINAPI *pTpReleaseWait)(void *);
typedef LONG (WINAPI *pTpAllocCleanupGroup)(void **);
typedef void (WINAPI *pTpReleaseCleanupGroupMembers)(void *, BOOLEAN, void *);
typedef void (WINAPI *pTpReleaseCleanupGroup)(void *);
typedef LONG (WINAPI *pTpAllocWork)(void **, TP_SIMPLE_CB_, void *, void *);
typedef void (WINAPI *pTpPostWork)(void *);
typedef void (WINAPI *pTpReleaseWork)(void *);

typedef struct {
    ULONG Version;
    void *Pool;
    void *CleanupGroup;
    TP_CLEANUP_CANCEL_CB_ CleanupGroupCancelCallback;
    void *RaceDll;
    void *ActivationContext;
    void *FinalizationCallback;
    union { ULONG Flags; struct { ULONG LongFunction : 1; ULONG Persistent : 1; ULONG Private : 30; } s; } u;
    LONG CallbackPriority;
    ULONG Size;
} TP_CB_ENV_;

typedef HRESULT (WINAPI *pPathCchCanonicalize)(PWSTR, size_t, PCWSTR);
typedef HRESULT (WINAPI *pPathCchCanonicalizeEx)(PWSTR, size_t, PCWSTR, ULONG);
typedef HRESULT (WINAPI *pPathAllocCanonicalize)(PCWSTR, ULONG, PWSTR *);
typedef HRESULT (WINAPI *pTranslateInfStringA)(const char *, const char *, const char *, const char *, char *, DWORD, DWORD *, void *);
typedef HRESULT (WINAPI *pOpenINFEngineA)(const char *, const char *, DWORD, void **, void *);
typedef HRESULT (WINAPI *pTranslateInfStringExA)(void *, const char *, const char *, const char *, char *, DWORD, DWORD *, void *);
typedef HRESULT (WINAPI *pCloseINFEngine)(void *);
typedef void *(WINAPI *pSetupOpenInfFileA)(const char *, const char *, UINT, UINT *);
typedef void (WINAPI *pSetupCloseInfFile)(void *);
typedef BOOL (WINAPI *pSetupSetDirectoryIdA)(void *, DWORD, const char *);
typedef BOOL (WINAPI *pSetupGetLineTextA)(void *, void *, const char *, const char *, char *, DWORD, DWORD *);
typedef void (WINAPI *pCoFreeUnusedLibrariesEx)(DWORD, DWORD);
typedef HRESULT (WINAPI *pCLSIDFromString)(LPCOLESTR, LPCLSID);
typedef HRESULT (WINAPI *pCLSIDFromProgID)(LPCOLESTR, LPCLSID);
typedef HRESULT (WINAPI *pCoRegisterPSClsid)(REFIID, REFCLSID);
typedef HRESULT (WINAPI *pCoGetPSClsid)(REFIID, CLSID *);

static BYTE *get_teb(void)
{
#ifdef _WIN64
    return (BYTE *)__readgsqword(0x30);
#else
    return (BYTE *)__readfsdword(0x18);
#endif
}

static void *get_teb_fls_slots(void)
{
    BYTE *teb = get_teb();
#ifdef _WIN64
    return *(void **)(teb + 0x17C8);
#else
    return *(void **)(teb + 0x0FB4);
#endif
}

static void init_ustr(USTR_ *u, WCHAR *buf)
{
    size_t n = wcslen(buf);
    u->Length = (USHORT)(n * sizeof(WCHAR));
    u->MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
    u->Buffer = buf;
}

/* ---------------- 1. kernel32:loader ---------------- */

static volatile LONG g_w1237_fls_ran = 0;
static void WINAPI fls_cb(void *val)
{
    if (val == (void *)(uintptr_t)0x12345678u)
        InterlockedIncrement(&g_w1237_fls_ran);
}

static DWORD WINAPI fls_check_worker(void *param)
{
    *(void **)param = get_teb_fls_slots();
    return 0;
}

static DWORD WINAPI cs_holder_worker(void *param)
{
    HANDLE *arr = (HANDLE *)param;
    CRITICAL_SECTION *cs = (CRITICAL_SECTION *)arr[0];
    HANDLE ev = arr[1];
    EnterCriticalSection(cs);
    SetEvent(ev);
    Sleep(INFINITE);
    return 0;
}

static DWORD WINAPI term_dummy_worker(void *param)
{
    SetEvent((HANDLE)param);
    Sleep(INFINITE);
    return 0;
}

static DWORD WINAPI cs_timed_holder(void *param)
{
    void **arr = (void **)param;
    CRITICAL_SECTION *cs = (CRITICAL_SECTION *)arr[0];
    HANDLE ev = (HANDLE)arr[1];
    volatile LONG *released = (volatile LONG *)arr[2];
    EnterCriticalSection(cs);
    SetEvent(ev);
    Sleep(80);
    InterlockedExchange(released, 1);
    LeaveCriticalSection(cs);
    return 0;
}

static DWORD WINAPI noop_worker(void *param) { (void)param; return 0; }

static int run_child_mode(const char *mode)
{
    if (strcmp(mode, "--loader-ldr-shutdown-cs") == 0) {
        /* Direct LdrShutdownProcess() sets shutdown_in_progress without shutdown_tid/shutdown_threads_dead:
         * contended EnterCriticalSection MUST still block until the holder releases, never returning unlocked! */
        typedef void (WINAPI *pLdrShutdownProcess)(void);
        pLdrShutdownProcess pLdrSd = (pLdrShutdownProcess)GetProcAddress(GetModuleHandleA("ntdll.dll"), "LdrShutdownProcess");
        static CRITICAL_SECTION cs;
        InitializeCriticalSection(&cs);
        HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        volatile LONG released = 0;
        void *args[3] = { &cs, ev, (void *)&released };
        HANDLE th = CreateThread(NULL, 0, cs_timed_holder, args, 0, NULL);
        if (!th || WaitForSingleObject(ev, 5000) != WAIT_OBJECT_0) return 80;
        pLdrSd();
        EnterCriticalSection(&cs);
        LONG was_rel = released;
        LeaveCriticalSection(&cs);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
        CloseHandle(ev);
        if (was_rel != 1) {
            fprintf(stderr, "child: EnterCriticalSection returned unlocked during LdrShutdownProcess!\n");
            return 90;
        }
        return 66;
    } else if (strcmp(mode, "--loader-shutdown") == 0) {
        HMODULE h = LoadLibraryA("wave_1237_helper.dll");
        if (!h) { fprintf(stderr, "child: LoadLibrary failed %lu\n", (unsigned long)GetLastError()); return 81; }
        typedef void (*pSetMode)(DWORD, volatile LONG *);
        pSetMode fn = (pSetMode)GetProcAddress(h, "w1237_set_shutdown_mode");
        if (!fn) return 82;
        DWORD idx = FlsAlloc(fls_cb);
        if (idx == FLS_OUT_OF_INDEXES) return 83;
        FlsSetValue(idx, (void *)(uintptr_t)0x12345678u);
        fn(idx, &g_w1237_fls_ran);
        ExitProcess(173);
    } else if (strcmp(mode, "--loader-orphaned-cs") == 0) {
        static CRITICAL_SECTION cs;
        InitializeCriticalSection(&cs);
        HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        HANDLE args[2] = { (HANDLE)&cs, ev };
        HANDLE th = CreateThread(NULL, 0, cs_holder_worker, args, 0, NULL);
        if (!th || WaitForSingleObject(ev, 5000) != WAIT_OBJECT_0) return 84;
        HMODULE h = LoadLibraryA("wave_1237_helper.dll");
        if (!h) return 85;
        typedef void (*pSetCs)(CRITICAL_SECTION *);
        pSetCs fn = (pSetCs)GetProcAddress(h, "w1237_set_orphan_cs");
        if (!fn) return 86;
        fn(&cs);
        ExitProcess(199);
    } else if (strcmp(mode, "--loader-term-threads") == 0) {
        HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        HANDLE th = CreateThread(NULL, 0, term_dummy_worker, ev, 0, NULL);
        if (!th || WaitForSingleObject(ev, 5000) != WAIT_OBJECT_0) return 87;
        pNtTerminateProcess pTerm = (pNtTerminateProcess)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtTerminateProcess");
        LONG st = pTerm(NULL, 0);
        if (st != 0) return 88;
        SetLastError(0xdeadbeef);
        HANDLE th2 = CreateThread(NULL, 0, noop_worker, NULL, 0, NULL);
        DWORD gle = GetLastError();
        if (th2 != NULL || gle != ERROR_ACCESS_DENIED) {
            fprintf(stderr, "child: CreateThread after NtTerminateProcess(NULL,0) th2=%p gle=%lu\n", th2, (unsigned long)gle);
            return 89;
        }
        ExitProcess(77);
    }
    return 99;
}

static DWORD spawn_self_mode(const char *mode)
{
    char exe[MAX_PATH], cmd[MAX_PATH + 64];
    GetModuleFileNameA(NULL, exe, MAX_PATH);
    snprintf(cmd, sizeof(cmd), "\"%s\" %s", exe, mode);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
        CHECK(0, "CreateProcess(%s) failed gle=%lu", mode, (unsigned long)GetLastError());
        return 0xFFFFFFFFu;
    }
    DWORD wr = WaitForSingleObject(pi.hProcess, 10000);
    DWORD ec = 0xFFFFFFFEu;
    if (wr == WAIT_OBJECT_0) {
        GetExitCodeProcess(pi.hProcess, &ec);
    } else {
        TerminateProcess(pi.hProcess, 250);
        CHECK(0, "child %s timed out (wr=%lu)", mode, (unsigned long)wr);
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return ec;
}

static void test_loader(void)
{
    /* TEB->FlsSlots is pre-allocated on main and worker threads without calling FlsSetValue. */
    CHECK(get_teb_fls_slots() != NULL, "main thread TEB->FlsSlots is NULL");
    void *worker_fls = NULL;
    HANDLE th = CreateThread(NULL, 0, fls_check_worker, &worker_fls, 0, NULL);
    CHECK(th != NULL, "CreateThread failed");
    if (th) {
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }
    CHECK(worker_fls != NULL, "worker thread TEB->FlsSlots is NULL");

    CHECK(spawn_self_mode("--loader-shutdown") == 173, "shutdown child failed");
    CHECK(spawn_self_mode("--loader-orphaned-cs") == 199, "orphaned-cs child failed");
    CHECK(spawn_self_mode("--loader-term-threads") == 77, "term-threads child failed");
    CHECK(spawn_self_mode("--loader-ldr-shutdown-cs") == 66, "ldr-shutdown-cs child failed");
}

/* ---------------- 2. kernel32:module ---------------- */

static void test_module(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    pLdrGetDllHandleEx pGetEx = (pLdrGetDllHandleEx)GetProcAddress(ntdll, "LdrGetDllHandleEx");
    pLdrLoadDll pLoadDll = (pLdrLoadDll)GetProcAddress(ntdll, "LdrLoadDll");
    CHECK(pGetEx && pLoadDll, "missing LdrGetDllHandleEx / LdrLoadDll");

    /* LdrGetDllHandleEx with flag 0x4 (LDR_GET_DLL_HANDLE_EX_PIN? / valid flag bit 4) */
    WCHAR k32w[] = L"kernel32.dll";
    USTR_ uk32;
    init_ustr(&uk32, k32w);
    HMODULE mod = NULL;
    LONG st = pGetEx(4, NULL, NULL, &uk32, &mod);
    CHECK(st == 0 && mod == GetModuleHandleA("kernel32.dll"), "LdrGetDllHandleEx(4) st=0x%lx mod=%p", (unsigned long)st, mod);
    if (st == 0 && mod) FreeLibrary(mod);

    /* Relative subpath DLL under LOAD_LIBRARY_SEARCH_* and explicit LdrLoadDll search path */
    char tmp[MAX_PATH], dir[MAX_PATH], sub[MAX_PATH], dll_dst[MAX_PATH], old_cwd[MAX_PATH];
    GetCurrentDirectoryA(MAX_PATH, old_cwd);
    GetTempPathA(MAX_PATH, tmp);
    snprintf(dir, sizeof(dir), "%sw1237_mod_%lu", tmp, (unsigned long)GetCurrentProcessId());
    snprintf(sub, sizeof(sub), "%s\\1", dir);
    snprintf(dll_dst, sizeof(dll_dst), "%s\\w1237_sub.dll", sub);
    CreateDirectoryA(dir, NULL);
    CreateDirectoryA(sub, NULL);

    char helper_src[MAX_PATH];
    GetModuleFileNameA(NULL, helper_src, MAX_PATH);
    char *sl = strrchr(helper_src, '\\');
    if (sl) strcpy(sl + 1, "wave_1237_helper.dll");
    BOOL copied = CopyFileA(helper_src, dll_dst, FALSE);
    CHECK(copied, "CopyFile(%s -> %s) failed gle=%lu", helper_src, dll_dst, (unsigned long)GetLastError());

    if (copied) {
        SetCurrentDirectoryA(dir);

        SetLastError(0xdeadbeef);
        HMODULE h = LoadLibraryExA("1\\w1237_sub.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
        CHECK(h == NULL && GetLastError() == ERROR_MOD_NOT_FOUND,
              "LoadLibraryEx(sub, SEARCH_SYSTEM32) h=%p gle=%lu", h, (unsigned long)GetLastError());
        if (h) FreeLibrary(h);

        WCHAR subw[] = L"1\\w1237_sub.dll";
        USTR_ usub;
        init_ustr(&usub, subw);

        mod = (HMODULE)(uintptr_t)0xdeadbeefu;
        st = pLoadDll((PWSTR)(uintptr_t)(LOAD_LIBRARY_SEARCH_SYSTEM32 | 1), NULL, &usub, &mod);
        CHECK(st == (LONG)0xC0000135u && mod == (HMODULE)(uintptr_t)0xdeadbeefu,
              "LdrLoadDll(SEARCH_SYSTEM32|1) st=0x%lx mod=%p", (unsigned long)st, mod);

        WCHAR sys32[] = L"C:\\windows\\system32";
        mod = (HMODULE)(uintptr_t)0xdeadbeefu;
        st = pLoadDll(sys32, NULL, &usub, &mod);
        CHECK(st == (LONG)0xC0000135u && mod == (HMODULE)(uintptr_t)0xdeadbeefu,
              "LdrLoadDll(sys32) st=0x%lx mod=%p", (unsigned long)st, mod);

        WCHAR dot[] = L".";
        mod = NULL;
        st = pLoadDll(dot, NULL, &usub, &mod);
        CHECK(st == 0 && mod != NULL, "LdrLoadDll('.') st=0x%lx mod=%p", (unsigned long)st, mod);
        if (mod) FreeLibrary(mod);

        /* Dot in directory component ("dir.v1\\w1237_nodot") must still append ".dll",
         * and directory paths ("dir.v1\\") must NOT false-hit as regular DLL files. */
        char dotdir[MAX_PATH], dotdll[MAX_PATH];
        snprintf(dotdir, sizeof(dotdir), "%s\\dir.v1", dir);
        snprintf(dotdll, sizeof(dotdll), "%s\\w1237_nodot.dll", dotdir);
        CreateDirectoryA(dotdir, NULL);
        if (CopyFileA(helper_src, dotdll, FALSE)) {
            WCHAR nodotw[] = L"dir.v1\\w1237_nodot";
            USTR_ unodot;
            init_ustr(&unodot, nodotw);
            mod = NULL;
            st = pLoadDll(dot, NULL, &unodot, &mod);
            CHECK(st == 0 && mod != NULL, "LdrLoadDll('dir.v1\\\\w1237_nodot') st=0x%lx mod=%p", (unsigned long)st, mod);
            if (mod) FreeLibrary(mod);

            WCHAR dirslashw[] = L"dir.v1\\";
            USTR_ udirslash;
            init_ustr(&udirslash, dirslashw);
            mod = (HMODULE)(uintptr_t)0xdeadbeefu;
            st = pLoadDll(dot, NULL, &udirslash, &mod);
            CHECK(st != 0 && mod == (HMODULE)(uintptr_t)0xdeadbeefu,
                  "LdrLoadDll('dir.v1\\\\') unexpectedly succeeded st=0x%lx mod=%p", (unsigned long)st, mod);
            DeleteFileA(dotdll);
        }
        RemoveDirectoryA(dotdir);

        /* Conflicting LOAD_LIBRARY_SEARCH_* | LOAD_WITH_ALTERED_SEARCH_PATH */
        WCHAR missingw[] = L"w1237_nonexistent_xyz.dll";
        USTR_ umiss;
        init_ustr(&umiss, missingw);
        mod = (HMODULE)(uintptr_t)0xdeadbeefu;
        st = pLoadDll((PWSTR)(uintptr_t)((LOAD_LIBRARY_SEARCH_SYSTEM32 | LOAD_WITH_ALTERED_SEARCH_PATH) | 1), NULL, &umiss, &mod);
        CHECK(st == (LONG)0xC000000Du && mod == (HMODULE)(uintptr_t)0xdeadbeefu,
              "LdrLoadDll(conflicting flags) st=0x%lx mod=%p", (unsigned long)st, mod);

        SetLastError(0xdeadbeef);
        h = LoadLibraryExA("w1237_nonexistent_xyz.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32 | LOAD_WITH_ALTERED_SEARCH_PATH);
        CHECK(h == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
              "LoadLibraryEx(conflicting flags) h=%p gle=%lu", h, (unsigned long)GetLastError());

        SetCurrentDirectoryA(old_cwd);
    }
    DeleteFileA(dll_dst);
    RemoveDirectoryA(sub);
    RemoveDirectoryA(dir);
}

/* ---------------- 3. kernel32:heap ---------------- */

typedef struct {
    PVOID DataAddress;
    SIZE_T DataSize;
    BYTE OverheadBytes;
    BYTE SegmentIndex;
    USHORT Flags;
    union {
        struct { SIZE_T Settable; USHORT TagIndex; USHORT AllocatorBackTraceIndex; ULONG Reserved[2]; } Block;
        struct { ULONG CommittedSize; ULONG UnCommittedSize; PVOID FirstEntry; PVOID LastEntry; } Segment;
    };
} RTL_HEAP_WALK_ENTRY_;

static void test_heap(void)
{
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    const SIZE_T alloc_size = si.dwAllocationGranularity;
    const SIZE_T vblk_size = sizeof(void *) == 8 ? 0x200000u : 0x100000u;

    /* 1. Virtual-block alignment (heap.c:356) & HeapWalk virtual-block entry (iRegionIndex=64, cbOverhead=0) */
    HANDLE h = HeapCreate(0, 0, 0);
    CHECK(h != NULL, "HeapCreate growable failed");
    if (h) {
        void *ptrs[4];
        uintptr_t align = 0;
        for (int i = 0; i < 4; i++) {
            ptrs[i] = HeapAlloc(h, 0, vblk_size);
            CHECK(ptrs[i] != NULL, "HeapAlloc(vblk_size) failed");
            align |= (uintptr_t)ptrs[i];
        }
        CHECK((align & (8 * sizeof(void *) - 1)) == 0, "vblk alignment low bits nonzero: %p", (void *)align);
        CHECK((align & (8 * sizeof(void *))) != 0, "vblk alignment bit missing: %p", (void *)align);

        PROCESS_HEAP_ENTRY pe;
        memset(&pe, 0, sizeof(pe));
        int found_vblk = 0;
        while (HeapWalk(h, &pe)) {
            if ((pe.wFlags & PROCESS_HEAP_ENTRY_BUSY) && pe.lpData == ptrs[0]) {
                found_vblk = 1;
                CHECK(pe.iRegionIndex == 64, "vblk iRegionIndex=%u expected 64", pe.iRegionIndex);
                CHECK(pe.cbOverhead == 0, "vblk cbOverhead=%u expected 0", pe.cbOverhead);
            }
        }
        CHECK(found_vblk, "vblk not found in HeapWalk");

        /* Shrinking a vblk in-place + small allocs must never split the vblk segment into h->bins[]
         * or hide small allocs / leave ghost vblk entries in HeapWalk after freeing the vblk. */
        void *vb_shrunk = HeapReAlloc(h, HEAP_REALLOC_IN_PLACE_ONLY, ptrs[0], 0x20000);
        CHECK(vb_shrunk == ptrs[0], "vblk in-place shrink failed");
        void *small1 = HeapAlloc(h, 0, 64);
        void *small2 = HeapAlloc(h, 0, 64);
        CHECK(small1 && small2, "small allocs after vblk shrink failed");
        HeapFree(h, 0, ptrs[0]);
        ptrs[0] = NULL;
        memset(&pe, 0, sizeof(pe));
        int saw_s1 = 0, saw_s2 = 0, saw_ghost = 0;
        while (HeapWalk(h, &pe)) {
            if (pe.wFlags & PROCESS_HEAP_ENTRY_BUSY) {
                if (pe.lpData == small1) saw_s1 = 1;
                if (pe.lpData == small2) saw_s2 = 1;
                if (pe.cbData > 0x10000000u) saw_ghost = 1;
            }
        }
        CHECK(saw_s1 && saw_s2 && !saw_ghost, "HeapWalk after vblk shrink+free s1=%d s2=%d ghost=%d", saw_s1, saw_s2, saw_ghost);
        HeapFree(h, 0, small1);
        HeapFree(h, 0, small2);

        for (int i = 0; i < 4; i++) if (ptrs[i]) HeapFree(h, 0, ptrs[i]);
        HeapDestroy(h);
    }

    /* 2. Fixed-size heap header overhead fits (heap.c:444, 446) */
    HANDLE hf = HeapCreate(0, alloc_size, alloc_size);
    CHECK(hf != NULL, "HeapCreate fixed failed");
    if (hf) {
        SIZE_T ok_sz = alloc_size - (0x400 + 0x100 * sizeof(void *));
        SIZE_T big_sz = alloc_size - (0x200 + 0x80 * sizeof(void *));
        void *p1 = HeapAlloc(hf, 0, ok_sz);
        CHECK(p1 != NULL, "fixed heap failed ok_sz=%lu", (unsigned long)ok_sz);
        if (p1) HeapFree(hf, 0, p1);
        void *p2 = HeapAlloc(hf, 0, big_sz);
        CHECK(p2 == NULL, "fixed heap unexpectedly allowed big_sz=%lu", (unsigned long)big_sz);
        if (p2) HeapFree(hf, 0, p2);
        HeapDestroy(hf);
    }

    /* 3. HeapWalk + RtlWalkHeap uncommitted range reporting (growable heap has uncommitted tail) */
    HANDLE hu = HeapCreate(0, 4096, 0);
    CHECK(hu != NULL, "HeapCreate uncommitted failed");
    if (hu) {
        PROCESS_HEAP_ENTRY pe;
        memset(&pe, 0, sizeof(pe));
        int saw_uncommitted = 0;
        while (HeapWalk(hu, &pe)) {
            if (pe.wFlags == PROCESS_HEAP_UNCOMMITTED_RANGE) saw_uncommitted = 1;
        }
        CHECK(saw_uncommitted, "HeapWalk did not report PROCESS_HEAP_UNCOMMITTED_RANGE");

        pRtlWalkHeap pWalk = (pRtlWalkHeap)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlWalkHeap");
        CHECK(pWalk != NULL, "missing RtlWalkHeap");
        if (pWalk) {
            RTL_HEAP_WALK_ENTRY_ re;
            memset(&re, 0, sizeof(re));
            int saw_rtl_uncomm = 0;
            while (pWalk(hu, &re) == 0) {
                if (re.Flags == 0x1000u) saw_rtl_uncomm = 1;
            }
            CHECK(saw_rtl_uncomm, "RtlWalkHeap did not report RTL_HEAP_ENTRY_UNCOMMITTED (0x1000)");
        }
        HeapDestroy(hu);
    }

    /* 4. GlobalReAlloc / LocalReAlloc shrinking non-LFH block stays in-place */
    HGLOBAL g1 = GlobalAlloc(GMEM_FIXED, 0x8000);
    CHECK(g1 != NULL, "GlobalAlloc fixed failed");
    if (g1) {
        HGLOBAL g2 = GlobalReAlloc(g1, 32, 0);
        CHECK(g2 == g1, "GlobalReAlloc fixed shrink moved %p -> %p", g1, g2);
        GlobalFree(g2 ? g2 : g1);
    }
    HLOCAL l1 = LocalAlloc(LMEM_MOVEABLE, 0x8000);
    CHECK(l1 != NULL, "LocalAlloc moveable failed");
    if (l1) {
        void *p1 = LocalLock(l1);
        LocalUnlock(l1);
        HLOCAL l2 = LocalReAlloc(l1, 32, 0);
        CHECK(l2 == l1, "LocalReAlloc moveable shrink changed handle");
        void *p2 = LocalLock(l2 ? l2 : l1);
        CHECK(p2 == p1, "LocalReAlloc moveable shrink moved data %p -> %p", p1, p2);
        LocalUnlock(l2 ? l2 : l1);
        LocalFree(l2 ? l2 : l1);
    }
}

/* ---------------- 4. kernel32:pipe ---------------- */

static void test_pipe_nowait_mode(BOOL msg_mode)
{
    char name[128];
    snprintf(name, sizeof(name), "\\\\.\\pipe\\w1237_pipe_%lu_%d", (unsigned long)GetCurrentProcessId(), msg_mode ? 1 : 0);
    const DWORD buf_sz = 4096;
    DWORD pmode = (msg_mode ? (PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE) : (PIPE_TYPE_BYTE | PIPE_READMODE_BYTE)) | PIPE_NOWAIT;
    HANDLE srv = CreateNamedPipeA(name, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, pmode, 1, buf_sz, buf_sz, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipe failed gle=%lu", (unsigned long)GetLastError());
    if (srv == INVALID_HANDLE_VALUE) return;

    HANDLE cli = CreateFileA(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(cli != INVALID_HANDLE_VALUE, "CreateFile pipe failed gle=%lu", (unsigned long)GetLastError());
    if (cli == INVALID_HANDLE_VALUE) { CloseHandle(srv); return; }

    DWORD cli_mode = (msg_mode ? PIPE_READMODE_MESSAGE : PIPE_READMODE_BYTE) | PIPE_WAIT;
    CHECK(SetNamedPipeHandleState(cli, &cli_mode, NULL, NULL), "SetNamedPipeHandleState failed");

    BYTE *wbuf = (BYTE *)malloc(buf_sz + 16);
    BYTE *rbuf = (BYTE *)malloc(32768);
    memset(wbuf, 0x5A, buf_sz + 16);
    memset(rbuf, 0, 32768);

    /* Case A: pending overlapped read of 32768 bytes allows NOWAIT write of buf_sz + 1 */
    OVERLAPPED ov;
    memset(&ov, 0, sizeof(ov));
    ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    DWORD rd = 0;
    BOOL rok = ReadFile(cli, rbuf, 32768, &rd, &ov);
    CHECK(!rok && GetLastError() == ERROR_IO_PENDING, "ReadFile pending expected rok=%d gle=%lu", rok, (unsigned long)GetLastError());

    DWORD wr = 0;
    BOOL wok = WriteFile(srv, wbuf, buf_sz + 1, &wr, NULL);
    CHECK(wok && wr == buf_sz + 1, "NOWAIT WriteFile(buf_sz+1) msg=%d ok=%d wr=%lu gle=%lu", msg_mode, wok, (unsigned long)wr, (unsigned long)GetLastError());

    DWORD got = 0;
    CHECK(GetOverlappedResult(cli, &ov, &got, TRUE) && got == buf_sz + 1,
          "overlapped read got=%lu expected %lu", (unsigned long)got, (unsigned long)(buf_sz + 1));

    /* Case B (byte mode): pending 1-byte read clamps NOWAIT write of buf_sz + 2 to 1 byte */
    if (!msg_mode) {
        ResetEvent(ov.hEvent);
        rok = ReadFile(cli, rbuf, 1, &rd, &ov);
        CHECK(!rok && GetLastError() == ERROR_IO_PENDING, "ReadFile(1) pending expected");
        wr = 0;
        wok = WriteFile(srv, wbuf, buf_sz + 2, &wr, NULL);
        CHECK(wok && wr == 1, "NOWAIT byte-mode WriteFile(buf_sz+2) with 1B reader ok=%d wr=%lu gle=%lu",
              wok, (unsigned long)wr, (unsigned long)GetLastError());
        got = 0;
        CHECK(GetOverlappedResult(cli, &ov, &got, TRUE) && got == 1,
              "overlapped 1B read got=%lu", (unsigned long)got);
    }

    CloseHandle(ov.hEvent);
    free(rbuf);
    free(wbuf);
    CloseHandle(cli);
    CloseHandle(srv);
}

static void test_pipe(void)
{
    test_pipe_nowait_mode(FALSE);
    test_pipe_nowait_mode(TRUE);
}

/* ---------------- 5. ole32:compobj ---------------- */

typedef struct {
    const IID *iid;
    const CLSID *ps;
    HANDLE ev_reg_done;
    HANDLE ev_b_ready;
    HANDLE ev_a_uninit;
    HRESULT hr_b;
    CLSID got_b;
} PS_CTX_;

static DWORD WINAPI ps_thread_a(void *p)
{
    PS_CTX_ *c = (PS_CTX_ *)p;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    HMODULE ole = GetModuleHandleA("ole32.dll");
    pCoRegisterPSClsid pReg = (pCoRegisterPSClsid)GetProcAddress(ole, "CoRegisterPSClsid");
    pReg(c->iid, c->ps);
    SetEvent(c->ev_reg_done);
    WaitForSingleObject(c->ev_b_ready, 5000);
    CoUninitialize();
    SetEvent(c->ev_a_uninit);
    return 0;
}

static DWORD WINAPI ps_thread_b(void *p)
{
    PS_CTX_ *c = (PS_CTX_ *)p;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    WaitForSingleObject(c->ev_reg_done, 5000);
    SetEvent(c->ev_b_ready);
    WaitForSingleObject(c->ev_a_uninit, 5000);
    HMODULE ole = GetModuleHandleA("ole32.dll");
    pCoGetPSClsid pGet = (pCoGetPSClsid)GetProcAddress(ole, "CoGetPSClsid");
    c->hr_b = pGet(c->iid, &c->got_b);
    CoUninitialize();
    return 0;
}

static DWORD WINAPI uninit_free_unused_worker(void *p)
{
    pCoFreeUnusedLibrariesEx pFree = (pCoFreeUnusedLibrariesEx)p;
    pFree(0, 0);
    return 0;
}

static void test_compobj(void)
{
    HMODULE ole = LoadLibraryA("ole32.dll");
    CHECK(ole != NULL, "LoadLibrary(ole32) failed");
    if (!ole) return;
    pCLSIDFromString pFromStr = (pCLSIDFromString)GetProcAddress(ole, "CLSIDFromString");
    pCLSIDFromProgID pFromProg = (pCLSIDFromProgID)GetProcAddress(ole, "CLSIDFromProgID");
    pCoGetPSClsid pGetPS = (pCoGetPSClsid)GetProcAddress(ole, "CoGetPSClsid");
    pCoFreeUnusedLibrariesEx pFreeUnused = (pCoFreeUnusedLibrariesEx)GetProcAddress(ole, "CoFreeUnusedLibrariesEx");
    CHECK(pFromStr && pFromProg && pGetPS && pFreeUnused, "missing ole32 procs");

    /* 1. SxS ProgID resolved by CLSIDFromProgID, NOT by CLSIDFromString */
    char tmp[MAX_PATH], mf[MAX_PATH];
    GetTempPathA(MAX_PATH, tmp);
    snprintf(mf, sizeof(mf), "%sw1237_sxs_%lu.manifest", tmp, (unsigned long)GetCurrentProcessId());
    static const char manifest_xml[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n"
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\n"
        "  <assemblyIdentity type=\"win32\" name=\"W1237.Test\" version=\"1.0.0.0\"/>\n"
        "  <file name=\"w1237_dummy.dll\">\n"
        "    <comClass clsid=\"{12370001-1237-1237-1237-123700000001}\" progid=\"W1237.SxSProgId\"/>\n"
        "  </file>\n"
        "</assembly>\n";
    HANDLE hf = CreateFileA(mf, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create manifest failed");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD nw = 0;
        WriteFile(hf, manifest_xml, (DWORD)strlen(manifest_xml), &nw, NULL);
        CloseHandle(hf);

        ACTCTXA act;
        memset(&act, 0, sizeof(act));
        act.cbSize = sizeof(act);
        act.lpSource = mf;
        HANDLE hctx = CreateActCtxA(&act);
        CHECK(hctx != INVALID_HANDLE_VALUE, "CreateActCtx failed gle=%lu", (unsigned long)GetLastError());
        if (hctx != INVALID_HANDLE_VALUE) {
            ULONG_PTR cookie = 0;
            if (ActivateActCtx(hctx, &cookie)) {
                static const CLSID raw_clsid = { 0x12370001u, 0x1237, 0x1237, { 0x12,0x37,0x12,0x37,0x00,0x00,0x00,0x01 } };
                static const CLSID zero_clsid = { 0 };
                CLSID c1 = {0}, c2 = {0};
                HRESULT hr1 = pFromProg(L"W1237.SxSProgId", &c1);
                HRESULT hr2 = pFromStr(L"W1237.SxSProgId", &c2);
                /* Win11 26100 (ole32:compobj:491,501): SxS CLSIDFromProgID returns generated alias CLSID (distinct from raw manifest CLSID and CLSID_NULL) */
                CHECK(hr1 == S_OK && memcmp(&c1, &raw_clsid, sizeof(CLSID)) != 0 && memcmp(&c1, &zero_clsid, sizeof(CLSID)) != 0,
                      "CLSIDFromProgID SxS alias hr=0x%lx", (unsigned long)hr1);
                HRESULT (WINAPI *pProgFromClsid)(const CLSID *, LPOLESTR *) =
                    (HRESULT (WINAPI *)(const CLSID *, LPOLESTR *))GetProcAddress(ole, "ProgIDFromCLSID");
                if (pProgFromClsid) {
                    LPOLESTR back = NULL;
                    HRESULT hr_back = pProgFromClsid(&c1, &back);
                    CHECK(hr_back == S_OK && back != NULL && lstrcmpW(back, L"W1237.SxSProgId") == 0,
                          "ProgIDFromCLSID SxS alias round-trip hr=0x%lx", (unsigned long)hr_back);
                    if (back) CoTaskMemFree(back);
                }
                CHECK(hr2 == (HRESULT)0x800401F3u, "CLSIDFromString SxS expected CO_E_CLASSSTRING got 0x%lx", (unsigned long)hr2);
                DeactivateActCtx(0, cookie);
            }
            ReleaseActCtx(hctx);
        }
        DeleteFileA(mf);
    }

    /* 2. CoRegisterPSClsid persists until last COM apartment uninitializes */
    static const IID test_iid = { 0x12370002, 0x1237, 0x1237, { 1,2,3,4,5,6,7,8 } };
    static const CLSID test_ps = { 0x12370003, 0x1237, 0x1237, { 8,7,6,5,4,3,2,1 } };
    PS_CTX_ ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.iid = &test_iid;
    ctx.ps = &test_ps;
    ctx.ev_reg_done = CreateEventA(NULL, TRUE, FALSE, NULL);
    ctx.ev_b_ready = CreateEventA(NULL, TRUE, FALSE, NULL);
    ctx.ev_a_uninit = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE ta = CreateThread(NULL, 0, ps_thread_a, &ctx, 0, NULL);
    HANDLE tb = CreateThread(NULL, 0, ps_thread_b, &ctx, 0, NULL);
    WaitForSingleObject(ta, 5000);
    WaitForSingleObject(tb, 5000);
    CloseHandle(ta);
    CloseHandle(tb);
    CloseHandle(ctx.ev_reg_done);
    CloseHandle(ctx.ev_b_ready);
    CloseHandle(ctx.ev_a_uninit);
    CHECK(ctx.hr_b == S_OK && memcmp(&ctx.got_b, &test_ps, sizeof(CLSID)) == 0,
          "CoRegisterPSClsid lost while apartment B alive hr=0x%lx", (unsigned long)ctx.hr_b);

    /* Now all apartments have uninitialized; next apartment must not see stale PS entry */
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CLSID stale = {0};
    HRESULT hr_stale = pGetPS(&test_iid, &stale);
    CHECK(hr_stale == (HRESULT)0x80040155u, "CoGetPSClsid after all uninit expected REGDB_E_IIDNOTREG got 0x%lx", (unsigned long)hr_stale);

    /* 3. CoCreateInstance(CLSID_FileProtocol) loads urlmon.dll, uninit thread CoFreeUnusedLibrariesEx is no-op,
     * initialized thread CoFreeUnusedLibrariesEx unloads urlmon.dll after release. */
    static const CLSID CLSID_FileProto = { 0x79eac9e7, 0xbaf9, 0x11ce, { 0x8c,0x82,0x00,0xaa,0x00,0x4b,0xa9,0x0b } };
    IUnknown *unk = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_FileProto, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&unk);
    CHECK(hr == S_OK && unk != NULL, "CoCreateInstance(FileProtocol) hr=0x%lx", (unsigned long)hr);
    CHECK(GetModuleHandleW(L"urlmon.dll") != NULL, "urlmon.dll not loaded after CoCreateInstance");
    if (unk) {
        unk->lpVtbl->Release(unk);
        unk = NULL;
    }
    HANDLE tu = CreateThread(NULL, 0, uninit_free_unused_worker, (void *)pFreeUnused, 0, NULL);
    WaitForSingleObject(tu, 5000);
    CloseHandle(tu);
    CHECK(GetModuleHandleW(L"urlmon.dll") != NULL, "uninit thread CoFreeUnusedLibrariesEx wrongly unloaded urlmon.dll");

    pFreeUnused(0, 0);
    CHECK(GetModuleHandleW(L"urlmon.dll") == NULL, "CoFreeUnusedLibrariesEx did not unload urlmon.dll");

    CoUninitialize();
}

/* ---------------- 6. advpack:advpack (+ setupapi DIRID preservation) ---------------- */

static void test_advpack(void)
{
    HMODULE adv = LoadLibraryA("advpack.dll");
    HMODULE setup = LoadLibraryA("setupapi.dll");
    CHECK(adv && setup, "LoadLibrary(advpack/setupapi) failed");
    if (!adv || !setup) return;

    pTranslateInfStringA pTrans = (pTranslateInfStringA)GetProcAddress(adv, "TranslateInfStringA");
    pOpenINFEngineA pOpen = (pOpenINFEngineA)GetProcAddress(adv, "OpenINFEngineA");
    pTranslateInfStringExA pTransEx = (pTranslateInfStringExA)GetProcAddress(adv, "TranslateInfStringExA");
    pCloseINFEngine pClose = (pCloseINFEngine)GetProcAddress(adv, "CloseINFEngine");
    pSetupOpenInfFileA pSpOpen = (pSetupOpenInfFileA)GetProcAddress(setup, "SetupOpenInfFileA");
    pSetupCloseInfFile pSpClose = (pSetupCloseInfFile)GetProcAddress(setup, "SetupCloseInfFile");
    pSetupSetDirectoryIdA pSpSetDir = (pSetupSetDirectoryIdA)GetProcAddress(setup, "SetupSetDirectoryIdA");
    pSetupGetLineTextA pSpLine = (pSetupGetLineTextA)GetProcAddress(setup, "SetupGetLineTextA");
    CHECK(pTrans && pOpen && pTransEx && pClose && pSpOpen && pSpClose && pSpSetDir && pSpLine, "missing advpack/setupapi procs");

    char tmp[MAX_PATH], inf[MAX_PATH];
    GetTempPathA(MAX_PATH, tmp);
    snprintf(inf, sizeof(inf), "%sw1237_adv_%lu.inf", tmp, (unsigned long)GetCurrentProcessId());
    static const char inf_txt[] =
        "[Version]\nSignature=\"$Chicago$\"\n"
        "[CustDest]\n49001=DirSec\n"
        "[DirSec]\nHKLM,\"Software\\W1237_NoSuchKey\",\"NoVal\",,\"%24%\\W1237App\"\n"
        "[section]\nCustomDestination=CustDest\n"
        "[Options]\nInstallDir=%49001%\\Sub\n"
        "SetupDir=%40009%\\File\n";
    HANDLE hf = CreateFileA(inf, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create inf failed");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD nw = 0;
        WriteFile(hf, inf_txt, (DWORD)strlen(inf_txt), &nw, NULL);
        CloseHandle(hf);

        char buf[MAX_PATH];
        DWORD sz = MAX_PATH;
        HRESULT hr = pTrans(inf, "section", "Options", "InstallDir", buf, MAX_PATH, &sz, NULL);
        CHECK(hr == S_OK && strstr(buf, "W1237App\\Sub") != NULL, "TranslateInfString(section) hr=0x%lx buf='%s'", (unsigned long)hr, buf);

        /* Without install section: %49001% must NOT leak from prior TranslateInfString! */
        buf[0] = 0; sz = MAX_PATH;
        hr = pTrans(inf, NULL, "Options", "InstallDir", buf, MAX_PATH, &sz, NULL);
        CHECK(hr == S_OK && strcmp(buf, "%49001%\\Sub") == 0, "TranslateInfString(NULL) leaked LDID: hr=0x%lx buf='%s'", (unsigned long)hr, buf);

        void *hinf = NULL;
        hr = pOpen(inf, NULL, 0, &hinf, NULL);
        CHECK(hr == S_OK && hinf != NULL, "OpenINFEngine(NULL) failed");
        if (hr == S_OK && hinf) {
            buf[0] = 0; sz = MAX_PATH;
            hr = pTransEx(hinf, inf, "Options", "InstallDir", buf, MAX_PATH, &sz, NULL);
            CHECK(hr == S_OK && strcmp(buf, "%49001%\\Sub") == 0, "TranslateInfStringEx(NULL) leaked LDID: buf='%s'", buf);
            pClose(hinf);
        }

        /* SetupAPI global user DIRID (setupapi:install) still persists across HINF handles! */
        void *s1 = pSpOpen(inf, NULL, 2, NULL);
        CHECK(s1 != INVALID_HANDLE_VALUE, "SetupOpenInfFile 1 failed");
        if (s1 != INVALID_HANDLE_VALUE) {
            CHECK(pSpSetDir(s1, 40009, "C:\\W1237Keep"), "SetupSetDirectoryId failed");
            pSpClose(s1);
            void *s2 = pSpOpen(inf, NULL, 2, NULL);
            if (s2 != INVALID_HANDLE_VALUE) {
                buf[0] = 0;
                CHECK(pSpLine(NULL, s2, "Options", "SetupDir", buf, MAX_PATH, NULL) && strcmp(buf, "C:\\W1237Keep\\File") == 0,
                      "setupapi global user DIRID did not persist: buf='%s'", buf);
                pSpSetDir(s2, 40009, NULL);
                pSpClose(s2);
            }
        }
        DeleteFileA(inf);
    }
}

/* ---------------- 7. ntdll:threadpool ---------------- */

static volatile LONG g_tp_cancel_hits = 0;
static HANDLE g_tp_work_started = NULL;
static HANDLE g_tp_work_release = NULL;
static pTpReleaseWork g_pTpReleaseWork = NULL;

static void CALLBACK tp_wait_noop(void *inst, void *ctx, void *wait, LONG res)
{
    (void)inst; (void)ctx; (void)wait; (void)res;
}

static void CALLBACK tp_cancel_cb(void *obj_ctx, void *cleanup_ctx)
{
    (void)obj_ctx; (void)cleanup_ctx;
    InterlockedIncrement(&g_tp_cancel_hits);
}

static void CALLBACK tp_self_close_work(void *inst, void *ctx)
{
    (void)inst;
    void **pwork = (void **)ctx;
    SetEvent(g_tp_work_started);
    WaitForSingleObject(g_tp_work_release, 5000);
    g_pTpReleaseWork(*pwork);
}

static void test_threadpool(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    pTpAllocWait pAllocWait = (pTpAllocWait)GetProcAddress(ntdll, "TpAllocWait");
    pTpSetWait pSetWait = (pTpSetWait)GetProcAddress(ntdll, "TpSetWait");
    pTpReleaseWait pRelWait = (pTpReleaseWait)GetProcAddress(ntdll, "TpReleaseWait");
    pTpAllocCleanupGroup pAllocCG = (pTpAllocCleanupGroup)GetProcAddress(ntdll, "TpAllocCleanupGroup");
    pTpReleaseCleanupGroupMembers pRelCGM = (pTpReleaseCleanupGroupMembers)GetProcAddress(ntdll, "TpReleaseCleanupGroupMembers");
    pTpReleaseCleanupGroup pRelCG = (pTpReleaseCleanupGroup)GetProcAddress(ntdll, "TpReleaseCleanupGroup");
    pTpAllocWork pAllocWork = (pTpAllocWork)GetProcAddress(ntdll, "TpAllocWork");
    pTpPostWork pPostWork = (pTpPostWork)GetProcAddress(ntdll, "TpPostWork");
    g_pTpReleaseWork = (pTpReleaseWork)GetProcAddress(ntdll, "TpReleaseWork");
    CHECK(pAllocWait && pSetWait && pRelWait && pAllocCG && pRelCGM && pRelCG && pAllocWork && pPostWork && g_pTpReleaseWork,
          "missing Tp* procs");

    /* 1. TpSetWait(w, NULL, bogus_timeout) disarms cleanly without probing timeout */
    void *w = NULL;
    CHECK(pAllocWait(&w, tp_wait_noop, NULL, NULL) == 0 && w != NULL, "TpAllocWait failed");
    if (w) {
        HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        pSetWait(w, ev, NULL);
        pSetWait(w, NULL, (PLARGE_INTEGER)(uintptr_t)0xdeadbeefu);
        pRelWait(w);
        CloseHandle(ev);
    }

    /* 2. TpReleaseCleanupGroupMembers(cg, TRUE, ...) does NOT fire cancel callback for self-closed work */
    void *cg = NULL;
    CHECK(pAllocCG(&cg) == 0 && cg != NULL, "TpAllocCleanupGroup failed");
    if (cg) {
        TP_CB_ENV_ env;
        memset(&env, 0, sizeof(env));
        env.Version = 3;
        env.Size = sizeof(env);
        env.CleanupGroup = cg;
        env.CleanupGroupCancelCallback = tp_cancel_cb;

        g_tp_cancel_hits = 0;
        g_tp_work_started = CreateEventA(NULL, TRUE, FALSE, NULL);
        g_tp_work_release = CreateEventA(NULL, TRUE, FALSE, NULL);
        void *work = NULL;
        CHECK(pAllocWork(&work, tp_self_close_work, &work, &env) == 0 && work != NULL, "TpAllocWork failed");
        if (work) {
            pPostWork(work);
            CHECK(WaitForSingleObject(g_tp_work_started, 5000) == WAIT_OBJECT_0, "work did not start");
            SetEvent(g_tp_work_release);
            Sleep(50);
            pRelCGM(cg, TRUE, NULL);
            CHECK(g_tp_cancel_hits == 0, "cancel callback fired %ld times on self-closed work", (long)g_tp_cancel_hits);
        }
        CloseHandle(g_tp_work_started);
        CloseHandle(g_tp_work_release);
        pRelCG(cg);
    }
}

/* ---------------- 8. kernelbase:path ---------------- */

static void test_path(void)
{
    HMODULE kb = LoadLibraryA("kernelbase.dll");
    CHECK(kb != NULL, "LoadLibrary(kernelbase) failed");
    if (!kb) return;
    pPathCchCanonicalize pCanon = (pPathCchCanonicalize)GetProcAddress(kb, "PathCchCanonicalize");
    pPathCchCanonicalizeEx pCanonEx = (pPathCchCanonicalizeEx)GetProcAddress(kb, "PathCchCanonicalizeEx");
    pPathAllocCanonicalize pAllocCanon = (pPathAllocCanonicalize)GetProcAddress(kb, "PathAllocCanonicalize");
    CHECK(pCanon && pCanonEx && pAllocCanon, "missing PathCch procs");

    WCHAR long_in[300];
    long_in[0] = L'C'; long_in[1] = L':'; long_in[2] = L'\\';
    for (int i = 3; i < 270; i++) long_in[i] = L'a';
    long_in[270] = 0;

    WCHAR out[MAX_PATH + 16];
    HRESULT hr_max = pCanon(out, MAX_PATH, long_in);
    CHECK(hr_max == (HRESULT)0x800700CEu, "PathCchCanonicalize(MAX_PATH, >260) expected 0x800700CE got 0x%lx", (unsigned long)hr_max);

    HRESULT hr_one = pCanon(out, 1, long_in);
    CHECK(hr_one == (HRESULT)0x8007007Au, "PathCchCanonicalize(1, >260) expected 0x8007007A got 0x%lx", (unsigned long)hr_one);

    /* Bare "C:" -> "C:\\" when cch >= 4, "C:" when cch == 3, "C:" in PathAllocCanonicalize */
    memset(out, 0, sizeof(out));
    HRESULT hr_c4 = pCanonEx(out, 10, L"C:", 0);
    CHECK(hr_c4 == S_OK && wcscmp(out, L"C:\\") == 0, "PathCchCanonicalizeEx(10, C:) hr=0x%lx out='%ls'", (unsigned long)hr_c4, out);

    memset(out, 0, sizeof(out));
    HRESULT hr_c3 = pCanonEx(out, 3, L"C:", 0);
    CHECK(hr_c3 == S_OK && wcscmp(out, L"C:") == 0, "PathCchCanonicalizeEx(3, C:) hr=0x%lx out='%ls'", (unsigned long)hr_c3, out);

    PWSTR alloc_out = NULL;
    HRESULT hr_ca = pAllocCanon(L"C:", 0, &alloc_out);
    CHECK(hr_ca == S_OK && alloc_out && wcscmp(alloc_out, L"C:") == 0,
          "PathAllocCanonicalize(C:) hr=0x%lx out='%ls'", (unsigned long)hr_ca, alloc_out ? alloc_out : L"(null)");
    if (alloc_out) LocalFree(alloc_out);
}

/* ---------------- 9. kernel32:virtual ---------------- */

static void test_virtual(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    pNtCreateSection pCreateSec = (pNtCreateSection)GetProcAddress(ntdll, "NtCreateSection");
    pNtMapViewOfSection pMapView = (pNtMapViewOfSection)GetProcAddress(ntdll, "NtMapViewOfSection");
    pNtUnmapViewOfSection pUnmapView = (pNtUnmapViewOfSection)GetProcAddress(ntdll, "NtUnmapViewOfSection");
    CHECK(pCreateSec && pMapView && pUnmapView, "missing Nt*Section procs");

    char tmp[MAX_PATH], fpath[MAX_PATH];
    GetTempPathA(MAX_PATH, tmp);
    snprintf(fpath, sizeof(fpath), "%sw1237_vm_%lu.bin", tmp, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileA(fpath, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFile failed gle=%lu", (unsigned long)GetLastError());
    if (hf == INVALID_HANDLE_VALUE) return;

    CHECK(SetFilePointer(hf, 0x3452, NULL, FILE_BEGIN) == 0x3452, "SetFilePointer failed");
    CHECK(SetEndOfFile(hf), "SetEndOfFile(0x3452) failed");

    HANDLE hsec = NULL;
    LONG st = pCreateSec(&hsec, SECTION_ALL_ACCESS, NULL, NULL, PAGE_READWRITE, SEC_COMMIT, hf);
    CHECK(st == 0 && hsec != NULL, "NtCreateSection failed st=0x%lx", (unsigned long)st);
    if (st == 0 && hsec) {
        PVOID base = NULL;
        SIZE_T vsize = 0x3453;
        LARGE_INTEGER off;
        off.QuadPart = 0;
        st = pMapView(hsec, GetCurrentProcess(), &base, 0, 0, &off, &vsize, 1, 0, PAGE_READWRITE);
        CHECK(st == (LONG)0xC000001Fu, "NtMapViewOfSection(0x3453 > 0x3452) expected STATUS_INVALID_VIEW_SIZE got 0x%lx", (unsigned long)st);
        if (st == 0 && base) pUnmapView(GetCurrentProcess(), base);
        CloseHandle(hsec);
    }

    /* No leaked view -> truncating the file to 0 must succeed! */
    CHECK(SetFilePointer(hf, 0, NULL, FILE_BEGIN) == 0, "SetFilePointer(0) failed");
    CHECK(SetEndOfFile(hf), "SetEndOfFile(0) failed (leaked view?) gle=%lu", (unsigned long)GetLastError());

    hsec = NULL;
    st = pCreateSec(&hsec, SECTION_ALL_ACCESS, NULL, NULL, PAGE_READWRITE, SEC_COMMIT, hf);
    CHECK(st == (LONG)0xC000011Eu, "NtCreateSection(0-byte) expected STATUS_MAPPED_FILE_SIZE_ZERO got 0x%lx", (unsigned long)st);
    if (hsec) CloseHandle(hsec);

    CloseHandle(hf);
    DeleteFileA(fpath);
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strncmp(argv[1], "--loader-", 9) == 0)
        return run_child_mode(argv[1]);

    test_loader();
    test_module();
    test_heap();
    test_pipe();
    test_compobj();
    test_advpack();
    test_threadpool();
    test_path();
    test_virtual();

    if (g_fail) {
        fprintf(stderr, "WAVE_1237 FAIL (%d failures)\n", g_fail);
        return 1;
    }
    printf("WAVE_1237 OK\n");
    return 0;
}

#endif
