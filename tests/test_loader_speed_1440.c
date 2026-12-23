/* The loader's hot paths.
 *   counts   GetModuleHandleEx, FreeLibrary and LoadLibrary of a loaded DLL do not need the loader lock while the count stays
 *            above 0 (Windows: LdrpFastpthReloadedDll, LdrpDecrementModuleLoadCountEx): another thread holds it meanwhile
 *            (also of a DLL that imports another one of the program's)
 *   refused  LoadLibraryEx(DONT_RESOLVE_DLL_REFERENCES) of an image that must be signed and is not: no handle to it, ever
 *   cycle    two DLLs that import each other, held by five threads that give them back at the same moment: both go, each once
 *   last     FreeLibrary that ends a DLL, with others in the middle of it: no handle to it any more, and it has ended when
 *            FreeLibrary returns, also while a thread start holds references for a moment
 *   log      LoadLibrary of a DLL that needs a missing one fails with 126, five times (run_tests.sh counts the log's lines)
 *   bench N T [WHAT]   N rounds of GetModuleHandleEx and FreeLibrary on each of T threads, for perf stat, of kernel32 or
 *            WHAT: one, three (a DLL with that many of the program's below it), cycle (two DLLs that import each other);
 *            benchload N T: LoadLibrary and FreeLibrary of kernel32 */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

/* LDR_DDAG_NODE.LoadCount of a loaded DLL: its references, -1 when pinned */
static LONG count_of(HMODULE m)
{
#ifdef _WIN64
    BYTE *ldr = *(BYTE **)(*(BYTE **)((BYTE *)NtCurrentTeb() + 0x60) + 0x18);
    enum { LIST = 0x10, BASE = 0x30, NODE = 0x98, COUNT = 0x18 };
#else
    BYTE *ldr = *(BYTE **)(*(BYTE **)((BYTE *)NtCurrentTeb() + 0x30) + 0x0C);
    enum { LIST = 0x0C, BASE = 0x18, NODE = 0x50, COUNT = 0x0C };
#endif
    LIST_ENTRY *h = (LIST_ENTRY *)(ldr + LIST);
    for (LIST_ENTRY *e = h->Flink; e != h; e = e->Flink)
        if (*(HMODULE *)((BYTE *)e + BASE) == m) return *(volatile LONG *)(*(BYTE **)((BYTE *)e + NODE) + COUNT);
    return -99;
}

/* ---- counts ---- */
static HMODULE k32, dep, top;   /* top imports dep */
static void *k32_code, *dep_code, *top_code;
static const char *step = "";
static DWORD WINAPI handle_pairs(void *n)
{
    for (int i = 0; i < (int)(INT_PTR)n; i++) {
        int which = i % (top ? 3 : 2);
        HMODULE m = NULL;
        if (!GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, which == 0 ? dep_code : which == 1 ? k32_code : top_code, &m) ||
            m != (which == 0 ? dep : which == 1 ? k32 : top) || !FreeLibrary(m)) return 1;
    }
    return 0;
}
static DWORD WINAPI all_pairs(void *n)
{
    step = "GetModuleHandleEx and FreeLibrary";
    if (handle_pairs(n)) return 1;
    for (int i = 0; i < 20; i++) {
        step = "LoadLibrary and FreeLibrary of kernel32";
        if (LoadLibraryA("kernel32.dll") != k32 || !FreeLibrary(k32)) return 2;
        step = "LoadLibrary and FreeLibrary of the program's DLL";
        if (LoadLibraryW(L"unload_dep.dll") != dep || !FreeLibrary(dep)) return 3;
        if (LoadLibraryA("unload_dll.dll") != top || !FreeLibrary(top)) return 4;
    }
    step = "done";
    return 0;
}
static HANDLE gate, ready, over;
static DWORD WINAPI gated(void *n)
{
    if (all_pairs((void *)2)) return 9;   /* what is done only once is done */
    SetEvent(ready);
    WaitForSingleObject(gate, INFINITE);
    DWORD r = all_pairs(n);
    SetEvent(over);   /* (the thread itself ends only once the lock is free) */
    return r;
}
static int counts(void)
{
    NTSTATUS (WINAPI *lock)(ULONG, ULONG *, ULONG_PTR *) = (void *)GetProcAddress(GetModuleHandleA("ntdll"), "LdrLockLoaderLock");
    NTSTATUS (WINAPI *unlock)(ULONG, ULONG_PTR) = (void *)GetProcAddress(GetModuleHandleA("ntdll"), "LdrUnlockLoaderLock");
    k32 = GetModuleHandleA("kernel32");
    k32_code = (void *)GetProcAddress(k32, "GetTickCount");
    dep = LoadLibraryA("unload_dep.dll");
    dep_code = (void *)GetProcAddress(dep, "dep_value");
    CHECK(dep && dep_code && lock && unlock, "set-up");
    if (fails) return 1;
    CHECK(count_of(dep) == 1, "count of the DLL loaded once: %ld", count_of(dep));
    top = LoadLibraryA("unload_dll.dll");
    top_code = (void *)GetProcAddress(top, "main_value");
    CHECK(top && top_code, "unload_dll.dll");
    LONG k0 = count_of(k32), d0 = count_of(dep), t0 = count_of(top);
    CHECK(d0 == 2 && t0 == 1, "counts of the DLL that another one imports, and of that one: %ld, %ld", d0, t0);

    ULONG_PTR cookie = 0;
    gate = CreateEventA(NULL, TRUE, FALSE, NULL);   /* the thread starts before the lock is taken: its start needs it */
    ready = CreateEventA(NULL, TRUE, FALSE, NULL);
    over = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE t = CreateThread(NULL, 0, gated, (void *)1000, 0, NULL);
    WaitForSingleObject(ready, 5000);
    CHECK(lock(0, NULL, &cookie) == 0, "LdrLockLoaderLock");
    SetEvent(gate);
    DWORD w = WaitForSingleObject(over, 1500);
    CHECK(w == WAIT_OBJECT_0, "another thread holds the loader lock: %s waits for it", step);
    unlock(0, cookie);
    CHECK(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0, "the thread does not end: %s", step);
    GetExitCodeThread(t, &w);
    CHECK(w == 0, "%s failed (%lu)", step, w);
    CloseHandle(t);
    CHECK(count_of(top) == t0, "count %ld, before %ld", count_of(top), t0);
    CHECK(count_of(k32) == k0 && count_of(dep) == d0, "counts %ld and %ld, before %ld and %ld", count_of(k32), count_of(dep), k0, d0);

    HANDLE ts[8];   /* no change of eight threads is lost */
    for (int i = 0; i < 8; i++) ts[i] = CreateThread(NULL, 0, handle_pairs, (void *)4001, 0, NULL);
    CHECK(WaitForMultipleObjects(8, ts, TRUE, 10000) == WAIT_OBJECT_0, "eight threads");
    for (int i = 0; i < 8; i++) { GetExitCodeThread(ts[i], &w); CHECK(w == 0, "thread %d failed", i); CloseHandle(ts[i]); }
    CHECK(count_of(top) == t0, "after eight threads: count %ld, before %ld", count_of(top), t0);
    CHECK(count_of(k32) == k0 && count_of(dep) == d0, "after eight threads: counts %ld and %ld, before %ld and %ld", count_of(k32), count_of(dep), k0, d0);
    CHECK(FreeLibrary(top) && !GetModuleHandleA("unload_dll.dll") && count_of(dep) == 1, "the DLL that imports it is unloaded, its reference given back");
    top = NULL;
    CHECK(FreeLibrary(dep) && !GetModuleHandleA("unload_dep.dll"), "the last reference unloads it");

    HMODULE m;   /* pinned stays pinned */
    dep = LoadLibraryA("unload_dep.dll");
    dep_code = (void *)GetProcAddress(dep, "dep_value");
    CHECK(GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_PIN, "unload_dep.dll", &m) && m == dep, "pin");
    CHECK(count_of(dep) == -1, "pinned: %ld", count_of(dep));
    CHECK(!handle_pairs((void *)100) && count_of(dep) == -1, "pinned, after references came and went: %ld", count_of(dep));
    for (int i = 0; i < 3; i++) FreeLibrary(dep);
    CHECK(count_of(dep) == -1 && GetModuleHandleA("unload_dep.dll") == dep, "pinned, after FreeLibrary: %ld", count_of(dep));
    return 0;
}

/* ---- last ---- */
static HANDLE attaching, taker, ending, asking;
static volatile LONG hold_attach;
static void NTAPI on_tls(void *inst, DWORD reason, void *reserved)
{
    (void)inst; (void)reserved;
    if (reason != DLL_THREAD_ATTACH || !InterlockedExchange(&hold_attach, 0)) return;
    SetEvent(attaching);
    Sleep(150);   /* FreeLibrary comes meanwhile */
}
__attribute__((section(".CRT$XLB"), used)) PIMAGE_TLS_CALLBACK tls_entry = on_tls;
static DWORD WINAPI nothing(void *p) { (void)p; return 0; }
static HMODULE taken = (HMODULE)1;
static DWORD WINAPI take(void *at)
{
    SetEvent(asking);   /* it runs: its start needs the loader lock */
    WaitForSingleObject(ending, INFINITE);
    SetEvent(asking);
    return GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, at, &taken);
}
typedef struct { ULONG Flags; void *Full, *Base; void *DllBase; ULONG Size; } NOTE;
static HMODULE going, early;
static BOOL asked;
static void CALLBACK on_dll(ULONG reason, const NOTE *d, void *ctx)
{
    (void)ctx;
    if (reason != 2 || d->DllBase != going) return;
    going = NULL;
    SetEvent(ending);
    asked = WaitForSingleObject(asking, 5000) == WAIT_OBJECT_0;
    Sleep(100);   /* it asks for the DLL that is just ending (and may wait for this thread) */
    early = taken;
}
static int last(void)
{
    dep = LoadLibraryA("unload_dep.dll");
    dep_code = (void *)GetProcAddress(dep, "dep_value");
    attaching = CreateEventA(NULL, FALSE, FALSE, NULL);
    hold_attach = 1;
    HANDLE t = CreateThread(NULL, 0, nothing, NULL, 0, NULL);
    CHECK(WaitForSingleObject(attaching, 5000) == WAIT_OBJECT_0, "no DLL_THREAD_ATTACH");
    char v[16] = "";
    BOOL ok = FreeLibrary(dep);
    HMODULE still = GetModuleHandleA("unload_dep.dll");
    GetEnvironmentVariableA("TT_UNLOAD_DEP", v, sizeof v);
    CHECK(ok && !still && !strcmp(v, "detached"), "FreeLibrary during a thread start: %d, still there %p, DllMain '%s'", ok, (void *)still, v);
    WaitForSingleObject(t, 5000);
    CloseHandle(t);

    dep = LoadLibraryA("unload_dep.dll");
    dep_code = (void *)GetProcAddress(dep, "dep_value");
    LONG (WINAPI *reg)(ULONG, void *, void *, void **) = (void *)GetProcAddress(GetModuleHandleA("ntdll"), "LdrRegisterDllNotification");
    void *cookie = NULL;
    ending = CreateEventA(NULL, FALSE, FALSE, NULL);
    asking = CreateEventA(NULL, FALSE, FALSE, NULL);
    taker = CreateThread(NULL, 0, take, dep_code, 0, NULL);
    CHECK(WaitForSingleObject(asking, 5000) == WAIT_OBJECT_0, "the other thread does not start");
    CHECK(reg && reg(0, (void *)on_dll, NULL, &cookie) == 0, "LdrRegisterDllNotification");
    going = dep;
    CHECK(FreeLibrary(dep), "FreeLibrary");
    CHECK(!going, "no notification of the unload");
    CHECK(asked && (!early || early == (HMODULE)1), "while it was ending: asked %d, handle %p", asked, (void *)early);
    CHECK(WaitForSingleObject(taker, 5000) == WAIT_OBJECT_0, "the other thread does not end");
    DWORD got = 1;
    GetExitCodeThread(taker, &got);
    CHECK(!got && !taken && !GetModuleHandleA("unload_dep.dll"), "a reference to a DLL that is ending: %lu, %p", got, (void *)taken);
    return 0;
}

/* ---- copies of a DLL with changes ---- */
static char path[MAX_PATH];
static void copy_as(const char *from, const char *name, const char *import, WORD characteristics)   /* to path, in the temporary directory */
{
    static char d[4 << 20];
    DWORD n = 0, done = 0;
    HANDLE f = CreateFileA(from, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(ReadFile(f, d, sizeof d, &n, NULL) && n > 0 && n < sizeof d, "%s: %lu", from, GetLastError());
    CloseHandle(f);
    int named = 0;   /* import: what it needs in place of unload_dep.dll */
    for (DWORD i = 0; import && i + 14 < n; i++) if (!memcmp(d + i, "unload_dep.dll", 15)) { memcpy(d + i, import, 14); named++; }
    CHECK(!import || named, "no import to rename");
    ((IMAGE_NT_HEADERS *)(d + ((IMAGE_DOS_HEADER *)d)->e_lfanew))->OptionalHeader.DllCharacteristics |= characteristics;
    GetTempPathA(sizeof path - 20, path);
    strcat(path, name);
    f = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(WriteFile(f, d, n, &done, NULL) && done == n, "%s: %lu", path, GetLastError());
    CloseHandle(f);
}

/* ---- refused ---- */
static volatile LONG loads_over;
static DWORD WINAPI ask_always(void *got)
{
    HMODULE m;
    SetEvent(ready);
    while (!loads_over) if (GetModuleHandleExA(0, "tt_unsigned.dll", &m)) ++*(LONG *)got;   /* (m is never used: its memory may be gone) */
    return 0;
}
static int refused(void)
{
    LONG got = 0;
    copy_as("unload_dep.dll", "tt_unsigned.dll", NULL, 0x80 /* IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY */);
    ready = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE t = CreateThread(NULL, 0, ask_always, &got, 0, NULL);
    WaitForSingleObject(ready, 5000);
    for (int i = 0; i < 600; i++) {
        HMODULE m = LoadLibraryExA(path, NULL, DONT_RESOLVE_DLL_REFERENCES);
        if (m || GetLastError() != ERROR_INVALID_IMAGE_HASH) { CHECK(0, "load %d: %p, error %lu", i, (void *)m, GetLastError()); break; }
    }
    loads_over = 1;
    CHECK(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0, "the asking thread does not end");
    CHECK(!got, "%ld handles to a DLL whose load was refused", got);
    DeleteFileA(path);
    return 0;
}

/* ---- cycle ---- */
enum { WORKERS = 4, ROUNDS = 100 };
static HANDLE round_begins, worker_done;
static HMODULE cyc_a, cyc_b;
static void *cyc_code[2];   /* in a, in b */
static volatile LONG holding, wrong;
static void free_together(HMODULE m)   /* once all five are here */
{
    InterlockedIncrement(&holding);
    while (holding < WORKERS + 1) SwitchToThread();
    if (!m || !FreeLibrary(m)) InterlockedIncrement(&wrong);
}
static DWORD WINAPI hold_cycle(void *p)
{
    const int way = (int)(INT_PTR)p, is_b = way == 1 || way == 2;
    for (int r = 0; r < ROUNDS; r++) {
        WaitForSingleObject(round_begins, INFINITE);
        HMODULE m = NULL, want = is_b ? cyc_b : cyc_a;
        if (way == 0) GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, cyc_code[0], &m);
        if (way == 1) m = LoadLibraryA("unload_cyc_b.dll");
        if (way == 2) GetModuleHandleExA(0, "unload_cyc_b.dll", &m);
        if (way == 3) m = LoadLibraryA("unload_cyc_a.dll");
        if (m != want) InterlockedIncrement(&wrong);
        for (int i = 0; i < 25; i++) {
            HMODULE again = NULL;
            if (!GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, cyc_code[is_b], &again) || again != want || !FreeLibrary(again)) InterlockedIncrement(&wrong);
        }
        free_together(m);
        ReleaseSemaphore(worker_done, 1, NULL);
    }
    return 0;
}
static int cycle(void)
{
    HANDLE t[WORKERS];
    round_begins = CreateSemaphoreA(NULL, 0, WORKERS, NULL);
    worker_done = CreateSemaphoreA(NULL, 0, WORKERS, NULL);
    for (int i = 0; i < WORKERS; i++) t[i] = CreateThread(NULL, 0, hold_cycle, (void *)(INT_PTR)i, 0, NULL);
    for (int r = 0; r < ROUNDS && !fails; r++) {
        char v[512] = "";
        SetEnvironmentVariableA("TT_CYC_LOG", NULL);
        cyc_a = LoadLibraryA("unload_cyc_a.dll");
        cyc_b = GetModuleHandleA("unload_cyc_b.dll");
        cyc_code[0] = (void *)GetProcAddress(cyc_a, "cyc_a");
        cyc_code[1] = (void *)GetProcAddress(cyc_b, "cyc_b");
        CHECK(cyc_a && cyc_b && cyc_code[0] && cyc_code[1], "round %d: %p, %p", r, (void *)cyc_a, (void *)cyc_b);
        if (fails) break;
        ReleaseSemaphore(round_begins, WORKERS, NULL);
        free_together(cyc_a);
        for (int i = 0; i < WORKERS; i++) CHECK(WaitForSingleObject(worker_done, 5000) == WAIT_OBJECT_0, "round %d: a thread does not come back", r);
        GetEnvironmentVariableA("TT_CYC_LOG", v, sizeof v);
        CHECK(!wrong, "round %d: %ld calls failed", r, wrong);
        CHECK(!GetModuleHandleA("unload_cyc_a.dll") && !GetModuleHandleA("unload_cyc_b.dll"), "round %d: still loaded: %p, %p", r,
              (void *)GetModuleHandleA("unload_cyc_a.dll"), (void *)GetModuleHandleA("unload_cyc_b.dll"));
        CHECK(!strcmp(v, "b.dm1 a.dm1 a.dm0 b.dm0 "), "round %d: DllMain: '%s'", r, v);
        holding = 0;
    }
    if (!fails) CHECK(WaitForMultipleObjects(WORKERS, t, TRUE, 5000) == WAIT_OBJECT_0, "the threads do not end");
    return 0;
}

/* ---- log ---- */
static int log_lines(void)
{
    copy_as("unload_dll.dll", "tt_needs_zzz.dll", "unload_zzz.dll", 0);   /* it needs a DLL that is not there */
    for (int i = 0; i < 5; i++) {
        SetLastError(0);
        HMODULE m = LoadLibraryA(path);
        CHECK(!m && GetLastError() == ERROR_MOD_NOT_FOUND, "round %d: %p, error %lu", i, (void *)m, GetLastError());
    }
    DeleteFileA(path);
    return 0;
}

static DWORD WINAPI bench(void *n)
{
    for (int i = 0; i < (int)(INT_PTR)n; i++) { HMODULE m; GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, k32_code, &m); FreeLibrary(m); }
    return 0;
}
static DWORD WINAPI bench_load(void *n) { for (int i = 0; i < (int)(INT_PTR)n; i++) FreeLibrary(LoadLibraryA("kernel32.dll")); return 0; }

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "";
    if (!strncmp(mode, "bench", 5) && argc > 3) {
        const char *what = argc > 4 ? argv[4] : "";
        k32_code = (void *)GetProcAddress(GetModuleHandleA("kernel32"), "GetTickCount");
        if (!strcmp(what, "one")) k32_code = (void *)GetProcAddress(LoadLibraryA("unload_dll.dll"), "main_value");
        if (!strcmp(what, "cycle")) k32_code = (void *)GetProcAddress(LoadLibraryA("unload_cyc_a.dll"), "cyc_a");
        if (!strcmp(what, "three")) {
            copy_as("unload_dll.dll", "unload_zz1.dll", NULL, 0);
            copy_as("unload_dll.dll", "unload_zz2.dll", "unload_zz1.dll", 0);
            copy_as("unload_dll.dll", "unload_zz3.dll", "unload_zz2.dll", 0);
            k32_code = (void *)GetProcAddress(LoadLibraryExA(path, NULL, LOAD_WITH_ALTERED_SEARCH_PATH), "main_value");
        }
        CHECK(k32_code, "%s: %lu", what, GetLastError());
        HANDLE t[64];
        int n = atoi(argv[3]);
        LARGE_INTEGER a, b, hz;
        QueryPerformanceFrequency(&hz);
        QueryPerformanceCounter(&a);
        for (int i = 0; i < n; i++) t[i] = CreateThread(NULL, 0, mode[5] ? bench_load : bench, (void *)(INT_PTR)atoi(argv[2]), 0, NULL);
        WaitForMultipleObjects(n, t, TRUE, INFINITE);
        QueryPerformanceCounter(&b);
        printf("%d threads: %.2f million pairs a second\n", n, (double)atoi(argv[2]) * n / ((double)(b.QuadPart - a.QuadPart) / hz.QuadPart) / 1e6);
        return fails;
    }
    if (!strcmp(mode, "counts")) counts();
    else if (!strcmp(mode, "refused")) refused();
    else if (!strcmp(mode, "cycle")) cycle();
    else if (!strcmp(mode, "last")) last();
    else if (!strcmp(mode, "log")) log_lines();
    else CHECK(0, "mode '%s'", mode);
    printf(fails ? "LOADER SPEED %s: %d FAILED\n" : "LOADER SPEED %s OK\n", mode, fails);
    return fails != 0;
}
