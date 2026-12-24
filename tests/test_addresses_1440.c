/* Where memory lies, by group (one run line each):
 *   low      a program that is not large-address-aware (x64 too: linked so) sees nothing above 2 GiB, whoever allocated it
 *   full     and gets an error when 2 GiB are used up, not an address above them; what it asks for by address stays possible
 *   denied   a DLL that may not be read is refused with "access denied", not called corrupt or missing (argument: its folder)
 *   turn     a thread that needs the memory manager gets its turn during a long MEM_RESET */
#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (error %lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)
#define MB ((SIZE_T)1 << 20)
#define LOW(what, p) low(__LINE__, what, (const volatile void *)(ULONG_PTR)(p))
static void low(int line, const char *what, const volatile void *p)
{
    static volatile LONG said[1000];
    if (p && (ULONG_PTR)p < 0x7FFF0000u) return;
    fails++;
    if (InterlockedIncrement(&said[line % 1000]) > 1) return;   /* (40 threads say the same) */
    printf("FAIL line %d: %s at %p (error %lu)\n", line, what, p, GetLastError());
}

static DWORD tls_index;
static __thread int tls_var = 5;
static CRITICAL_SECTION cs;
static DWORD CALLBACK worker(void *arg)
{
    char here[64000];
    memset(here, 1, sizeof here);
    LOW("a thread's stack", here);
    LOW("a thread's TEB", NtCurrentTeb());
    LOW("a thread's TLS block", &tls_var);
    LOW("a thread's malloc", malloc(100));
    LOW("a thread's malloc of 3 MB", malloc(3 * MB));
    MEMORY_BASIC_INFORMATION m = { 0 };
    CHECK(VirtualQuery(here, &m, sizeof m) && m.AllocationBase);
    LOW("the start of a thread's stack", m.AllocationBase);
    return arg != 0;
}
static void CALLBACK pool_work(PTP_CALLBACK_INSTANCE i, void *ev) { (void)i; int here; LOW("a pool thread's stack", &here); SetEvent(ev); }
static void *main_fiber, *deleted[8];
static void CALLBACK fiber(void *arg) { int here; (void)arg; LOW("a fiber's stack", &here); SwitchToFiber(main_fiber); }

/* a copy of this program, linked for an address above 4 GiB (x64), as a DLL; size: its SizeOfImage, 0 as it is */
static WCHAR copy[MAX_PATH];
static void make_dll(DWORD size)
{
    WCHAR self[MAX_PATH];
    GetModuleFileNameW(NULL, self, MAX_PATH);
    GetTempPathW(MAX_PATH - 20, copy);
    wcscat(copy, L"addresses.dll");
    CHECK(CopyFileW(self, copy, FALSE));
    if (!size) return;
    HANDLE f = CreateFileW(copy, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    DWORD at = 0, got = 0;
    SetFilePointer(f, 60, NULL, FILE_BEGIN);
    CHECK(ReadFile(f, &at, 4, &got, NULL) && SetFilePointer(f, at + 24 + 56, NULL, FILE_BEGIN) == at + 24 + 56 && WriteFile(f, &size, 4, &got, NULL));
    CloseHandle(f);
}
static void group_low(void)
{
    int here;
    PEB *peb = NtCurrentTeb()->ProcessEnvironmentBlock;
    LOW("the main thread's stack", &here);
    LOW("TEB", NtCurrentTeb());
    LOW("PEB", peb);
    LOW("process parameters", peb->ProcessParameters);
    LOW("the loader's first module", peb->Ldr->InMemoryOrderModuleList.Flink);
    LOW("the command line", GetCommandLineW());
    LOW("the ANSI command line", GetCommandLineA());
    LOW("the environment", GetEnvironmentStringsW());
    LOW("the ANSI code page's table", *(void **)((char *)peb + (sizeof(void *) == 8 ? 0xA0 : 0x58)));
    LOW("the exe", GetModuleHandleW(NULL));
    static const char *const dll[] = { "kernel32", "kernelbase", "msvcrt", "advapi32", "user32", "gdi32", "ole32", "ws2_32", "winhttp" };
    static const char *const fn[] = { "VirtualAlloc", "VirtualAlloc", "malloc", "RegOpenKeyExW", "GetMessageW", "BitBlt", "CoInitialize", "socket", "WinHttpOpen" };
    for (unsigned i = 0; i < ARRAYSIZE(dll); i++) {
        HMODULE h = LoadLibraryA(dll[i]);
        low(__LINE__ + i * 20, dll[i], h);
        low(__LINE__ + i * 20, fn[i], (void *)GetProcAddress(h, fn[i]));
    }
    make_dll(0);
    HMODULE own = LoadLibraryExW(copy, NULL, DONT_RESOLVE_DLL_REFERENCES);
    LOW("a DLL linked for an address above 4 GiB", own);
    FreeLibrary(own);
    DeleteFileW(copy);
#ifdef _WIN64
    CHECK((ULONG_PTR)GetModuleHandleW(L"ntdll") >> 32 == 0x7FFB);   /* the only one that stays up there (recorded) */
#endif
    LOW("the process heap", GetProcessHeap());
    LOW("HeapAlloc 100", HeapAlloc(GetProcessHeap(), 0, 100));
    LOW("HeapAlloc 4 MB", HeapAlloc(GetProcessHeap(), 0, 4 * MB));
    /* it needs its address space itself: little room for a block that grows, and none is kept for one made much smaller */
    MEMORY_BASIC_INFORMATION m;
    BYTE *big = HeapReAlloc(GetProcessHeap(), 0, HeapAlloc(GetProcessHeap(), 0, 64 * MB), 65 * MB);   /* (more than its last 64 KB: it moves) */
    CHECK(big && VirtualQuery(big + 66 * MB, &m, sizeof m) && m.State == MEM_RESERVE && m.RegionSize < 16 * MB);
    CHECK(big && HeapReAlloc(GetProcessHeap(), 0, big, 20000) && VirtualQuery(big + 32 * MB, &m, sizeof m) && m.State == MEM_FREE);
    HANDLE hp = HeapCreate(0, 0, 0);
    LOW("HeapCreate", hp);
    for (int i = 0; i < 40; i++) { void *p = HeapAlloc(hp, 0, 100000); if (i == 39) LOW("a block of a grown heap", p); }
    for (int i = 0; i < 3000; i++) { void *p = HeapAlloc(hp, 0, 48); if (i % 1000 == 999) LOW("a small block", p); }
    LOW("GlobalAlloc movable", GlobalLock(GlobalAlloc(GMEM_MOVEABLE, 100)));
    LOW("a movable handle", GlobalAlloc(GMEM_MOVEABLE, 100));
    LOW("LocalAlloc", LocalAlloc(LMEM_FIXED, 100));
    LOW("VirtualAlloc", VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    LOW("VirtualAlloc top down", VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_COMMIT | MEM_TOP_DOWN, PAGE_READWRITE));
    LOW("VirtualAlloc 256 MB top down", VirtualAlloc(NULL, 256 * MB, MEM_RESERVE | MEM_TOP_DOWN, PAGE_READWRITE));
    HANDLE sec = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0x30000, NULL);
    LOW("a view", MapViewOfFile(sec, FILE_MAP_WRITE, 0, 0, 0));
    WCHAR path[MAX_PATH];
    GetModuleFileNameW(NULL, path, MAX_PATH);
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    LOW("a view of an image", MapViewOfFile(CreateFileMappingW(f, NULL, PAGE_READONLY | SEC_IMAGE, 0, 0, NULL), FILE_MAP_READ, 0, 0, 0));

    for (int i = 0; i < 40; i++) {   /* (more than are kept for the next ones) */
        HANDLE t[2] = { CreateThread(NULL, i % 2 ? 0 : 300000, worker, &cs, 0, NULL), CreateThread(NULL, 0, worker, &cs, CREATE_SUSPENDED, NULL) };
        CHECK(t[0] && t[1]);
        ResumeThread(t[1]);
        CHECK(WaitForMultipleObjects(2, t, TRUE, 10000) == 0);
        CloseHandle(t[0]); CloseHandle(t[1]);
    }
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    CHECK(TrySubmitThreadpoolCallback(pool_work, ev, NULL) && WaitForSingleObject(ev, 10000) == 0);
    LOW("the main fiber", main_fiber = ConvertThreadToFiber(NULL));
    for (int i = 0; i < 8; i++) { LOW("a fiber", deleted[i] = CreateFiber(i * 100000, fiber, NULL)); SwitchToFiber(deleted[i]); }
    for (int i = 0; i < 8; i++) DeleteFiber(deleted[i]);

    BITMAPINFO bi = { { sizeof(BITMAPINFOHEADER), 640, 480, 1, 32, BI_RGB, 0, 0, 0, 0, 0 }, { { 0, 0, 0, 0 } } };
    void *bits = NULL;
    CHECK(CreateDIBSection(NULL, &bi, DIB_RGB_COLORS, &bits, NULL, 0) != NULL);
    LOW("the bits of a DIB section", bits);
    TlsSetValue(tls_index, &here);
    LOW("the TLS block", &tls_var);
}

/* ---- full */
static void group_full(void)
{
    static void *piece[256];
    unsigned n = 0;
    CHECK(!VirtualAlloc(NULL, 0x7FFF0000, MEM_RESERVE, PAGE_NOACCESS) && GetLastError() == ERROR_INVALID_ADDRESS);
    CHECK(!VirtualAlloc(NULL, 0x80000000, MEM_RESERVE, PAGE_NOACCESS) && GetLastError() == ERROR_INVALID_PARAMETER);
#ifdef _WIN64
    MEMORY_BASIC_INFORMATION m = { 0 };
    CHECK(VirtualQuery((void *)0x7FFF1000, &m, sizeof m) && m.BaseAddress == (void *)0x7FFF1000 && m.AllocationBase == (void *)0x7FFF0000 &&
          m.RegionSize == 0x8000F000 && m.State == MEM_RESERVE && m.AllocationProtect == PAGE_READONLY && m.Type == MEM_PRIVATE && !m.Protect);
    CHECK(!VirtualAlloc((void *)0x80000000, 0x1000, MEM_RESERVE, PAGE_READWRITE) && GetLastError() == ERROR_INVALID_ADDRESS);
    CHECK(!VirtualAlloc((void *)0x80000000, 0x1000, MEM_COMMIT, PAGE_READWRITE) && GetLastError() == ERROR_INVALID_ADDRESS);
    CHECK(!VirtualFree((void *)0x7FFF0000, 0, MEM_RELEASE) && GetLastError() == ERROR_INVALID_PARAMETER);
#endif
    make_dll(64 * MB);
    HANDLE sec = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 16 * MB, NULL);
    HANDLE t[100];   /* (W11-3e; bug: each took 10 MB on x64, 48 pieces were left) */
    for (int i = 0; i < 100; i++) CHECK((t[i] = CreateThread(NULL, 0, worker, NULL, CREATE_SUSPENDED, NULL)) != NULL);

    while (n < ARRAYSIZE(piece) && (piece[n] = VirtualAlloc(NULL, 16 * MB, MEM_RESERVE, PAGE_NOACCESS))) { LOW("a piece", piece[n]); n++; }
    CHECK(GetLastError() == ERROR_NOT_ENOUGH_MEMORY);
    printf("%u pieces of 16 MB\n", n);
    CHECK(n >= 70 && n < 128);   /* (89 on Windows) */
    CHECK(!VirtualAlloc(NULL, 16 * MB, MEM_RESERVE | MEM_TOP_DOWN, PAGE_NOACCESS) && GetLastError() == ERROR_NOT_ENOUGH_MEMORY);
    CHECK(!MapViewOfFile(sec, FILE_MAP_WRITE, 0, 0, 0) && GetLastError() == ERROR_NOT_ENOUGH_MEMORY);
    CHECK(!LoadLibraryW(copy) && GetLastError() == ERROR_NOT_ENOUGH_MEMORY);   /* (was 193, a corrupt file) */
#ifdef _WIN64
    void *up = VirtualAlloc((void *)0x7FFFFFFE0000, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);   /* asked for: possible */
    CHECK(up == (void *)0x7FFFFFFE0000);
#endif
    if (n) VirtualFree(piece[--n], 0, MEM_RELEASE);
    void *v = MapViewOfFile(sec, FILE_MAP_WRITE, 0, 0, 0);
    LOW("a view in the room of a freed piece", v);
    while (n) VirtualFree(piece[--n], 0, MEM_RELEASE);
    for (int i = 0; i < 100; i++) { ResumeThread(t[i]); CHECK(WaitForSingleObject(t[i], 10000) == 0); CloseHandle(t[i]); }
    DeleteFileW(copy);
}

/* ---- denied */
static void group_denied(const char *dir)
{
    char path[2 * MAX_PATH];
    snprintf(path, sizeof path, "%s/unreadable.dll", dir);
    CHECK(GetFileAttributesA(path) != INVALID_FILE_ATTRIBUTES);
    CHECK(!LoadLibraryA(path) && GetLastError() == ERROR_ACCESS_DENIED);
    snprintf(path, sizeof path, "%s/folder.dll", dir);
    CHECK(!LoadLibraryA(path) && GetLastError() == ERROR_ACCESS_DENIED);
    snprintf(path, sizeof path, "%s/missing.dll", dir);
    CHECK(!LoadLibraryA(path) && GetLastError() == ERROR_MOD_NOT_FOUND);
    snprintf(path, sizeof path, "%s/corrupt.dll", dir);
    CHECK(!LoadLibraryA(path) && GetLastError() == ERROR_BAD_EXE_FORMAT);
}

/* ---- turn */
#define ROUNDS 16
static volatile LONG resetting, resets_done;
static LONGLONG reset_time[ROUNDS];
static LONGLONG now(void) { LARGE_INTEGER t; QueryPerformanceCounter(&t); return t.QuadPart; }
static DWORD CALLBACK reset_big(void *p)
{
    const SIZE_T n = 128 * MB;
    char *b = VirtualAlloc(NULL, n, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    DWORD old;
    BOOL ok = b != NULL;
    (void)p;
    for (int r = 0; r < ROUNDS; r++) {
        for (SIZE_T i = 0; ok && i < n; i += 4096) b[i] = 1;
        for (SIZE_T i = 0; ok && i < n; i += MB) VirtualProtect(b + i, 4096, PAGE_READONLY, &old), VirtualProtect(b + i, 4096, PAGE_READWRITE, &old);   /* (small pages: more work) */
        LONGLONG from = now();
        InterlockedExchange(&resetting, r + 1);
        ok = ok && VirtualAlloc(b, n, MEM_RESET, PAGE_READWRITE);
        InterlockedExchange(&resets_done, r + 1);
        reset_time[r] = now() - from;
        Sleep(1);
    }
    return !ok;
}
static void group_turn(void)
{
    char *mine = VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    HANDLE t = CreateThread(NULL, 0, reset_big, NULL, 0, NULL);
    LONGLONG longest[ROUNDS] = { 0 };
    unsigned stalled = 0;
    DWORD old, code = 1;
    for (int r = 0; r < ROUNDS; r++) {
        while (resetting <= r) YieldProcessor();
        for (unsigned calls = 0; resets_done <= r; calls++) {
            LONGLONG a = now();
            CHECK(VirtualProtect(mine, 4096, calls & 1 ? PAGE_READWRITE : PAGE_READONLY, &old));
            if (now() - a > longest[r]) longest[r] = now() - a;
        }
    }
    WaitForSingleObject(t, INFINITE);
    CHECK(GetExitCodeThread(t, &code) && !code);
    for (int r = 0; r < ROUNDS; r++) stalled += longest[r] * 2 > reset_time[r];
    printf("a call of another thread waited for more than half of the MEM_RESET in %u of %u rounds\n", stalled, ROUNDS);
    CHECK(stalled <= ROUNDS / 4);   /* (a loaded PC may take the processor from the asking thread) */
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    LOW("argv", argv);
    LOW("argv[0]", argv[0]);
    LOW("the C runtime's environment", getenv("PATH"));
    CHECK(_putenv("ADDRESSES=1") == 0 && _putenv("ADDRESSES=22") == 0);
    LOW("a variable set by the program", getenv("ADDRESSES"));
    LOW("its environment table", _environ);
    const char *g = argc > 1 ? argv[1] : "low";
    InitializeCriticalSection(&cs);
    tls_index = TlsAlloc();
    if (!strcmp(g, "low")) group_low();
    else if (!strcmp(g, "full")) group_full();
    else if (!strcmp(g, "denied") && argc > 2) group_denied(argv[2]);
    else if (!strcmp(g, "turn")) group_turn();
    else { printf("which group?\n"); return 2; }
    puts(fails ? "ADDRESSES FAILED" : "ADDRESSES OK");
    return fails != 0;
}
