/*
 * What engines, profilers and crash handlers call thousands of times per second costs few instructions, with the right answers.
 * tests/step_count.py runs `clock`, `walk` and `memory` and counts the instructions, so no result depends on the load of the PC.
 *   clock   QueryPerformanceCounter and its like where the time stamp counter cannot be used (TITANIA_TEST_SUSPEND_OFFSET_MS):
 *           Titania's own instructions, without the vDSO and, on x64, libc (STEP_NO_VDSO=1)
 *   walk    RtlCaptureStackBackTrace: no search for the module of a frame that lies in the last one's
 *   memory  GlobalMemoryStatusEx and GetProcessMemoryInfo, counted the same way
 *   frames  the walk through modules and code outside of any, also when a module is loaded and freed in the middle of it
 */
#include <windows.h>
#include <psapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static LONG fails;
#define CHECK(c, ...) do { if (!(c)) { InterlockedIncrement(&fails); printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); } } while (0)

/* the instructions of fn(), counted by tests/step_count.py; the first call is not counted (it may build tables) */
static int steps(void (*fn)(void))
{
    int n = 0, locked = 0;
    fn();
    __asm__ volatile("int3; jmp 1f; .ascii \"STEP\"; 1:" ::: "memory");
    fn();
    __asm__ volatile("int3; jmp 1f; .ascii \"DONE\"; 1:" : "=a"(n), "=d"(locked) :: "memory");
    return n;
}
static void limit(const char *name, int n, int most)
{
    printf("%s: %d instructions (at most %d)\n", name, n, most);
    CHECK(n > 10, "nothing was stepped");
    CHECK(n <= most, "%s", name);
}
#ifdef _WIN64
#define LIMIT(x64, x86) x64
#else
#define LIMIT(x64, x86) x86
#endif

/* ------------------------------------------------------------------ clock */

static LARGE_INTEGER qpc;
static FILETIME ft;
static ULONGLONG ticks;
static DWORD (WINAPI *p_timeGetTime)(void);
static void (WINAPI *p_precise)(FILETIME *);
static void do_qpc(void) { QueryPerformanceCounter(&qpc); }
static void do_tick(void) { ticks = GetTickCount(); }
static void do_tick64(void) { ticks = GetTickCount64(); }
static void do_tgt(void) { ticks = p_timeGetTime(); }
static void do_precise(void) { p_precise(&ft); }
static void clock_cost(void)
{
    p_timeGetTime = (void *)GetProcAddress(LoadLibraryA("winmm"), "timeGetTime");
    p_precise = (void *)GetProcAddress(GetModuleHandleA("kernel32"), "GetSystemTimePreciseAsFileTime");
    limit("QueryPerformanceCounter", steps(do_qpc), LIMIT(111, 165));
    limit("GetTickCount", steps(do_tick), LIMIT(105, 170));
    limit("GetTickCount64", steps(do_tick64), LIMIT(105, 173));
    limit("timeGetTime", steps(do_tgt), LIMIT(111, 208));
    limit("GetSystemTimePreciseAsFileTime", steps(do_precise), LIMIT(106, 130));
    FILETIME a, b;
    GetSystemTimeAsFileTime(&a); p_precise(&ft); Sleep(20); GetSystemTimeAsFileTime(&b);
    CHECK(CompareFileTime(&a, &ft) <= 0 && CompareFileTime(&ft, &b) <= 0, "%08lx%08lx, %08lx%08lx, %08lx%08lx", a.dwHighDateTime, a.dwLowDateTime,
        ft.dwHighDateTime, ft.dwLowDateTime, b.dwHighDateTime, b.dwLowDateTime);
}

/* ------------------------------------------------------------------ memory */

static MEMORYSTATUSEX ms;
static PROCESS_MEMORY_COUNTERS_EX pmc;
static void do_memory(void) { ms.dwLength = sizeof ms; CHECK(GlobalMemoryStatusEx(&ms), "gle %lu", GetLastError()); }
static void do_counters(void) { CHECK(K32GetProcessMemoryInfo(GetCurrentProcess(), (PROCESS_MEMORY_COUNTERS *)&pmc, sizeof pmc), "gle %lu", GetLastError()); }
static void memory(void)
{
    enum { MB = 1 << 20 };
    limit("GlobalMemoryStatusEx", steps(do_memory), LIMIT(3800, 7900));
    limit("GetProcessMemoryInfo", steps(do_counters), LIMIT(3000, 5600));
    CHECK(ms.ullTotalPhys && ms.ullAvailPhys && ms.ullAvailPhys <= ms.ullTotalPhys && ms.ullTotalPageFile >= ms.ullTotalPhys, "%llu %llu %llu",
        ms.ullTotalPhys, ms.ullAvailPhys, ms.ullTotalPageFile);
    PROCESS_MEMORY_COUNTERS_EX before = pmc;
    char *p = VirtualAlloc(0, 32 * MB, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    memset(p, 1, 32 * MB);
    do_counters();
    CHECK(pmc.WorkingSetSize >= before.WorkingSetSize + 30 * MB && pmc.PrivateUsage >= before.PrivateUsage + 30 * MB && pmc.PeakWorkingSetSize >= pmc.WorkingSetSize,
        "the new 32 MB: %Iu -> %Iu, %Iu -> %Iu", before.WorkingSetSize, pmc.WorkingSetSize, before.PrivateUsage, pmc.PrivateUsage);
    VirtualFree(p, 0, MEM_RELEASE);
    do_counters();
    CHECK(pmc.WorkingSetSize < before.WorkingSetSize + 16 * MB, "and gone: %Iu -> %Iu", before.WorkingSetSize, pmc.WorkingSetSize);
}

/* ------------------------------------------------------------------ walk, frames */

static USHORT (WINAPI *capture)(ULONG, ULONG, void **, ULONG *);
static void *frame[64];
static ULONG want;
static int got, cost;
static volatile int sink;
static void do_capture(void) { got = capture(0, want, frame, 0); }
#define FRAMED __attribute__((noinline, optimize("no-omit-frame-pointer", "no-optimize-sibling-calls")))
FRAMED static void deep(int n)
{
    if (n) deep(n - 1); else cost = steps(do_capture);
    sink++;
}
static void walk(void)
{
    want = 16; deep(50); int few = cost;
    CHECK(got == 16, "%d frames", got);
    want = 48; deep(50);
    CHECK(got == 48, "%d frames", got);
    limit("RtlCaptureStackBackTrace, each frame", (cost - few) / 32, LIMIT(850, 210));
}

/* code outside of any module: calls its argument in a frame of its own */
static BYTE *outside;
static BYTE *exe_lo, *exe_hi;
enum { LEVELS = 8 };
static void *ret[LEVELS + 1];
static int loads;
FRAMED static void level(int n);
static int at_level;
FRAMED static void WINAPI next(void) { level(at_level); }
FRAMED static void level(int n)
{
    ret[n] = __builtin_return_address(0);
    at_level = n - 1;
    if (!n) got = capture(0, 40, frame, 0);
    else if (n & 1) next();
    else ((void (WINAPI *)(void (WINAPI *)(void)))outside)(next);
    sink++;
}
FRAMED static void frames(const char *how)
{
    memset(frame, 0, sizeof frame);
    got = 0;
    level(LEVELS);
    int i = 0, in_exe = 0, out = 0;
    for (int n = 0; n <= LEVELS; n++) {   /* each level's return address, in order; between them only next() and the code outside */
        while (i < got && frame[i] != ret[n]) i++;
        CHECK(i < got, "%s: the return address %p of level %d is not among the %d frames", how, ret[n], n, got);
    }
    for (int k = 0; k < i; k++) {
        BYTE *a = frame[k];
        if (a >= exe_lo && a < exe_hi) in_exe++;
        else if (a > outside && a < outside + 4096) out++;
        else CHECK(0, "%s: frame %d at %p", how, k, a);
    }
    CHECK(out == LEVELS / 2, "%s: %d frames outside of the modules, %d in the program", how, out, in_exe);
}
#ifdef _WIN64
static RUNTIME_FUNCTION entry;
static RUNTIME_FUNCTION *CALLBACK ask(DWORD64 pc, void *ctx)   /* in the middle of a walk: the list of modules changes */
{
    (void)pc; (void)ctx;
    HMODULE m = LoadLibraryA("winmm_timer_dll.dll");
    CHECK(m != 0, "gle %lu", GetLastError());
    FreeLibrary(m);
    loads++;
    return &entry;
}
#endif
static void frames_all(void)
{
    IMAGE_NT_HEADERS *nt; exe_lo = (BYTE *)GetModuleHandleA(0);
    nt = (IMAGE_NT_HEADERS *)(exe_lo + ((IMAGE_DOS_HEADER *)exe_lo)->e_lfanew); exe_hi = exe_lo + nt->OptionalHeader.SizeOfImage;
    outside = VirtualAlloc(0, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
#ifdef _WIN64
    static const BYTE code[] = { 0x48, 0x83, 0xEC, 0x28, 0xFF, 0xD1, 0x48, 0x83, 0xC4, 0x28, 0xC3 };   /* sub rsp, 28h; call rcx; add rsp, 28h; ret */
    static const BYTE unwind[] = { 1, 4, 1, 0, 4, 0x42, 0, 0 };
    memcpy(outside, code, sizeof code); memcpy(outside + 64, unwind, sizeof unwind);
    entry.BeginAddress = 0; entry.EndAddress = sizeof code; entry.UnwindData = 64;
    CHECK(RtlAddFunctionTable(&entry, 1, (DWORD64)outside), "table");
    frames("a table");
    CHECK(RtlDeleteFunctionTable(&entry), "delete");
    CHECK(RtlInstallFunctionTableCallback((DWORD64)outside | 3, (DWORD64)outside, 4096, ask, 0, 0), "callback");
    frames("a callback that loads and frees a DLL");
    CHECK(loads >= LEVELS / 2, "%d loads", loads);
#else
    static const BYTE code[] = { 0x55, 0x89, 0xE5, 0xFF, 0x55, 0x08, 0x5D, 0xC2, 4, 0 };   /* push ebp; mov ebp, esp; call [ebp + 8]; pop ebp; ret 4 */
    memcpy(outside, code, sizeof code);
    frames("code outside");
#endif
}

int main(int argc, char **argv)
{
    const char *m = argc > 1 ? argv[1] : "";
    setvbuf(stdout, 0, _IONBF, 0);
    capture = (void *)GetProcAddress(GetModuleHandleA("ntdll"), "RtlCaptureStackBackTrace");
    if (!strcmp(m, "clock")) clock_cost();
    else if (!strcmp(m, "walk")) walk();
    else if (!strcmp(m, "memory")) memory();
    else if (!strcmp(m, "frames")) frames_all();
    else { printf("clock, walk, memory or frames\n"); return 2; }
    if (!fails) printf("HOT CALLS %s OK\n", m);
    return fails != 0;
}
