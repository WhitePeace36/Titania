/* Inline hooks a program (anti-cheat, overlay) patches over kernelbase's or ntdll's export fire for calls that come
 * through kernel32 or through the runtime's own DLLs, as on Windows 11, where kernel32's stubs tail-jump into kernelbase
 * (or ntdll) and the DLLs call ntdll's exports. Bugs: kernel32's 861 x64 / 867 i386 functions it shares with kernelbase
 * (VirtualProtect, GetTickCount, GetModuleHandleW, GetProcAddress ...), and HeapFree / QueryPerformanceCounter that
 * kernelbase forwards to ntdll, went straight to the runtime's function; RtlLockModuleSection, VirtualProtectFromApp and
 * dbghelp's SymFunctionTableAccess64 never ran a program's hook on ntdll's RtlPcToFileHeader / NtProtectVirtualMemory /
 * RtlLookupFunctionEntry. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); g_fail++; } \
} while (0)

typedef struct { BYTE *addr; BYTE orig[16]; size_t len; DWORD old_prot; } hook_state;

/* a jmp to detour over target's first bytes (what Detours / MinHook / anti-cheat patches write) */
static int patch_fn(FARPROC target, void *detour, hook_state *st)
{
    st->addr = (BYTE *)target;
#ifdef _WIN64
    st->len = 14;
    BYTE jmp[14] = { 0xFF, 0x25, 0x00, 0x00, 0x00, 0x00 };
    uint64_t dst = (uint64_t)(uintptr_t)detour;
    memcpy(jmp + 6, &dst, 8);
#else
    st->len = 5;
    BYTE jmp[5] = { 0xE9 };
    int32_t rel = (int32_t)((uintptr_t)detour - ((uintptr_t)st->addr + 5));
    memcpy(jmp + 1, &rel, 4);
#endif
    if (!target || !VirtualProtect(st->addr, st->len, PAGE_EXECUTE_READWRITE, &st->old_prot)) return 0;
    memcpy(st->orig, st->addr, st->len);
    memcpy(st->addr, jmp, st->len);
    FlushInstructionCache(GetCurrentProcess(), st->addr, st->len);
    return 1;
}
static void unpatch_fn(const hook_state *st)
{
    DWORD dummy = 0;
    memcpy(st->addr, st->orig, st->len);   /* first: VirtualProtect itself may be the hooked function */
    FlushInstructionCache(GetCurrentProcess(), st->addr, st->len);
    VirtualProtect(st->addr, st->len, st->old_prot, &dummy);
}

static volatile int g_hits;
static volatile const void *g_arg;
static void *g_ra;

static BOOL WINAPI hk_vp(void *a, SIZE_T n, DWORD np, DWORD *op) { (void)n; (void)np; if (a == (void *)0x5150) g_hits++; if (op) *op = 0x77; return TRUE; }
static DWORD WINAPI hk_tick(void) { g_hits++; return 0xC0FFEE; }
static HMODULE WINAPI hk_gmhw(const WCHAR *n) { if (n && !wcscmp(n, L"hook_bypass_probe")) { g_hits++; return (HMODULE)(uintptr_t)0x7770000; } return NULL; }
static BOOLEAN WINAPI hk_free(HANDLE h, ULONG f, void *p) { (void)h; (void)f; if (p == g_arg) g_hits++; return TRUE; }
static BOOLEAN WINAPI hk_qpc(LARGE_INTEGER *c) { g_hits++; c->QuadPart = 0x1234567; return TRUE; }
static FARPROC WINAPI hk_gpa(HMODULE m, const char *n)
{
    (void)m;
    if ((uintptr_t)n >> 16 && !strcmp(n, "hook_bypass_probe")) { g_hits++; g_ra = __builtin_return_address(0); return (FARPROC)(uintptr_t)0x5150; }
    return NULL;
}
static void *g_priv;
static void *WINAPI hk_pctfh(void *pc, void **base)
{
    if ((uintptr_t)pc - (uintptr_t)g_priv < 0x1000) { g_hits++; *base = g_priv; return g_priv; }
    *base = NULL;
    return NULL;
}
static LONG WINAPI hk_ntpvm(HANDLE h, void **base, SIZE_T *n, ULONG np, ULONG *op)
{
    (void)h; (void)n; (void)np;
    if (*base == g_priv) { g_hits++; *op = 0x40; return 0; }
    return (LONG)0xC0000045;   /* STATUS_INVALID_PAGE_PROTECTION */
}
#ifdef _WIN64
static RUNTIME_FUNCTION g_fake_rf = { 0x10, 0x20, 0x30 };
static PRUNTIME_FUNCTION WINAPI hk_lookup(DWORD64 pc, DWORD64 *base, void *hist) { (void)pc; (void)hist; g_hits++; *base = 0x12340000; return &g_fake_rf; }
#endif

#define HOOKED(target, detour, call) do { \
    hook_state st_; g_hits = 0; \
    if (patch_fn((FARPROC)(target), (void *)(detour), &st_)) { call; unpatch_fn(&st_); } \
    else CHECK(0, "patch %s failed", #target); \
} while (0)

/* kernel32's stub of a function it shares with kernelbase runs kernelbase's export, hooks there included */
static void test_kernelbase_hooks(HMODULE k32, HMODULE kb)
{
    typedef BOOL (WINAPI *vp_t)(void *, SIZE_T, DWORD, DWORD *);
    DWORD old = 0;
    BOOL ok = FALSE;
    vp_t vp = (vp_t)GetProcAddress(k32, "VirtualProtect");
    CHECK(vp && vp != (vp_t)GetProcAddress(kb, "VirtualProtect"), "kernel32!VirtualProtect is kernel32's own export");
    HOOKED(GetProcAddress(kb, "VirtualProtect"), hk_vp, ok = vp((void *)0x5150, 1, PAGE_READONLY, &old));
    CHECK(g_hits == 1 && ok && old == 0x77, "kernel32!VirtualProtect bypassed kernelbase's hook (hits=%d ok=%d old=%#lx)", g_hits, ok, old);

    DWORD (WINAPI *tick)(void) = (DWORD (WINAPI *)(void))GetProcAddress(k32, "GetTickCount");
    DWORD t = 0;
    HOOKED(GetProcAddress(kb, "GetTickCount"), hk_tick, t = tick());
    CHECK(g_hits == 1 && t == 0xC0FFEE, "kernel32!GetTickCount bypassed kernelbase's hook (hits=%d t=%#lx)", g_hits, t);

    HMODULE (WINAPI *gmhw)(const WCHAR *) = (HMODULE (WINAPI *)(const WCHAR *))GetProcAddress(k32, "GetModuleHandleW");
    HMODULE h = NULL;
    HOOKED(GetProcAddress(kb, "GetModuleHandleW"), hk_gmhw, h = gmhw(L"hook_bypass_probe"));
    CHECK(g_hits == 1 && h == (HMODULE)(uintptr_t)0x7770000, "kernel32!GetModuleHandleW bypassed kernelbase's hook (hits=%d h=%p)", g_hits, (void *)h);
}

/* kernelbase forwards HeapFree / QueryPerformanceCounter to ntdll: kernel32's stubs end in ntdll's export */
static void test_ntdll_tails(HMODULE k32, HMODULE nt)
{
    typedef BOOL (WINAPI *hf_t)(HANDLE, DWORD, void *);
    hf_t hf = (hf_t)GetProcAddress(k32, "HeapFree");
    void *p = HeapAlloc(GetProcessHeap(), 0, 16);
    BOOL ok = FALSE;
    g_arg = p;
    HOOKED(GetProcAddress(nt, "RtlFreeHeap"), hk_free, ok = hf(GetProcessHeap(), 0, p));
    CHECK(g_hits == 1 && ok, "kernel32!HeapFree bypassed ntdll!RtlFreeHeap's hook (hits=%d)", g_hits);
    if (g_hits != 1) p = NULL;   /* freed by the runtime meanwhile */
    if (p) HeapFree(GetProcessHeap(), 0, p);

    typedef BOOL (WINAPI *qpc_t)(LARGE_INTEGER *);
    qpc_t qpc = (qpc_t)GetProcAddress(k32, "QueryPerformanceCounter");
    LARGE_INTEGER c = { { 0, 0 } };
    HOOKED(GetProcAddress(nt, "RtlQueryPerformanceCounter"), hk_qpc, qpc(&c));
    CHECK(g_hits >= 1 && c.QuadPart == 0x1234567, "kernel32!QueryPerformanceCounter bypassed ntdll's hook (hits=%d c=%#llx)",
          g_hits, (unsigned long long)c.QuadPart);
}

/* kernel32!GetProcAddress reaches kernelbase's export with the program's return address on top of the stack */
typedef FARPROC (WINAPI *gpa_t)(HMODULE, const char *);
static __attribute__((noinline)) FARPROC call_gpa(gpa_t gpa, HMODULE m)
{
    FARPROC r = gpa(m, "hook_bypass_probe");
    __asm__ volatile("" ::: "memory");   /* no tail call: the return address is in this program */
    return r;
}
static void test_gpa(HMODULE k32, HMODULE kb)
{
    gpa_t gpa = (gpa_t)GetProcAddress(k32, "GetProcAddress");
    FARPROC r = NULL;
    g_ra = NULL;
    HOOKED(GetProcAddress(kb, "GetProcAddress"), hk_gpa, r = call_gpa(gpa, k32));
    HMODULE exe = GetModuleHandleA(NULL);
    IMAGE_NT_HEADERS *nh = (IMAGE_NT_HEADERS *)((BYTE *)exe + ((IMAGE_DOS_HEADER *)exe)->e_lfanew);
    uintptr_t lo = (uintptr_t)exe, hi = lo + nh->OptionalHeader.SizeOfImage;
    CHECK(g_hits == 1 && r == (FARPROC)(uintptr_t)0x5150 && (uintptr_t)g_ra >= lo && (uintptr_t)g_ra < hi,
          "kernel32!GetProcAddress bypassed kernelbase's hook or lost its caller (hits=%d r=%p ra=%p exe=%p..%p)",
          g_hits, (void *)r, g_ra, (void *)lo, (void *)hi);
}

/* the runtime's own callers of ntdll's exports run a program's hook on them */
static void test_host_callers(HMODULE nt, HMODULE kb)
{
    g_priv = VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(g_priv != NULL, "VirtualAlloc");
    if (!g_priv) return;
    typedef LONG (WINAPI *lms_t)(void *);
    lms_t lms = (lms_t)GetProcAddress(nt, "RtlLockModuleSection");
    LONG st = -1;
    CHECK(lms != NULL, "ntdll!RtlLockModuleSection missing");
    if (lms) {
        HOOKED(GetProcAddress(nt, "RtlPcToFileHeader"), hk_pctfh, st = lms((BYTE *)g_priv + 0x40));
        CHECK(g_hits == 1 && st == 0, "RtlLockModuleSection bypassed ntdll!RtlPcToFileHeader's hook (hits=%d st=%#lx)", g_hits, (unsigned long)st);
    }
    typedef BOOL (WINAPI *vpfa_t)(void *, SIZE_T, ULONG, ULONG *);
    vpfa_t vpfa = (vpfa_t)GetProcAddress(kb, "VirtualProtectFromApp");
    ULONG old = 0;
    BOOL ok = FALSE;
    CHECK(vpfa != NULL, "kernelbase!VirtualProtectFromApp missing");
    if (vpfa) {
        HOOKED(GetProcAddress(nt, "NtProtectVirtualMemory"), hk_ntpvm, ok = vpfa(g_priv, 0x1000, PAGE_EXECUTE_READ, &old));
        CHECK(g_hits == 1 && ok && old == 0x40, "VirtualProtectFromApp bypassed ntdll!NtProtectVirtualMemory's hook (hits=%d ok=%d old=%#lx)",
              g_hits, ok, old);
    }
#ifdef _WIN64
    HMODULE dh = LoadLibraryA("dbghelp.dll");
    typedef BOOL (WINAPI *si_t)(HANDLE, const char *, BOOL);
    typedef void *(WINAPI *fta_t)(HANDLE, DWORD64);
    si_t si = dh ? (si_t)GetProcAddress(dh, "SymInitialize") : NULL;
    fta_t fta = dh ? (fta_t)GetProcAddress(dh, "SymFunctionTableAccess64") : NULL;
    CHECK(si && fta && si(GetCurrentProcess(), NULL, FALSE), "dbghelp SymInitialize");
    if (si && fta) {
        RUNTIME_FUNCTION *rf = NULL;
        HOOKED(GetProcAddress(nt, "RtlLookupFunctionEntry"), hk_lookup, rf = (RUNTIME_FUNCTION *)fta(GetCurrentProcess(), (DWORD64)(uintptr_t)test_gpa));
        CHECK(g_hits == 1 && rf && rf->BeginAddress == 0x10 && rf->EndAddress == 0x20,
              "SymFunctionTableAccess64 bypassed ntdll!RtlLookupFunctionEntry's hook (hits=%d rf=%p)", g_hits, (void *)rf);
    }
#endif
    VirtualFree(g_priv, 0, MEM_RELEASE);
}

/* a fresh process whose first write to kernelbase is WriteProcessMemory (no VirtualProtect before): the hook fires too */
static int child_wpm(HMODULE k32, HMODULE kb)
{
    BYTE *at = (BYTE *)GetProcAddress(kb, "GetTickCount");
#ifdef _WIN64
    BYTE jmp[14] = { 0xFF, 0x25, 0x00, 0x00, 0x00, 0x00 };
    uint64_t dst = (uint64_t)(uintptr_t)hk_tick;
    memcpy(jmp + 6, &dst, 8);
#else
    BYTE jmp[5] = { 0xE9 };
    int32_t rel = (int32_t)((uintptr_t)hk_tick - ((uintptr_t)at + 5));
    memcpy(jmp + 1, &rel, 4);
#endif
    BYTE orig[sizeof jmp];
    memcpy(orig, at, sizeof orig);
    SIZE_T done = 0;
    if (!WriteProcessMemory(GetCurrentProcess(), at, jmp, sizeof jmp, &done) || done != sizeof jmp) { printf("WriteProcessMemory %lu\n", GetLastError()); return 2; }
    DWORD t = ((DWORD (WINAPI *)(void))GetProcAddress(k32, "GetTickCount"))();
    WriteProcessMemory(GetCurrentProcess(), at, orig, sizeof orig, &done);
    if (g_hits != 1 || t != 0xC0FFEE) { printf("kernel32!GetTickCount bypassed a hook written by WriteProcessMemory (hits=%d t=%#lx)\n", g_hits, t); return 3; }
    return 0;
}
/* "second", run with TITANIA_TEST_HOOKS=1 TITANIA_TEST_SLOW_K32_CHAIN=1: while another thread's VirtualProtect of ntdll chains kernel32 (slowly),
 * this thread's VirtualProtect of kernelbase waits for it, so its hook fires (bug: it returned before kernel32 was chained) */
static HANDLE g_started;
static DWORD WINAPI first_writer(void *nt)
{
    DWORD old;
    BYTE *at = (BYTE *)GetProcAddress((HMODULE)nt, "RtlFreeHeap");
    SetEvent(g_started);
    return !VirtualProtect(at, 1, PAGE_EXECUTE_READWRITE, &old);   /* the first write to ntdll: chains kernel32 */
}
static int child_second_writer(HMODULE k32, HMODULE kb, HMODULE nt)
{
    g_started = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, first_writer, nt, 0, NULL);
    WaitForSingleObject(g_started, INFINITE);
    Sleep(100);   /* (the first writer is inside its 300 ms of chaining by now) */
    DWORD t = 0;
    HOOKED(GetProcAddress(kb, "GetTickCount"), hk_tick, t = ((DWORD (WINAPI *)(void))GetProcAddress(k32, "GetTickCount"))());
    WaitForSingleObject(th, INFINITE);
    if (g_hits != 1 || t != 0xC0FFEE) { printf("kernel32!GetTickCount bypassed a hook set during another thread's chaining (hits=%d t=%#lx)\n", g_hits, t); return 3; }
    if (g_fail) return 4;
    printf("TEST_HOOK_BYPASS_1440 SECOND OK\n");
    return 0;
}
static void run_child(const char *arg)
{
    char self[MAX_PATH], cmd[MAX_PATH + 16];
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi = { 0 };
    DWORD code = 1;
    GetModuleFileNameA(NULL, self, sizeof self);
    snprintf(cmd, sizeof cmd, "\"%s\" %s", self, arg);
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "CreateProcess %lu", GetLastError());
    if (!pi.hProcess) return;
    WaitForSingleObject(pi.hProcess, 30000);
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    CHECK(code == 0, "child %s exit %lu", arg, code);
}

int main(int argc, char **argv)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll"), kb = GetModuleHandleA("kernelbase.dll"), nt = GetModuleHandleA("ntdll.dll");
    CHECK(k32 && kb && nt, "base DLLs");
    if (!k32 || !kb || !nt) return 1;
    if (argc > 1 && !strcmp(argv[1], "wpm")) return child_wpm(k32, kb);
    if (argc > 1 && !strcmp(argv[1], "second")) return child_second_writer(k32, kb, nt);
    run_child("wpm");
    test_kernelbase_hooks(k32, kb);
    test_ntdll_tails(k32, nt);
    test_gpa(k32, kb);
    test_host_callers(nt, kb);
    if (g_fail) { printf("%d failures\n", g_fail); return 1; }
    printf("TEST_HOOK_BYPASS_1440 OK\n");
    return 0;
}
