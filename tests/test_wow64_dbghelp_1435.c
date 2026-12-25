/* Wave 1435 regression test:
 *  1. SuspendThread(GetCurrentThread()) shows an ntdll leaf frame above the caller so
 *     StackWalk64 finds the caller as frame 1 on both x86_64 and i386, while SetThreadContext
 *     round-trip / nonvolatile register edits / PC+SP redirect still resume cleanly.
 *  2. On x64, 64->32 WoW64 remote module enumeration respects SYMOPT_INCLUDE_32BIT_MODULES
 *     (without it: only 64-bit modules + main .exe; with it: all 32-bit modules and
 *     EnumerateLoadedModulesW64 visits the main .exe twice while SymEnumerateModulesW64 deduplicates). */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <dbghelp.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { printf("FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); fails++; } \
} while (0)

static volatile LONG g_walk_ready;
static volatile ULONG_PTR g_seen_bx;
static volatile LONG g_alt_ran;
static volatile LONG g_detour_ran;

static __attribute__((noinline)) DWORD WINAPI stack_walk_worker(void *arg)
{
    int mode = (int)(INT_PTR)arg;
    InterlockedExchange(&g_walk_ready, 1);
    if (mode == 0) {
        DWORD prev = SuspendThread(GetCurrentThread());
        CHECK(prev == 0, "self SuspendThread returned %lu", (unsigned long)prev);
        return 42;
    }
    /* mode 1: check nonvolatile register edit across self-suspend SetThreadContext */
    ULONG_PTR bx_after = 0;
#ifdef _WIN64
    __asm__ __volatile__(
        "movabsq $0x123456789ABCDEF0, %%rbx\n"
        "call *%1\n"
        "movq %%rbx, %0\n"
        : "=m"(bx_after)
        : "r"(SuspendThread), "c"(GetCurrentThread())
        : "rax", "rbx", "rdx", "r8", "r9", "r10", "r11", "memory");
#else
    __asm__ __volatile__(
        "movl $0x12345678, %%ebx\n"
        "pushl %2\n"
        "call *%1\n"
        "movl %%ebx, %0\n"
        : "=m"(bx_after)
        : "r"(SuspendThread), "r"(GetCurrentThread())
        : "eax", "ebx", "ecx", "edx", "memory");
#endif
    g_seen_bx = bx_after;
    return 43;
}

static void alt_target(void)
{
    InterlockedExchange(&g_alt_ran, 1);
    ExitThread(77);
}

/* Detour matching SuspendThread(HANDLE)'s ABI: called via PC-only SetThreadContext redirect while
 * self-suspended (SP untouched at w->slot, *w->slot restored to return address in stack_walk_worker). */
static DWORD WINAPI pc_only_detour(HANDLE h)
{
    (void)h;
    InterlockedExchange(&g_detour_ran, 1);
    return 0;
}

static void wait_suspended(HANDLE th)
{
    DWORD count = 0;
    for (int i = 0; i < 200; i++) {
        Sleep(10);
        count = SuspendThread(th);
        ResumeThread(th);
        if (count > 0) break;
    }
    CHECK(count > 0, "worker did not self-suspend");
}

static void test_self_suspend_stack_walk(void)
{
    HANDLE hmod_ntdll = GetModuleHandleA("ntdll.dll");
    CHECK(hmod_ntdll != NULL, "GetModuleHandleA(ntdll) failed");

    HMODULE hdbg = LoadLibraryA("dbghelp.dll");
    CHECK(hdbg != NULL, "LoadLibraryA(dbghelp) failed");
    if (!hdbg) return;

    typedef BOOL (WINAPI *pStackWalk64_t)(DWORD, HANDLE, HANDLE, LPSTACKFRAME64, PVOID,
                                          PREAD_PROCESS_MEMORY_ROUTINE64,
                                          PFUNCTION_TABLE_ACCESS_ROUTINE64,
                                          PGET_MODULE_BASE_ROUTINE64,
                                          PTRANSLATE_ADDRESS_ROUTINE64);
    typedef PVOID (WINAPI *pSymFunctionTableAccess64_t)(HANDLE, DWORD64);
    typedef DWORD64 (WINAPI *pSymGetModuleBase64_t)(HANDLE, DWORD64);
    pStackWalk64_t pStackWalk64 = (pStackWalk64_t)GetProcAddress(hdbg, "StackWalk64");
    pSymFunctionTableAccess64_t pFTA = (pSymFunctionTableAccess64_t)GetProcAddress(hdbg, "SymFunctionTableAccess64");
    pSymGetModuleBase64_t pGMB = (pSymGetModuleBase64_t)GetProcAddress(hdbg, "SymGetModuleBase64");
    CHECK(pStackWalk64 && pFTA && pGMB, "missing dbghelp exports");
    if (!pStackWalk64) return;

    /* 1a. StackWalk64 sees ntdll frame 0, then stack_walk_worker as frame 1 */
    g_walk_ready = 0;
    HANDLE th = CreateThread(NULL, 0, stack_walk_worker, (void *)0, 0, NULL);
    CHECK(th != NULL, "CreateThread failed");
    wait_suspended(th);

    CONTEXT ctx;
    memset(&ctx, 0, sizeof ctx);
    ctx.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
    CHECK(GetThreadContext(th, &ctx), "GetThreadContext failed: %lu", GetLastError());

    STACKFRAME64 frame;
    memset(&frame, 0, sizeof frame);
    frame.AddrPC.Mode = AddrModeFlat;
    frame.AddrFrame.Mode = AddrModeFlat;
    frame.AddrStack.Mode = AddrModeFlat;
#ifdef _WIN64
    DWORD machine = IMAGE_FILE_MACHINE_AMD64;
    frame.AddrPC.Offset = ctx.Rip;
    frame.AddrFrame.Offset = ctx.Rbp;
    frame.AddrStack.Offset = ctx.Rsp;
    ULONG_PTR pc0 = (ULONG_PTR)ctx.Rip;
#else
    DWORD machine = IMAGE_FILE_MACHINE_I386;
    frame.AddrPC.Offset = ctx.Eip;
    frame.AddrFrame.Offset = ctx.Ebp;
    frame.AddrStack.Offset = ctx.Esp;
    ULONG_PTR pc0 = (ULONG_PTR)ctx.Eip;
#endif
    MEMORY_BASIC_INFORMATION mbi;
    CHECK(VirtualQuery((void *)pc0, &mbi, sizeof mbi) && mbi.AllocationBase == (void *)hmod_ntdll,
          "frame 0 PC=%p not in ntdll (base=%p)", (void *)pc0, (void *)hmod_ntdll);

    BOOL ret = pStackWalk64(machine, GetCurrentProcess(), th, &frame, &ctx, NULL, pFTA, pGMB, NULL);
    CHECK(ret, "StackWalk64 frame 0 failed");
    CHECK(frame.AddrPC.Offset == (DWORD64)pc0, "frame 0 PC changed");
    CHECK(frame.AddrReturn.Offset != 0 && frame.AddrReturn.Offset != frame.AddrPC.Offset,
          "bad frame 0 AddrReturn=%llx", (unsigned long long)frame.AddrReturn.Offset);

    BOOL found_worker = FALSE;
    int depth = 0;
    while (frame.AddrReturn.Offset && depth < 32) {
        depth++;
        ret = pStackWalk64(machine, GetCurrentProcess(), th, &frame, &ctx, NULL, pFTA, pGMB, NULL);
        CHECK(ret, "StackWalk64 frame %d failed", depth);
        if (!ret) break;
        char *addr = (char *)(ULONG_PTR)frame.AddrPC.Offset;
        if (addr > (char *)stack_walk_worker && addr < (char *)stack_walk_worker + 0x200)
            found_worker = TRUE;
    }
    CHECK(found_worker, "StackWalk64 did not find stack_walk_worker in frames 1+");

    /* Round-trip SetThreadContext while self-suspended must resume cleanly */
    ctx.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
    CHECK(GetThreadContext(th, &ctx), "GetThreadContext #2 failed");
    CHECK(SetThreadContext(th, &ctx), "SetThreadContext round-trip failed");
    CHECK(ResumeThread(th) == 1, "ResumeThread failed");
    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "worker did not exit");
    DWORD code = 0;
    CHECK(GetExitCodeThread(th, &code) && code == 42, "worker exit code=%lu want 42", (unsigned long)code);
    CloseHandle(th);

    /* 1b. Nonvolatile register edit via SetThreadContext while self-suspended */
    g_walk_ready = 0;
    g_seen_bx = 0;
    th = CreateThread(NULL, 0, stack_walk_worker, (void *)1, 0, NULL);
    CHECK(th != NULL, "CreateThread mode 1 failed");
    wait_suspended(th);
    memset(&ctx, 0, sizeof ctx);
    ctx.ContextFlags = CONTEXT_FULL;
    CHECK(GetThreadContext(th, &ctx), "GetThreadContext mode 1 failed");
#ifdef _WIN64
    ctx.Rbx = 0xCAFEBABE11223344ULL;
#else
    ctx.Ebx = 0xCAFEBABEu;
#endif
    CHECK(SetThreadContext(th, &ctx), "SetThreadContext mode 1 failed");
    CHECK(ResumeThread(th) == 1, "ResumeThread mode 1 failed");
    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "worker mode 1 did not exit");
    code = 0;
    CHECK(GetExitCodeThread(th, &code) && code == 43, "worker mode 1 exit=%lu", (unsigned long)code);
#ifdef _WIN64
    CHECK(g_seen_bx == 0xCAFEBABE11223344ULL, "Rbx edit lost: got %llx", (unsigned long long)g_seen_bx);
#else
    CHECK(g_seen_bx == 0xCAFEBABEu, "Ebx edit lost: got %lx", (unsigned long)g_seen_bx);
#endif
    CloseHandle(th);

    /* 1c. PC + SP redirect via SetThreadContext while self-suspended */
    static ULONG_PTR alt_stk[1024];
    g_walk_ready = 0;
    g_alt_ran = 0;
    th = CreateThread(NULL, 0, stack_walk_worker, (void *)0, 0, NULL);
    CHECK(th != NULL, "CreateThread redirect failed");
    wait_suspended(th);
    memset(&ctx, 0, sizeof ctx);
    ctx.ContextFlags = CONTEXT_FULL;
    CHECK(GetThreadContext(th, &ctx), "GetThreadContext redirect failed");
#ifdef _WIN64
    ctx.Rip = (DWORD64)(ULONG_PTR)alt_target;
    ctx.Rsp = ((DWORD64)(ULONG_PTR)&alt_stk[900] & ~15ULL) - 8ULL;
#else
    ctx.Eip = (DWORD)(ULONG_PTR)alt_target;
    ctx.Esp = ((DWORD)(ULONG_PTR)&alt_stk[900] & ~15u) - 4u;
#endif
    CHECK(SetThreadContext(th, &ctx), "SetThreadContext redirect failed");
    CHECK(ResumeThread(th) == 1, "ResumeThread redirect failed");
    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "redirect worker did not exit");
    code = 0;
    CHECK(GetExitCodeThread(th, &code) && code == 77 && g_alt_ran == 1,
          "redirect failed: code=%lu alt_ran=%ld", (unsigned long)code, (long)g_alt_ran);
    CloseHandle(th);

    /* 1d. PC-only redirect via SetThreadContext (SP untouched) while self-suspended:
     * detour must run at shown SP (w->slot with restored return address) and return cleanly to caller */
    g_walk_ready = 0;
    g_detour_ran = 0;
    th = CreateThread(NULL, 0, stack_walk_worker, (void *)0, 0, NULL);
    CHECK(th != NULL, "CreateThread pc-only redirect failed");
    wait_suspended(th);
    memset(&ctx, 0, sizeof ctx);
    ctx.ContextFlags = CONTEXT_CONTROL;
    CHECK(GetThreadContext(th, &ctx), "GetThreadContext pc-only redirect failed");
#ifdef _WIN64
    ctx.Rip = (DWORD64)(ULONG_PTR)pc_only_detour;
#else
    ctx.Eip = (DWORD)(ULONG_PTR)pc_only_detour;
#endif
    CHECK(SetThreadContext(th, &ctx), "SetThreadContext pc-only redirect failed");
    CHECK(ResumeThread(th) == 1, "ResumeThread pc-only redirect failed");
    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "pc-only redirect worker did not exit");
    code = 0;
    CHECK(GetExitCodeThread(th, &code) && code == 42 && g_detour_ran == 1,
          "pc-only redirect failed: code=%lu detour_ran=%ld", (unsigned long)code, (long)g_detour_ran);
    CloseHandle(th);
}

#ifdef _WIN64
struct mod_counts {
    HANDLE proc;
    unsigned total;
    unsigned exe;
    unsigned ntdll;
    unsigned mod32;
    unsigned mod64;
    DWORD64 exe_base;
};

static BOOL is_exe_name(const WCHAR *name)
{
    if (!name) return FALSE;
    size_t n = wcslen(name);
    return (n >= 4 && _wcsicmp(name + n - 4, L".exe") == 0) || _wcsicmp(name, L"msinfo32") == 0;
}

static BOOL is_ntdll_name(const WCHAR *name)
{
    if (!name) return FALSE;
    const WCHAR *s = wcsrchr(name, L'\\');
    const WCHAR *base = s ? s + 1 : name;
    return _wcsicmp(base, L"ntdll.dll") == 0 || _wcsicmp(base, L"ntdll") == 0;
}

static WORD read_remote_machine(HANDLE proc, DWORD64 base)
{
    IMAGE_DOS_HEADER dos;
    DWORD sig = 0;
    IMAGE_FILE_HEADER fh;
    if (!ReadProcessMemory(proc, (const void *)(ULONG_PTR)base, &dos, sizeof dos, NULL) ||
        dos.e_magic != IMAGE_DOS_SIGNATURE) return 0;
    if (!ReadProcessMemory(proc, (const void *)(ULONG_PTR)(base + dos.e_lfanew), &sig, sizeof sig, NULL) ||
        sig != IMAGE_NT_SIGNATURE) return 0;
    if (!ReadProcessMemory(proc, (const void *)(ULONG_PTR)(base + dos.e_lfanew + sizeof sig), &fh, sizeof fh, NULL))
        return 0;
    return fh.Machine;
}

static BOOL CALLBACK enum_cb_w(PCWSTR name, DWORD64 base, ULONG size, PVOID ctx)
{
    (void)size;
    struct mod_counts *c = (struct mod_counts *)ctx;
    c->total++;
    if (is_exe_name(name)) {
        c->exe++;
        if (!c->exe_base) c->exe_base = base;
    }
    if (is_ntdll_name(name)) c->ntdll++;
    WORD mach = read_remote_machine(c->proc, base);
    if (mach == IMAGE_FILE_MACHINE_I386) c->mod32++;
    else if (mach == IMAGE_FILE_MACHINE_AMD64) c->mod64++;
    return TRUE;
}

static BOOL CALLBACK sym_cb_w(PCWSTR name, DWORD64 base, PVOID ctx)
{
    struct mod_counts *c = (struct mod_counts *)ctx;
    c->total++;
    if ((c->exe_base && base == c->exe_base) || is_exe_name(name)) c->exe++;
    if (is_ntdll_name(name)) c->ntdll++;
    WORD mach = read_remote_machine(c->proc, base);
    if (mach == IMAGE_FILE_MACHINE_I386) c->mod32++;
    else if (mach == IMAGE_FILE_MACHINE_AMD64) c->mod64++;
    return TRUE;
}

struct win_wait_ctx { DWORD pid; BOOL found; };
static BOOL CALLBACK win_wait_cb(HWND hwnd, LPARAM lp)
{
    struct win_wait_ctx *c = (struct win_wait_ctx *)lp;
    DWORD pid = 0;
    if (GetWindowThreadProcessId(hwnd, &pid) && pid == c->pid && IsWindowVisible(hwnd)) {
        c->found = TRUE;
        return FALSE;
    }
    return TRUE;
}
static void wait_child_window_visible(DWORD pid, DWORD timeout_ms)
{
    DWORD end = GetTickCount() + timeout_ms;
    for (;;) {
        struct win_wait_ctx c = { pid, FALSE };
        EnumWindows(win_wait_cb, (LPARAM)&c);
        if (c.found || (int)(GetTickCount() - end) >= 0) break;
        Sleep(25);
    }
}

static void test_wow64_symopt_32bit(void)
{
    WCHAR wowdir[MAX_PATH], cmd[MAX_PATH + 32];
    UINT n = GetSystemWow64DirectoryW(wowdir, MAX_PATH);
    if (!n || n >= MAX_PATH) return;
    _snwprintf(cmd, MAX_PATH + 32, L"%s\\msinfo32.exe", wowdir);
    if (GetFileAttributesW(cmd) == INVALID_FILE_ATTRIBUTES) return;

    HMODULE hdbg = LoadLibraryA("dbghelp.dll");
    CHECK(hdbg != NULL, "LoadLibraryA(dbghelp.dll) gle=%lu", (unsigned long)GetLastError());
    if (!hdbg) return;
    typedef DWORD (WINAPI *pSymGetOptions_t)(void);
    typedef DWORD (WINAPI *pSymSetOptions_t)(DWORD);
    typedef BOOL (WINAPI *pSymInitialize_t)(HANDLE, PCSTR, BOOL);
    typedef BOOL (WINAPI *pSymCleanup_t)(HANDLE);
    typedef BOOL (WINAPI *pEnumLoadedW64_t)(HANDLE, PENUMLOADED_MODULES_CALLBACKW64, PVOID);
    typedef BOOL (WINAPI *pSymEnumW64_t)(HANDLE, PSYM_ENUMMODULES_CALLBACKW64, PVOID);
    typedef BOOL (WINAPI *pSymRefresh_t)(HANDLE);
    pSymGetOptions_t pGetOpt = (pSymGetOptions_t)GetProcAddress(hdbg, "SymGetOptions");
    pSymSetOptions_t pSetOpt = (pSymSetOptions_t)GetProcAddress(hdbg, "SymSetOptions");
    pSymInitialize_t pInit   = (pSymInitialize_t)GetProcAddress(hdbg, "SymInitialize");
    pSymCleanup_t pClean     = (pSymCleanup_t)GetProcAddress(hdbg, "SymCleanup");
    pEnumLoadedW64_t pEnumL  = (pEnumLoadedW64_t)GetProcAddress(hdbg, "EnumerateLoadedModulesW64");
    pSymEnumW64_t pSymEnum   = (pSymEnumW64_t)GetProcAddress(hdbg, "SymEnumerateModulesW64");
    pSymRefresh_t pRefresh   = (pSymRefresh_t)GetProcAddress(hdbg, "SymRefreshModuleList");
    CHECK(pGetOpt && pSetOpt && pInit && pClean && pEnumL && pSymEnum && pRefresh, "dbghelp.dll exports");
    if (!pGetOpt || !pSetOpt || !pInit || !pClean || !pEnumL || !pSymEnum || !pRefresh) return;

    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    memset(&pi, 0, sizeof pi);
    if (!CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
        /* If 32-bit runtime isn't present in this environment, skip gracefully */
        return;
    }
    WaitForInputIdle(pi.hProcess, 5000);
    wait_child_window_visible(pi.dwProcessId, 5000);

    DWORD old_opt = pGetOpt();
    /* Default (no SYMOPT_INCLUDE_32BIT_MODULES): Win11 yields 1 32-bit main .exe + 64-bit WoW64 host modules */
    pSetOpt(old_opt & ~SYMOPT_INCLUDE_32BIT_MODULES);
    struct mod_counts ec0 = {pi.hProcess, 0, 0, 0, 0, 0, 0}, sc0 = {pi.hProcess, 0, 0, 0, 0, 0, 0};
    CHECK(pEnumL(pi.hProcess, enum_cb_w, &ec0), "EnumerateLoadedModulesW64 (default) failed: %lu", GetLastError());
    CHECK(ec0.exe == 1 && ec0.mod32 == 1 && ec0.mod64 >= 4 && ec0.ntdll == 1 && ec0.total == ec0.mod32 + ec0.mod64,
          "default enum: total=%u exe=%u mod32=%u mod64=%u ntdll=%u", ec0.total, ec0.exe, ec0.mod32, ec0.mod64, ec0.ntdll);

    sc0.exe_base = ec0.exe_base;
    CHECK(pInit(pi.hProcess, NULL, TRUE), "SymInitialize (default) failed: %lu", GetLastError());
    CHECK(pSymEnum(pi.hProcess, sym_cb_w, &sc0), "SymEnumerateModulesW64 (default) failed");
    CHECK(sc0.exe == 1 && sc0.mod32 == 1 && sc0.mod64 == ec0.mod64 && sc0.ntdll == 1 && sc0.total == ec0.total,
          "default sym: total=%u exe=%u mod32=%u mod64=%u ntdll=%u", sc0.total, sc0.exe, sc0.mod32, sc0.mod64, sc0.ntdll);

    /* Toggle SYMOPT_INCLUDE_32BIT_MODULES on and SymRefreshModuleList on same initialized handle */
    pSetOpt(old_opt | SYMOPT_INCLUDE_32BIT_MODULES);
    CHECK(pRefresh(pi.hProcess), "SymRefreshModuleList (+32bit) failed: %lu", GetLastError());
    struct mod_counts scr = {pi.hProcess, 0, 0, 0, 0, 0, ec0.exe_base};
    CHECK(pSymEnum(pi.hProcess, sym_cb_w, &scr), "SymEnumerateModulesW64 (refresh +32bit) failed");
    CHECK(scr.exe == 1 && scr.mod32 > 2 && scr.mod64 == ec0.mod64 && scr.ntdll == 2 && scr.total > sc0.total,
          "refresh +32bit sym: total=%u exe=%u mod32=%u mod64=%u ntdll=%u", scr.total, scr.exe, scr.mod32, scr.mod64, scr.ntdll);
    pClean(pi.hProcess);

    /* With SYMOPT_INCLUDE_32BIT_MODULES: 64-bit WoW64 host + all 32-bit modules, enum visits .exe twice, sym once */
    pSetOpt(old_opt | SYMOPT_INCLUDE_32BIT_MODULES);
    struct mod_counts ec1 = {pi.hProcess, 0, 0, 0, 0, 0, 0}, sc1 = {pi.hProcess, 0, 0, 0, 0, 0, 0};
    CHECK(pEnumL(pi.hProcess, enum_cb_w, &ec1), "EnumerateLoadedModulesW64 (+32bit) failed: %lu", GetLastError());
    sc1.exe_base = ec1.exe_base;
    CHECK(pInit(pi.hProcess, NULL, TRUE), "SymInitialize (+32bit) failed: %lu", GetLastError());
    CHECK(pSymEnum(pi.hProcess, sym_cb_w, &sc1), "SymEnumerateModulesW64 (+32bit) failed");
    CHECK(sc1.exe == 1 && ec1.exe == 2, "+32bit exe counts: sym=%u enum=%u (want 1/2)", sc1.exe, ec1.exe);
    CHECK(sc1.ntdll == 2 && ec1.ntdll == 2, "+32bit ntdll counts: sym=%u enum=%u (want 2/2)", sc1.ntdll, ec1.ntdll);
    CHECK(sc1.mod64 == ec0.mod64 && ec1.mod64 == ec0.mod64 && sc1.mod32 > 2 && ec1.mod32 == sc1.mod32 + 1,
          "+32bit arch counts: sym32=%u enum32=%u sym64=%u enum64=%u", sc1.mod32, ec1.mod32, sc1.mod64, ec1.mod64);
    CHECK(sc1.total > sc0.total && ec1.total == sc1.total + 1,
          "+32bit total counts: sym=%u enum=%u (want >%u and sym+1)", sc1.total, ec1.total, sc0.total);
    pClean(pi.hProcess);

    pSetOpt(old_opt);
    TerminateProcess(pi.hProcess, 0);
    WaitForSingleObject(pi.hProcess, 3000);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
}
#endif

int main(void)
{
    test_self_suspend_stack_walk();
#ifdef _WIN64
    test_wow64_symopt_32bit();
#endif
    if (fails) {
        printf("TEST_WOW64_DBGHELP_1435 FAIL (%d failures)\n", fails);
        return 1;
    }
    printf("TEST_WOW64_DBGHELP_1435 OK\n");
    return 0;
}
