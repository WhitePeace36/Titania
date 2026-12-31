/* The code behind a builtin's export, seen from the program: x86-64 "24 plain bytes; call dispatcher; jmp r11", i386
 * "14 plain bytes; jmp [slot]". At every instruction of it (single-stepped, and where SuspendThread happens to stop a
 * thread) the caller is found, the registers and the stack are the caller's (x86-64: r10 and r11 aside); 5-, 12- and
 * 14-byte hooks and breakpoints (int3, ud2) work; memory equals the system32 file; ntdll's Nt stubs give their number and run from a copy. */
#include <windows.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL %d: %s ", __LINE__, #c); printf("" __VA_ARGS__); printf("\n"); } } while (0)
typedef LONG NTSTATUS;

#ifdef _WIN64
enum { HEAD = 24, LAST = 29, TOTAL = 32 };   /* LAST: the jmp out of the image */
#define PC Rip
#define SP Rsp
#else
enum { HEAD = 14, LAST = 14, TOTAL = 20 };
#define PC Eip
#define SP Esp
#endif

/* step_call(fn, a, b): fn(a, b) with the trap flag set; spin(fn): fn() until g_stop */
extern ULONG_PTR step_call(void *fn, const void *a, const void *b) __asm__("step_call");
extern DWORD WINAPI spin(void *fn) __asm__("spin");
extern BYTE step_ret[] __asm__("step_ret"), step_end[] __asm__("step_end"), spin_ret[] __asm__("spin_ret");
volatile LONG g_stop __asm__("g_stop");
volatile ULONG_PTR g_spin_sp __asm__("g_spin_sp");
#ifdef _WIN64
__asm__(".text\n.p2align 4\n"
        ".globl step_call\nstep_call:\n sub $0x28, %rsp\n mov %rcx, %rax\n mov %rdx, %rcx\n mov %r8, %rdx\n"
        " pushfq\n orl $0x100, (%rsp)\n popfq\n call *%rax\n"
        ".globl step_ret\nstep_ret:\n add $0x28, %rsp\n ret\n.globl step_end\nstep_end:\n"
        ".globl spin\nspin:\n push %rbx\n sub $0x20, %rsp\n mov %rcx, %rbx\n mov %rsp, g_spin_sp(%rip)\n"
        "1: call *%rbx\n.globl spin_ret\nspin_ret:\n cmpl $0, g_stop(%rip)\n je 1b\n add $0x20, %rsp\n pop %rbx\n xor %eax, %eax\n ret\n");
#else
__asm__(".text\n.p2align 4\n"
        ".globl step_call\nstep_call:\n mov 4(%esp), %eax\n mov 12(%esp), %edx\n mov 8(%esp), %ecx\n test %ecx, %ecx\n je 1f\n push %edx\n push %ecx\n1:\n"
        " pushfl\n orl $0x100, (%esp)\n popfl\n call *%eax\n"
        ".globl step_ret\nstep_ret:\n ret\n.globl step_end\nstep_end:\n"
        ".globl spin\nspin:\n push %ebx\n mov 8(%esp), %ebx\n mov %esp, g_spin_sp\n"
        "1: call *%ebx\n.globl spin_ret\nspin_ret:\n cmpl $0, g_stop\n je 1b\n pop %ebx\n xor %eax, %eax\n ret $4\n");
#endif

/* the code of export th: itself and (x86-64) the dispatcher its call goes to */
static const BYTE *g_th, *g_disp;
static void set_thunk(const void *fn)
{
    g_th = fn;
    g_disp = NULL;
#ifdef _WIN64
    INT32 rel;
    memcpy(&rel, g_th + HEAD + 1, 4);
    if (g_th[HEAD] == 0xE8) g_disp = g_th + HEAD + 5 + rel;
#endif
}
static int in_thunk(ULONG_PTR pc)
{
    return pc - (ULONG_PTR)g_th < TOTAL || (g_disp && pc - (ULONG_PTR)g_disp < 32);
}
/* c is inside the thunk: is its caller at ret with the stack pointer sp? */
static int caller_is(const CONTEXT *at, const BYTE *ret, ULONG_PTR sp)
{
#ifdef _WIN64
    CONTEXT c = *at;
    for (int i = 0; i < 3 && in_thunk(c.Rip); i++) {
        DWORD64 base = 0, frame = 0;
        void *hd = NULL;
        RUNTIME_FUNCTION *rf = RtlLookupFunctionEntry(c.Rip, &base, NULL);
        if (!rf) { c.Rip = *(DWORD64 *)c.Rsp; c.Rsp += 8; }   /* a leaf */
        else RtlVirtualUnwind(UNW_FLAG_NHANDLER, base, c.Rip, rf, &c, &hd, &frame, NULL);
    }
    return c.Rip == (ULONG_PTR)ret && c.Rsp == sp;
#else
    return at->Esp == sp - 4 && *(ULONG_PTR *)at->Esp == (ULONG_PTR)ret;
#endif
}

static int g_steps, g_disp_steps, g_bad_caller, g_bad_regs, g_regs_fixed;
static ULONG_PTR g_bad_pc, g_last_sp;
static CONTEXT g_in;   /* at the thunk's first instruction */
static LONG CALLBACK step_veh(EXCEPTION_POINTERS *ep)
{
    CONTEXT *c = ep->ContextRecord;
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_SINGLE_STEP) return EXCEPTION_CONTINUE_SEARCH;
    if (c->PC >= (ULONG_PTR)step_call && c->PC < (ULONG_PTR)step_end) { c->EFlags |= 0x100; return EXCEPTION_CONTINUE_EXECUTION; }
    if (!in_thunk(c->PC)) return EXCEPTION_CONTINUE_EXECUTION;   /* (the trap flag is off) */
    if (!g_steps++) g_in = *c;
    if (c->PC - (ULONG_PTR)g_th >= TOTAL) g_disp_steps++;
    if (!caller_is(c, step_ret, g_in.SP + sizeof(void *))) { g_bad_caller++; g_bad_pc = c->PC; }
#ifdef _WIN64
    int same = c->Rax == g_in.Rax && c->Rbx == g_in.Rbx && c->Rcx == g_in.Rcx && c->Rdx == g_in.Rdx && c->Rsi == g_in.Rsi && c->Rdi == g_in.Rdi &&
               c->Rbp == g_in.Rbp && c->R8 == g_in.R8 && c->R9 == g_in.R9 && c->R12 == g_in.R12 && c->R13 == g_in.R13 && c->R14 == g_in.R14 && c->R15 == g_in.R15;
#else
    int same = c->Eax == g_in.Eax && c->Ebx == g_in.Ebx && c->Ecx == g_in.Ecx && c->Edx == g_in.Edx && c->Esi == g_in.Esi && c->Edi == g_in.Edi && c->Ebp == g_in.Ebp;
#endif
    if (g_regs_fixed && !same) { g_bad_regs++; g_bad_pc = c->PC; }
    g_last_sp = c->SP;
    if (c->PC != (ULONG_PTR)g_th + LAST) c->EFlags |= 0x100;   /* there: on to the function, no more steps */
    return EXCEPTION_CONTINUE_EXECUTION;
}
static ULONG_PTR stepped(const char *what, void *fn, const void *a, const void *b, int regs_fixed)
{
    set_thunk(fn);
    g_steps = g_disp_steps = g_bad_caller = g_bad_regs = 0;
    g_regs_fixed = regs_fixed;
    void *h = AddVectoredExceptionHandler(1, step_veh);
    ULONG_PTR r = step_call(fn, a, b);
    RemoveVectoredExceptionHandler(h);
    CHECK(g_steps > 3 && g_last_sp == g_in.SP, "%s: %d steps, sp %p -> %p", what, g_steps, (void *)g_in.SP, (void *)g_last_sp);
    CHECK(!g_bad_caller, "%s: caller not found at %d of %d, last +%#x", what, g_bad_caller, g_steps, (unsigned)(g_bad_pc - (ULONG_PTR)g_th));
    CHECK(!g_bad_regs, "%s: registers changed at %d of %d, last +%#x", what, g_bad_regs, g_steps, (unsigned)(g_bad_pc - (ULONG_PTR)g_th));
#ifdef _WIN64
    CHECK(g_disp_steps >= 2, "%s: %d", what, g_disp_steps);
#endif
    return r;
}

static void test_suspend(void *fn)
{
    set_thunk(fn);
    g_stop = 0;
    g_spin_sp = 0;
    HANDLE t = CreateThread(NULL, 0, spin, fn, 0, NULL);
    CHECK(t != NULL);
    if (!t) return;
    int hits = 0, bad = 0;
    ULONG_PTR bad_pc = 0;
    for (int i = 0; i < 5000 && !g_spin_sp; i++) Sleep(1);
    DWORD t0 = GetTickCount();
    while (hits < 50 && GetTickCount() - t0 < 1500) {
        CONTEXT c;
        c.ContextFlags = CONTEXT_FULL;
        if (SuspendThread(t) == (DWORD)-1) { CHECK(0, "SuspendThread %lu", GetLastError()); break; }
        if (GetThreadContext(t, &c) && in_thunk(c.PC)) {
            hits++;
            if (!caller_is(&c, spin_ret, g_spin_sp)) { bad++; bad_pc = c.PC; }
        }
        ResumeThread(t);
        Sleep(1);   /* the thread runs */
    }
    g_stop = 1;
    CHECK(WaitForSingleObject(t, 10000) == WAIT_OBJECT_0);
    CloseHandle(t);
    CHECK(hits > 0 && !bad, "%d of %d stops without the caller, last %p (thunk %p, dispatcher %p)", bad, hits, (void *)bad_pc, (void *)g_th, (void *)g_disp);
}

/* a hook over the first n bytes, the whole instructions under it moved to a trampoline */
typedef UINT (WINAPI *cp_t)(void);
static cp_t g_tramp;
static int g_hooked;
static UINT WINAPI cp_hook(void) { g_hooked++; return g_tramp() ^ 0x10000; }
static BYTE *put_jmp(BYTE *p, const void *to)
{
#ifdef _WIN64
    static const BYTE op[6] = { 0xFF, 0x25 };
    memcpy(p, op, 6);
    memcpy(p + 6, &to, 8);
    return p + 14;
#else
    INT32 rel = (INT32)((ULONG_PTR)to - (ULONG_PTR)(p + 5));
    *p = 0xE9;
    memcpy(p + 1, &rel, 4);
    return p + 5;
#endif
}
static void test_hook(BYTE *fn, int n, UINT want)
{
    BYTE saved[TOTAL], *near_page = NULL;
    DWORD old, tmp;
    int is_win64_head = sizeof(void *) == 8 && fn[0] == 0x48 && fn[1] == 0x89 && fn[2] == 0x4C && fn[3] == 0x24;
    int whole = sizeof(void *) == 8 ? (is_win64_head ? (n + 4) / 5 * 5 : (n + 2) / 3 * 3) : (n + 1) / 2 * 2;
    void *entry = (void *)cp_hook;
    memcpy(saved, fn, TOTAL);
    if (sizeof(void *) == 4) near_page = VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    for (ULONG_PTR at = ((ULONG_PTR)GetModuleHandleA("kernel32.dll") + 0x1000000) & ~(ULONG_PTR)0xFFFF, i = 0; !near_page && i < 512; i++, at += 0x10000)
        near_page = VirtualAlloc((void *)at, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    CHECK(near_page != NULL);
    if (!near_page) return;
    memcpy(near_page, fn, whole);
    put_jmp(near_page + whole, fn + whole);
    put_jmp(near_page + 64, entry);
    g_tramp = (cp_t)(void *)near_page;
    CHECK(VirtualProtect(fn, TOTAL, PAGE_EXECUTE_READWRITE, &old));
    memset(fn, 0x90, whole);
    if (n == 5) {
        INT32 rel = (INT32)((ULONG_PTR)(near_page + 64) - (ULONG_PTR)(fn + 5));
        fn[0] = 0xE9;
        memcpy(fn + 1, &rel, 4);
    } else if (n == 12 && sizeof(void *) == 8) {   /* mov rax, imm64; jmp rax */
        fn[0] = 0x48; fn[1] = 0xB8; memcpy(fn + 2, &entry, sizeof entry); fn[10] = 0xFF; fn[11] = 0xE0;
    } else {
        put_jmp(fn, entry);
    }
    FlushInstructionCache(GetCurrentProcess(), fn, TOTAL);
    g_hooked = 0;
    UINT got = ((cp_t)(void *)fn)();
    CHECK(got == (want ^ 0x10000) && g_hooked == 1, "%d bytes: %#x, %d", n, got, g_hooked);
    memcpy(fn, saved, TOTAL);
    CHECK(VirtualProtect(fn, TOTAL, old, &tmp));
    FlushInstructionCache(GetCurrentProcess(), fn, TOTAL);
    CHECK(((cp_t)(void *)fn)() == want && g_hooked == 1);
    VirtualFree(near_page, 0, MEM_RELEASE);
}

/* a program's breakpoint on an export: int3 (its address is the exception's), then ud2 */
static BYTE *g_bp, g_bp_saved[2];
static DWORD g_bp_code;
static LONG CALLBACK bp_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionAddress != g_bp || (BYTE *)ep->ContextRecord->PC != g_bp) return EXCEPTION_CONTINUE_SEARCH;
    g_bp_code = ep->ExceptionRecord->ExceptionCode;
    memcpy(g_bp, g_bp_saved, 2);
    return EXCEPTION_CONTINUE_EXECUTION;
}
static void test_breakpoint(BYTE *fn, UINT want)
{
    static const struct { BYTE op[2]; DWORD code; } t[] = { { { 0xCC, 0xCC }, EXCEPTION_BREAKPOINT }, { { 0x0F, 0x0B }, EXCEPTION_ILLEGAL_INSTRUCTION } };
    void *h = AddVectoredExceptionHandler(1, bp_veh);
    DWORD old, tmp;
    int bp_step = (sizeof(void *) == 8 && fn[0] == 0x48 && fn[1] == 0x89 && fn[2] == 0x4C && fn[3] == 0x24) ? 20 : HEAD - 2;
    for (int i = 0; i < 2; i++)
        for (int at = 0; at < HEAD; at += bp_step) {
            g_bp = fn + at;
            g_bp_code = 0;
            memcpy(g_bp_saved, g_bp, 2);
            CHECK(VirtualProtect(g_bp, 2, PAGE_EXECUTE_READWRITE, &old));
            memcpy(g_bp, t[i].op, 2);
            FlushInstructionCache(GetCurrentProcess(), g_bp, 2);
            CHECK(((cp_t)(void *)fn)() == want && g_bp_code == t[i].code, "+%d: %#lx", at, g_bp_code);
            CHECK(VirtualProtect(g_bp, 2, old, &tmp));
        }
    RemoveVectoredExceptionHandler(h);
}

#ifdef _WIN64
/* the thunks and their dispatcher have the file's bytes */
static void test_file(const char *dll, const void *fn)
{
    char path[MAX_PATH];
    HMODULE m = GetModuleHandleA(dll);
    set_thunk(fn);
    snprintf(path + GetSystemDirectoryA(path, MAX_PATH - 40), 40, "\\%s", dll);
    HANDLE f = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "%s", path);
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)((BYTE *)m + ((IMAGE_DOS_HEADER *)m)->e_lfanew);
    IMAGE_SECTION_HEADER *s = IMAGE_FIRST_SECTION(nt);   /* .text */
    for (int i = 0; i < 2; i++) {
        const BYTE *at = i ? g_disp : g_th;
        BYTE b[32] = { 0 };
        DWORD n = 0, rva = (DWORD)(at - (BYTE *)m);
        CHECK(rva - s->VirtualAddress < s->Misc.VirtualSize, "%s", dll);
        SetFilePointer(f, (LONG)(rva - s->VirtualAddress + s->PointerToRawData), NULL, FILE_BEGIN);
        CHECK(ReadFile(f, b, 32, &n, NULL) && n == 32 && !memcmp(b, at, 32), "%s: %s", dll, i ? "dispatcher" : "thunk");
        for (int k = 0; k < 32; k++) {
            DWORD64 base = 0;
            RUNTIME_FUNCTION *rf = RtlLookupFunctionEntry((DWORD64)at + k, &base, NULL);
            CHECK(rf && base == (DWORD64)m && rf->BeginAddress == rva && rf->EndAddress == rva + 32, "%s +%#lx+%d", dll, rva, k);
        }
    }
    CloseHandle(f);
}
/* a hand-mapped builtin's "jmp r11" that read its slot just before another thread filled it: r11 still has the file's
 * placeholder, the slot no longer (the program's fault handlers must not see the #GP) */
static LONG g_seen;
static LONG CALLBACK seen_veh(EXCEPTION_POINTERS *ep) { (void)ep; g_seen++; return EXCEPTION_CONTINUE_SEARCH; }
static void test_late_slot(const BYTE *fn, UINT want)
{
    ULONG_PTR r = 0;
    const BYTE *jmp = fn + LAST;
    void *h = AddVectoredExceptionHandler(1, seen_veh);
    __asm__ volatile("mov %%rsp, %%rbx\n sub $0x40, %%rsp\n and $-16, %%rsp\n movabs $0x4B7E1D93A5C04B7E, %%r11\n lea 1f(%%rip), %%rax\n push %%rax\n"
                     "jmp *%%rsi\n1: mov %%rbx, %%rsp"
                     : "=a"(r) : "S"(jmp) : "rbx", "rcx", "rdx", "r8", "r9", "r10", "r11", "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "memory", "cc");
    RemoveVectoredExceptionHandler(h);
    CHECK((UINT)r == want && !g_seen, "%#x, %ld", (UINT)r, g_seen);
}
#endif

/* the number in ntdll's stub, and a copy of the stub makes the call */
static void test_stub(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    const BYTE *cl = (const BYTE *)(void *)GetProcAddress(nt, "NtClose"), *zw = (const BYTE *)(void *)GetProcAddress(nt, "ZwClose");
    const BYTE *set = (const BYTE *)(void *)GetProcAddress(nt, "NtSetEvent");
    const int at = sizeof(void *) == 8 ? 3 : 0;
    DWORD n_cl = 0, n_zw = 0, n_set = 0;
    CHECK(cl && zw && set);
    if (!cl || !zw || !set) return;
    CHECK(cl[at] == 0xB8 && zw[at] == 0xB8 && set[at] == 0xB8);
    memcpy(&n_cl, cl + at + 1, 4);
    memcpy(&n_zw, zw + at + 1, 4);
    memcpy(&n_set, set + at + 1, 4);
    CHECK((n_cl & 0xFFFF) == 0xF && n_zw == n_cl && (n_set & 0xFFFF) == 0xE, "%#lx %#lx %#lx", n_cl, n_zw, n_set);   /* Windows 11 26100 */
    BYTE *p = VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    CHECK(p != NULL);
    if (!p) return;
    memcpy(p, cl, 32);
    NTSTATUS (WINAPI *copy)(HANDLE) = (NTSTATUS (WINAPI *)(HANDLE))(void *)p;
    HANDLE e = CreateEventA(NULL, TRUE, FALSE, NULL);
    CHECK(copy(e) == 0);
    CHECK(copy(e) == (NTSTATUS)0xC0000008);
    VirtualFree(p, 0, MEM_RELEASE);
}

int main(void)
{
    HMODULE k = GetModuleHandleA("kernel32.dll");
    HMODULE g = LoadLibraryA("gdi32.dll");
    void *cp = (void *)GetProcAddress(k, "GetOEMCP"), *so = (void *)GetProcAddress(g, "GetStockObject"), *gpa = (void *)GetProcAddress(k, "GetProcAddress");
    CHECK(cp && so && gpa);
    if (!cp || !so || !gpa) return 1;
    UINT want = ((cp_t)cp)();

    CHECK(stepped("GetOEMCP", cp, NULL, NULL, sizeof(void *) == 4) == want);
#ifdef _WIN64
    CHECK(stepped("GetStockObject", so, (void *)(ULONG_PTR)BLACK_BRUSH, NULL, 1) == (ULONG_PTR)GetStockObject(BLACK_BRUSH));
    CHECK(stepped("GetProcAddress", gpa, k, "GetOEMCP", 0) == (ULONG_PTR)cp);   /* (its head uses r8) */
    test_file("kernel32.dll", cp);
    test_file("gdi32.dll", so);
    test_late_slot(cp, want);
#else
    CHECK(stepped("GetProcAddress", gpa, k, "GetOEMCP", 1) == (ULONG_PTR)cp);
#endif
    test_suspend(cp);
    test_hook(cp, 5, want);
    test_hook(cp, 12, want);
    test_hook(cp, 14, want);
    test_breakpoint(cp, want);
    CHECK(stepped("GetOEMCP again", cp, NULL, NULL, sizeof(void *) == 4) == want);
    test_stub();

    printf(fails ? "X64_THUNK_DISPATCH_1440 FAIL (%d)\n" : "X64_THUNK_DISPATCH_1440 OK\n", fails);
    return fails != 0;
}
