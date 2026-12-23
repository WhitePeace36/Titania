/* A bad pointer handed to a system DLL: Windows raises the access violation inside the DLL and the program's
 * handlers get it (vectored, frame-based, the top-level filter); a handler that repairs the memory continues the
 * DLL's code; unhandled, the process ends with the exception code. Titania's DLLs are host code: the fault there
 * must become exactly that (topic 576: the process died of SIGSEGV, silently).
 * The DLL functions are called through GetProcAddress so the compiler cannot inline them. */
#define COBJMACROS
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <setjmp.h>
#include <errno.h>
#include <objbase.h>
#include <oleauto.h>
#include <propidl.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

static void *(__cdecl *p_memcpy)(void *, const void *, size_t);
static void *(__cdecl *p_memset)(void *, int, size_t);
static void (__cdecl *p_qsort)(void *, size_t, size_t, int (__cdecl *)(const void *, const void *));

static char *noaccess;   /* 64 KiB reserved and committed PAGE_NOACCESS */
static HMODULE self;
static DWORD self_size;

static jmp_buf jb;
static EXCEPTION_RECORD seen;
static ULONG_PTR seen_pc;
static int veh_calls, veh_mode;   /* 1: record and longjmp, 2: make the page writable and continue */

static int in_self(const void *a) { return (const char *)a >= (const char *)self && (const char *)a < (const char *)self + self_size; }

static LONG CALLBACK veh(EXCEPTION_POINTERS *ep)
{
    DWORD old;
    if (!veh_mode || ep->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION) return EXCEPTION_CONTINUE_SEARCH;
    veh_calls++;
    seen = *ep->ExceptionRecord;
#ifdef __x86_64__
    seen_pc = ep->ContextRecord->Rip;
#else
    seen_pc = ep->ContextRecord->Eip;
#endif
    if (veh_mode == 2) {
        VirtualProtect((void *)(seen.ExceptionInformation[1] & ~(ULONG_PTR)0xfff), 0x1000, PAGE_READWRITE, &old);
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    longjmp(jb, 1);
}

static void test_vectored(void)
{
    char buf[32] = "";
    void *h = AddVectoredExceptionHandler(1, veh);
    volatile int caught = 0;

    veh_mode = 1; veh_calls = 0;
    if (!setjmp(jb)) p_memcpy(buf, noaccess + 0x100, 16); else caught = 1;
    CHECK(caught && veh_calls == 1, "read: caught %d calls %d", caught, veh_calls);
    CHECK(seen.ExceptionCode == EXCEPTION_ACCESS_VIOLATION && seen.NumberParameters == 2, "read: code %#lx n %lu", seen.ExceptionCode, seen.NumberParameters);
    CHECK(seen.ExceptionInformation[0] == 0, "read: kind %Iu", seen.ExceptionInformation[0]);
    CHECK(seen.ExceptionInformation[1] >= (ULONG_PTR)noaccess + 0x100 && seen.ExceptionInformation[1] < (ULONG_PTR)noaccess + 0x110,
          "read: address %p", (void *)seen.ExceptionInformation[1]);
    CHECK(!in_self(seen.ExceptionAddress) && (ULONG_PTR)seen.ExceptionAddress == seen_pc, "read: at %p, context %p", seen.ExceptionAddress, (void *)seen_pc);

    caught = 0; veh_calls = 0;
    if (!setjmp(jb)) p_memset(noaccess + 0x200, 0x55, 16); else caught = 1;
    CHECK(caught && veh_calls == 1, "write: caught %d calls %d", caught, veh_calls);
    CHECK(seen.ExceptionCode == EXCEPTION_ACCESS_VIOLATION && seen.ExceptionInformation[0] == 1, "write: code %#lx kind %Iu", seen.ExceptionCode, seen.ExceptionInformation[0]);
    CHECK(seen.ExceptionInformation[1] >= (ULONG_PTR)noaccess + 0x200 && seen.ExceptionInformation[1] < (ULONG_PTR)noaccess + 0x210,
          "write: address %p", (void *)seen.ExceptionInformation[1]);

    /* the handler makes the page writable and continues: the DLL's code runs on where it faulted and finishes */
    veh_mode = 2; veh_calls = 0;
    void *r = p_memcpy(noaccess + 0x1000, "0123456789abcdef", 17);
    veh_mode = 0;
    CHECK(veh_calls == 1, "continue: %d calls", veh_calls);
    CHECK(r == noaccess + 0x1000, "continue: returned %p", r);
    CHECK(veh_calls && !memcmp(noaccess + 0x1000, "0123456789abcdef", 17), "continue: the copy is not complete");
    RemoveVectoredExceptionHandler(h);
}

/* ---- a handler of the frame that made the call ---- */
#ifdef __x86_64__
struct regs { ULONG_PTR rbx, rsi, rdi, rbp, r12, r13, r14, r15; unsigned char xmm[10][16]; };
/* Calls fn(a, b, c) with every non-volatile register set to a pattern, under a __C_specific_handler scope that takes
 * any exception: 1 when one came, with the registers the handler resumed with in *out (the unwind through the DLL
 * must have restored them all), 0 when fn returned. */
int hf_guarded(void *fn, void *a, void *b, void *c, struct regs *out);
__asm__(
    ".text\n.globl hf_guarded\n.def hf_guarded; .scl 2; .type 32; .endef\n.seh_proc hf_guarded\nhf_guarded:\n"
    "push %rbx\n.seh_pushreg %rbx\npush %rsi\n.seh_pushreg %rsi\npush %rdi\n.seh_pushreg %rdi\npush %rbp\n.seh_pushreg %rbp\n"
    "push %r12\n.seh_pushreg %r12\npush %r13\n.seh_pushreg %r13\npush %r14\n.seh_pushreg %r14\npush %r15\n.seh_pushreg %r15\n"
    "sub $0xc8, %rsp\n.seh_stackalloc 0xc8\n"
    "movaps %xmm6, 0x20(%rsp)\n.seh_savexmm %xmm6, 0x20\nmovaps %xmm7, 0x30(%rsp)\n.seh_savexmm %xmm7, 0x30\n"
    "movaps %xmm8, 0x40(%rsp)\n.seh_savexmm %xmm8, 0x40\nmovaps %xmm9, 0x50(%rsp)\n.seh_savexmm %xmm9, 0x50\n"
    "movaps %xmm10, 0x60(%rsp)\n.seh_savexmm %xmm10, 0x60\nmovaps %xmm11, 0x70(%rsp)\n.seh_savexmm %xmm11, 0x70\n"
    "movaps %xmm12, 0x80(%rsp)\n.seh_savexmm %xmm12, 0x80\nmovaps %xmm13, 0x90(%rsp)\n.seh_savexmm %xmm13, 0x90\n"
    "movaps %xmm14, 0xa0(%rsp)\n.seh_savexmm %xmm14, 0xa0\nmovaps %xmm15, 0xb0(%rsp)\n.seh_savexmm %xmm15, 0xb0\n"
    ".seh_endprologue\n"
    "mov 0x130(%rsp), %rax\nmov %rax, 0xc0(%rsp)\n"            /* out */
    "mov %rcx, %rax\nmov %rdx, %rcx\nmov %r8, %rdx\nmov %r9, %r8\n"
    "movabs $0x1111111111111111, %rbx\nmovabs $0x2222222222222222, %rsi\nmovabs $0x3333333333333333, %rdi\n"
    "movabs $0x4444444444444444, %rbp\nmovabs $0x5555555555555555, %r12\nmovabs $0x6666666666666666, %r13\n"
    "movabs $0x7777777777777777, %r14\nmovabs $0x8888888888888888, %r15\n"
    "movq %rbx, %xmm6\nmovq %rsi, %xmm7\nmovq %rdi, %xmm8\nmovq %rbp, %xmm9\nmovq %r12, %xmm10\n"
    "movq %r13, %xmm11\nmovq %r14, %xmm12\nmovq %r15, %xmm13\npcmpeqd %xmm14, %xmm14\nmovq %rbx, %xmm15\npaddq %xmm7, %xmm15\n"
    ".Lhf_begin:\ncall *%rax\nnop\n.Lhf_end:\n"
    "xor %eax, %eax\njmp .Lhf_out\n"
    ".Lhf_except:\n"
    "mov 0xc0(%rsp), %rax\n"
    "mov %rbx, 0(%rax)\nmov %rsi, 8(%rax)\nmov %rdi, 16(%rax)\nmov %rbp, 24(%rax)\n"
    "mov %r12, 32(%rax)\nmov %r13, 40(%rax)\nmov %r14, 48(%rax)\nmov %r15, 56(%rax)\n"
    "movups %xmm6, 64(%rax)\nmovups %xmm7, 80(%rax)\nmovups %xmm8, 96(%rax)\nmovups %xmm9, 112(%rax)\nmovups %xmm10, 128(%rax)\n"
    "movups %xmm11, 144(%rax)\nmovups %xmm12, 160(%rax)\nmovups %xmm13, 176(%rax)\nmovups %xmm14, 192(%rax)\nmovups %xmm15, 208(%rax)\n"
    "mov $1, %eax\n"
    ".Lhf_out:\n"
    "movaps 0x20(%rsp), %xmm6\nmovaps 0x30(%rsp), %xmm7\nmovaps 0x40(%rsp), %xmm8\nmovaps 0x50(%rsp), %xmm9\nmovaps 0x60(%rsp), %xmm10\n"
    "movaps 0x70(%rsp), %xmm11\nmovaps 0x80(%rsp), %xmm12\nmovaps 0x90(%rsp), %xmm13\nmovaps 0xa0(%rsp), %xmm14\nmovaps 0xb0(%rsp), %xmm15\n"
    "add $0xc8, %rsp\npop %r15\npop %r14\npop %r13\npop %r12\npop %rbp\npop %rdi\npop %rsi\npop %rbx\nret\n"
    ".seh_handler __C_specific_handler, @except\n.seh_handlerdata\n"
    ".long 1\n.rva .Lhf_begin, .Lhf_end\n.long 1\n.rva .Lhf_except\n"
    ".text\n.seh_endproc\n");

static int guarded(void *fn, void *a, void *b, void *c, const char *what)
{
    static const ULONG_PTR want[8] = { 0x1111111111111111, 0x2222222222222222, 0x3333333333333333, 0x4444444444444444,
                                       0x5555555555555555, 0x6666666666666666, 0x7777777777777777, 0x8888888888888888 };
    struct regs r;
    unsigned char x[10][16];
    int i;
    memset(&r, 0xcc, sizeof r);
    if (!hf_guarded(fn, a, b, c, &r)) return 0;
    CHECK(!memcmp(&r, want, sizeof want), "%s: integer registers rbx %Ix rsi %Ix rdi %Ix rbp %Ix r12 %Ix r13 %Ix r14 %Ix r15 %Ix",
          what, r.rbx, r.rsi, r.rdi, r.rbp, r.r12, r.r13, r.r14, r.r15);
    memset(x, 0, sizeof x);
    for (i = 0; i < 8; i++) memcpy(x[i], &want[i], 8);
    memset(x[8], 0xff, 16);
    { ULONG_PTR v = want[0] + want[1]; memcpy(x[9], &v, 8); }
    for (i = 0; i < 10; i++) CHECK(!memcmp(r.xmm[i], x[i], 16), "%s: xmm%d", what, 6 + i);
    return 1;
}
#else
/* i386: a registration on the thread's frame chain whose handler leaves through longjmp */
struct frame { struct frame *prev; void *handler; };
static EXCEPTION_DISPOSITION __cdecl frame_handler(EXCEPTION_RECORD *rec, struct frame *f, CONTEXT *ctx, void *disp)
{
    (void)f; (void)ctx; (void)disp;
    if (rec->ExceptionFlags & 6) return ExceptionContinueSearch;   /* unwinding */
    /* Keep f linked in fs:[0] until after setjmp returns so longjmp's RtlUnwind finds its target frame. */
    longjmp(jb, 1);
}
static int guarded(void *fn, void *a, void *b, void *c, const char *what)
{
    volatile int caught = 0;
    struct frame f;
    f.prev = (struct frame *)__readfsdword(0); f.handler = frame_handler;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(jb)) ((void *(__cdecl *)(void *, void *, void *))fn)(a, b, c); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

static LONG CALLBACK veh_record(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) { veh_calls++; seen = *ep->ExceptionRecord; }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void test_frame(void)
{
    void *h = AddVectoredExceptionHandler(1, veh_record);
    /* a copy that faults in its middle, after the DLL's code has had time to use the registers */
    SIZE_T part = 0x100000;
    char *src = VirtualAlloc(NULL, 2 * part + 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    char *dst = VirtualAlloc(NULL, 2 * part + 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    DWORD old;
    CHECK(src && dst, "VirtualAlloc: %lu", GetLastError());
    if (!src || !dst) return;
    VirtualProtect(src + part, 0x1000, PAGE_NOACCESS, &old);
    veh_calls = 0;
    CHECK(guarded(p_memcpy, dst, src, (void *)(2 * part + 0x1000), "copy") == 1, "copy: no exception");
    CHECK(veh_calls == 1 && seen.ExceptionInformation[0] == 0 && seen.ExceptionInformation[1] >= (ULONG_PTR)src + part
          && seen.ExceptionInformation[1] < (ULONG_PTR)src + part + 0x1000, "copy: %d calls, kind %Iu address %p (hole %p)", veh_calls,
          seen.ExceptionInformation[0], (void *)seen.ExceptionInformation[1], src + part);
    /* the same call without a fault returns through the guard */
    CHECK(guarded(p_memcpy, dst, src, (void *)0x1000, "copy") == 0, "copy: exception without a fault");
    VirtualFree(src, 0, MEM_RELEASE); VirtualFree(dst, 0, MEM_RELEASE);
    RemoveVectoredExceptionHandler(h);
}

/* qsort has four arguments: its own caller for the guard */
static void *__cdecl sort_bad(void *base, void *cmp, void *unused)
{
    (void)unused;
    p_qsort(base, 2, sizeof(int), (int (__cdecl *)(const void *, const void *))cmp);
    return NULL;
}
static void test_callback(void)
{
    void *h = AddVectoredExceptionHandler(1, veh_record);
    int values[2] = { 2, 1 };
    veh_calls = 0;
    CHECK(guarded(sort_bad, values, noaccess + 0x3000, NULL, "callback") == 1, "callback: no exception");
    CHECK(veh_calls == 1 && seen.ExceptionCode == EXCEPTION_ACCESS_VIOLATION && seen.ExceptionInformation[0] == 8
          && seen.ExceptionInformation[1] == (ULONG_PTR)noaccess + 0x3000 && seen.ExceptionAddress == (void *)(noaccess + 0x3000),
          "callback: %d calls, code %#lx kind %Iu address %p at %p", veh_calls, seen.ExceptionCode, seen.ExceptionInformation[0],
          (void *)seen.ExceptionInformation[1], seen.ExceptionAddress);
    RemoveVectoredExceptionHandler(h);
}

/* ---- the runtime's own guard (tt_seh_guard: RPC marshalling and the like turn a fault into an error code) ---- */
typedef DWORD (WINAPI *guard_test_t)(void (WINAPI *)(void *), void *, DWORD);
static guard_test_t guard_test;
static DWORD guard_code;
static void WINAPI copy_bad(void *p) { char buf[16]; p_memcpy(buf, p, 16); }
static void *__cdecl call_guard(void *fn, void *arg, void *unused)
{
    (void)unused;
    guard_code = guard_test((void (WINAPI *)(void *))fn, arg, 0);
    return NULL;
}
static void test_guard(void)
{
    void *p_strlen = (void *)GetProcAddress(GetModuleHandleA("msvcrt.dll"), "strlen");
    CHECK(guard_test && p_strlen, "TitaniaSehGuardTest %p strlen %p", guard_test, p_strlen);
    if (!guard_test || !p_strlen) return;
    /* host code only between the fault and the guard: the guard takes it, the frame handler of the program above the
     * API call is not asked (bug: it was, and the builtin's error code became the program's exception) */
    guard_code = 1;
    CHECK(guarded(call_guard, p_strlen, noaccess + 0x5000, NULL, "guard") == 0, "guard, host code only: the program's handler got it");
    CHECK(guard_code == EXCEPTION_ACCESS_VIOLATION, "guard, host code only: %#lx", guard_code);
    /* a frame of the program between them (it has no handler): the guard as well */
    guard_code = 1;
    CHECK(guarded(call_guard, copy_bad, noaccess + 0x5000, NULL, "guard") == 0, "guard, program frame: the program's handler got it");
    CHECK(guard_code == EXCEPTION_ACCESS_VIOLATION, "guard, program frame: %#lx", guard_code);
}

#ifdef __x86_64__
/* ---- an exception out of a callback, through the DLL that called it: every non-volatile register comes back (guarded). The way
 * through the runtime's frames is found without libgcc (bug: two thirds of what such an exception cost) ---- */
static __attribute__((noinline)) void clobber_raise(void)
{
    __asm__ volatile("mov $-1, %%rbx\nmov %%rbx, %%rsi\nmov %%rbx, %%rdi\nmov %%rbx, %%r12\nmov %%rbx, %%r13\nmov %%rbx, %%r14\nmov %%rbx, %%r15\n"
                     "pxor %%xmm6, %%xmm6\nmovaps %%xmm6, %%xmm7\nmovaps %%xmm6, %%xmm8\nmovaps %%xmm6, %%xmm9\nmovaps %%xmm6, %%xmm10\n"
                     "movaps %%xmm6, %%xmm11\nmovaps %%xmm6, %%xmm12\nmovaps %%xmm6, %%xmm13\nmovaps %%xmm6, %%xmm14\nmovaps %%xmm6, %%xmm15"
                     ::: "rbx", "rsi", "rdi", "r12", "r13", "r14", "r15", "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15");
    RaiseException(0xE0001234, 0, 0, NULL);
}
static HWND via_window;
static LRESULT CALLBACK via_wnd(HWND h, UINT m, WPARAM w, LPARAM l) { if (m == WM_APP) clobber_raise(); return DefWindowProcW(h, m, w, l); }
static int __cdecl via_cmp(const void *a, const void *b) { (void)a; (void)b; clobber_raise(); return 0; }
static BOOL CALLBACK via_enum(HWND h, LPARAM l) { (void)h; (void)l; clobber_raise(); return TRUE; }
static BOOL CALLBACK via_locale(LPWSTR n, DWORD f, LPARAM l) { (void)n; (void)f; (void)l; clobber_raise(); return TRUE; }
static BOOL CALLBACK via_once(PINIT_ONCE o, PVOID p, PVOID *c) { (void)o; (void)p; (void)c; clobber_raise(); return TRUE; }
static void *via(ULONG_PTR how)
{
    int v[2] = { 2, 1 };
    INIT_ONCE once = INIT_ONCE_STATIC_INIT;
    switch (how) {
    case 0: p_qsort(v, 2, sizeof *v, via_cmp); break;
    case 1: SendMessageW(via_window, WM_APP, 0, 0); break;
    case 2: EnumThreadWindows(GetCurrentThreadId(), via_enum, 0); break;
    case 3: EnumSystemLocalesEx(via_locale, 0, 0, NULL); break;
    case 4: InitOnceExecuteOnce(&once, via_once, NULL, NULL); break;
    }
    return NULL;
}
static void test_through_callback(void)
{
    static const char *const name[] = { "qsort", "SendMessage", "EnumThreadWindows", "EnumSystemLocalesEx", "InitOnceExecuteOnce" };
    WNDCLASSW wc = { .lpfnWndProc = via_wnd, .hInstance = self, .lpszClassName = L"hostfault" };
    int i;
    RegisterClassW(&wc);
    via_window = CreateWindowExW(0, wc.lpszClassName, L"", WS_POPUP, 0, 0, 20, 20, NULL, NULL, self, NULL);
    CHECK(via_window != NULL, "CreateWindow %lu", GetLastError());
    for (i = 0; i < 10; i++) CHECK(guarded(via, (void *)(ULONG_PTR)(i % 5), NULL, NULL, name[i % 5]) == 1, "%s: no exception", name[i % 5]);
    if (guard_test) CHECK(!guard_test(NULL, (void *)3, 0x7E57000A), "libgcc was asked %lu times", guard_test(NULL, (void *)3, 0x7E57000A));
    DestroyWindow(via_window);
}
#endif

/* ---- calls that answer a bad pointer with an error instead (documented, or what Windows does) ---- */
static void test_errors(void)
{
    DWORD old;
    char *page = VirtualAlloc(NULL, 0x2000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);   /* the second page: no access */
    char buf[16], path[MAX_PATH];
    WCHAR wbuf[16], *w;
    RECT r = { 1, 2, 3, 4 }, r2;
    POINT pt = { 1, 2 };
    int (__cdecl *p_get_errno)(int *) = (void *)GetProcAddress(GetModuleHandleA("msvcrt.dll"), "_get_errno");
    int (__cdecl *p_memicmp)(const void *, const void *, size_t) = (void *)GetProcAddress(GetModuleHandleA("msvcrt.dll"), "_memicmp");
    int (__cdecl *p_putenv_s)(const char *, const char *) = (void *)GetProcAddress(GetModuleHandleA("msvcrt.dll"), "_putenv_s");
    BSTR (WINAPI *p_SysAllocStringByteLen)(const char *, UINT) = (void *)GetProcAddress(LoadLibraryA("oleaut32.dll"), "SysAllocStringByteLen");
    BOOL (WINAPI *p_EqualRect)(const RECT *, const RECT *) = (void *)GetProcAddress(LoadLibraryA("user32.dll"), "EqualRect");
    BOOL (WINAPI *p_IsRectEmpty)(const RECT *) = (void *)GetProcAddress(GetModuleHandleA("user32.dll"), "IsRectEmpty");
    BOOL (WINAPI *p_CopyRect)(RECT *, const RECT *) = (void *)GetProcAddress(GetModuleHandleA("user32.dll"), "CopyRect");
    BOOL (WINAPI *p_SetRect)(RECT *, int, int, int, int) = (void *)GetProcAddress(GetModuleHandleA("user32.dll"), "SetRect");
    BOOL (WINAPI *p_SetRectEmpty)(RECT *) = (void *)GetProcAddress(GetModuleHandleA("user32.dll"), "SetRectEmpty");
    BOOL (WINAPI *p_PtInRect)(const RECT *, POINT) = (void *)GetProcAddress(GetModuleHandleA("user32.dll"), "PtInRect");
    BOOL (WINAPI *p_OffsetRect)(RECT *, int, int) = (void *)GetProcAddress(GetModuleHandleA("user32.dll"), "OffsetRect");
    BOOL (WINAPI *p_InflateRect)(RECT *, int, int) = (void *)GetProcAddress(GetModuleHandleA("user32.dll"), "InflateRect");
    BOOL (WINAPI *p_IntersectRect)(RECT *, const RECT *, const RECT *) = (void *)GetProcAddress(GetModuleHandleA("user32.dll"), "IntersectRect");
    BOOL (WINAPI *p_UnionRect)(RECT *, const RECT *, const RECT *) = (void *)GetProcAddress(GetModuleHandleA("user32.dll"), "UnionRect");
    BOOL (WINAPI *p_SubtractRect)(RECT *, const RECT *, const RECT *) = (void *)GetProcAddress(GetModuleHandleA("user32.dll"), "SubtractRect");
    int (WINAPI *p_lstrlenA)(const char *) = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "lstrlenA");
    int (WINAPI *p_lstrlenW)(const WCHAR *) = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "lstrlenW");
    char *(WINAPI *p_lstrcpyA)(char *, const char *) = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "lstrcpyA");
    WCHAR *(WINAPI *p_lstrcpyW)(WCHAR *, const WCHAR *) = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "lstrcpyW");
    char *(WINAPI *p_lstrcpynA)(char *, const char *, int) = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "lstrcpynA");
    WCHAR *(WINAPI *p_lstrcpynW)(WCHAR *, const WCHAR *, int) = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "lstrcpynW");
    char *(WINAPI *p_lstrcatA)(char *, const char *) = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "lstrcatA");
    WCHAR *(WINAPI *p_lstrcatW)(WCHAR *, const WCHAR *) = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "lstrcatW");
    DWORD (WINAPI *p_GetLongPathNameA)(const char *, char *, DWORD) = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "GetLongPathNameA");
    DWORD n0, n1;

    CHECK(page != NULL, "VirtualAlloc");
    if (!page) return;
    VirtualProtect(page + 0x1000, 0x1000, PAGE_NOACCESS, &old);

    /* lstrlen: 0 for NULL and for what cannot be read; right up to the last readable byte */
    CHECK(p_lstrlenA(NULL) == 0 && p_lstrlenW(NULL) == 0, "lstrlen(NULL)");
    CHECK(p_lstrlenA(noaccess) == 0 && p_lstrlenW((WCHAR *)noaccess) == 0, "lstrlen of unreadable memory");
    memset(page, 'a', 0x1000);
    CHECK(p_lstrlenA(page + 0xff0) == 0, "lstrlenA of a string that runs into unreadable memory: %d", p_lstrlenA(page + 0xff0));
    page[0xfff] = 0;
    CHECK(p_lstrlenA(page + 0xff0) == 15 && p_lstrlenA(page) == 0xfff && p_lstrlenA(page + 0xfff) == 0, "lstrlenA at the end of a page: %d", p_lstrlenA(page + 0xff0));
    w = (WCHAR *)(page + 0xff0); w[7] = 0;
    CHECK(p_lstrlenW(w) == 7, "lstrlenW at the end of a page: %d", p_lstrlenW(w));
    w = (WCHAR *)(page + 0xff1);                      /* odd: the last character would lie across the page end */
    memset(page + 0xff0, 'b', 16);
    CHECK(p_lstrlenW(w) == 0, "lstrlenW of an odd string into unreadable memory: %d", p_lstrlenW(w));
    w[3] = 0;
    CHECK(p_lstrlenW(w) == 3, "lstrlenW of an odd string: %d", p_lstrlenW(w));
    {   /* every length around the scan's 8-character steps, ending at the last readable character, even and odd */
        int len, odd, bad = 0;
        for (odd = 0; odd < 2 && !bad; odd++)
            for (len = 0; len < 70 && !bad; len++) {
                memset(page + 0xf00, 'c', 0x100);
                w = (WCHAR *)(page + 0x1000 - odd - 2 * (len + 1));
                page[0x1000 - odd - 2] = page[0x1000 - odd - 1] = 0;
                if (p_lstrlenW(w) != len) bad = 1 + len;
                w[len] = 0x100;   /* only the low byte is 0: not the end, the string runs into unreadable memory */
                if (!odd && p_lstrlenW(w) != 0) bad = 100 + len;
            }
        CHECK(!bad, "lstrlenW at every length before the end of a page: %d", bad);
    }
    /* the copies: NULL for a source or destination that cannot be used, nothing written past the string */
    SetLastError(0xdeadbeef);
    CHECK(p_lstrcpyA(buf, noaccess) == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "lstrcpyA from unreadable memory: error %lu", GetLastError());
    CHECK(p_lstrcpyA(noaccess, "x") == NULL && p_lstrcpyW((WCHAR *)noaccess, L"x") == NULL, "lstrcpy to unwritable memory");
    CHECK(p_lstrcpyA(page + 0xffc, "abcd") == NULL, "lstrcpyA whose NUL does not fit");
    CHECK(p_lstrcpyA(page + 0xffc, "abc") == page + 0xffc && !memcmp(page + 0xffc, "abc", 4), "lstrcpyA to the end of a page");
    memset(buf, 'x', sizeof buf);
    CHECK(p_lstrcpynA(buf, "ab", 8) == buf && !memcmp(buf, "ab\0xxxxx", 8), "lstrcpynA writes only the string");
    CHECK(p_lstrcpynA(buf, "abcdef", 4) == buf && !memcmp(buf, "abc\0xxxx", 8), "lstrcpynA truncates");
    CHECK(p_lstrcpynA(buf, noaccess, 4) == NULL && p_lstrcpynW(wbuf, (WCHAR *)noaccess, 4) == NULL, "lstrcpyn from unreadable memory");
    CHECK(p_lstrcpynW(wbuf, L"abcdef", 4) == wbuf && !memcmp(wbuf, L"abc", 4 * sizeof(WCHAR)), "lstrcpynW truncates");
    strcpy(buf, "ab");
    CHECK(p_lstrcatA(buf, "cd") == buf && !strcmp(buf, "abcd"), "lstrcatA");
    CHECK(p_lstrcatA(buf, noaccess) == NULL && p_lstrcatA(noaccess, "x") == NULL && !strcmp(buf, "abcd"), "lstrcatA with unusable memory");
    memcpy(wbuf, L"ab", 3 * sizeof(WCHAR));
    CHECK(p_lstrcatW(wbuf, L"cd") == wbuf && !memcmp(wbuf, L"abcd", 5 * sizeof(WCHAR)) && p_lstrcatW((WCHAR *)noaccess, L"x") == NULL, "lstrcatW");

    /* the rectangle functions: FALSE for NULL (an empty rectangle for IsRectEmpty) */
    CHECK(!p_EqualRect(NULL, NULL) && !p_EqualRect(&r, NULL) && !p_EqualRect(NULL, &r) && p_EqualRect(&r, &r), "EqualRect");
    CHECK(p_IsRectEmpty(NULL) && !p_IsRectEmpty(&r), "IsRectEmpty");
    CHECK(!p_CopyRect(NULL, &r) && !p_CopyRect(&r2, NULL) && p_CopyRect(&r2, &r) && p_EqualRect(&r, &r2), "CopyRect");
    CHECK(!p_SetRect(NULL, 1, 2, 3, 4) && !p_SetRectEmpty(NULL) && !p_OffsetRect(NULL, 1, 1) && !p_InflateRect(NULL, 1, 1), "SetRect/SetRectEmpty/OffsetRect/InflateRect");
    CHECK(!p_PtInRect(NULL, pt) && p_PtInRect(&r, pt), "PtInRect");
    CHECK(!p_IntersectRect(NULL, &r, &r) && !p_IntersectRect(&r2, NULL, &r) && !p_IntersectRect(&r2, &r, NULL) && p_IntersectRect(&r2, &r, &r), "IntersectRect");
    CHECK(!p_UnionRect(NULL, &r, &r) && !p_UnionRect(&r2, NULL, &r) && !p_UnionRect(&r2, &r, NULL) && p_UnionRect(&r2, &r, &r), "UnionRect");
    CHECK(!p_SubtractRect(NULL, &r, &r) && !p_SubtractRect(&r2, NULL, &r) && !p_SubtractRect(&r2, &r, NULL), "SubtractRect");

    /* a byte length whose BSTR does not fit 32 bits: no string */
    CHECK(p_SysAllocStringByteLen("x", 0xffffffff) == NULL && p_SysAllocStringByteLen(NULL, 0xfffffffb) == NULL, "SysAllocStringByteLen");
    { BSTR b = p_SysAllocStringByteLen("abc", 3); CHECK(b && !memcmp(b, "abc", 4) && SysStringByteLen(b) == 3, "SysAllocStringByteLen of 3 bytes"); SysFreeString(b); }

    /* the CRT: EINVAL */
    if (p_get_errno) { int e = 0; errno = EBADF; CHECK(p_get_errno(NULL) == EINVAL && errno == EBADF, "_get_errno(NULL), errno %d", errno); CHECK(p_get_errno(&e) == 0 && e == EBADF, "_get_errno: %d", e); }
    CHECK(p_memicmp(NULL, NULL, 0) == 0 && p_memicmp("aB", "Ab", 2) == 0 && p_memicmp("a", "b", 1) < 0, "_memicmp");
    errno = 0;
    CHECK(p_memicmp(NULL, "a", 1) == 0x7fffffff && errno == EINVAL, "_memicmp(NULL): errno %d", errno);
    errno = 0;
    CHECK(p_memicmp("a", NULL, 1) == 0x7fffffff && errno == EINVAL, "_memicmp(, NULL): errno %d", errno);
    if (p_putenv_s) {
        CHECK(p_putenv_s(NULL, "dog") == EINVAL && p_putenv_s("TT576", NULL) == EINVAL, "_putenv_s(NULL)");
        CHECK(p_putenv_s("TT576", "dog") == 0 && getenv("TT576") && !strcmp(getenv("TT576"), "dog"), "_putenv_s");
    }

    /* no buffer: the size, whatever the size argument says */
    GetTempPathA(sizeof path, path);
    n0 = p_GetLongPathNameA(path, NULL, 0); n1 = p_GetLongPathNameA(path, NULL, MAX_PATH);
    CHECK(n0 == strlen(path) + 1 && n1 == n0, "GetLongPathNameA without a buffer: %lu and %lu for %s", n0, n1, path);
    CHECK(p_GetLongPathNameA(path, buf, 2) == n0, "GetLongPathNameA with a small buffer");

    {   /* a property set storage: no FMTID */
        IStorage *stg = NULL; IPropertySetStorage *pss = NULL; IPropertyStorage *ps = (void *)1;
        HRESULT hr = StgCreateDocfile(NULL, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE | STGM_DELETEONRELEASE, 0, &stg);
        CHECK(hr == S_OK, "StgCreateDocfile %#lx", hr);
        if (hr == S_OK && IStorage_QueryInterface(stg, &IID_IPropertySetStorage, (void **)&pss) == S_OK) {
            CHECK(IPropertySetStorage_Open(pss, NULL, STGM_READWRITE | STGM_SHARE_EXCLUSIVE, &ps) == E_INVALIDARG, "IPropertySetStorage::Open without FMTID");
            CHECK(IPropertySetStorage_Create(pss, NULL, NULL, 0, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, &ps) == E_INVALIDARG, "IPropertySetStorage::Create without FMTID");
            CHECK(IPropertySetStorage_Delete(pss, NULL) == E_INVALIDARG, "IPropertySetStorage::Delete without FMTID");
            IPropertySetStorage_Release(pss);
        } else CHECK(0, "no IPropertySetStorage");
        if (stg) IStorage_Release(stg);
    }
    VirtualFree(page, 0, MEM_RELEASE);
}

/* ---- unhandled: the top-level filter, the exit code ---- */
static LONG WINAPI top_filter(EXCEPTION_POINTERS *ep)
{
    const EXCEPTION_RECORD *r = ep->ExceptionRecord;
    if (r->ExceptionCode != EXCEPTION_ACCESS_VIOLATION) ExitProcess(70);
    if (r->ExceptionInformation[0] == 8) ExitProcess(r->ExceptionInformation[1] == (ULONG_PTR)noaccess + 0x4000 ? 78 : 71);
    /* memcpy may touch any byte of the 16 first (i386 glibc reads +8 before +0) */
    ExitProcess(r->ExceptionInformation[1] - ((ULONG_PTR)noaccess + 0x100) < 16 ? 77 : 72);
    return EXCEPTION_EXECUTE_HANDLER;
}
#ifdef __x86_64__
static int icb_child(void);
#endif
static int child(const char *mode)
{
    char buf[32];
    if (!strcmp(mode, "die")) { p_memcpy(buf, noaccess + 0x100, 16); return 60; }
    if (!strcmp(mode, "many")) {   /* repeated faults at two sites: one log line per site (run_tests.sh counts them) */
        /* the memcpy site again on another 64 KiB region: logged again (a handled fault must not hide one elsewhere) */
        char *other = VirtualAlloc((void *)0x61010000, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
        int i;
        if (other != (char *)0x61010000) return 58;
        AddVectoredExceptionHandler(1, veh);
        veh_mode = 1;
        for (i = 0; i < 40; i++) if (!setjmp(jb)) p_memcpy(buf, noaccess + 0x100, 16);
        for (i = 0; i < 40; i++) if (!setjmp(jb)) p_memset(noaccess + 0x200, 0x55, 16);
        for (i = 0; i < 40; i++) if (!setjmp(jb)) p_memcpy(buf, other + 0x100, 16);
        return veh_calls == 120 ? 0 : 59;
    }
    if (!strcmp(mode, "icb")) {
#ifdef __x86_64__
        int r = icb_child();
        if (r) printf("ICB fail %d\n", r);
        else printf("ICB 1\n");
        return r;
#else
        printf("ICB 0\n");   /* (no instrumentation callback on 32-bit) */
        return 0;
#endif
    }
    SetUnhandledExceptionFilter(top_filter);
    /* Faults that can only be a bug of the runtime never reach the program (its filter would exit with 7x): with a
     * lock of the runtime held, on the signal stack, at an address inside the runtime itself. TITANIA_TEST_HOOKS=1. */
    if (!strcmp(mode, "held")) { if (guard_test) guard_test(copy_bad, noaccess + 0x100, 0x7E570001); return 64; }
    if (!strcmp(mode, "core")) { if (guard_test) guard_test(NULL, noaccess + 0x100, 0x7E570003); return 66; }   /* stops before it dies */
    if (!strcmp(mode, "lost")) { if (guard_test) guard_test(NULL, noaccess + 0x100, 0x7E570004); return 67; }   /* the fault handler faults in itself */
    if (!strcmp(mode, "lostcore")) { if (guard_test) guard_test(NULL, noaccess + 0x100, 0x7E570005); return 68; }   /* the same, stops before it dies */
    if (!strcmp(mode, "sigstack")) { if (guard_test) guard_test(NULL, noaccess + 0x100, 0x7E570002); return 65; }
    if (!strcmp(mode, "hostmem")) {   /* the code of the host library a first, handled fault was in */
        AddVectoredExceptionHandler(1, veh);
        veh_mode = 1;
        if (!setjmp(jb)) p_memcpy(buf, noaccess + 0x300, 16);
        veh_mode = 0;
        if (seen_pc) p_memset((void *)seen_pc, 0xcc, 1);
        return 66;
    }
    if (!strcmp(mode, "filter")) { p_memcpy(buf, noaccess + 0x100, 16); return 61; }
    if (!strcmp(mode, "thread")) {   /* a thread whose start address is no code: no frame of the program at all */
        HANDLE t = CreateThread(NULL, 0, (LPTHREAD_START_ROUTINE)(void *)(noaccess + 0x4000), NULL, 0, NULL);
        if (t) WaitForSingleObject(t, 10000);
        return 62;
    }
    return 63;
}
static void run_child(const char *exe, const char *mode, DWORD want)
{
    char cmd[MAX_PATH + 32];
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi;
    DWORD code = 0;
    snprintf(cmd, sizeof cmd, "\"%s\" %s", exe, mode);
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) { CHECK(0, "%s: CreateProcess %lu", mode, GetLastError()); return; }
    CHECK(WaitForSingleObject(pi.hProcess, 30000) == WAIT_OBJECT_0, "%s: the child did not end", mode);
    GetExitCodeProcess(pi.hProcess, &code);
    CHECK(code == want, "%s: exit code %#lx, expected %#lx", mode, code, want);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
}

#ifdef __x86_64__
/* an instrumentation callback (counts, passes on): continuing after a host fault goes through ntdll's NtContinue */
volatile LONG icb_calls;
void icb(void);
__asm__(".text\n.globl icb\nicb:\n    pushfq\n    lock incl icb_calls(%rip)\n    popfq\n    jmp *%r10\n");
static void test_vectored_with_callback(void)
{
    struct { ULONG version, reserved; void *cb; } i = { 0, 0, (void *)icb };
    LONG (WINAPI *sip)(HANDLE, ULONG, void *, ULONG) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtSetInformationProcess");
    DWORD old;
    CHECK(VirtualProtect(noaccess + 0x1000, 0x1000, PAGE_NOACCESS, &old), "callback: VirtualProtect");
    CHECK(sip && sip(GetCurrentProcess(), 40, &i, sizeof i) == 0, "callback: set");
    test_vectored();
    i.cb = NULL;
    CHECK(sip && sip(GetCurrentProcess(), 40, &i, sizeof i) == 0, "callback: clear");
    CHECK(icb_calls > 0, "callback: never called");
}
static __attribute__((noinline)) void touch_noaccess(void) { (void)*(volatile char *)(noaccess + 0x100); }
static DWORD WINAPI icb_thread(void *p) { (void)p; if (!setjmp(jb)) touch_noaccess(); return 0; }
/* "icb": with TITANIA_DEBUG a fault the callback gets is logged once per address in the process, also when it repeats
 * or another thread has it (run_tests.sh greps the log); an execute fault on PAGE_NOACCESS memory (code decrypted on
 * demand, Denuvo) is not, also not for an instruction that starts on the executable page before it (bug: logged, as
 * its pc is there: 211 such lines used up the log before ARC Raiders' crash); an execute fault on PAGE_READWRITE memory
 * is, with [rsp], who jumped there (ARC Raiders: a jump to a module's base, the caller unknown) */
static int icb_child(void)
{
    struct { ULONG version, reserved; void *cb; } i = { 0, 0, (void *)icb };
    LONG (WINAPI *sip)(HANDLE, ULONG, void *, ULONG) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtSetInformationProcess");
    HANDLE t;
    DWORD old;
    int k;
    char *rw;
    if (!VirtualProtect(noaccess + 0x6000, 0x1000, PAGE_EXECUTE_READWRITE, &old)) return 56;
    noaccess[0x6fff] = (char)0xB8;   /* mov eax, imm32: its immediate on the PAGE_NOACCESS page at +0x7000 */
    if (!sip || sip(GetCurrentProcess(), 40, &i, sizeof i)) return 58;
    AddVectoredExceptionHandler(1, veh);
    veh_mode = 1;
    for (k = 0; k < 3; k++) if (!setjmp(jb)) touch_noaccess();
    if (!(t = CreateThread(NULL, 0, icb_thread, NULL, 0, NULL)) || WaitForSingleObject(t, 10000)) return 55;
    CloseHandle(t);
    if (!setjmp(jb)) ((void (*)(void))(noaccess + 0x4000))();
    if (!(rw = VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE))) return 53;
    if (!setjmp(jb)) ((void (*)(void))rw)();   /* logged with [rsp]: the return address into this exe */
    VirtualFree(rw, 0, MEM_RELEASE);
    if (!setjmp(jb)) ((void (*)(void))(noaccess + 0x6fff))();
    if (seen.ExceptionInformation[0] != 8 || seen.ExceptionInformation[1] != (ULONG_PTR)(noaccess + 0x7000) || seen_pc != (ULONG_PTR)(noaccess + 0x6fff)) return 54;
    return veh_calls == 7 && icb_calls >= 7 ? 0 : 57;
}
#endif
int main(int argc, char **argv)
{
    HMODULE crt = GetModuleHandleA("msvcrt.dll");
    char exe[MAX_PATH];
    self = GetModuleHandleA(NULL);
    self_size = ((IMAGE_NT_HEADERS *)((char *)self + ((IMAGE_DOS_HEADER *)self)->e_lfanew))->OptionalHeader.SizeOfImage;
    p_memcpy = (void *)GetProcAddress(crt, "memcpy");
    p_memset = (void *)GetProcAddress(crt, "memset");
    p_qsort = (void *)GetProcAddress(crt, "qsort");
    guard_test = (guard_test_t)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaSehGuardTest");
    /* at a fixed place: the children check the address their fault reports */
    noaccess = VirtualAlloc((void *)0x61000000, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    if (!p_memcpy || !p_memset || !p_qsort || !noaccess) { printf("FAIL setup %p %p %p %p\n", p_memcpy, p_memset, p_qsort, noaccess); return 1; }
    if (argc > 1) return child(argv[1]);
    setvbuf(stdout, NULL, _IONBF, 0);
    test_vectored();
#ifdef __x86_64__
    test_vectored_with_callback();
#endif
    test_frame();
    test_callback();
#ifdef __x86_64__
    test_through_callback();
#endif
    test_guard();
    test_errors();
    GetModuleFileNameA(NULL, exe, sizeof exe);
    run_child(exe, "die", EXCEPTION_ACCESS_VIOLATION);
    run_child(exe, "filter", 77);
    run_child(exe, "thread", 78);
    printf(fails ? "HOSTFAULT FAILED (%d)\n" : "HOSTFAULT OK\n", fails);
    return fails != 0;
}
