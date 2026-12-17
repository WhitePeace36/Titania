/* Wave 1050: a program's hook on an ntdll export (ARC Raiders' runtime.dll: "90 E9 rel32" on NtCreateFile, NtReadFile,
 * NtClose, ...) is called by the Win32 file APIs from inside kernelbase.dll as on Windows: its return address is in
 * kernelbase's MEM_IMAGE, and on x64 kernelbase's .pdata unwinds through it, frame by frame, to the Win32 caller with
 * that caller's stack pointer and non-volatile registers (rbx, rbp, rsi, rdi, r12-r15, xmm6-15), no frame outside a
 * module between. Bugs: the call came straight from Titania's ELF; then kernelbase's frame unwound into Titania's
 * create_file_via_nt / tt_CreateFileW (no module, no .pdata) and runtime.dll failed fast on the global.ucas open;
 * then the call was "call r10" where Windows' kernelbase has its import call "FF 15" (call [rip + slot]) through a
 * slot of its own image holding the ntdll export (x64: checked for each hook, also with threads racing to claim the
 * slots of different exports at once). */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <windows.h>
#include <winioctl.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (gle=%lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)

typedef LONG NTSTATUS;
typedef NTSTATUS (WINAPI *create_t)(HANDLE *, ACCESS_MASK, void *, void *, LARGE_INTEGER *, ULONG, ULONG, ULONG, ULONG, void *, ULONG);
typedef NTSTATUS (WINAPI *rw_t)(HANDLE, HANDLE, void *, void *, void *, void *, ULONG, LARGE_INTEGER *, ULONG *);
typedef NTSTATUS (WINAPI *close_t)(HANDLE);
typedef NTSTATUS (WINAPI *info_t)(HANDLE, void *, void *, ULONG, ULONG);
typedef NTSTATUS (WINAPI *flush_t)(HANDLE, void *);
typedef NTSTATUS (WINAPI *fsctl_t)(HANDLE, HANDLE, void *, void *, void *, ULONG, void *, ULONG, void *, ULONG);
static create_t t_create;
static rw_t t_read, t_write;
static close_t t_close;
static info_t t_qif, t_sif;
static flush_t t_flush;
static fsctl_t t_fsctl;
static HMODULE kb, exe;
static volatile LONG n_hook[8], n_bad, n_strict;
static char bad_msg[256];   /* the first failure inside a hook (printing there would call the hooks again) */
static const BYTE *hook_fn[8];   /* the hooked ntdll exports, by hook index */

static void bad(const char *what, const char *why, const void *a, const void *b)
{
    if (InterlockedIncrement(&n_bad) == 1) snprintf(bad_msg, sizeof bad_msg, "%s: %s (%p, %p)", what, why, a, b);
}

#ifdef _WIN64
/* uintptr_t regcall(const void *fn, const uintptr_t a[8]): fn(a[0..7]) with known non-volatile registers (g_regs,
 * g_xmm); counts those fn did not keep in g_clobbered. g_call_rsp: rsp at the call, regcall_ret: its return address. */
extern uintptr_t regcall(const void *fn, const uintptr_t *a);
extern char regcall_ret[];
uint64_t g_call_rsp;
LONG g_clobbered;
uint64_t g_regs[8] = { 0x5A5A5A5A0000B0B1ull, 0x5A5A5A5A0000B0B2ull, 0x5A5A5A5A0000B0B3ull, 0x5A5A5A5A0000B0B4ull,   /* rbx rbp rsi rdi */
                       0x5A5A5A5A0000B0C2ull, 0x5A5A5A5A0000B0C3ull, 0x5A5A5A5A0000B0C4ull, 0x5A5A5A5A0000B0C5ull }; /* r12-r15 */
uint8_t g_xmm[10][16];
#define REGCALL_SET(reg, i) "  movq g_regs+" #i "*8(%rip), %" #reg "\n"
#define REGCALL_CMP(reg, i) "  cmpq g_regs+" #i "*8(%rip), %" #reg "\n  setne %r11b\n  movzbl %r11b, %r11d\n  addl %r11d, %ecx\n"
#define XMM_SET(n) "  movdqu g_xmm+(" #n "-6)*16(%rip), %xmm" #n "\n"
#define XMM_CMP(n) "  movdqu g_xmm+(" #n "-6)*16(%rip), %xmm0\n  pcmpeqb %xmm" #n ", %xmm0\n  pmovmskb %xmm0, %edx\n" \
                   "  cmpl $0xffff, %edx\n  setne %r11b\n  movzbl %r11b, %r11d\n  addl %r11d, %ecx\n"
#define XMM_SAVE(n, off) "  movaps %xmm" #n ", " #off "(%rsp)\n  .seh_savexmm %xmm" #n ", " #off "\n"
#define XMM_LOAD(n, off) "  movaps " #off "(%rsp), %xmm" #n "\n"
__asm__(
    "  .text\n  .globl regcall\n  .def regcall; .scl 2; .type 32; .endef\n  .seh_proc regcall\nregcall:\n"
    "  pushq %rbp\n  .seh_pushreg %rbp\n  pushq %rbx\n  .seh_pushreg %rbx\n  pushq %rsi\n  .seh_pushreg %rsi\n"
    "  pushq %rdi\n  .seh_pushreg %rdi\n  pushq %r12\n  .seh_pushreg %r12\n  pushq %r13\n  .seh_pushreg %r13\n"
    "  pushq %r14\n  .seh_pushreg %r14\n  pushq %r15\n  .seh_pushreg %r15\n  subq $0xe8, %rsp\n  .seh_stackalloc 0xe8\n"
    XMM_SAVE(6, 0x40) XMM_SAVE(7, 0x50) XMM_SAVE(8, 0x60) XMM_SAVE(9, 0x70) XMM_SAVE(10, 0x80)
    XMM_SAVE(11, 0x90) XMM_SAVE(12, 0xa0) XMM_SAVE(13, 0xb0) XMM_SAVE(14, 0xc0) XMM_SAVE(15, 0xd0)
    "  .seh_endprologue\n"
    "  movq %rcx, %rax\n  movq %rdx, %r10\n"
    "  movq 0x20(%r10), %r11\n  movq %r11, 0x20(%rsp)\n  movq 0x28(%r10), %r11\n  movq %r11, 0x28(%rsp)\n"
    "  movq 0x30(%r10), %r11\n  movq %r11, 0x30(%rsp)\n  movq 0x38(%r10), %r11\n  movq %r11, 0x38(%rsp)\n"
    "  movq (%r10), %rcx\n  movq 8(%r10), %rdx\n  movq 0x10(%r10), %r8\n  movq 0x18(%r10), %r9\n"
    REGCALL_SET(rbx, 0) REGCALL_SET(rbp, 1) REGCALL_SET(rsi, 2) REGCALL_SET(rdi, 3)
    REGCALL_SET(r12, 4) REGCALL_SET(r13, 5) REGCALL_SET(r14, 6) REGCALL_SET(r15, 7)
    XMM_SET(6) XMM_SET(7) XMM_SET(8) XMM_SET(9) XMM_SET(10) XMM_SET(11) XMM_SET(12) XMM_SET(13) XMM_SET(14) XMM_SET(15)
    "  movq %rsp, g_call_rsp(%rip)\n"
    "  call *%rax\n"
    "  .globl regcall_ret\nregcall_ret:\n"
    "  movq %rax, 0xe0(%rsp)\n  xorl %ecx, %ecx\n"
    REGCALL_CMP(rbx, 0) REGCALL_CMP(rbp, 1) REGCALL_CMP(rsi, 2) REGCALL_CMP(rdi, 3)
    REGCALL_CMP(r12, 4) REGCALL_CMP(r13, 5) REGCALL_CMP(r14, 6) REGCALL_CMP(r15, 7)
    XMM_CMP(6) XMM_CMP(7) XMM_CMP(8) XMM_CMP(9) XMM_CMP(10) XMM_CMP(11) XMM_CMP(12) XMM_CMP(13) XMM_CMP(14) XMM_CMP(15)
    "  addl %ecx, g_clobbered(%rip)\n  movq 0xe0(%rsp), %rax\n"
    XMM_LOAD(6, 0x40) XMM_LOAD(7, 0x50) XMM_LOAD(8, 0x60) XMM_LOAD(9, 0x70) XMM_LOAD(10, 0x80)
    XMM_LOAD(11, 0x90) XMM_LOAD(12, 0xa0) XMM_LOAD(13, 0xb0) XMM_LOAD(14, 0xc0) XMM_LOAD(15, 0xd0)
    "  addq $0xe8, %rsp\n  popq %r15\n  popq %r14\n  popq %r13\n  popq %r12\n  popq %rdi\n  popq %rsi\n  popq %rbx\n  popq %rbp\n"
    "  ret\n  .seh_endproc\n");

static volatile DWORD g_expect_tid;   /* a CALL on this thread is under way: its hooks unwind into regcall */
static uintptr_t rcall(const void *fn, const uintptr_t a[8])
{
    g_expect_tid = GetCurrentThreadId();
    uintptr_t r = regcall(fn, a);
    g_expect_tid = 0;
    return r;
}
#define U(x) (uintptr_t)(x)
#define M1(a) U(a)
#define M2(a, b) U(a), U(b)
#define M3(a, b, c) U(a), U(b), U(c)
#define M4(a, b, c, d) U(a), U(b), U(c), U(d)
#define M5(a, b, c, d, e) M4(a, b, c, d), U(e)
#define M6(a, b, c, d, e, f) M4(a, b, c, d), U(e), U(f)
#define M7(a, b, c, d, e, f, g) M4(a, b, c, d), U(e), U(f), U(g)
#define M8(a, b, c, d, e, f, g, h) M4(a, b, c, d), U(e), U(f), U(g), U(h)
#define NARG(...) NARG_(__VA_ARGS__, 8, 7, 6, 5, 4, 3, 2, 1)
#define NARG_(_1, _2, _3, _4, _5, _6, _7, _8, N, ...) N
#define CAT(a, b) CAT_(a, b)
#define CAT_(a, b) a##b
#define CALL(f, ...) rcall((const void *)(f), (const uintptr_t[8]){ CAT(M, NARG(__VA_ARGS__))(__VA_ARGS__) })
#define LI(x) (x).QuadPart   /* a LARGE_INTEGER argument goes in one register */

static int in_kb(DWORD64 pc)
{
    IMAGE_NT_HEADERS *nth = (IMAGE_NT_HEADERS *)((BYTE *)kb + ((IMAGE_DOS_HEADER *)kb)->e_lfanew);
    return pc >= (DWORD64)kb && pc < (DWORD64)kb + nth->OptionalHeader.SizeOfImage;
}
/* from this function's frame: the hook, kernelbase's call site (ret), kernelbase's frames (MEM_IMAGE, .pdata), then
 * the first frame past kernelbase in a module with .pdata; under CALL that frame is regcall with its registers */
static __attribute__((noinline)) void walk(void *ret, const char *what)
{
    CONTEXT c;
    RtlCaptureContext(&c);
    int own = 1, i;   /* own: still in this test's frames (walk, seen, the hook) */
    for (i = 0; i < 24; i++) {
        DWORD64 base = 0, frame = 0, sp = c.Rsp;
        void *hd = NULL;
        if (own && c.Rip == (DWORD64)ret) own = 0;
        if (!own && !in_kb(c.Rip)) break;
        PRUNTIME_FUNCTION rf = RtlLookupFunctionEntry(c.Rip, &base, NULL);
        if (!rf) { bad(what, "no RUNTIME_FUNCTION", (void *)c.Rip, (void *)(intptr_t)i); return; }
        if (base != (DWORD64)(own ? exe : kb)) { bad(what, own ? "hook frames left the test" : "kernelbase frame's image base", (void *)base, (void *)c.Rip); return; }
        RtlVirtualUnwind(UNW_FLAG_NHANDLER, base, c.Rip, rf, &c, &hd, &frame, NULL);
        if (c.Rsp <= sp) { bad(what, "rsp did not grow", (void *)sp, (void *)c.Rsp); return; }
    }
    if (own || i == 24) { bad(what, "no way through kernelbase", (void *)c.Rip, ret); return; }
    HMODULE m = NULL;
    DWORD64 base = 0;
    MEMORY_BASIC_INFORMATION mbi = {0};
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, (LPCWSTR)c.Rip, &m)
        || !VirtualQuery((void *)c.Rip, &mbi, sizeof mbi) || mbi.Type != MEM_IMAGE || !RtlLookupFunctionEntry(c.Rip, &base, NULL)) {
        bad(what, "kernelbase unwinds outside every module", (void *)c.Rip, m);
        return;
    }
    if (g_expect_tid != GetCurrentThreadId()) return;
    if (m != exe || c.Rip != (DWORD64)regcall_ret) { bad(what, "Win32 caller is not regcall", (void *)c.Rip, regcall_ret); return; }
    if (c.Rsp != g_call_rsp) { bad(what, "caller's rsp", (void *)c.Rsp, (void *)g_call_rsp); return; }
    const DWORD64 got[8] = { c.Rbx, c.Rbp, c.Rsi, c.Rdi, c.R12, c.R13, c.R14, c.R15 };
    for (int r = 0; r < 8; r++)
        if (got[r] != g_regs[r]) { bad(what, "caller's non-volatile register", (void *)got[r], (void *)g_regs[r]); return; }
    for (int x = 0; x < 10; x++)
        if (memcmp(&(&c.Xmm6)[x], g_xmm[x], 16)) { bad(what, "caller's xmm6-15", (void *)(intptr_t)(6 + x), NULL); return; }
    InterlockedIncrement(&n_strict);
}
#else
#define CALL(f, ...) f(__VA_ARGS__)
#define LI(x) (x)
#endif

/* the hook's return address: kernelbase's MEM_IMAGE (x64: and the walk above) */
static __attribute__((noinline)) void seen(void *ret, int k, const char *what)
{
    HMODULE m = NULL;
    MEMORY_BASIC_INFORMATION mbi = {0};
    InterlockedIncrement(&n_hook[k]);
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, (LPCWSTR)ret, &m) || m != kb)
        bad(what, "return address not in kernelbase", ret, m);
    if (!VirtualQuery(ret, &mbi, sizeof mbi) || mbi.Type != MEM_IMAGE) bad(what, "return address not MEM_IMAGE", ret, NULL);
#ifdef _WIN64
    /* kernelbase's import call: FF 15 rel32 right before the return address, its slot in kernelbase holding this export */
    const BYTE *r = ret;
    int32_t d;
    memcpy(&d, r - 4, 4);
    void *const *slot = (void *const *)(r + d);
    if (r[-6] != 0xFF || r[-5] != 0x15) bad(what, "call site is not call [rip + disp32]", ret, (void *)(uintptr_t)r[-6]);
    else if (!in_kb((DWORD64)slot)) bad(what, "import slot outside kernelbase", (void *)slot, ret);
    else if (*slot != (void *)hook_fn[k]) bad(what, "import slot holds another export", *slot, hook_fn[k]);
    walk(ret, what);
#endif
}

static NTSTATUS WINAPI h_create(HANDLE *h, ACCESS_MASK a, void *oa, void *io, LARGE_INTEGER *al, ULONG at, ULONG sh, ULONG d, ULONG o, void *ea, ULONG el)
{
    seen(__builtin_return_address(0), 0, "NtCreateFile");
    return t_create(h, a, oa, io, al, at, sh, d, o, ea, el);
}
static NTSTATUS WINAPI h_read(HANDLE h, HANDLE ev, void *apc, void *ctx, void *io, void *buf, ULONG len, LARGE_INTEGER *off, ULONG *key)
{
    seen(__builtin_return_address(0), 1, "NtReadFile");
    return t_read(h, ev, apc, ctx, io, buf, len, off, key);
}
static NTSTATUS WINAPI h_write(HANDLE h, HANDLE ev, void *apc, void *ctx, void *io, void *buf, ULONG len, LARGE_INTEGER *off, ULONG *key)
{
    seen(__builtin_return_address(0), 2, "NtWriteFile");
    return t_write(h, ev, apc, ctx, io, buf, len, off, key);
}
static NTSTATUS WINAPI h_close(HANDLE h)
{
    seen(__builtin_return_address(0), 3, "NtClose");
    return t_close(h);
}
static NTSTATUS WINAPI h_qif(HANDLE h, void *io, void *buf, ULONG len, ULONG cls)
{
    seen(__builtin_return_address(0), 4, "NtQueryInformationFile");
    return t_qif(h, io, buf, len, cls);
}
static NTSTATUS WINAPI h_sif(HANDLE h, void *io, void *buf, ULONG len, ULONG cls)
{
    seen(__builtin_return_address(0), 5, "NtSetInformationFile");
    return t_sif(h, io, buf, len, cls);
}
static NTSTATUS WINAPI h_flush(HANDLE h, void *io)
{
    seen(__builtin_return_address(0), 6, "NtFlushBuffersFile");
    return t_flush(h, io);
}
static NTSTATUS WINAPI h_fsctl(HANDLE h, HANDLE ev, void *apc, void *ctx, void *io, ULONG code, void *in, ULONG inl, void *out, ULONG outl)
{
    seen(__builtin_return_address(0), 7, "NtFsControlFile");
    return t_fsctl(h, ev, apc, ctx, io, code, in, inl, out, outl);
}

/* whole instructions covering >= need bytes of the known export heads (syscall stubs, builtin thunks) */
static size_t head_len(const BYTE *p, size_t need)
{
    size_t n = 0;
    while (n < need) {
        const BYTE *q = p + n;
        if (q[0] == 0x4C && q[1] == 0x8B && q[2] == 0xD1) n += 3;        /* mov r10, rcx */
        else if (q[0] == 0x48 && q[1] == 0x8B && q[2] >= 0xC0) n += 3;   /* mov r64, r64 */
        else if (q[0] == 0x8B && q[1] >= 0xC0) n += 2;                   /* mov r32, r32 */
        else if (q[0] == 0xB8) n += 5;                                   /* mov eax, imm32 */
        else if (q[0] == 0x90) n += 1;
        else return 0;
    }
    return n;
}

typedef struct { const char *name; void *hook; void **tramp; BYTE *fn; BYTE saved[16]; size_t len; } HOOK;
static HOOK hooks[] = {
    { "NtCreateFile", (void *)h_create, (void **)&t_create },
    { "NtReadFile", (void *)h_read, (void **)&t_read },
    { "NtWriteFile", (void *)h_write, (void **)&t_write },
    { "NtClose", (void *)h_close, (void **)&t_close },
    { "NtQueryInformationFile", (void *)h_qif, (void **)&t_qif },
    { "NtSetInformationFile", (void *)h_sif, (void **)&t_sif },
    { "NtFlushBuffersFile", (void *)h_flush, (void **)&t_flush },
    { "NtFsControlFile", (void *)h_fsctl, (void **)&t_fsctl },
};
#define NHOOKS (sizeof hooks / sizeof hooks[0])

static BYTE *put_jmp(BYTE *at, const void *to)
{
#ifdef _WIN64
    at[0] = 0xFF; at[1] = 0x25; memset(at + 2, 0, 4); memcpy(at + 6, &to, 8);   /* jmp [rip]; dq to */
    return at + 14;
#else
    int32_t rel = (int32_t)((uintptr_t)to - ((uintptr_t)at + 5));
    at[0] = 0xE9; memcpy(at + 1, &rel, 4);
    return at + 5;
#endif
}

/* x64: Denuvo's "90 E9 rel32" to a relay page within rel32 reach of ntdll; i386: E9 rel32 to the hook */
static int install(HMODULE nt)
{
#ifdef _WIN64
    IMAGE_NT_HEADERS *nth = (IMAGE_NT_HEADERS *)((BYTE *)nt + ((IMAGE_DOS_HEADER *)nt)->e_lfanew);
    ULONG_PTR hint = ((ULONG_PTR)nt + nth->OptionalHeader.SizeOfImage + 0xFFFF) & ~(ULONG_PTR)0xFFFF;
    BYTE *page = NULL;
    for (int i = 0; i < 4096 && !page; i++, hint += 0x10000)
        page = VirtualAlloc((void *)hint, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    const size_t pre = 1;
#else
    BYTE *page = VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    const size_t pre = 0;
#endif
    if (!page) { printf("FAIL: no hook page\n"); return 0; }
    for (size_t i = 0; i < NHOOKS; i++) {
        HOOK *k = &hooks[i];
        BYTE *slot = page + i * 64, *relay = slot + 32;
        k->fn = (BYTE *)GetProcAddress(nt, k->name);
        hook_fn[i] = k->fn;
        k->len = k->fn ? head_len(k->fn, pre + 5) : 0;
        if (!k->len) { printf("FAIL %s: unknown head\n", k->name); return 0; }
        memcpy(slot, k->fn, k->len);   /* trampoline: the moved instructions + a jump back past them */
        put_jmp(slot + k->len, k->fn + k->len);
        *k->tramp = slot;
#ifdef _WIN64
        put_jmp(relay, k->hook);
        const BYTE *target = relay;
#else
        (void)relay;
        const BYTE *target = k->hook;
#endif
        int64_t rel = (int64_t)(uintptr_t)target - (int64_t)((uintptr_t)k->fn + pre + 5);
        if (rel < INT32_MIN || rel > INT32_MAX) { printf("FAIL %s: relay out of reach\n", k->name); return 0; }
        int32_t r32 = (int32_t)rel;
        DWORD old = 0, tmp;
        if (!VirtualProtect(k->fn, k->len, PAGE_EXECUTE_READWRITE, &old)) { printf("FAIL %s: VirtualProtect\n", k->name); return 0; }
        memcpy(k->saved, k->fn, k->len);
        BYTE patch[16];
        memset(patch, 0x90, sizeof patch);
        patch[pre] = 0xE9;
        memcpy(patch + pre + 1, &r32, 4);
        memcpy(k->fn, patch, k->len);
        VirtualProtect(k->fn, k->len, old, &tmp);
        FlushInstructionCache(GetCurrentProcess(), k->fn, k->len);
    }
    return 1;
}

/* threads that call Win32 APIs reaching different hooked exports at once, from a common start: the first calls race
 * to claim kernelbase's import slots (each hook checks its slot holds its own export) */
enum { RACE_THREADS = 4, RACE_ROUNDS = 200 };
static HANDLE race_go;
static WCHAR race_path[MAX_PATH];
static volatile LONG race_fail;
static DWORD WINAPI race(void *arg)
{
    int kind = (int)(intptr_t)arg;
    HANDLE h = CreateFileW(race_path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) { InterlockedIncrement(&race_fail); return 0; }
    WaitForSingleObject(race_go, INFINITE);
    for (int i = 0; i < RACE_ROUNDS; i++) {
        char b[8];
        DWORD n = 0;
        LARGE_INTEGER sz;
        OVERLAPPED ov;
        memset(&ov, 0, sizeof ov);
        BOOL ok = TRUE;
        if (kind == 0) {   /* NtCreateFile, NtClose */
            HANDLE o = CreateFileW(race_path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
                                   FILE_ATTRIBUTE_NORMAL, NULL);
            ok = o != INVALID_HANDLE_VALUE && CloseHandle(o);
        } else if (kind == 1) ok = ReadFile(h, b, sizeof b, &n, &ov) && n == sizeof b;   /* NtReadFile */
        else if (kind == 2) ok = GetFileSizeEx(h, &sz) && sz.QuadPart == 8;              /* NtQueryInformationFile */
        else ok = FlushFileBuffers(h);                                                    /* NtFlushBuffersFile */
        if (!ok) InterlockedIncrement(&race_fail);
    }
    CloseHandle(h);
    return 0;
}
static int race_all(void)
{
    HANDLE f = CreateFileW(race_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD n = 0;
    if (f == INVALID_HANDLE_VALUE || !WriteFile(f, "01234567", 8, &n, NULL) || !CloseHandle(f)) return 0;
    race_go = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE t[RACE_THREADS];
    for (int i = 0; i < RACE_THREADS; i++) t[i] = CreateThread(NULL, 0, race, (void *)(intptr_t)i, 0, NULL);
    Sleep(50);   /* (each has opened its handle and waits) */
    SetEvent(race_go);
    WaitForMultipleObjects(RACE_THREADS, t, TRUE, INFINITE);
    for (int i = 0; i < RACE_THREADS; i++) CloseHandle(t[i]);
    CloseHandle(race_go);
    return 1;
}

static void uninstall(void)
{
    for (size_t i = 0; i < NHOOKS; i++) {
        HOOK *k = &hooks[i];
        DWORD old = 0, tmp;
        if (!k->len || !VirtualProtect(k->fn, k->len, PAGE_EXECUTE_READWRITE, &old)) continue;
        memcpy(k->fn, k->saved, k->len);
        VirtualProtect(k->fn, k->len, old, &tmp);
        FlushInstructionCache(GetCurrentProcess(), k->fn, k->len);
    }
}

int main(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    kb = GetModuleHandleW(L"kernelbase.dll");
    exe = GetModuleHandleW(NULL);
#ifdef _WIN64
    for (int x = 0; x < 10; x++)
        for (int b = 0; b < 16; b++) g_xmm[x][b] = (uint8_t)(0xA0 + x * 16 + b);
#endif
    WCHAR dir[MAX_PATH], path[MAX_PATH], missing[MAX_PATH];
    char patha[MAX_PATH], missinga[MAX_PATH];
    DWORD dn = GetTempPathW(MAX_PATH, dir);
    CHECK(dn && dn < MAX_PATH - 48);
    wsprintfW(path, L"%swave1050_kb_%lu.tmp", dir, GetCurrentProcessId());
    wsprintfW(missing, L"%swave1050_kb_missing_%lu.tmp", dir, GetCurrentProcessId());
    WideCharToMultiByte(CP_ACP, 0, path, -1, patha, sizeof patha, NULL, NULL);
    WideCharToMultiByte(CP_ACP, 0, missing, -1, missinga, sizeof missinga, NULL, NULL);
    CHECK(nt && kb && exe);
    wsprintfW(race_path, L"%swave1050_kb_race_%lu.tmp", dir, GetCurrentProcessId());
    if (!nt || !kb || !exe || !install(nt)) { printf("WAVE_1050 FAILED\n"); return 1; }
    /* from here to uninstall() no output: printing writes through the hooks */
    int line = 0;
#define QCHECK(c) do { if (!(c) && !line) { line = __LINE__; fails++; } } while (0)

    /* first: threads racing into different hooked exports (none called through kernelbase before) */
    QCHECK(race_all());
    QCHECK(race_fail == 0);

    /* success: create, write, flush, size, seek, read back, query, FSCTL, close; CreateFileA reopens */
    static const char data[] = "kernelbase calls ntdll";
    HANDLE h = (HANDLE)CALL(CreateFileW, path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    QCHECK(h != INVALID_HANDLE_VALUE);
    DWORD n = 0;
    QCHECK(CALL(WriteFile, h, data, sizeof data, &n, NULL) && n == sizeof data);
    QCHECK(CALL(FlushFileBuffers, h));
    LARGE_INTEGER sz = {{0}}, zero = {{0}}, pos = {{0}};
    QCHECK(CALL(GetFileSizeEx, h, &sz) && sz.QuadPart == sizeof data);
    pos.QuadPart = -1;
    QCHECK(CALL(SetFilePointerEx, h, LI(zero), &pos, FILE_BEGIN) && pos.QuadPart == 0);
    char buf[64] = {0};
    n = 0;
    QCHECK(CALL(ReadFile, h, buf, sizeof buf, &n, NULL) && n == sizeof data && !memcmp(buf, data, sizeof data));
    BY_HANDLE_FILE_INFORMATION fi;
    memset(&fi, 0, sizeof fi);
    QCHECK(CALL(GetFileInformationByHandle, h, &fi) && fi.nFileSizeLow == sizeof data);
    USHORT fmt = 0xFFFF;
    DWORD got = 0;
    QCHECK(CALL(DeviceIoControl, h, FSCTL_GET_COMPRESSION, NULL, 0, &fmt, sizeof fmt, &got, NULL) && got == sizeof fmt && fmt != 0xFFFF);
    /* failure: STATUS_BUFFER_TOO_SMALL back through the hook */
    SetLastError(0);
    QCHECK(!CALL(DeviceIoControl, h, FSCTL_GET_COMPRESSION, NULL, 0, &fmt, 1, &got, NULL) && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
    QCHECK(CALL(CloseHandle, h));
    h = (HANDLE)CALL(CreateFileA, patha, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    QCHECK(h != INVALID_HANDLE_VALUE);
    QCHECK(CALL(CloseHandle, h));

    /* failure: a missing file's status comes back through the hook, W and A */
    SetLastError(0);
    QCHECK((HANDLE)CALL(CreateFileW, missing, GENERIC_READ, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL) == INVALID_HANDLE_VALUE
           && GetLastError() == ERROR_FILE_NOT_FOUND);
    SetLastError(0);
    QCHECK((HANDLE)CALL(CreateFileA, missinga, GENERIC_READ, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL) == INVALID_HANDLE_VALUE
           && GetLastError() == ERROR_FILE_NOT_FOUND);

    /* misuse: a handle that is not open */
    HANDLE dead = NULL;
    QCHECK(DuplicateHandle(GetCurrentProcess(), GetCurrentProcess(), GetCurrentProcess(), &dead, 0, FALSE, DUPLICATE_SAME_ACCESS));
    QCHECK(CALL(CloseHandle, dead));
    SetLastError(0);
    QCHECK(!CALL(CloseHandle, dead) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0);
    QCHECK(!CALL(ReadFile, dead, buf, sizeof buf, &n, NULL) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0);
    QCHECK(!CALL(WriteFile, dead, data, sizeof data, &n, NULL) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0);
    QCHECK(!CALL(GetFileSizeEx, dead, &sz) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0);
    QCHECK(!CALL(SetFilePointerEx, dead, LI(zero), &pos, FILE_BEGIN) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0);
    QCHECK(!CALL(FlushFileBuffers, dead) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0);
    QCHECK(!CALL(GetFileInformationByHandle, dead, &fi) && GetLastError() == ERROR_INVALID_HANDLE);

    uninstall();
    if (line) printf("FAIL line %d (gle=%lu)\n", line, GetLastError());
    static const char *const names[8] = { "NtCreateFile", "NtReadFile", "NtWriteFile", "NtClose", "NtQueryInformationFile",
                                          "NtSetInformationFile", "NtFlushBuffersFile", "NtFsControlFile" };
    for (int k = 0; k < 8; k++)
        if (!n_hook[k]) { printf("FAIL: the Win32 calls never reached the %s hook\n", names[k]); fails++; }
    if (n_bad) printf("FAIL: %ld bad hook calls, first: %s\n", (long)n_bad, bad_msg);
    CHECK(n_bad == 0);
#ifdef _WIN64
    CHECK(n_strict >= 16);   /* every hook frame of a CALL unwound into regcall with its registers */
    CHECK(g_clobbered == 0);
    if (n_strict < 16 || g_clobbered) printf("strict walks %ld, clobbered registers %ld\n", (long)n_strict, (long)g_clobbered);
#endif
    CHECK(DeleteFileW(path));
    CHECK(DeleteFileW(race_path));
    if (fails) { printf("WAVE_1050 FAILED (%d)\n", fails); return 1; }
    printf("WAVE_1050 OK\n");
    return 0;
}
