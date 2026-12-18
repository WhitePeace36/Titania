/* Wave 1124 (ARC Raiders runtime.dll NtCreateFile hook parity):
 * 1. x64 kernelbase.dll has a real read-only .rdata IMAGE_DIRECTORY_ENTRY_IMPORT (ntdll.dll) +
 *    IMAGE_DIRECTORY_ENTRY_IAT (resolved to ntdll.dll!Nt* exports, PAGE_READONLY, MEM_IMAGE) with .rsrc intact.
 * 2. Calling kernel32!CreateFileW with an inline hook on ntdll!NtCreateFile runs tt_ntb_bridge on a per-thread
 *    host bridge stack and switches rsp back to the guest stack inside kernelbase!kb_ntcall before "FF 15 [iat]":
 *    - Raw guest-stack scan [hook_rsp .. caller_rsp] finds ZERO non-PE / host-ELF code pointers.
 *    - kb_ntcall's return address is preceded by FF 15 [rip+disp32] targeting a PAGE_READONLY slot inside
 *      kernelbase.dll's IMAGE_DIRECTORY_ENTRY_IAT matching IMAGE_DIRECTORY_ENTRY_IMPORT ("ntdll.dll" -> NtCreateFile).
 *    - RtlVirtualUnwind walks hook -> kernelbase -> Win32 caller with exact caller rsp and non-volatile GP + XMM6-15.
 *    - NtCreateFile pointer params (FileHandle, ObjectAttributes, ObjectAttributes->ObjectName, IoStatusBlock) live
 *      inside guest stack bounds [TEB.StackLimit .. TEB.StackBase] (not on any host stack).
 *    - Nested re-entrant CreateFileW/CloseHandle inside the hook AND SEH exception thrown inside the hook (caught
 *      both in the outer Win32 caller and inside an outer hook) unwind cleanly without corrupting the bridge watermark.
 *    - Worker threads lazily allocate and cleanly free their bridge stack on exit. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <windows.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (gle=%lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)

typedef LONG NTSTATUS;
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } USTR;
typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    USTR *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} OA;
typedef NTSTATUS (WINAPI *nt_create_t)(HANDLE *, ACCESS_MASK, OA *, void *, LARGE_INTEGER *, ULONG, ULONG, ULONG, ULONG, void *, ULONG);
typedef NTSTATUS (WINAPI *nt_close_t)(HANDLE);

static nt_create_t orig_create;
static nt_close_t orig_close;
static BYTE *fn_create, *fn_close;
static BYTE saved_create[16], saved_close[16];
static size_t len_create, len_close;
static HMODULE g_kb, g_nt, g_exe;
static WCHAR g_path1[MAX_PATH], g_path2[MAX_PATH];

static volatile LONG g_create_hits, g_close_hits, g_reent_hits;
static volatile LONG g_bad;
static char g_bad_msg[256];
static volatile int g_mode; /* 0 = normal, 1 = re-entrant CreateFileW, 2 = raise SEH, 3 = nested SEH, 4 = interleaved fiber A/B */
static void *g_fib_a, *g_fib_b;
#ifdef _WIN64
static volatile LONG g_fib_b_done, g_finally_ran;
#endif
static DWORD g_tls_depth = TLS_OUT_OF_INDEXES;
static int depth_get(void) { return g_tls_depth != TLS_OUT_OF_INDEXES ? (int)(intptr_t)TlsGetValue(g_tls_depth) : 0; }
static void depth_set(int d) { if (g_tls_depth != TLS_OUT_OF_INDEXES) TlsSetValue(g_tls_depth, (void *)(intptr_t)d); }

static void fail_hook(const char *why, const void *a, const void *b)
{
    if (InterlockedIncrement(&g_bad) == 1)
        snprintf(g_bad_msg, sizeof g_bad_msg, "%s (%p, %p)", why, a, b);
}

#ifdef _WIN64
static int in_module(HMODULE mod, DWORD64 pc)
{
    IMAGE_NT_HEADERS *nth = (IMAGE_NT_HEADERS *)((BYTE *)mod + ((IMAGE_DOS_HEADER *)mod)->e_lfanew);
    return pc >= (DWORD64)mod && pc < (DWORD64)mod + nth->OptionalHeader.SizeOfImage;
}

/* regcall(fn, args[8]): invokes fn with known non-volatile GP + XMM6-15 registers and records caller RSP */
extern uintptr_t regcall(const void *fn, const uintptr_t *a);
extern char regcall_ret[];
uint64_t g_call_rsp;
LONG g_clobbered;
uint64_t g_regs[8] = {
    0x1122334400001001ull, 0x1122334400001002ull, 0x1122334400001003ull, 0x1122334400001004ull,
    0x1122334400001005ull, 0x1122334400001006ull, 0x1122334400001007ull, 0x1122334400001008ull,
};
uint8_t g_xmm[10][16];
#define RSET(r, i) "  movq g_regs+" #i "*8(%rip), %" #r "\n"
#define RCMP(r, i) "  cmpq g_regs+" #i "*8(%rip), %" #r "\n  setne %r11b\n  movzbl %r11b, %r11d\n  addl %r11d, %ecx\n"
#define XSET(n)    "  movdqu g_xmm+(" #n "-6)*16(%rip), %xmm" #n "\n"
#define XCMP(n)    "  movdqu g_xmm+(" #n "-6)*16(%rip), %xmm0\n  pcmpeqb %xmm" #n ", %xmm0\n  pmovmskb %xmm0, %edx\n" \
                   "  cmpl $0xffff, %edx\n  setne %r11b\n  movzbl %r11b, %r11d\n  addl %r11d, %ecx\n"
#define XSV(n, o)  "  movaps %xmm" #n ", " #o "(%rsp)\n  .seh_savexmm %xmm" #n ", " #o "\n"
#define XLD(n, o)  "  movaps " #o "(%rsp), %xmm" #n "\n"
__asm__(
    "  .text\n  .globl regcall\n  .def regcall; .scl 2; .type 32; .endef\n  .seh_proc regcall\nregcall:\n"
    "  pushq %rbp\n  .seh_pushreg %rbp\n  pushq %rbx\n  .seh_pushreg %rbx\n  pushq %rsi\n  .seh_pushreg %rsi\n"
    "  pushq %rdi\n  .seh_pushreg %rdi\n  pushq %r12\n  .seh_pushreg %r12\n  pushq %r13\n  .seh_pushreg %r13\n"
    "  pushq %r14\n  .seh_pushreg %r14\n  pushq %r15\n  .seh_pushreg %r15\n  subq $0xe8, %rsp\n  .seh_stackalloc 0xe8\n"
    XSV(6, 0x40) XSV(7, 0x50) XSV(8, 0x60) XSV(9, 0x70) XSV(10, 0x80)
    XSV(11, 0x90) XSV(12, 0xa0) XSV(13, 0xb0) XSV(14, 0xc0) XSV(15, 0xd0)
    "  .seh_endprologue\n"
    "  movq %rcx, %rax\n  movq %rdx, %r10\n"
    "  movq 0x20(%r10), %r11\n  movq %r11, 0x20(%rsp)\n  movq 0x28(%r10), %r11\n  movq %r11, 0x28(%rsp)\n"
    "  movq 0x30(%r10), %r11\n  movq %r11, 0x30(%rsp)\n  movq 0x38(%r10), %r11\n  movq %r11, 0x38(%rsp)\n"
    "  movq (%r10), %rcx\n  movq 8(%r10), %rdx\n  movq 0x10(%r10), %r8\n  movq 0x18(%r10), %r9\n"
    RSET(rbx, 0) RSET(rbp, 1) RSET(rsi, 2) RSET(rdi, 3) RSET(r12, 4) RSET(r13, 5) RSET(r14, 6) RSET(r15, 7)
    XSET(6) XSET(7) XSET(8) XSET(9) XSET(10) XSET(11) XSET(12) XSET(13) XSET(14) XSET(15)
    "  movq %rsp, g_call_rsp(%rip)\n"
    "  call *%rax\n"
    "  .globl regcall_ret\nregcall_ret:\n"
    "  movq %rax, 0xe0(%rsp)\n  xorl %ecx, %ecx\n"
    RCMP(rbx, 0) RCMP(rbp, 1) RCMP(rsi, 2) RCMP(rdi, 3) RCMP(r12, 4) RCMP(r13, 5) RCMP(r14, 6) RCMP(r15, 7)
    XCMP(6) XCMP(7) XCMP(8) XCMP(9) XCMP(10) XCMP(11) XCMP(12) XCMP(13) XCMP(14) XCMP(15)
    "  addl %ecx, g_clobbered(%rip)\n  movq 0xe0(%rsp), %rax\n"
    XLD(6, 0x40) XLD(7, 0x50) XLD(8, 0x60) XLD(9, 0x70) XLD(10, 0x80)
    XLD(11, 0x90) XLD(12, 0xa0) XLD(13, 0xb0) XLD(14, 0xc0) XLD(15, 0xd0)
    "  addq $0xe8, %rsp\n  popq %r15\n  popq %r14\n  popq %r13\n  popq %r12\n  popq %rdi\n  popq %rsi\n  popq %rbx\n  popq %rbp\n"
    "  ret\n  .seh_endproc\n");

static volatile DWORD g_caught_code;
__attribute__((used)) long CALLBACK seh_filter(EXCEPTION_POINTERS *e)
{
    if (e->ExceptionRecord->ExceptionCode == 0xE0001124u) {
        g_caught_code = e->ExceptionRecord->ExceptionCode;
        return EXCEPTION_EXECUTE_HANDLER;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
extern int seh_guard(void (*fn)(void));
__asm__(
    "  .text\n  .globl seh_guard\n  .def seh_guard; .scl 2; .type 32; .endef\n  .seh_proc seh_guard\nseh_guard:\n"
    "  subq $40, %rsp\n  .seh_stackalloc 40\n  .seh_endprologue\n"
    "sg_begin:\n  call *%rcx\n  nop\nsg_end:\n  xorl %eax, %eax\n  addq $40, %rsp\n  ret\n"
    "sg_except:\n  movl $1, %eax\n  addq $40, %rsp\n  ret\n"
    "  .seh_handler __C_specific_handler, @except, @unwind\n  .seh_handlerdata\n  .long 1\n"
    "  .rva sg_begin, sg_end, seh_filter, sg_except\n  .text\n  .seh_endproc\n");

/* Termination handler (__finally) invoked during RtlUnwindEx out of hook_create:
 * exercises unwind_calls_left -> tt_ntb_frames_left BEFORE __finally runs by issuing a CreateFileW inside __finally. */
__attribute__((used)) void CALLBACK finally_cb(BOOLEAN abnormal, void *frame)
{
    (void)frame;
    if (abnormal) {
        int saved_mode = g_mode;
        g_mode = 0;
        HANDLE hf = CreateFileW(g_path1, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            CloseHandle(hf);
            InterlockedIncrement(&g_finally_ran);
        } else {
            fail_hook("CreateFileW inside __finally failed", NULL, NULL);
        }
        g_mode = saved_mode;
    }
}
extern void seh_finally_call(void (*fn)(void));
__asm__(
    "  .text\n  .globl seh_finally_call\n  .def seh_finally_call; .scl 2; .type 32; .endef\n  .seh_proc seh_finally_call\nseh_finally_call:\n"
    "  subq $40, %rsp\n  .seh_stackalloc 40\n  .seh_endprologue\n"
    "sf_begin:\n  call *%rcx\n  nop\nsf_end:\n  addq $40, %rsp\n  ret\n"
    "  .seh_handler __C_specific_handler, @unwind\n  .seh_handlerdata\n  .long 1\n"
    "  .rva sf_begin, sf_end, finally_cb\n  .long 0\n  .text\n  .seh_endproc\n");

static volatile DWORD g_strict_tid;
static volatile LONG g_strict_ok;

/* Verify kernelbase.dll's read-only .rdata IMAGE_DIRECTORY_ENTRY_IMPORT + IMAGE_DIRECTORY_ENTRY_IAT */
static void verify_kb_import_iat(const void *slot_ptr, const char *expect_name, const void *expect_fn)
{
    BYTE *base = (BYTE *)g_kb;
    IMAGE_NT_HEADERS *nth = (IMAGE_NT_HEADERS *)(base + ((IMAGE_DOS_HEADER *)base)->e_lfanew);
    IMAGE_DATA_DIRECTORY imp_dir = nth->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    IMAGE_DATA_DIRECTORY iat_dir = nth->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IAT];
    if (!imp_dir.VirtualAddress || !imp_dir.Size) { fail_hook("kernelbase DIR_IMPORT missing", g_kb, NULL); return; }
    if (!iat_dir.VirtualAddress || !iat_dir.Size) { fail_hook("kernelbase DIR_IAT missing", g_kb, NULL); return; }

    ULONG_PTR iat_lo = (ULONG_PTR)(base + iat_dir.VirtualAddress);
    ULONG_PTR iat_hi = iat_lo + iat_dir.Size;
    ULONG_PTR sp = (ULONG_PTR)slot_ptr;
    if (sp < iat_lo || sp + sizeof(void *) > iat_hi) {
        fail_hook("FF 15 slot outside kernelbase DIR_IAT", slot_ptr, (void *)iat_lo);
        return;
    }
    MEMORY_BASIC_INFORMATION mbi = {0};
    if (!VirtualQuery(slot_ptr, &mbi, sizeof mbi) || mbi.Type != MEM_IMAGE || (mbi.Protect & 0xFF) != PAGE_READONLY) {
        fail_hook("kernelbase IAT slot is not PAGE_READONLY MEM_IMAGE", slot_ptr, (void *)(uintptr_t)mbi.Protect);
        return;
    }
    if (*(void *const *)slot_ptr != expect_fn) {
        fail_hook("kernelbase IAT slot value mismatch", *(void *const *)slot_ptr, expect_fn);
        return;
    }

    /* Walk IMAGE_DIRECTORY_ENTRY_IMPORT to confirm ntdll.dll descriptor owns this IAT slot and names expect_name */
    IMAGE_IMPORT_DESCRIPTOR *desc = (IMAGE_IMPORT_DESCRIPTOR *)(base + imp_dir.VirtualAddress);
    int matched = 0;
    for (; desc->Name && desc->FirstThunk; desc++) {
        const char *dll = (const char *)(base + desc->Name);
        if (_stricmp(dll, "ntdll.dll") != 0) continue;
        ULONG_PTR ft = (ULONG_PTR)(base + desc->FirstThunk);
        if (sp < ft || ((sp - ft) % sizeof(void *)) != 0) continue;
        size_t idx = (sp - ft) / sizeof(void *);
        if (!desc->OriginalFirstThunk) { fail_hook("ntdll descriptor missing OriginalFirstThunk", desc, NULL); return; }
        ULONG_PTR *ilt = (ULONG_PTR *)(base + desc->OriginalFirstThunk);
        for (size_t i = 0; i <= idx; i++) {
            if (!ilt[i]) { fail_hook("ILT ended before slot index", (void *)idx, (void *)i); return; }
        }
        IMAGE_IMPORT_BY_NAME *ibn = (IMAGE_IMPORT_BY_NAME *)(base + ilt[idx]);
        if (strcmp((const char *)ibn->Name, expect_name) == 0) matched = 1;
        else fail_hook("ILT name mismatch at IAT slot", (const void *)ibn->Name, expect_name);
        break;
    }
    if (!matched) fail_hook("no ntdll.dll import descriptor matching IAT slot", slot_ptr, expect_name);
}

/* Inspect raw guest stack [hook_rsp .. caller_rsp], unwind hook -> kernelbase -> caller, and check FF 15 IAT */
static __attribute__((noinline)) void verify_hook_stack(void *ret, const char *expect_name, const void *expect_fn,
                                                        void *p_handle, OA *p_oa, void *p_iosb)
{
    NT_TIB *tib = (NT_TIB *)NtCurrentTeb();
    ULONG_PTR stk_lo = (ULONG_PTR)tib->StackLimit;
    ULONG_PTR stk_hi = (ULONG_PTR)tib->StackBase;

    /* 1. Verify NtCreateFile pointer params live on the guest stack [StackLimit .. StackBase] */
    if (p_handle && ((ULONG_PTR)p_handle < stk_lo || (ULONG_PTR)p_handle >= stk_hi))
        fail_hook("FileHandle param outside guest stack", p_handle, (void *)stk_lo);
    if (p_oa) {
        if ((ULONG_PTR)p_oa < stk_lo || (ULONG_PTR)p_oa >= stk_hi)
            fail_hook("ObjectAttributes param outside guest stack", p_oa, (void *)stk_lo);
        if (p_oa->ObjectName && ((ULONG_PTR)p_oa->ObjectName < stk_lo || (ULONG_PTR)p_oa->ObjectName >= stk_hi))
            fail_hook("ObjectName UNICODE_STRING outside guest stack", p_oa->ObjectName, (void *)stk_lo);
        if (p_oa->ObjectName && p_oa->ObjectName->Buffer) {
            MEMORY_BASIC_INFORMATION bmbi = {0};
            if (!VirtualQuery(p_oa->ObjectName->Buffer, &bmbi, sizeof bmbi) || bmbi.State != MEM_COMMIT)
                fail_hook("ObjectName->Buffer not guest-committed", p_oa->ObjectName->Buffer, NULL);
        }
    }
    if (p_iosb && ((ULONG_PTR)p_iosb < stk_lo || (ULONG_PTR)p_iosb >= stk_hi))
        fail_hook("IoStatusBlock param outside guest stack", p_iosb, (void *)stk_lo);

    /* 2. Decode FF 15 [rip + disp32] right before return address in kernelbase.dll */
    if (!in_module(g_kb, (DWORD64)ret)) { fail_hook("return address outside kernelbase", ret, g_kb); return; }
    const BYTE *r = (const BYTE *)ret;
    if (r[-6] != 0xFF || r[-5] != 0x15) { fail_hook("call site not FF 15", ret, (void *)(uintptr_t)r[-6]); return; }
    int32_t disp = 0;
    memcpy(&disp, r - 4, 4);
    const void *slot = r + disp;
    verify_kb_import_iat(slot, expect_name, expect_fn);

    /* 3. Unwind hook -> kernelbase -> Win32 caller via RtlVirtualUnwind and capture [kb_rsp .. caller_rsp] */
    CONTEXT c;
    RtlCaptureContext(&c);
    DWORD64 kb_rsp = 0, caller_rsp = 0;
    int own = 1, i;
    for (i = 0; i < 24; i++) {
        DWORD64 base = 0, frame = 0, sp = c.Rsp;
        void *hd = NULL;
        if (own && c.Rip == (DWORD64)ret) { own = 0; kb_rsp = c.Rsp; }
        if (!own && !in_module(g_kb, c.Rip)) { caller_rsp = c.Rsp; break; }
        PRUNTIME_FUNCTION rf = RtlLookupFunctionEntry(c.Rip, &base, NULL);
        if (!rf) { fail_hook("missing RUNTIME_FUNCTION during unwind", (void *)c.Rip, (void *)(intptr_t)i); return; }
        RtlVirtualUnwind(UNW_FLAG_NHANDLER, base, c.Rip, rf, &c, &hd, &frame, NULL);
        if (c.Rsp <= sp) { fail_hook("rsp did not advance during unwind", (void *)sp, (void *)c.Rsp); return; }
    }
    if (!kb_rsp || !caller_rsp || caller_rsp <= kb_rsp) {
        fail_hook("did not unwind cleanly through kernelbase", (void *)kb_rsp, (void *)caller_rsp);
        return;
    }

    /* 4. Raw guest-stack scan:
     *    - On strict regcall (caller's XMM6-15 and GP non-volatiles are known sentinels), scan the entire
     *      [kb_rsp .. caller_rsp) range for ZERO host ELF / non-VM / non-MEM_IMAGE executable pointers.
     *    - On arbitrary C callers (whose saved register record [caller_rsp - 0xf0 .. caller_rsp) holds their own
     *      callee-saved locals like the RWX hook trampoline `page` and live XMM constants), scan [kb_rsp .. caller_rsp - 0xf0)
     *      (kb_ntcall frame + guest scratch) and assert the rec+0xa0 pad slot is zero (no host/internal pointer). */
    int strict_top = (g_strict_tid == GetCurrentThreadId() && depth_get() == 1);
    ULONG_PTR scan_hi = (!strict_top && caller_rsp > kb_rsp + 0xf0) ? (caller_rsp - 0xf0) : caller_rsp;
    if (!strict_top && caller_rsp >= kb_rsp + 0xf0) {
        uint64_t pad = *(const uint64_t *)(caller_rsp - 0xf0 + 0xa0);
        if (pad != 0) {
            fail_hook("non-zero host/internal slot at rec+0xa0", (void *)(uintptr_t)pad, (void *)(caller_rsp - 0xf0 + 0xa0));
            return;
        }
    }
    for (ULONG_PTR p = kb_rsp; p < scan_hi; p += 8) {
        uint64_t val = *(const uint64_t *)p;
        if (val < 0x0000000100000000ULL || val >= 0x0000800000000000ULL) continue; /* small ints / non-canonical XMM/SIMD data */
        /* Skip known regcall sentinel patterns (0x11223344... or 0xA0..0xFF XMM patterns) */
        if ((val >> 32) == 0x11223344u || (val >> 56) >= 0xA0u) continue;
        if (val >= stk_lo && val <= stk_hi) continue; /* valid guest stack pointer */
        HMODULE mod = NULL;
        if (GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                               (LPCWSTR)(uintptr_t)val, &mod) && mod)
            continue; /* valid loaded PE module address */
        MEMORY_BASIC_INFORMATION vm = {0};
        SIZE_T q = VirtualQuery((void *)(uintptr_t)val, &vm, sizeof vm);
        if (!q || vm.State == MEM_FREE) {
            /* Unrecognized canonical address not in Windows VM (e.g. Linux host ELF 0x55... / libc 0x7f...)! */
            fail_hook("host ELF / non-VM address leaked onto guest stack", (void *)(uintptr_t)val, (void *)p);
            return;
        }
        if ((vm.Protect & 0xF0u) && vm.Type != MEM_IMAGE) {
            fail_hook("non-MEM_IMAGE executable pointer on guest stack", (void *)(uintptr_t)val, (void *)p);
            return;
        }
    }

    /* 5. On top-level strict regcall, check exact caller Rip, Rsp, GP non-volatiles, and XMM6-15 */
    if (strict_top) {
        if (c.Rip != (DWORD64)regcall_ret || c.Rsp != g_call_rsp) {
            fail_hook("unwound caller Rip/Rsp mismatch", (void *)c.Rip, (void *)c.Rsp);
            return;
        }
        const DWORD64 got[8] = { c.Rbx, c.Rbp, c.Rsi, c.Rdi, c.R12, c.R13, c.R14, c.R15 };
        for (int k = 0; k < 8; k++)
            if (got[k] != g_regs[k]) { fail_hook("caller non-volatile GP mismatch", (void *)got[k], (void *)g_regs[k]); return; }
        for (int x = 0; x < 10; x++)
            if (memcmp(&(&c.Xmm6)[x], g_xmm[x], 16) != 0) { fail_hook("caller XMM6-15 mismatch", (void *)(intptr_t)(6 + x), NULL); return; }
        InterlockedIncrement(&g_strict_ok);
    }
}
#endif

#ifdef _WIN64
static void reent_throw_helper(void)
{
    HANDLE h = CreateFileW(g_path2, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
}
#endif

static NTSTATUS WINAPI hook_create(HANDLE *h, ACCESS_MASK a, OA *oa, void *io, LARGE_INTEGER *al,
                                   ULONG at, ULONG sh, ULONG d, ULONG o, void *ea, ULONG el)
{
    int my_depth = depth_get() + 1;
    depth_set(my_depth);
    InterlockedIncrement(&g_create_hits);
#ifdef _WIN64
    verify_hook_stack(__builtin_return_address(0), "NtCreateFile", fn_create, h, oa, io);
#endif
    if (g_mode == 1 && my_depth == 1) {
        /* Re-entrant CreateFileW + CloseHandle inside the hook */
        HANDLE h2 = CreateFileW(g_path2, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h2 != INVALID_HANDLE_VALUE) {
            InterlockedIncrement(&g_reent_hits);
            CloseHandle(h2);
        } else {
            fail_hook("re-entrant CreateFileW failed", NULL, NULL);
        }
    } else if (g_mode == 2) {
        depth_set(my_depth - 1);
        RaiseException(0xE0001124u, 0, 0, NULL);
    } else if (g_mode == 3 && my_depth == 1) {
#ifdef _WIN64
        /* Nested SEH: inner CreateFileW hook throws, outer hook catches via seh_guard and returns normally! */
        g_caught_code = 0;
        int caught = seh_guard(reent_throw_helper);
        if (!caught || g_caught_code != 0xE0001124u)
            fail_hook("nested SEH inside outer hook not caught", (void *)(intptr_t)caught, (void *)(uintptr_t)g_caught_code);
#endif
    } else if (g_mode == 3 && my_depth == 2) {
        depth_set(my_depth - 1);
        RaiseException(0xE0001124u, 0, 0, NULL);
    } else if (g_mode == 4 && g_fib_a && g_fib_b) {
        /* Interleaved fiber switch inside hook: A switches to B; B switches back to A while B's frame is live */
        void *cur = GetCurrentFiber();
        if (cur == g_fib_a) SwitchToFiber(g_fib_b);
        else if (cur == g_fib_b) SwitchToFiber(g_fib_a);
    }
    NTSTATUS st = orig_create(h, a, oa, io, al, at, sh, d, o, ea, el);
    depth_set(my_depth - 1);
    return st;
}

static NTSTATUS WINAPI hook_close(HANDLE h)
{
    int my_depth = depth_get() + 1;
    depth_set(my_depth);
    InterlockedIncrement(&g_close_hits);
#ifdef _WIN64
    verify_hook_stack(__builtin_return_address(0), "NtClose", fn_close, NULL, NULL, NULL);
#endif
    NTSTATUS st = orig_close(h);
    depth_set(my_depth - 1);
    return st;
}

static size_t head_len(const BYTE *p, size_t need)
{
    size_t n = 0;
    while (n < need) {
        const BYTE *q = p + n;
        if (q[0] == 0x4C && q[1] == 0x8B && q[2] == 0xD1) n += 3;
        else if (q[0] == 0x48 && q[1] == 0x8B && q[2] >= 0xC0) n += 3;
        else if (q[0] == 0x8B && q[1] >= 0xC0) n += 2;
        else if (q[0] == 0xB8) n += 5;
        else if (q[0] == 0x90) n += 1;
        else return 0;
    }
    return n;
}

static void put_jmp(BYTE *at, const void *to)
{
#ifdef _WIN64
    at[0] = 0xFF; at[1] = 0x25; memset(at + 2, 0, 4); memcpy(at + 6, &to, 8);
#else
    int32_t rel = (int32_t)((uintptr_t)to - ((uintptr_t)at + 5));
    at[0] = 0xE9; memcpy(at + 1, &rel, 4);
#endif
}

static int install_one(BYTE *page, int idx, const char *name, void *hook_fn, BYTE **out_fn, void **out_tramp, BYTE *saved, size_t *out_len)
{
    BYTE *fn = (BYTE *)GetProcAddress(g_nt, name);
    if (!fn) return 0;
#ifdef _WIN64
    const size_t pre = 1;
#else
    const size_t pre = 0;
#endif
    size_t len = head_len(fn, pre + 5);
    if (!len) return 0;
    BYTE *slot = page + idx * 64, *relay = slot + 32;
    memcpy(slot, fn, len);
    put_jmp(slot + len, fn + len);
    *out_fn = fn;
    *out_tramp = slot;
    *out_len = len;
#ifdef _WIN64
    put_jmp(relay, hook_fn);
    const BYTE *target = relay;
#else
    (void)relay;
    const BYTE *target = (const BYTE *)hook_fn;
#endif
    int64_t rel = (int64_t)(uintptr_t)target - (int64_t)((uintptr_t)fn + pre + 5);
    if (rel < INT32_MIN || rel > INT32_MAX) return 0;
    int32_t r32 = (int32_t)rel;
    DWORD old = 0, tmp = 0;
    if (!VirtualProtect(fn, len, PAGE_EXECUTE_READWRITE, &old)) return 0;
    memcpy(saved, fn, len);
    BYTE patch[16];
    memset(patch, 0x90, sizeof patch);
    patch[pre] = 0xE9;
    memcpy(patch + pre + 1, &r32, 4);
    memcpy(fn, patch, len);
    VirtualProtect(fn, len, old, &tmp);
    FlushInstructionCache(GetCurrentProcess(), fn, len);
    return 1;
}

static void uninstall_all(void)
{
    DWORD old = 0, tmp = 0;
    if (fn_create && len_create && VirtualProtect(fn_create, len_create, PAGE_EXECUTE_READWRITE, &old)) {
        memcpy(fn_create, saved_create, len_create);
        VirtualProtect(fn_create, len_create, old, &tmp);
        FlushInstructionCache(GetCurrentProcess(), fn_create, len_create);
    }
    if (fn_close && len_close && VirtualProtect(fn_close, len_close, PAGE_EXECUTE_READWRITE, &old)) {
        memcpy(fn_close, saved_close, len_close);
        VirtualProtect(fn_close, len_close, old, &tmp);
        FlushInstructionCache(GetCurrentProcess(), fn_close, len_close);
    }
}

#ifdef _WIN64
static void outer_throw_call(void)
{
    HANDLE h = CreateFileW(g_path1, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
}
static void outer_throw_with_finally(void)
{
    seh_finally_call(outer_throw_call);
}
static void WINAPI fiber_b_proc(void *param)
{
    (void)param;
    for (;;) {
        HANDLE hb = CreateFileW(g_path2, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hb != INVALID_HANDLE_VALUE) {
            CloseHandle(hb);
            InterlockedIncrement(&g_fib_b_done);
        } else {
            fail_hook("fiber B CreateFileW failed", NULL, NULL);
        }
        SwitchToFiber(g_fib_a);
    }
}
#endif

static DWORD WINAPI worker_thread(void *arg)
{
    (void)arg;
    /* Dirty the guest stack with a non-bridged Win32 call first */
    (void)GetTickCount();
    for (int i = 0; i < 16; i++) {
        HANDLE h = CreateFileW(g_path1, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                               NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h == INVALID_HANDLE_VALUE) return 1;
        if (!CloseHandle(h)) return 2;
    }
    return 0;
}

int main(void)
{
    g_nt = GetModuleHandleW(L"ntdll.dll");
    g_kb = GetModuleHandleW(L"kernelbase.dll");
    g_exe = GetModuleHandleW(NULL);
    g_tls_depth = TlsAlloc();
    CHECK(g_nt != NULL && g_kb != NULL && g_exe != NULL && g_tls_depth != TLS_OUT_OF_INDEXES);

    /* Verify kernelbase.dll's .rsrc RT_VERSION stays intact */
    CHECK(FindResourceW(g_kb, MAKEINTRESOURCEW(1), MAKEINTRESOURCEW(16)) != NULL);

    WCHAR tmpdir[MAX_PATH];
    CHECK(GetTempPathW(MAX_PATH, tmpdir) > 0);
    swprintf(g_path1, MAX_PATH, L"%swave_1124_a_%lu.tmp", tmpdir, GetCurrentProcessId());
    swprintf(g_path2, MAX_PATH, L"%swave_1124_b_%lu.tmp", tmpdir, GetCurrentProcessId());

#ifdef _WIN64
    for (int x = 0; x < 10; x++)
        for (int b = 0; b < 16; b++) g_xmm[x][b] = (uint8_t)(0xB0 + x * 7 + b);

    /* Allocate hook trampoline page within ±2 GiB of ntdll */
    IMAGE_NT_HEADERS *nth = (IMAGE_NT_HEADERS *)((BYTE *)g_nt + ((IMAGE_DOS_HEADER *)g_nt)->e_lfanew);
    ULONG_PTR hint = ((ULONG_PTR)g_nt + nth->OptionalHeader.SizeOfImage + 0xFFFF) & ~(ULONG_PTR)0xFFFF;
    BYTE *page = NULL;
    for (int i = 0; i < 4096 && !page; i++, hint += 0x10000)
        page = VirtualAlloc((void *)hint, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
#else
    BYTE *page = VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
#endif
    CHECK(page != NULL);
    if (!page) return 1;

    CHECK(install_one(page, 0, "NtCreateFile", (void *)hook_create, &fn_create, (void **)&orig_create, saved_create, &len_create));
    CHECK(install_one(page, 1, "NtClose", (void *)hook_close, &fn_close, (void **)&orig_close, saved_close, &len_close));

    /* Dirty guest stack below caller_rsp via non-bridged Win32 call before bridged CreateFileW */
    (void)GetTickCount();

    /* 1. Basic hooked CreateFileW + CloseHandle under strict regcall (raw stack scan + IAT + unwind + XMM6-15) */
    g_mode = 0;
#ifdef _WIN64
    g_strict_tid = GetCurrentThreadId();
    const uintptr_t cf_args[8] = {
        (uintptr_t)g_path1, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
        0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0, 0
    };
    HANDLE h = (HANDLE)regcall((const void *)CreateFileW, cf_args);
    g_strict_tid = 0;
    CHECK(h != INVALID_HANDLE_VALUE);
    CHECK(g_clobbered == 0);
    CHECK(g_strict_ok >= 1);
    if (h != INVALID_HANDLE_VALUE) {
        g_strict_tid = GetCurrentThreadId();
        const uintptr_t cl_args[8] = { (uintptr_t)h, 0, 0, 0, 0, 0, 0, 0 };
        BOOL ok = (BOOL)regcall((const void *)CloseHandle, cl_args);
        g_strict_tid = 0;
        CHECK(ok);
        CHECK(g_clobbered == 0);
    }
#else
    HANDLE h = CreateFileW(g_path1, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h != INVALID_HANDLE_VALUE);
    if (h != INVALID_HANDLE_VALUE) CHECK(CloseHandle(h));
#endif
    CHECK(g_create_hits >= 1);
    CHECK(g_close_hits >= 1);

    /* 2. Nested re-entrant CreateFileW + CloseHandle inside NtCreateFile hook */
    g_mode = 1;
    h = CreateFileW(g_path1, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                    NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h != INVALID_HANDLE_VALUE);
    if (h != INVALID_HANDLE_VALUE) CHECK(CloseHandle(h));
    CHECK(g_reent_hits == 1);

#ifdef _WIN64
    /* 3. SEH exception thrown inside NtCreateFile hook and caught in Win32 caller */
    g_mode = 2;
    g_caught_code = 0;
    CHECK(seh_guard(outer_throw_call) == 1);
    CHECK(g_caught_code == 0xE0001124u);

    /* 4. Nested SEH: inner hook throws, outer hook catches and returns normally */
    g_mode = 3;
    h = CreateFileW(g_path1, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                    NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h != INVALID_HANDLE_VALUE);
    if (h != INVALID_HANDLE_VALUE) CHECK(CloseHandle(h));

    /* 4b. SEH __finally termination handler running during unwind out of hook_create (unwind_calls_left) */
    g_mode = 2;
    g_caught_code = 0;
    g_finally_ran = 0;
    CHECK(seh_guard(outer_throw_with_finally) == 1);
    CHECK(g_caught_code == 0xE0001124u);
    CHECK(g_finally_ran == 1);

    /* 4c. Interleaved Fiber A / Fiber B switches inside hooked CreateFileW (tt_ntb_fiber_parked) */
    g_fib_a = ConvertThreadToFiber(NULL);
    g_fib_b = g_fib_a ? CreateFiber(0, fiber_b_proc, NULL) : NULL;
    CHECK(g_fib_a != NULL && g_fib_b != NULL);
    if (g_fib_a && g_fib_b) {
        g_fib_b_done = 0;
        for (int round = 0; round < 3; round++) {
            /* A enters CreateFileW -> hook switches to B -> B enters CreateFileW -> hook switches back to A */
            g_mode = 4;
            HANDLE ha = CreateFileW(g_path1, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                    NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            CHECK(ha != INVALID_HANDLE_VALUE);
            g_mode = 0;
            if (ha != INVALID_HANDLE_VALUE) CHECK(CloseHandle(ha));
            /* A runs another bridged call while B's tt_ntb_stack frame is still parked: must not clobber B */
            HANDLE ha2 = CreateFileW(g_path1, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                     NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            CHECK(ha2 != INVALID_HANDLE_VALUE);
            if (ha2 != INVALID_HANDLE_VALUE) CHECK(CloseHandle(ha2));
            /* Resume B so B finishes its parked CreateFileW and switches back to A */
            SwitchToFiber(g_fib_b);
        }
        CHECK(g_fib_b_done == 3);
        DeleteFiber(g_fib_b);
        g_fib_b = NULL;
        CHECK(ConvertFiberToThread());
        g_fib_a = NULL;
    }
#endif

    /* 5. Post-SEH normal calls (verify host bridge stack watermark restored cleanly) */
    g_mode = 0;
    for (int i = 0; i < 32; i++) {
        h = CreateFileW(g_path1, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                        NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(h != INVALID_HANDLE_VALUE);
        if (h != INVALID_HANDLE_VALUE) CHECK(CloseHandle(h));
    }

    /* 6. Worker threads lazily allocate + cleanly free host bridge stacks on exit */
    HANDLE th[4];
    for (int i = 0; i < 4; i++) {
        th[i] = CreateThread(NULL, 0, worker_thread, NULL, 0, NULL);
        CHECK(th[i] != NULL);
    }
    for (int i = 0; i < 4; i++) {
        if (th[i]) {
            CHECK(WaitForSingleObject(th[i], 10000) == WAIT_OBJECT_0);
            DWORD ec = 99;
            CHECK(GetExitCodeThread(th[i], &ec) && ec == 0);
            CloseHandle(th[i]);
        }
    }

    uninstall_all();
    DeleteFileW(g_path1);
    DeleteFileW(g_path2);
    VirtualFree(page, 0, MEM_RELEASE);
    if (g_tls_depth != TLS_OUT_OF_INDEXES) TlsFree(g_tls_depth);

    if (g_bad) {
        printf("FAIL inside hook (%ld): %s\n", g_bad, g_bad_msg);
        fails++;
    }
    if (fails) {
        printf("WAVE_1124 FAIL (%d)\n", fails);
        return 1;
    }
    printf("WAVE_1124 OK\n");
    return 0;
}
