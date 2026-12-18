/* Wave 1210 (AoE3:DE + ARC Raiders round-2 live-code diagnostics under TITANIA_DEBUG=1):
 *  1. dump_caller_code (x86_64): inside a forward 0xCC-preceded function dump, scans for
 *     `E8 rel32; 84 C0 (test al, al); 74/75 or 0F 84/85` boolean-init calls and safely dumps
 *     up to 4 unique readable executable targets (`caller bool-callee <name> [@0x... +0..+0x600]:`)
 *     without faulting or consuming adjacent PAGE_GUARD pages.
 *  2. log_icb_cold_branches (x86_64): tightens cold-branch dedup spacing to 0x6 and widens post-site
 *     dump to +0x20 (capturing back-to-back checks < 0x40 apart), detects RIP-relative global checks
 *     around each site, logs live global values (`icb global`), and scans in-module executable
 *     sections for RIP-relative writers (`icb global-writer`) with 64-byte context dumps. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <windows.h>

static int g_fails;

static __attribute__((noinline)) void show_with_spilled(const void *entry, const char *title)
{
    const void *volatile spilled = entry;
    int r = MessageBoxA(NULL, "Initialization Failed", title, MB_OK);
    if (r != IDOK) { printf("FAIL: MessageBoxA(%s)=%d (%lu)\n", title, r, GetLastError()); g_fails++; }
    (void)spilled;
    __asm__ volatile("" ::: "memory");
}

#ifdef _WIN64
extern void ic_pass_stub(void);
extern void icb_helper(void *target);
extern char icb_helper_resume[];
extern void icb_outer(void *target);
extern void icb_writer_fn(uint64_t val);
__asm__(
    "  .data\n"
    "  .balign 8\n"
    "  .globl w1210_flag\nw1210_flag:\n  .byte 0x5a\n"
    "  .balign 8\n"
    "  .globl w1210_ptr\nw1210_ptr:\n  .quad 0x1210deadbeef0042\n"
    "  .text\n"
    "  .globl ic_pass_stub\nic_pass_stub:\n"
    "  jmpq *%r10\n"
    "  .globl icb_writer_fn\nicb_writer_fn:\n"
    "  movl $0x12107777, %eax\n"
    "  movb $1, w1210_flag(%rip)\n"
    "  movq %rcx, w1210_ptr(%rip)\n"
    "  ret\n"
    "  .globl icb_helper\n  .def icb_helper; .scl 2; .type 32; .endef\n  .seh_proc icb_helper\nicb_helper:\n"
    "  subq $0x28, %rsp\n  .seh_stackalloc 0x28\n  .seh_endprologue\n"
    "  call *%rcx\n"
    "  .globl icb_helper_resume\nicb_helper_resume:\n"
    "  addq $0x28, %rsp\n  ret\n  .seh_endproc\n"
    "  .globl icb_outer\n  .def icb_outer; .scl 2; .type 32; .endef\n  .seh_proc icb_outer\nicb_outer:\n"
    "  subq $0x28, %rsp\n  .seh_stackalloc 0x28\n  .seh_endprologue\n"
    /* Site 1: cmp byte [rip+w1210_flag], 1; jne icb_cold_block (always taken since w1210_flag=0x5a) */
    "  cmpb $1, w1210_flag(%rip)\n"
    "  .byte 0x0f, 0x85\n"
    "  .long icb_cold_block - (. + 4)\n"
    /* Site 2 (< 0x40 past site 1): mov rax, [rip+w1210_ptr]; test rax, rax; je icb_cold_block */
    "  movq w1210_ptr(%rip), %rax\n"
    "  testq %rax, %rax\n"
    "  .byte 0x0f, 0x84\n"
    "  .long icb_cold_block - (. + 4)\n"
    /* > 256 bytes of padding so both sites are outside the 256-byte tail dump before c.Rip */
    "  .rept 272\n  nop\n  .endr\n"
    "  addq $0x28, %rsp\n  ret\n"
    "icb_cold_block:\n"
    "  call icb_helper\n"
    "  addq $0x28, %rsp\n  ret\n  .seh_endproc\n");

static void *g_nonexec;
static volatile LONG g_veh_hits;

static LONG CALLBACK icb_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION &&
        ep->ExceptionRecord->NumberParameters >= 2 &&
        ep->ExceptionRecord->ExceptionInformation[0] == 8 &&
        ep->ExceptionRecord->ExceptionInformation[1] == (ULONG_PTR)g_nonexec) {
        InterlockedIncrement(&g_veh_hits);
        ep->ContextRecord->Rsp += 8;
        ep->ContextRecord->Rip = (DWORD64)(uintptr_t)icb_helper_resume;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void test_icb_globals_and_writers(void)
{
    void (*volatile keep_writer)(uint64_t) = icb_writer_fn;
    (void)keep_writer;

    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef LONG (WINAPI *ntsip_t)(HANDLE, int, void *, ULONG);
    ntsip_t pNtSIP = (ntsip_t)(void *)GetProcAddress(nt, "NtSetInformationProcess");
    if (!pNtSIP) { printf("FAIL: missing NtSetInformationProcess\n"); g_fails++; return; }

    g_nonexec = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!g_nonexec) { printf("FAIL: VirtualAlloc nonexec %lu\n", GetLastError()); g_fails++; return; }
    memset(g_nonexec, 0xC3, 16);

    void *veh = AddVectoredExceptionHandler(1, icb_veh);
    struct { ULONG Version; ULONG Reserved; void *Callback; } ic = { 0, 0, (void *)ic_pass_stub };
    LONG st = pNtSIP(GetCurrentProcess(), 40 /* ProcessInstrumentationCallback */, &ic, sizeof ic);
    if (st != 0) { printf("FAIL: set ICB st=0x%lx\n", (unsigned long)st); g_fails++; }

    icb_outer(g_nonexec);

    ic.Callback = NULL;
    pNtSIP(GetCurrentProcess(), 40, &ic, sizeof ic);
    RemoveVectoredExceptionHandler(veh);
    VirtualFree(g_nonexec, 0, MEM_RELEASE);
    g_nonexec = NULL;

    if (g_veh_hits != 1) { printf("FAIL: icb_veh_hits=%ld\n", (long)g_veh_hits); g_fails++; }
    printf("X64_CHECK 1\n");
}
#endif

static void write_rel32_call(uint8_t *at, const uint8_t *target)
{
    int32_t rel = (int32_t)((intptr_t)target - (intptr_t)(at + 5));
    at[0] = 0xE8;
    memcpy(at + 1, &rel, 4);
}

int main(void)
{
    /* 1. AoE3:DE bool-callee dump from 0xCC-preceded caller + PAGE_GUARD preservation */
    uint8_t *mem = (uint8_t *)VirtualAlloc(NULL, 3 * 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!mem) { printf("FAIL: VirtualAlloc %lu\n", GetLastError()); return 1; }

    uint8_t *page1 = mem + 4096;
    uint8_t *caller = page1 + 0x10;
    uint8_t *callee1 = page1 + 0x400;
    uint8_t *callee2 = page1 + 0xF00; /* crosses into upper PAGE_GUARD at mem + 8192 */
    uint8_t *guard_target = mem + 0x10; /* inside lower PAGE_GUARD */

    page1[0x0F] = 0xCC;
    /* Call 1: E8 rel32(callee1); test al, al; je +2 */
    size_t off = 0;
    write_rel32_call(caller + off, callee1); off += 5;
    caller[off++] = 0x84; caller[off++] = 0xC0; caller[off++] = 0x74; caller[off++] = 0x02;
    /* Duplicate call to callee1 (must deduplicate) */
    write_rel32_call(caller + off, callee1); off += 5;
    caller[off++] = 0x84; caller[off++] = 0xC0; caller[off++] = 0x75; caller[off++] = 0x00;
    /* Call 2: E8 rel32(callee2); test al, al; jne rel32(0) */
    write_rel32_call(caller + off, callee2); off += 5;
    caller[off++] = 0x84; caller[off++] = 0xC0;
    caller[off++] = 0x0F; caller[off++] = 0x85;
    memset(caller + off, 0, 4); off += 4;
    /* Call 3: target inside lower PAGE_GUARD (must skip without consuming PAGE_GUARD) */
    write_rel32_call(caller + off, guard_target); off += 5;
    caller[off++] = 0x84; caller[off++] = 0xC0; caller[off++] = 0x74; caller[off++] = 0x00;
    caller[off++] = 0xC3;

    static const uint8_t sig1a[8] = { 0xc1, 0xca, 0x11, 0xee, 0x12, 0x10, 0xaa, 0x55 };
    static const uint8_t sig1b[8] = { 0xc1, 0xca, 0x11, 0xee, 0x12, 0x10, 0xbb, 0x66 };
    static const uint8_t sig2[8]  = { 0xc2, 0xca, 0x11, 0xee, 0x12, 0x10, 0xcc, 0x77 };
    memcpy(callee1 + 0x20, sig1a, sizeof sig1a);
    memcpy(callee1 + 0x5E0, sig1b, sizeof sig1b);
    memcpy(callee2 + 0xE0, sig2, sizeof sig2);
    FlushInstructionCache(GetCurrentProcess(), page1, 4096);

    DWORD old = 0;
    if (!VirtualProtect(mem, 4096, PAGE_EXECUTE_READWRITE | PAGE_GUARD, &old) ||
        !VirtualProtect(mem + 8192, 4096, PAGE_READWRITE | PAGE_GUARD, &old)) {
        printf("FAIL: VirtualProtect PAGE_GUARD %lu\n", GetLastError());
        VirtualFree(mem, 0, MEM_RELEASE);
        return 1;
    }

    show_with_spilled(caller, "wave1210_bool_callee");

    MEMORY_BASIC_INFORMATION mbi0 = {0}, mbi2 = {0};
    if (!VirtualQuery(mem, &mbi0, sizeof mbi0) || !(mbi0.Protect & PAGE_GUARD)) {
        printf("FAIL: lower PAGE_GUARD consumed (protect=0x%lx)\n", (unsigned long)mbi0.Protect);
        g_fails++;
    }
    if (!VirtualQuery(mem + 8192, &mbi2, sizeof mbi2) || !(mbi2.Protect & PAGE_GUARD)) {
        printf("FAIL: upper PAGE_GUARD consumed (protect=0x%lx)\n", (unsigned long)mbi2.Protect);
        g_fails++;
    }
    VirtualFree(mem, 0, MEM_RELEASE);

    /* 2. ARC Raiders: x86_64 back-to-back cold branches + RIP-global value + writer scan */
#ifdef _WIN64
    test_icb_globals_and_writers();
#endif

    if (g_fails) { printf("WAVE_1210 FAILED (%d)\n", g_fails); return 1; }
    printf("WAVE_1210 RAN\n");
    return 0;
}
