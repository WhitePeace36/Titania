/* Wave 1205 (AoE3:DE, ARC Raiders, Black Ops 4 live-code & VM-walk diagnostics under TITANIA_DEBUG):
 *  1. AoE3:DE (dump_caller_code, x86_64 & i386): spilled function entry preceded by 0xCC padding dumps
 *     [addr .. addr + 0x600) forward (capturing bytes past +0x20), stops cleanly at an adjacent PAGE_GUARD
 *     without consuming PAGE_GUARD, and handles addr right after a lower PAGE_GUARD without consuming it.
 *  2. ARC Raiders (log_icb_fault, x86_64): when an execute AV goes through ProcessInstrumentationCallback,
 *     scans the caller function [fn_entry .. c.Rip) for relative branches (0F 8x rel32, E9 rel32, etc.)
 *     into the cold fail-fast block [c.Rip - 0x20 .. c.Rip) and dumps [site - 0x70 .. site + 0x10).
 *  3. Black Ops 4 (tt_trace_query_vm_ok, x86_64 & i386 under TITANIA_DEBUG=2): after exhausting the 200-entry
 *     normal VirtualQuery budget, low-VA RW heap queries are suppressed while executable non-MEM_IMAGE and
 *     high-VA (>= 0x7ff00000000) committed/reserved regions still log via the separate n_hi_used budget. */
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
extern void icb_outer(void *target, int trigger);
__asm__(
    "  .text\n"
    "  .globl ic_pass_stub\nic_pass_stub:\n"
    "  jmpq *%r10\n"
    "  .globl icb_helper\n  .def icb_helper; .scl 2; .type 32; .endef\n  .seh_proc icb_helper\nicb_helper:\n"
    "  subq $0x28, %rsp\n  .seh_stackalloc 0x28\n  .seh_endprologue\n"
    "  call *%rcx\n"
    "  .globl icb_helper_resume\nicb_helper_resume:\n"
    "  addq $0x28, %rsp\n  ret\n  .seh_endproc\n"
    "  .globl icb_outer\n  .def icb_outer; .scl 2; .type 32; .endef\n  .seh_proc icb_outer\nicb_outer:\n"
    "  subq $0x28, %rsp\n  .seh_stackalloc 0x28\n  .seh_endprologue\n"
    /* Site 1: recognizable marker + 0F 85 rel32 (jnz) to icb_cold_block */
    "  movl $0x1205cafe, %eax\n"
    "  testl %edx, %edx\n"
    "  .byte 0x0f, 0x85\n"
    "  .long icb_cold_block - (. + 4)\n"
    "  .rept 96\n  nop\n  .endr\n"
    /* Site 2 (> 0x40 past site 1): recognizable marker + E9 rel32 (jmp) to icb_cold_block */
    "  movl $0x1205babe, %eax\n"
    "  .byte 0xe9\n"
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
        ep->ContextRecord->Rsp += 8; /* pop return address pushed by call *%rcx */
        ep->ContextRecord->Rip = (DWORD64)(uintptr_t)icb_helper_resume;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void test_icb_cold_branch(void)
{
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

    icb_outer(g_nonexec, 1);

    ic.Callback = NULL;
    pNtSIP(GetCurrentProcess(), 40, &ic, sizeof ic);
    RemoveVectoredExceptionHandler(veh);
    VirtualFree(g_nonexec, 0, MEM_RELEASE);
    g_nonexec = NULL;

    if (g_veh_hits != 1) { printf("FAIL: icb_veh_hits=%ld\n", (long)g_veh_hits); g_fails++; }
    printf("ICB_CHECK 1\n");
}
#endif

int main(void)
{
    /* 1. AoE3:DE: 0xCC-preceded function entry forward dump (+0..+0x600) + PAGE_GUARD safety */
    uint8_t *mem = (uint8_t *)VirtualAlloc(NULL, 3 * 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!mem) { printf("FAIL: VirtualAlloc %lu\n", GetLastError()); return 1; }

    uint8_t *page1 = mem + 4096;
    static const uint8_t m_full1[8] = { 0xa0, 0xe3, 0xd0, 0x01, 0x11, 0x22, 0x33, 0x44 };
    static const uint8_t m_full2[8] = { 0xa0, 0xe3, 0xd0, 0x02, 0x55, 0x66, 0x77, 0x88 };
    static const uint8_t m_guard[8] = { 0xa0, 0xe3, 0x60, 0x01, 0x99, 0xaa, 0xbb, 0xcc };
    page1[0x0F] = 0xCC;
    memcpy(page1 + 0x10 + 0x200, m_full1, sizeof m_full1);
    memcpy(page1 + 0x10 + 0x5E0, m_full2, sizeof m_full2);
    page1[0xEFF] = 0xCC;
    memcpy(page1 + 0xF00 + 0xE0, m_guard, sizeof m_guard);
    FlushInstructionCache(GetCurrentProcess(), page1, 4096);

    DWORD old = 0;
    if (!VirtualProtect(mem, 4096, PAGE_READWRITE | PAGE_GUARD, &old) ||
        !VirtualProtect(mem + 8192, 4096, PAGE_READWRITE | PAGE_GUARD, &old)) {
        printf("FAIL: VirtualProtect PAGE_GUARD %lu\n", GetLastError());
        VirtualFree(mem, 0, MEM_RELEASE);
        return 1;
    }

    show_with_spilled(page1 + 0x10, "wave1205_cc_full");
    show_with_spilled(page1 + 0xF00, "wave1205_cc_guard");
    show_with_spilled(page1 + 0x00, "wave1205_prev_guard");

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

    /* 2. ARC Raiders: x86_64 ICB cold-branch scanner */
#ifdef _WIN64
    test_icb_cold_branch();
#endif

    /* 3. Black Ops 4: VirtualQuery trace budget keeps high-VA / executable non-MEM_IMAGE unstarved */
    void *rw_fill = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    void *rw_after = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    void *rwx_pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
#ifdef _WIN64
    void *hi_rw = NULL;
    for (uintptr_t a = 0x7ff01000000ULL; a < 0x7ff10000000ULL && !hi_rw; a += 0x100000)
        hi_rw = VirtualAlloc((void *)a, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!hi_rw) { printf("FAIL: VirtualAlloc hi_rw\n"); g_fails++; }
#endif
    if (!rw_fill || !rw_after || !rwx_pg) { printf("FAIL: VirtualAlloc vmwalk\n"); g_fails++; }
    else {
        MEMORY_BASIC_INFORMATION q = {0};
        for (int i = 0; i < 210; i++) VirtualQuery(rw_fill, &q, sizeof q);
        VirtualQuery(rw_after, &q, sizeof q);
        VirtualQuery(rwx_pg, &q, sizeof q);
        printf("RW_AFTER 0x%llx\n", (unsigned long long)(uintptr_t)rw_after);
        printf("RWX_PG 0x%llx\n", (unsigned long long)(uintptr_t)rwx_pg);
#ifdef _WIN64
        if (hi_rw) {
            VirtualQuery(hi_rw, &q, sizeof q);
            printf("HI_RW 0x%llx\n", (unsigned long long)(uintptr_t)hi_rw);
        }
#endif
    }
#ifdef _WIN64
    if (hi_rw) VirtualFree(hi_rw, 0, MEM_RELEASE);
#endif
    if (rw_fill) VirtualFree(rw_fill, 0, MEM_RELEASE);
    if (rw_after) VirtualFree(rw_after, 0, MEM_RELEASE);
    if (rwx_pg) VirtualFree(rwx_pg, 0, MEM_RELEASE);

    if (g_fails) { printf("WAVE_1205 FAILED (%d)\n", g_fails); return 1; }
    printf("WAVE_1205 RAN\n");
    return 0;
}
