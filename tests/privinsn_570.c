/* Topic 570 (Call of Duty: Black Ops Cold War): a privileged instruction in user mode ("mov rax, dr0", hlt, cli, in,
 * rdmsr, ...) is STATUS_PRIVILEGED_INSTRUCTION (0xC0000096) with no parameters, as Windows raises it; anti-tamper
 * code executes one on purpose and its handler waits for that code. Bug: every #GP was STATUS_ACCESS_VIOLATION
 * { 0, ~0 }. The other #GPs (a non-canonical address, a bad selector) stay access violations.
 * W19-148 (recorded on Windows 11 26100, both architectures): rdpmc is one of them, xsetbv is not. */
#include <windows.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

static unsigned char *page;
static volatile LONG hits;
static volatile DWORD got_code, got_n;
static volatile ULONG_PTR got_i0, got_i1, got_addr, resume;
static LONG CALLBACK veh(EXCEPTION_POINTERS *ep)
{
    ULONG_PTR a = (ULONG_PTR)ep->ExceptionRecord->ExceptionAddress;
    if (a < (ULONG_PTR)page || a >= (ULONG_PTR)page + 4096) return EXCEPTION_CONTINUE_SEARCH;
    hits++;
    got_code = ep->ExceptionRecord->ExceptionCode; got_n = ep->ExceptionRecord->NumberParameters;
    got_i0 = ep->ExceptionRecord->ExceptionInformation[0]; got_i1 = ep->ExceptionRecord->ExceptionInformation[1];
    got_addr = a;
#ifdef _WIN64
    ep->ContextRecord->Rip = resume;
#else
    ep->ContextRecord->Eip = resume;
#endif
    return EXCEPTION_CONTINUE_EXECUTION;
}
/* runs the instruction at offset off of the page; arg in rcx / ecx */
static void run(const unsigned char *insn, size_t n, size_t off, ULONG_PTR arg)
{
    memset(page, 0xCC, 4096);
    memcpy(page + off, insn, n);
    page[0] = 0xC3;   /* the handler resumes at this "ret" (nothing may follow the instruction: see the last-byte case) */
    FlushInstructionCache(GetCurrentProcess(), page, 4096);
    resume = (ULONG_PTR)page;
    hits = 0; got_code = 0; got_n = 99; got_i0 = got_i1 = 1; got_addr = 0;
#ifdef _WIN64
    ((void (*)(ULONG_PTR))(page + off))(arg);
#else
    ((void (__fastcall *)(ULONG_PTR))(page + off))(arg);
#endif
}
#define PRIV(off, ...) do { static const unsigned char i_[] = { __VA_ARGS__ }; run(i_, sizeof i_, off, 0); \
    CHECK(hits == 1 && got_code == 0xC0000096u && got_n == 0 && got_addr == (ULONG_PTR)page + (off)); \
    if (got_code != 0xC0000096u) printf("  code %#lx n %lu at line %d\n", (unsigned long)got_code, (unsigned long)got_n, __LINE__); } while (0)
#define AV(arg, ...) do { static const unsigned char i_[] = { __VA_ARGS__ }; run(i_, sizeof i_, 16, arg); \
    CHECK(hits == 1 && got_code == 0xC0000005u && got_n == 2 && got_i0 == 0 && got_i1 == ~(ULONG_PTR)0); \
    CHECK(got_addr >= (ULONG_PTR)page + 16 && got_addr < (ULONG_PTR)page + 16 + sizeof i_); \
    if (got_code != 0xC0000005u) printf("  code %#lx n %lu at line %d\n", (unsigned long)got_code, (unsigned long)got_n, __LINE__); } while (0)

int main(void)
{
    page = (unsigned char *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!page) { printf("FAIL VirtualAlloc\n"); return 1; }
    DWORD old;
    CHECK(VirtualProtect(page + 4096, 4096, PAGE_NOACCESS, &old));
    void *h = AddVectoredExceptionHandler(1, veh);
    PRIV(16, 0xF4);                     /* hlt */
    PRIV(16, 0xFA);                     /* cli */
    PRIV(16, 0xFB);                     /* sti */
    PRIV(16, 0xEC);                     /* in al, dx */
    PRIV(16, 0xE6, 0x80);               /* out 0x80, al */
    PRIV(16, 0x66, 0xED);               /* in ax, dx (a prefix) */
    PRIV(16, 0xF3, 0x6C);               /* rep insb */
    PRIV(16, 0x0F, 0x21, 0xC0);         /* mov eax/rax, dr0 (Cold War's) */
    PRIV(16, 0x0F, 0x23, 0xF8);         /* mov dr7, eax/rax */
    PRIV(16, 0x0F, 0x20, 0xC0);         /* mov eax/rax, cr0 */
    PRIV(16, 0x0F, 0x22, 0xD8);         /* mov cr3, eax/rax */
    PRIV(16, 0x0F, 0x32);               /* rdmsr */
    PRIV(16, 0x0F, 0x30);               /* wrmsr */
    PRIV(16, 0x0F, 0x33);               /* rdpmc (bug: an access violation) */
    PRIV(16, 0x0F, 0x09);               /* wbinvd */
    PRIV(16, 0x0F, 0x06);               /* clts */
    PRIV(16, 0x0F, 0x00, 0xD0);         /* lldt ax */
    PRIV(16, 0x0F, 0x01, 0xF0);         /* lmsw ax */
#ifdef _WIN64
    PRIV(16, 0x48, 0x0F, 0x21, 0xC0);   /* (with REX.W) */
    PRIV(16, 0x41, 0x0F, 0x20, 0xC0);   /* mov r8, cr0 */
    PRIV(16, 0x48, 0x48, 0x0F, 0x21, 0xC0);   /* REX twice, as a protector's junk prefixes (bug: an access violation) */
    PRIV(16, 0x48, 0x66, 0xED);         /* REX before a legacy prefix (the same) */
    PRIV(16, 0x0F, 0x01, 0x11);         /* lidt [rcx] (rcx = 0: the privilege check comes first) */
    PRIV(16, 0x0F, 0x01, 0xF8);         /* swapgs */
#else
    PRIV(16, 0x0F, 0x01, 0x11);         /* lidt [ecx] */
#endif
    PRIV(4095, 0xF4);                   /* the page's last byte: the decoder reads no further (the next page is PAGE_NOACCESS) */
    AV(0, 0x0F, 0x01, 0xD1);            /* xsetbv, register 0 (bug: a privileged instruction) */
    CHECK(got_addr == (ULONG_PTR)page + 16);
    /* the other #GPs stay access violations { 0, ~0 }: a selector that does not exist (error code: the selector) */
    AV(0, 0x66, 0xB8, 0xFB, 0xFF, 0x8E, 0xC0);   /* mov ax, 0xfffb; mov es, ax (beyond the descriptor table: es stays) */
#ifdef _WIN64
    AV((ULONG_PTR)0x8000000000000000ull, 0x48, 0x8B, 0x01);   /* mov rax, [rcx]: a non-canonical address (error code 0) */
#endif
    RemoveVectoredExceptionHandler(h);
    if (fails) { printf("%d failures\n", fails); return 1; }
    printf("PRIVINSN_570 OK\n");
    return 0;
}
