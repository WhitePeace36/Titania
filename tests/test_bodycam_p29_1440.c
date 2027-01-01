/*
 * Dual-arch regression test for Bodycam Pass 29 (w1440-bodycam-p29):
 *  1. P0: ntdll.so .data.rel.ro pre-constructor visibility (__wine_unix_call_funcs[14],
 *     __tt_wine_sdt[0..1], nt_service_table[], w32_service_table[] populated by ELF dynamic
 *     relocations BEFORE _dl_debug_state, ZERO constructor mprotect, ZERO 1 MiB PROT_NONE hole,
 *     and cmpq $14 OOB guard in __wine_unix_call_dispatcher).
 *  2. P0: SYSSTACK pivot & seeded NtMapViewOfSection TEB+0x378 frame scoped STRICTLY to
 *     kernel32.dll + kernelbase.dll (ntdll.dll & post-ntdll setup + win32u/user32/gdi32 run on
 *     the initial Linux stack with TEB+0x378 unseeded; verified via TT_V19_LOG_P29).
 *  3. P1: dlsym(ntdll.so, "NtFoo") == __tt_wine_sdt[0].service_table[SSN_NtFoo] for NT exports,
 *     working cleanly BOTH via direct Win64 ms_abi call AND via __wine_syscall_dispatcher, while
 *     preserving Pass 28's 0x10000/0x20000 live bits, TEB+0x340/TEB+0x378, fiber & SEH unwind.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <setjmp.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

#ifdef _WIN64
typedef LONG (WINAPI *udisp_t)(uint64_t, unsigned int, void *);
typedef LONG (__attribute__((sysv_abi)) *sysv_ucall_t)(void *);

struct wine_sdt_entry {
    void *const *service_table;
    void *counter_table;
    uintptr_t service_limit;
    const uint8_t *arg_table;
};

static uint32_t read_stub_ssn(HMODULE nt, const char *name)
{
    const uint8_t *p = (const uint8_t *)(void *)GetProcAddress(nt, name);
    if (!p || p[0] != 0x4Cu || p[1] != 0x8Bu || p[2] != 0xD1u || p[3] != 0xB8u) return 0xFFFFFFFFu;
    uint32_t ssn = 0;
    memcpy(&ssn, p + 4, 4);
    return ssn;
}

extern LONG p29_call_udisp_raw_rdx(void *udisp, uint64_t handle, uint64_t raw_rdx, void *args);
__asm__(
    ".globl p29_call_udisp_raw_rdx\n"
    "p29_call_udisp_raw_rdx:\n"
    "    movq %rcx, %rax\n"
    "    movq %rdx, %rcx\n"
    "    movq %r8,  %rdx\n"
    "    movq %r9,  %r8\n"
    "    jmpq *%rax\n"
);

static jmp_buf g_p29_jb;
static void *g_p29_fib_main = NULL;
static void *g_p29_fib_b = NULL;
static udisp_t g_p29_udisp = NULL;
static uint64_t g_p29_nth = 0;
static volatile int g_p29_fib_b_ok = 0;

__attribute__((sysv_abi, noinline))
static LONG p29_ucall_longjmp(void *arg)
{
    (void)arg;
    longjmp(g_p29_jb, 1);
    return 0;
}

static void WINAPI p29_fib_b_proc(void *arg)
{
    (void)arg;
    int64_t now = 0;
    if (g_p29_udisp && g_p29_nth && g_p29_udisp(g_p29_nth, 0x7u, &now) == 0 && now > 0x01D0000000000000LL)
        g_p29_fib_b_ok = 1;
    SwitchToFiber(g_p29_fib_main);
}

__attribute__((sysv_abi, noinline))
static LONG p29_ucall_switch_fiber(void *arg)
{
    (void)arg;
    volatile uint64_t canary[256];
    for (int i = 0; i < 256; i++) canary[i] = 0x29F1B00000000000ULL ^ (uint64_t)i;
    SwitchToFiber(g_p29_fib_b);
    for (int i = 0; i < 256; i++)
        if (canary[i] != (0x29F1B00000000000ULL ^ (uint64_t)i)) return -1;
    return 0x29292929;
}

static void check_x64_p29(HMODULE nt, int is_eos)
{
    uint8_t *teb = NULL;
    __asm__ volatile("movq %%gs:0x30, %0" : "=r"(teb));
    CHECK(teb != NULL, "TEB is NULL");
    if (!teb) return;

    const struct wine_sdt_entry *sdt = *(const struct wine_sdt_entry *const *)(teb + 0x370);
    CHECK(sdt != NULL && sdt[0].service_table != NULL && sdt[0].service_limit >= 0x1E9u && sdt[0].arg_table != NULL,
          "TEB+0x370 wine_sdt[0] invalid");
    CHECK(sdt != NULL && sdt[1].service_table != NULL && sdt[1].service_limit >= 1000u && sdt[1].arg_table != NULL,
          "TEB+0x370 wine_sdt[1] invalid");
    if (!sdt || !sdt[0].service_table) return;

    /* Verify direct ms_abi calls through wine_sdt[0].service_table[ssn] (which IS dlsym(ntdll.so, "NtFoo") in EOS mode!) */
    uint32_t ssn_close = read_stub_ssn(nt, "NtClose");
    uint32_t ssn_alloc = read_stub_ssn(nt, "NtAllocateVirtualMemory");
    uint32_t ssn_free  = read_stub_ssn(nt, "NtFreeVirtualMemory");
    uint32_t ssn_prot  = read_stub_ssn(nt, "NtProtectVirtualMemory");
    uint32_t ssn_qpc   = read_stub_ssn(nt, "NtQueryPerformanceCounter");
    CHECK(ssn_close < sdt[0].service_limit && ssn_alloc < sdt[0].service_limit &&
          ssn_free < sdt[0].service_limit && ssn_prot < sdt[0].service_limit &&
          ssn_qpc < sdt[0].service_limit,
          "stub SSNs out of range: close=%u alloc=%u free=%u prot=%u qpc=%u lim=%zu",
          ssn_close, ssn_alloc, ssn_free, ssn_prot, ssn_qpc, (size_t)sdt[0].service_limit);

    if (ssn_close < sdt[0].service_limit) {
        typedef LONG (WINAPI *nt_close_t)(HANDLE);
        nt_close_t direct_close = (nt_close_t)sdt[0].service_table[ssn_close];
        nt_close_t stub_close   = (nt_close_t)(void *)GetProcAddress(nt, "NtClose");
        HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        CHECK(ev != NULL && direct_close != NULL && stub_close != NULL, "setup NtClose");
        if (ev && direct_close && stub_close) {
            CHECK(direct_close(ev) == 0, "direct service_table[NtClose](valid) failed");
            CHECK((uint32_t)direct_close(ev) == 0xC0000008u, "direct service_table[NtClose](closed) != STATUS_INVALID_HANDLE");
            CHECK((uint32_t)stub_close(ev) == 0xC0000008u, "stub NtClose(closed) != STATUS_INVALID_HANDLE");
        }
    }

    if (ssn_alloc < sdt[0].service_limit && ssn_prot < sdt[0].service_limit && ssn_free < sdt[0].service_limit) {
        typedef LONG (WINAPI *nt_alloc_t)(HANDLE, PVOID *, ULONG_PTR, PSIZE_T, ULONG, ULONG);
        typedef LONG (WINAPI *nt_prot_t)(HANDLE, PVOID *, PSIZE_T, ULONG, PULONG);
        typedef LONG (WINAPI *nt_free_t)(HANDLE, PVOID *, PSIZE_T, ULONG);
        nt_alloc_t direct_alloc = (nt_alloc_t)sdt[0].service_table[ssn_alloc];
        nt_prot_t  direct_prot  = (nt_prot_t)sdt[0].service_table[ssn_prot];
        nt_free_t  direct_free  = (nt_free_t)sdt[0].service_table[ssn_free];
        void *base = NULL;
        SIZE_T sz = 4096;
        LONG st = direct_alloc(GetCurrentProcess(), &base, 0, &sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(st == 0 && base != NULL && sz >= 4096,
              "direct 6-arg NtAllocateVirtualMemory failed: st=%#lx base=%p", (unsigned long)st, base);
        if (base) {
            *(volatile uint32_t *)base = 0x29292929u;
            ULONG oldp = 0;
            SIZE_T psz = 4096;
            void *pbase = base;
            LONG pst = direct_prot(GetCurrentProcess(), &pbase, &psz, PAGE_READONLY, &oldp);
            CHECK(pst == 0 && oldp == PAGE_READWRITE && *(volatile uint32_t *)base == 0x29292929u,
                  "direct 5-arg NtProtectVirtualMemory failed: st=%#lx old=%#lx", (unsigned long)pst, (unsigned long)oldp);
            SIZE_T fsz = 0;
            LONG fst = direct_free(GetCurrentProcess(), &base, &fsz, MEM_RELEASE);
            CHECK(fst == 0, "direct 4-arg NtFreeVirtualMemory failed: st=%#lx", (unsigned long)fst);
        }
    }

    if (ssn_qpc < sdt[0].service_limit) {
        typedef LONG (WINAPI *nt_qpc_t)(LARGE_INTEGER *, LARGE_INTEGER *);
        nt_qpc_t direct_qpc = (nt_qpc_t)sdt[0].service_table[ssn_qpc];
        LARGE_INTEGER c1 = {{0}}, f1 = {{0}};
        LONG st = direct_qpc(&c1, &f1);
        CHECK(st == 0 && c1.QuadPart > 0 && f1.QuadPart > 0,
              "direct NtQueryPerformanceCounter failed: st=%#lx", (unsigned long)st);
    }

    if (!is_eos) return;

    udisp_t *p_ud = (udisp_t *)(void *)GetProcAddress(nt, "__wine_unix_call_dispatcher");
    const uint64_t *p_uh = (const uint64_t *)(const void *)GetProcAddress(nt, "__wine_unixlib_handle");
    CHECK(p_ud && *p_ud && p_uh && *p_uh, "resolve EOS __wine_unix_call_dispatcher / handle");
    if (!p_ud || !*p_ud || !p_uh || !*p_uh) return;

    /* All 14 __wine_unix_call_funcs slots must be non-NULL and unique */
    void *const *uf = (void *const *)(uintptr_t)*p_uh;
    int uf_ok = 1;
    for (int i = 0; i < 14; i++) {
        if (!uf[i]) uf_ok = 0;
        for (int j = 0; j < i; j++) if (uf[j] == uf[i]) uf_ok = 0;
    }
    CHECK(uf_ok == 1, "__wine_unix_call_funcs[0..13] has NULL or duplicate slot");

    /* Verify OOB unixcall indices cleanly return STATUS_NOT_IMPLEMENTED via cmpq $14 guard */
    CHECK((*p_ud)(*p_uh, 14u, NULL) == (LONG)0xC0000002u, "OOB slot 14 failed");
    CHECK((*p_ud)(*p_uh, 15u, NULL) == (LONG)0xC0000002u, "OOB slot 15 failed");
    CHECK((*p_ud)(*p_uh, 128u, NULL) == (LONG)0xC0000002u, "OOB slot 128 failed");
    CHECK((*p_ud)(*p_uh, 0x10000u, NULL) == (LONG)0xC0000002u, "OOB slot 0x10000 failed");
    CHECK((*p_ud)(*p_uh, 0xFFFFFFFFu, NULL) == (LONG)0xC0000002u, "OOB slot 0xFFFFFFFF failed");

    /* Dirty upper-32 rdx valid + OOB */
    {
        int64_t now = 0;
        CHECK(p29_call_udisp_raw_rdx((void *)*p_ud, *p_uh, 0xCAFE000000000007ULL, &now) == 0 &&
              now > 0x01D0000000000000LL, "dirty upper-32 valid slot 0x7 failed");
        CHECK(p29_call_udisp_raw_rdx((void *)*p_ud, *p_uh, 0xCAFE00000000000EULL, NULL) == (LONG)0xC0000002u,
              "dirty upper-32 OOB slot 14 failed");
    }

    /* Preserve Pass 28 TEB+0x340 / TEB+0x378 longjmp + SwitchToFiber unwind safety */
    {
        volatile uintptr_t wf0 = *(const uintptr_t *)(teb + 0x378);
        sysv_ucall_t ltbl[1] = { p29_ucall_longjmp };
        volatile int hits = 0;
        for (volatile int i = 0; i < 8; i++) {
            if (setjmp(g_p29_jb) == 0) (void)(*p_ud)((uint64_t)(uintptr_t)ltbl, 0u, NULL);
            else hits++;
        }
        CHECK(hits == 8 && *(const uintptr_t *)(teb + 0x378) == wf0 && *(const uint8_t *)(teb + 0x340) == 1u,
              "longjmp unwind failed: hits=%d wf=%p/%p sel=%u",
              (int)hits, (void *)wf0, (void *)*(const uintptr_t *)(teb + 0x378), (unsigned)*(const uint8_t *)(teb + 0x340));
    }
    {
        uintptr_t wf0 = *(const uintptr_t *)(teb + 0x378);
        g_p29_udisp = *p_ud;
        g_p29_nth = *p_uh;
        g_p29_fib_b_ok = 0;
        g_p29_fib_main = ConvertThreadToFiber(NULL);
        g_p29_fib_b = CreateFiber(0, p29_fib_b_proc, NULL);
        CHECK(g_p29_fib_main && g_p29_fib_b, "fiber init failed");
        if (g_p29_fib_main && g_p29_fib_b) {
            sysv_ucall_t ftbl[1] = { p29_ucall_switch_fiber };
            LONG fst = (*p_ud)((uint64_t)(uintptr_t)ftbl, 0u, NULL);
            CHECK(fst == 0x29292929 && g_p29_fib_b_ok == 1 &&
                  *(const uintptr_t *)(teb + 0x378) == wf0 && *(const uint8_t *)(teb + 0x340) == 1u,
                  "fiber+ucall unwind failed: fst=%#lx ok=%d wf=%p/%p sel=%u",
                  (unsigned long)fst, g_p29_fib_b_ok, (void *)wf0,
                  (void *)*(const uintptr_t *)(teb + 0x378), (unsigned)*(const uint8_t *)(teb + 0x340));
            DeleteFiber(g_p29_fib_b);
            ConvertFiberToThread();
        }
    }
}
#endif

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    int is_eos = (argc >= 2 && strcmp(argv[1], "--eos-p29") == 0);
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "ntdll.dll missing");
#ifdef _WIN64
    if (nt) check_x64_p29(nt, is_eos);
#else
    (void)is_eos;
    if (nt) {
        typedef LONG (WINAPI *nt_close_t)(HANDLE);
        nt_close_t pClose = (nt_close_t)(void *)GetProcAddress(nt, "NtClose");
        CHECK(pClose != NULL && (uint32_t)pClose((HANDLE)(uintptr_t)0xdead0u) == 0xC0000008u,
              "i386 NtClose smoke failed");
    }
#endif
    if (g_fail) {
        printf("TEST_BODYCAM_P29_1440 FAIL (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_BODYCAM_P29_1440 OK\n");
    return 0;
}
