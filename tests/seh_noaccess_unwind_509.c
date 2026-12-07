/*
 * Topic 509: Fault-safe x64 SEH unwinding (in_epilog / run_epilog / virtual_unwind /
 * lookup_entry / __C_specific_handler) and i386 SEH chain walking on PAGE_NOACCESS memory.
 *
 * Reproduces AION 2's on-demand code decryption (executing PAGE_NOACCESS code inside a
 * .pdata RUNTIME_FUNCTION past SizeOfProlog) both with and without TITANIA_DEBUG=1, plus
 * direct RtlVirtualUnwind/RtlVirtualUnwind2/RtlLookupFunctionEntry fault-safety checks
 * and i386 PAGE_NOACCESS execute + unreadable FS:[0] chain tests.
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

#ifdef __x86_64__

static volatile void *g_veh_target_page = NULL;
static volatile LONG g_veh_hits = 0;
static volatile ULONG_PTR g_veh_fault_type = 0;
static volatile ULONG_PTR g_veh_fault_addr = 0;

static LONG CALLBACK veh_unprotect_code(PEXCEPTION_POINTERS ep)
{
    if (ep->ExceptionRecord->ExceptionCode == STATUS_ACCESS_VIOLATION &&
        ep->ExceptionRecord->NumberParameters >= 2 &&
        g_veh_target_page != NULL) {
        ULONG_PTR addr = ep->ExceptionRecord->ExceptionInformation[1];
        ULONG_PTR page = (ULONG_PTR)g_veh_target_page;
        if (addr >= page && addr < page + 0x1000) {
            DWORD old_prot = 0;
            g_veh_fault_type = ep->ExceptionRecord->ExceptionInformation[0];
            g_veh_fault_addr = addr;
            InterlockedIncrement(&g_veh_hits);
            if (VirtualProtect((void *)page, 0x1000, PAGE_EXECUTE_READWRITE, &old_prot))
                return EXCEPTION_CONTINUE_EXECUTION;
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

typedef DWORD (*fn_noarg_t)(void);

typedef NTSTATUS (NTAPI *pRtlVirtualUnwind2_t)(
    ULONG HandlerType, ULONG64 ImageBase, ULONG64 ControlPc,
    PRUNTIME_FUNCTION FunctionEntry, PCONTEXT ContextRecord,
    PBOOLEAN MachineFrame, PVOID *HandlerData, PULONG64 EstablisherFrame,
    PKNONVOLATILE_CONTEXT_POINTERS ContextPointers,
    PULONG64 LowLimit, PULONG64 HighLimit,
    PEXCEPTION_ROUTINE *HandlerRoutine, ULONG UnwindFlags);

static void test_x64_noaccess_exec_veh(void)
{
    /*
     * 3-page layout (exact AION 2 repro):
     *   Page 0 (base + 0x0000): prolog (sub rsp, 0x28; jmp base+0x1000)
     *   Page 1 (base + 0x1000): function body past SizeOfProlog (mov eax, 0x1337509; add rsp, 0x28; ret) -> marked PAGE_NOACCESS
     *   Page 2 (base + 0x2000): RUNTIME_FUNCTION + UNWIND_INFO (readable)
     */
    uint8_t *base = (uint8_t *)VirtualAlloc(NULL, 0x3000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    CHECK(base != NULL, "VirtualAlloc 3 pages failed");
    if (!base) return;

    /* Page 0: prolog (4 bytes: 48 83 EC 28 = sub rsp, 0x28) + jmp rel32 to +0x1000 (offset +9 -> disp = 0x1000 - 9 = 0xFF7) */
    uint8_t prolog_code[] = {
        0x48, 0x83, 0xEC, 0x28,             /* sub rsp, 0x28 */
        0xE9, 0xF7, 0x0F, 0x00, 0x00        /* jmp base + 0x1000 */
    };
    memcpy(base + 0x0000, prolog_code, sizeof(prolog_code));

    /* Page 1: body + epilog (past SizeOfProlog) */
    uint8_t body_code[] = {
        0xB8, 0x09, 0x75, 0x33, 0x01,       /* mov eax, 0x01337509 */
        0x48, 0x83, 0xC4, 0x28,             /* add rsp, 0x28 */
        0xC3                                /* ret */
    };
    memcpy(base + 0x1000, body_code, sizeof(body_code));

    /* Page 2: UNWIND_INFO at +0x2000, RUNTIME_FUNCTION at +0x2100 */
    uint8_t *ui = base + 0x2000;
    ui[0] = 1;           /* Version = 1, Flags = 0 */
    ui[1] = 4;           /* SizeOfProlog = 4 */
    ui[2] = 1;           /* CountOfCodes = 1 */
    ui[3] = 0;           /* FrameRegister = 0, FrameOffset = 0 */
    ui[4] = 4;           /* CodeOffset = 4 */
    ui[5] = (4 << 4) | 2;/* UWOP_ALLOC_SMALL: (4+1)*8 = 0x28 */

    RUNTIME_FUNCTION *rf = (RUNTIME_FUNCTION *)(base + 0x2100);
    rf->BeginAddress = 0x0000;
    rf->EndAddress   = 0x1020;
    rf->UnwindData   = 0x2000;

    CHECK(RtlAddFunctionTable(rf, 1, (DWORD64)(ULONG_PTR)base), "RtlAddFunctionTable failed");

    PVOID vh = AddVectoredExceptionHandler(1, veh_unprotect_code);
    CHECK(vh != NULL, "AddVectoredExceptionHandler failed");

    /* Case 1A: jump into PAGE_NOACCESS body past SizeOfProlog */
    DWORD old_prot = 0;
    CHECK(VirtualProtect(base + 0x1000, 0x1000, PAGE_NOACCESS, &old_prot), "VirtualProtect Page 1 NOACCESS");
    g_veh_hits = 0;
    g_veh_fault_type = 0;
    g_veh_fault_addr = 0;
    g_veh_target_page = base + 0x1000;

    DWORD res = ((fn_noarg_t)(base + 0x0000))();
    CHECK(res == 0x01337509u, "Case 1A: expected 0x01337509, got %#lx", (unsigned long)res);
    CHECK(g_veh_hits == 1, "Case 1A: expected 1 VEH hit, got %ld", (long)g_veh_hits);
    CHECK(g_veh_fault_type == 8, "Case 1A: expected execute fault (8), got %llu", (unsigned long long)g_veh_fault_type);
    CHECK(g_veh_fault_addr == (ULONG_PTR)(base + 0x1000), "Case 1A: unexpected fault addr %p", (void *)g_veh_fault_addr);

    /* Case 1B: entry point itself is PAGE_NOACCESS with SizeOfProlog=0 (off == 0 >= SizeOfProlog) */
    uint8_t leaf_code[] = {
        0xB8, 0x02, 0x00, 0x09, 0x05,       /* mov eax, 0x05090002 */
        0xC3                                /* ret */
    };
    memcpy(base + 0x1100, leaf_code, sizeof(leaf_code));
    uint8_t *ui2 = base + 0x2040;
    ui2[0] = 1; ui2[1] = 0; ui2[2] = 0; ui2[3] = 0;
    RUNTIME_FUNCTION *rf2 = (RUNTIME_FUNCTION *)(base + 0x2140);
    rf2->BeginAddress = 0x1100;
    rf2->EndAddress   = 0x1120;
    rf2->UnwindData   = 0x2040;
    CHECK(RtlAddFunctionTable(rf2, 1, (DWORD64)(ULONG_PTR)base), "RtlAddFunctionTable rf2 failed");

    CHECK(VirtualProtect(base + 0x1000, 0x1000, PAGE_NOACCESS, &old_prot), "VirtualProtect Page 1 NOACCESS (1B)");
    g_veh_hits = 0;
    g_veh_fault_type = 0;
    g_veh_fault_addr = 0;
    g_veh_target_page = base + 0x1000;

    DWORD res2 = ((fn_noarg_t)(base + 0x1100))();
    CHECK(res2 == 0x05090002u, "Case 1B: expected 0x05090002, got %#lx", (unsigned long)res2);
    CHECK(g_veh_hits == 1, "Case 1B: expected 1 VEH hit, got %ld", (long)g_veh_hits);
    CHECK(g_veh_fault_type == 8, "Case 1B: expected execute fault (8), got %llu", (unsigned long long)g_veh_fault_type);
    CHECK(g_veh_fault_addr == (ULONG_PTR)(base + 0x1100), "Case 1B: unexpected fault addr %p", (void *)g_veh_fault_addr);

    g_veh_target_page = NULL;
    RemoveVectoredExceptionHandler(vh);
    RtlDeleteFunctionTable(rf2);
    RtlDeleteFunctionTable(rf);
    VirtualFree(base, 0, MEM_RELEASE);
}

static void test_x64_direct_virtual_unwind(void)
{
    /*
     * 5-page region:
     *   Page 0 (+0x0000): PAGE_NOACCESS code page
     *   Page 1 (+0x1000): PAGE_NOACCESS UNWIND_INFO page
     *   Page 2 (+0x2000): PAGE_NOACCESS fake stack page
     *   Page 3 (+0x3000): PAGE_NOACCESS RUNTIME_FUNCTION page
     *   Page 4 (+0x4000): readable RUNTIME_FUNCTION + UNWIND_INFO + fake stack + cyclic chain
     */
    uint8_t *base = (uint8_t *)VirtualAlloc(NULL, 0x5000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(base != NULL, "VirtualAlloc 5 pages failed");
    if (!base) return;

    DWORD old_prot = 0;
    CHECK(VirtualProtect(base + 0x0000, 0x1000, PAGE_NOACCESS, &old_prot), "NOACCESS page 0");
    CHECK(VirtualProtect(base + 0x1000, 0x1000, PAGE_NOACCESS, &old_prot), "NOACCESS page 1");
    CHECK(VirtualProtect(base + 0x2000, 0x1000, PAGE_NOACCESS, &old_prot), "NOACCESS page 2");
    CHECK(VirtualProtect(base + 0x3000, 0x1000, PAGE_NOACCESS, &old_prot), "NOACCESS page 3");

    /* Valid UNWIND_INFO at +0x4000: SizeOfProlog=4, ALLOC_SMALL 0x28 */
    uint8_t *ui = base + 0x4000;
    ui[0] = 1; ui[1] = 4; ui[2] = 1; ui[3] = 0;
    ui[4] = 4; ui[5] = (4 << 4) | 2; /* (4+1)*8 = 0x28 */

    /* Readable fake stack at +0x4800 */
    DWORD64 *fake_stack = (DWORD64 *)(base + 0x4800);
    fake_stack[5] = 0x000000014000BEEFULL; /* return address at rsp + 0x28 */

    /* Case 2A: pc is PAGE_NOACCESS, UNWIND_INFO & stack are readable -> must unwind cleanly */
    RUNTIME_FUNCTION rf_pc = { 0x0000, 0x0100, 0x4000 };
    CONTEXT ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.Rip = (DWORD64)(ULONG_PTR)(base + 0x0020); /* past SizeOfProlog=4, in PAGE_NOACCESS */
    ctx.Rsp = (DWORD64)(ULONG_PTR)fake_stack;
    void *hdata = (void *)0x1234;
    DWORD64 frame = 0;
    PEXCEPTION_ROUTINE h = RtlVirtualUnwind(UNW_FLAG_EHANDLER, (DWORD64)(ULONG_PTR)base,
                                            ctx.Rip, &rf_pc, &ctx, &hdata, &frame, NULL);
    CHECK(h == NULL, "Case 2A: expected NULL handler");
    CHECK(ctx.Rip == 0x000000014000BEEFULL, "Case 2A: expected unwound Rip 0x14000BEEF, got %#llx",
          (unsigned long long)ctx.Rip);
    CHECK(ctx.Rsp == (DWORD64)(ULONG_PTR)(fake_stack + 6), "Case 2A: expected unwound Rsp");

    /* Case 2B: UnwindData points to PAGE_NOACCESS -> returns NULL cleanly without crashing */
    RUNTIME_FUNCTION rf_bad_ui = { 0x0000, 0x0100, 0x1000 };
    memset(&ctx, 0, sizeof(ctx));
    ctx.Rip = (DWORD64)(ULONG_PTR)(base + 0x0020);
    ctx.Rsp = (DWORD64)(ULONG_PTR)fake_stack;
    h = RtlVirtualUnwind(UNW_FLAG_EHANDLER, (DWORD64)(ULONG_PTR)base,
                         ctx.Rip, &rf_bad_ui, &ctx, &hdata, &frame, NULL);
    CHECK(h == NULL, "Case 2B: expected NULL handler on NOACCESS UnwindData");

    /* Case 2C: ctx.Rsp points to PAGE_NOACCESS (prolog unwind + epilog unwind) -> returns NULL cleanly */
    memset(&ctx, 0, sizeof(ctx));
    ctx.Rip = (DWORD64)(ULONG_PTR)(base + 0x0020);
    ctx.Rsp = (DWORD64)(ULONG_PTR)(base + 0x2000);
    h = RtlVirtualUnwind(UNW_FLAG_EHANDLER, (DWORD64)(ULONG_PTR)base,
                         ctx.Rip, &rf_pc, &ctx, &hdata, &frame, NULL);
    CHECK(h == NULL, "Case 2C (prolog): expected NULL handler on NOACCESS Rsp");

    /* Epilog on readable page (+0x4100: add rsp, 0x28; ret), ctx.Rsp is PAGE_NOACCESS */
    uint8_t epi[] = { 0x48, 0x83, 0xC4, 0x28, 0xC3 };
    memcpy(base + 0x4100, epi, sizeof(epi));
    RUNTIME_FUNCTION rf_epi = { 0x40F0, 0x4120, 0x4000 };
    memset(&ctx, 0, sizeof(ctx));
    ctx.Rip = (DWORD64)(ULONG_PTR)(base + 0x4100);
    ctx.Rsp = (DWORD64)(ULONG_PTR)(base + 0x2000);
    h = RtlVirtualUnwind(UNW_FLAG_NHANDLER, (DWORD64)(ULONG_PTR)base,
                         ctx.Rip, &rf_epi, &ctx, &hdata, &frame, NULL);
    CHECK(h == NULL, "Case 2C (epilog): expected NULL handler on NOACCESS Rsp");

    /* Case 2D: fe itself is on PAGE_NOACCESS -> returns NULL cleanly */
    memset(&ctx, 0, sizeof(ctx));
    ctx.Rip = (DWORD64)(ULONG_PTR)(base + 0x0020);
    ctx.Rsp = (DWORD64)(ULONG_PTR)fake_stack;
    h = RtlVirtualUnwind(UNW_FLAG_NHANDLER, (DWORD64)(ULONG_PTR)base,
                         ctx.Rip, (RUNTIME_FUNCTION *)(base + 0x3000), &ctx, &hdata, &frame, NULL);
    CHECK(h == NULL, "Case 2D: expected NULL handler on NOACCESS RUNTIME_FUNCTION");

    /* Case 2E: cyclic UNW_FLAG_CHAININFO -> terminates cleanly without hanging */
    uint8_t *ui_cyc = base + 0x4200;
    ui_cyc[0] = (4 << 3) | 1; /* Version=1, Flags=UNW_FLAG_CHAININFO (4) */
    ui_cyc[1] = 0;            /* SizeOfProlog=0 */
    ui_cyc[2] = 0;            /* CountOfCodes=0 */
    ui_cyc[3] = 0;
    RUNTIME_FUNCTION *cyc_chain = (RUNTIME_FUNCTION *)(ui_cyc + 4);
    cyc_chain->BeginAddress = 0x4300;
    cyc_chain->EndAddress   = 0x4320;
    cyc_chain->UnwindData   = 0x4200; /* points right back to ui_cyc! */
    RUNTIME_FUNCTION rf_cyc = { 0x4300, 0x4320, 0x4200 };
    memset(&ctx, 0, sizeof(ctx));
    ctx.Rip = (DWORD64)(ULONG_PTR)(base + 0x4300);
    ctx.Rsp = (DWORD64)(ULONG_PTR)fake_stack;
    h = RtlVirtualUnwind(UNW_FLAG_NHANDLER, (DWORD64)(ULONG_PTR)base,
                         ctx.Rip, &rf_cyc, &ctx, &hdata, &frame, NULL);
    CHECK(h == NULL, "Case 2E: cyclic UNW_FLAG_CHAININFO must terminate cleanly");

    /* Case 2F: unsorted dynamic table turned PAGE_NOACCESS + indirect UnwindData|1 -> PAGE_NOACCESS */
    uint8_t *dyn_pg = (uint8_t *)VirtualAlloc(NULL, 0x2000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(dyn_pg != NULL, "VirtualAlloc dyn_pg failed");
    if (dyn_pg) {
        RUNTIME_FUNCTION *unsorted = (RUNTIME_FUNCTION *)(dyn_pg + 0x0000);
        unsorted[0].BeginAddress = 0x0200; unsorted[0].EndAddress = 0x0300; unsorted[0].UnwindData = 0x1001; /* indirect -> page 1 */
        unsorted[1].BeginAddress = 0x0100; unsorted[1].EndAddress = 0x0200; unsorted[1].UnwindData = 0x1001;
        CHECK(RtlAddFunctionTable(unsorted, 2, (DWORD64)(ULONG_PTR)dyn_pg), "RtlAddFunctionTable unsorted failed");
        CHECK(VirtualProtect(dyn_pg + 0x1000, 0x1000, PAGE_NOACCESS, &old_prot), "NOACCESS dyn_pg+0x1000");
        DWORD64 lb = 0;
        RUNTIME_FUNCTION *found = RtlLookupFunctionEntry((DWORD64)(ULONG_PTR)(dyn_pg + 0x0110), &lb, NULL);
        CHECK(found == NULL, "Case 2F (indirect NOACCESS): expected NULL, got %p", (void *)found);
        CHECK(VirtualProtect(dyn_pg + 0x0000, 0x1000, PAGE_NOACCESS, &old_prot), "NOACCESS dyn_pg+0x0000");
        found = RtlLookupFunctionEntry((DWORD64)(ULONG_PTR)(dyn_pg + 0x0110), &lb, NULL);
        CHECK(found == NULL, "Case 2F (table NOACCESS): expected NULL, got %p", (void *)found);
        RtlDeleteFunctionTable(unsorted);
        VirtualFree(dyn_pg, 0, MEM_RELEASE);
    }

    /* Case 2G: RtlVirtualUnwind2 with PAGE_NOACCESS pc vs PAGE_NOACCESS Rsp */
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    pRtlVirtualUnwind2_t pUnwind2 = ntdll ? (pRtlVirtualUnwind2_t)GetProcAddress(ntdll, "RtlVirtualUnwind2") : NULL;
    if (pUnwind2) {
        BOOLEAN mf = FALSE;
        PEXCEPTION_ROUTINE hr = NULL;
        ULONG64 fr2 = 0;
        void *hd2 = NULL;

        memset(&ctx, 0, sizeof(ctx));
        ctx.Rip = (DWORD64)(ULONG_PTR)(base + 0x0020);
        ctx.Rsp = (DWORD64)(ULONG_PTR)fake_stack;
        NTSTATUS st = pUnwind2(UNW_FLAG_NHANDLER, (ULONG64)(ULONG_PTR)base, ctx.Rip,
                               &rf_pc, &ctx, &mf, &hd2, &fr2, NULL, NULL, NULL, &hr, 0);
        CHECK(st == 0 && ctx.Rip == 0x000000014000BEEFULL,
              "Case 2G (NOACCESS pc): expected st=0 Rip=0x14000BEEF, got st=%#lx Rip=%#llx",
              (unsigned long)st, (unsigned long long)ctx.Rip);

        memset(&ctx, 0, sizeof(ctx));
        ctx.Rip = (DWORD64)(ULONG_PTR)(base + 0x0020);
        ctx.Rsp = (DWORD64)(ULONG_PTR)(base + 0x2000);
        st = pUnwind2(UNW_FLAG_NHANDLER, (ULONG64)(ULONG_PTR)base, ctx.Rip,
                      &rf_pc, &ctx, &mf, &hd2, &fr2, NULL, NULL, NULL, &hr, 0);
        CHECK((DWORD)st == 0xC0000005u, "Case 2G (NOACCESS Rsp): expected STATUS_ACCESS_VIOLATION, got %#lx",
              (unsigned long)st);
    }

    VirtualFree(base, 0, MEM_RELEASE);
}

#else /* i386 */

static volatile void *g_veh_target_page = NULL;
static volatile LONG g_veh_hits = 0;
static volatile ULONG_PTR g_veh_fault_type = 0;
static volatile ULONG_PTR g_veh_fault_addr = 0;

static LONG CALLBACK veh_unprotect_code32(PEXCEPTION_POINTERS ep)
{
    if (ep->ExceptionRecord->ExceptionCode == STATUS_ACCESS_VIOLATION &&
        ep->ExceptionRecord->NumberParameters >= 2 &&
        g_veh_target_page != NULL) {
        ULONG_PTR addr = ep->ExceptionRecord->ExceptionInformation[1];
        ULONG_PTR page = (ULONG_PTR)g_veh_target_page;
        if (addr >= page && addr < page + 0x1000) {
            DWORD old_prot = 0;
            g_veh_fault_type = ep->ExceptionRecord->ExceptionInformation[0];
            g_veh_fault_addr = addr;
            InterlockedIncrement(&g_veh_hits);
            if (VirtualProtect((void *)page, 0x1000, PAGE_EXECUTE_READWRITE, &old_prot))
                return EXCEPTION_CONTINUE_EXECUTION;
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

typedef DWORD (__cdecl *fn32_noarg_t)(void);

static void test_i386_noaccess_exec_veh(void)
{
    uint8_t *page = (uint8_t *)VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    CHECK(page != NULL, "VirtualAlloc page failed");
    if (!page) return;

    uint8_t code[] = {
        0xB8, 0x09, 0x75, 0x33, 0x01,       /* mov eax, 0x01337509 */
        0xC3                                /* ret */
    };
    memcpy(page, code, sizeof(code));

    PVOID vh = AddVectoredExceptionHandler(1, veh_unprotect_code32);
    CHECK(vh != NULL, "AddVectoredExceptionHandler failed");

    DWORD old_prot = 0;
    CHECK(VirtualProtect(page, 0x1000, PAGE_NOACCESS, &old_prot), "VirtualProtect NOACCESS failed");
    g_veh_hits = 0;
    g_veh_fault_type = 0;
    g_veh_fault_addr = 0;
    g_veh_target_page = page;

    DWORD res = ((fn32_noarg_t)page)();
    CHECK(res == 0x01337509u, "i386 Case 1: expected 0x01337509, got %#lx", (unsigned long)res);
    CHECK(g_veh_hits == 1, "i386 Case 1: expected 1 VEH hit, got %ld", (long)g_veh_hits);
    CHECK(g_veh_fault_type == 8, "i386 Case 1: expected execute fault (8), got %lu", (unsigned long)g_veh_fault_type);
    CHECK(g_veh_fault_addr == (ULONG_PTR)page, "i386 Case 1: unexpected fault addr %p", (void *)g_veh_fault_addr);

    g_veh_target_page = NULL;
    RemoveVectoredExceptionHandler(vh);
    VirtualFree(page, 0, MEM_RELEASE);
}

typedef struct {
    void *Next;
    void *Handler;
} seh32_rec_t;

static volatile LONG g_seh32_walk_hits = 0;
static volatile LONG g_top_filter_hits = 0;
static volatile DWORD g_top_filter_flags = 0;
static void *g_saved_fs0 = NULL;
static uintptr_t g_saved_stack_base = 0;
static uintptr_t g_saved_stack_limit = 0;

static inline void *get_fs0(void) { void *v; __asm__ volatile("movl %%fs:0, %0" : "=r"(v)); return v; }
static inline void set_fs0(void *v) { __asm__ volatile("movl %0, %%fs:0" : : "r"(v) : "memory"); }
static inline uintptr_t get_fs4(void) { uintptr_t v; __asm__ volatile("movl %%fs:4, %0" : "=r"(v)); return v; }
static inline void set_fs4(uintptr_t v) { __asm__ volatile("movl %0, %%fs:4" : : "r"(v) : "memory"); }
static inline uintptr_t get_fs8(void) { uintptr_t v; __asm__ volatile("movl %%fs:8, %0" : "=r"(v)); return v; }
static inline void set_fs8(uintptr_t v) { __asm__ volatile("movl %0, %%fs:8" : : "r"(v) : "memory"); }

static int __cdecl seh32_continue_search(PEXCEPTION_RECORD rec, void *frame, PCONTEXT ctx, void *dc)
{
    (void)rec; (void)frame; (void)ctx; (void)dc;
    InterlockedIncrement(&g_seh32_walk_hits);
    return 1; /* ExceptionContinueSearch */
}

static LONG WINAPI top_filter_recover_bad_fs0(PEXCEPTION_POINTERS ep)
{
    if (ep->ExceptionRecord->ExceptionCode == 0xE0000509u) {
        g_top_filter_flags = ep->ExceptionRecord->ExceptionFlags;
        InterlockedIncrement(&g_top_filter_hits);
        set_fs0(g_saved_fs0);
        set_fs4(g_saved_stack_base);
        set_fs8(g_saved_stack_limit);
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void test_i386_noaccess_fs0_chain(void)
{
    void *noacc = VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(noacc != NULL, "VirtualAlloc NOACCESS for FS:[0] test failed");
    if (!noacc) return;

    LPTOP_LEVEL_EXCEPTION_FILTER prev_filter = SetUnhandledExceptionFilter(top_filter_recover_bad_fs0);
    g_seh32_walk_hits = 0;
    g_top_filter_hits = 0;
    g_top_filter_flags = 0;

    g_saved_fs0 = get_fs0();
    g_saved_stack_base = get_fs4();
    g_saved_stack_limit = get_fs8();

    seh32_rec_t rec;
    rec.Next = noacc;
    rec.Handler = (void *)seh32_continue_search;

    /* Expand TEB [StackLimit, StackBase] to encompass noacc so frame_ok(noacc) passes,
     * directly exercising tt_peek_ptr fault-safety in seh32.cpp dispatch_exception. */
    uintptr_t lo = g_saved_stack_limit;
    uintptr_t hi = g_saved_stack_base;
    uintptr_t na = (uintptr_t)noacc;
    if (na < lo) set_fs8(na);
    if (na + 0x1000 > hi) set_fs4(na + 0x1000);
    set_fs0(&rec);

    RaiseException(0xE0000509u, 0, 0, NULL);

    /* Ensure restored even if something unexpected occurred */
    set_fs0(g_saved_fs0);
    set_fs4(g_saved_stack_base);
    set_fs8(g_saved_stack_limit);
    SetUnhandledExceptionFilter(prev_filter);

    CHECK(g_seh32_walk_hits == 1, "i386 Case 2: expected 1 SEH record hit, got %ld", (long)g_seh32_walk_hits);
    CHECK(g_top_filter_hits == 1, "i386 Case 2: expected top filter hit, got %ld", (long)g_top_filter_hits);
    CHECK((g_top_filter_flags & 0x08u /* EXCEPTION_STACK_INVALID */) != 0,
          "i386 Case 2: expected EXCEPTION_STACK_INVALID flag, got %#lx", (unsigned long)g_top_filter_flags);

    VirtualFree(noacc, 0, MEM_RELEASE);
}

#endif

int main(void)
{
#ifdef __x86_64__
    test_x64_noaccess_exec_veh();
    test_x64_direct_virtual_unwind();
#else
    test_i386_noaccess_exec_veh();
    test_i386_noaccess_fs0_chain();
#endif
    if (g_fail) {
        fprintf(stderr, "SEH_NOACCESS_UNWIND_509 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("SEH_NOACCESS_UNWIND_509 OK\n");
    return 0;
}
