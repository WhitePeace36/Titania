/* Wave 1236 (ARC Raiders kernelbase!kb_ntcall Nt*InformationProcess/Thread hook routing +
 * TITANIA_DEBUG=2 NtProtectVirtualMemory hook-target & ICB writer-ptr/writer-ref diagnostics):
 * 1. x64 kernelbase.dll's read-only .rdata IMPORT+IAT contains NtQueryInformationProcess,
 *    NtSetInformationProcess, NtQueryInformationThread, NtSetInformationThread resolved to ntdll.
 * 2. Patching all 4 ntdll exports in-memory with inline hooks (preserving original stubs) and
 *    invoking Win32 kernel32/kernelbase wrappers:
 *      SetErrorMode, GetErrorMode, QueryFullProcessImageNameW/A, K32GetProcessImageFileNameW/A,
 *      IsWow64Process, IsWow64Process2, GetProcessMitigationPolicy, SetProcessMitigationPolicy,
 *      GetProcessInformation, GetProcessHandleCount, GetProcessIoCounters, GetProcessAffinityMask,
 *      GetPriorityClass, SetPriorityClass, SetThreadDescription, GetThreadDescription,
 *      SetThreadPriority, SetThreadAffinityMask
 *    invokes the guest ntdll hooks with ZERO recursion AND LdrFindEntryForAddress(return_address)
 *    resolves to kernelbase.dll on every call.
 * 3. (--diag-check under TITANIA_DEBUG=2): exercises NtProtectVirtualMemory hook-target resolution
 *    and x64 ICB log_icb_cold_branches writer-ptr (+0x20 deref) & lea installer-site logging. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <windows.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (gle=%lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)

typedef LONG NTSTATUS;
typedef struct {
    LIST_ENTRY InLoadOrderLinks;
    LIST_ENTRY InMemoryOrderLinks;
    LIST_ENTRY InInitializationOrderLinks;
    PVOID DllBase;
} LDR_ENTRY_MIN;

typedef NTSTATUS (WINAPI *ldr_find_t)(const void *, LDR_ENTRY_MIN **);
typedef NTSTATUS (WINAPI *nt_qip_t)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (WINAPI *nt_sip_t)(HANDLE, ULONG, PVOID, ULONG);
typedef NTSTATUS (WINAPI *nt_qit_t)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (WINAPI *nt_sit_t)(HANDLE, ULONG, PVOID, ULONG);

static HMODULE g_nt, g_kb;
static ldr_find_t pLdrFindEntryForAddress;

static nt_qip_t orig_qip;
static nt_sip_t orig_sip;
static nt_qit_t orig_qit;
static nt_sit_t orig_sit;

static BYTE *fn_qip, *fn_sip, *fn_qit, *fn_sit;
static BYTE saved_qip[16], saved_sip[16], saved_qit[16], saved_sit[16];
static size_t len_qip, len_sip, len_qit, len_sit;

static volatile LONG hits_qip, hits_sip, hits_qit, hits_sit;
static volatile ULONG last_cls_qip, last_cls_sip, last_cls_qit, last_cls_sit;
static volatile LONG g_bad_ra;
static volatile LONG g_check_kb_ra = 1;

static void check_ra(const void *ra)
{
    if (!g_check_kb_ra) return;
    LDR_ENTRY_MIN *ent = NULL;
    NTSTATUS st = pLdrFindEntryForAddress(ra, &ent);
    if (st != 0 || !ent || ent->DllBase != (PVOID)g_kb) {
        if (InterlockedIncrement(&g_bad_ra) == 1)
            printf("FAIL: LdrFindEntryForAddress(ra=%p) st=0x%lx ent=%p base=%p want=%p\n",
                   ra, (unsigned long)st, (void *)ent, ent ? ent->DllBase : NULL, (void *)g_kb);
    }
}

static NTSTATUS WINAPI hook_qip(HANDLE h, ULONG cls, PVOID buf, ULONG len, PULONG ret)
{
    check_ra(__builtin_return_address(0));
    InterlockedIncrement(&hits_qip);
    last_cls_qip = cls;
    return orig_qip(h, cls, buf, len, ret);
}

static NTSTATUS WINAPI hook_sip(HANDLE h, ULONG cls, PVOID buf, ULONG len)
{
    check_ra(__builtin_return_address(0));
    InterlockedIncrement(&hits_sip);
    last_cls_sip = cls;
    return orig_sip(h, cls, buf, len);
}

static NTSTATUS WINAPI hook_qit(HANDLE h, ULONG cls, PVOID buf, ULONG len, PULONG ret)
{
    check_ra(__builtin_return_address(0));
    InterlockedIncrement(&hits_qit);
    last_cls_qit = cls;
    return orig_qit(h, cls, buf, len, ret);
}

static NTSTATUS WINAPI hook_sit(HANDLE h, ULONG cls, PVOID buf, ULONG len)
{
    check_ra(__builtin_return_address(0));
    InterlockedIncrement(&hits_sit);
    last_cls_sit = cls;
    return orig_sit(h, cls, buf, len);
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

typedef NTSTATUS (WINAPI *nt_pvm_t)(HANDLE, PVOID *, SIZE_T *, ULONG, PULONG);

static int protect_via_nt(void *addr, size_t len, DWORD prot, DWORD *old_prot)
{
    nt_pvm_t pNtPVM = (nt_pvm_t)(void *)GetProcAddress(g_nt, "NtProtectVirtualMemory");
    if (!pNtPVM) return VirtualProtect(addr, len, prot, old_prot);
    PVOID base = addr;
    SIZE_T sz = len;
    ULONG old = 0;
    NTSTATUS st = pNtPVM(GetCurrentProcess(), &base, &sz, prot, &old);
    if (st < 0) return 0;
    if (old_prot) *old_prot = old;
    return 1;
}

static int install_one(BYTE *page, int idx, const char *name, void *hook_fn,
                       BYTE **out_fn, void **out_tramp, BYTE *saved, size_t *out_len)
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
    if (!protect_via_nt(fn, len, PAGE_EXECUTE_READWRITE, &old)) return 0;
    memcpy(saved, fn, len);
    BYTE patch[16];
    memset(patch, 0x90, sizeof patch);
    patch[pre] = 0xE9;
    memcpy(patch + pre + 1, &r32, 4);
    memcpy(fn, patch, len);
    protect_via_nt(fn, len, old, &tmp);
    FlushInstructionCache(GetCurrentProcess(), fn, len);
    return 1;
}

static void restore_one(BYTE *fn, const BYTE *saved, size_t len)
{
    DWORD old = 0, tmp = 0;
    if (fn && len && VirtualProtect(fn, len, PAGE_EXECUTE_READWRITE, &old)) {
        memcpy(fn, saved, len);
        VirtualProtect(fn, len, old, &tmp);
        FlushInstructionCache(GetCurrentProcess(), fn, len);
    }
}

#ifdef _WIN64
static void verify_kb_iat_has(const char *name)
{
    IMAGE_NT_HEADERS *nth = (IMAGE_NT_HEADERS *)((BYTE *)g_kb + ((IMAGE_DOS_HEADER *)g_kb)->e_lfanew);
    IMAGE_DATA_DIRECTORY imp_dir = nth->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    IMAGE_DATA_DIRECTORY iat_dir = nth->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IAT];
    CHECK(imp_dir.VirtualAddress != 0 && iat_dir.VirtualAddress != 0);
    IMAGE_IMPORT_DESCRIPTOR *desc = (IMAGE_IMPORT_DESCRIPTOR *)((BYTE *)g_kb + imp_dir.VirtualAddress);
    int found = 0;
    void *want = (void *)GetProcAddress(g_nt, name);
    for (; desc->Name; desc++) {
        const char *dll = (const char *)((BYTE *)g_kb + desc->Name);
        if (_stricmp(dll, "ntdll.dll") != 0) continue;
        ULONG_PTR *ilt = (ULONG_PTR *)((BYTE *)g_kb + desc->OriginalFirstThunk);
        ULONG_PTR *iat = (ULONG_PTR *)((BYTE *)g_kb + desc->FirstThunk);
        for (size_t i = 0; ilt[i]; i++) {
            IMAGE_IMPORT_BY_NAME *ibn = (IMAGE_IMPORT_BY_NAME *)((BYTE *)g_kb + ilt[i]);
            if (strcmp((const char *)ibn->Name, name) == 0) {
                CHECK((void *)iat[i] == want);
                MEMORY_BASIC_INFORMATION mbi;
                CHECK(VirtualQuery(&iat[i], &mbi, sizeof mbi) && mbi.Protect == PAGE_READONLY);
                found = 1;
                break;
            }
        }
    }
    CHECK(found == 1);
}

/* x64 ICB diagnostic check: writer loads [rip+w1236_holder] -> [+0x20] (kernelbase base) and sets w1236_flag=1,
 * while w1236_installer takes `lea rcx, [rip+w1236_writer]` so log_icb_cold_branches dumps both writer-ptr & writer-ref. */
struct w1236_box { uint64_t pad[4]; void *mod_base; };
static struct w1236_box g_w1236_box;
extern struct w1236_box *w1236_holder;
extern void w1236_ic_pass(void);
extern void w1236_icb_helper(void *target);
extern char w1236_icb_resume[];
extern void w1236_icb_outer(void *target);
extern void w1236_writer(void);
extern void *w1236_installer(void);
__asm__(
    "  .data\n"
    "  .balign 8\n"
    "  .globl w1236_flag\nw1236_flag:\n  .byte 0x00\n"
    "  .balign 8\n"
    "  .globl w1236_holder\nw1236_holder:\n  .quad 0\n"
    "  .text\n"
    "  .globl w1236_ic_pass\nw1236_ic_pass:\n"
    "  jmpq *%r10\n"
    "  .p2align 4\n"
    "  .globl w1236_writer\n  .def w1236_writer; .scl 2; .type 32; .endef\n  .seh_proc w1236_writer\nw1236_writer:\n"
    "  subq $0x28, %rsp\n  .seh_stackalloc 0x28\n  .seh_endprologue\n"
    "  movq w1236_holder(%rip), %rax\n"
    "  movq 0x20(%rax), %rax\n"
    "  testq %rax, %rax\n"
    "  jz 1f\n"
    "  movb $1, w1236_flag(%rip)\n"
    "1:\n  addq $0x28, %rsp\n  ret\n  .seh_endproc\n"
    "  .p2align 4\n"
    "  .globl w1236_installer\nw1236_installer:\n"
    "  movl $0x1236aabb, %edx\n"
    "  leaq w1236_writer(%rip), %rax\n"
    "  ret\n"
    "  .globl w1236_icb_helper\n  .def w1236_icb_helper; .scl 2; .type 32; .endef\n  .seh_proc w1236_icb_helper\nw1236_icb_helper:\n"
    "  subq $0x28, %rsp\n  .seh_stackalloc 0x28\n  .seh_endprologue\n"
    "  call *%rcx\n"
    "  .globl w1236_icb_resume\nw1236_icb_resume:\n"
    "  addq $0x28, %rsp\n  ret\n  .seh_endproc\n"
    "  .globl w1236_icb_outer\n  .def w1236_icb_outer; .scl 2; .type 32; .endef\n  .seh_proc w1236_icb_outer\nw1236_icb_outer:\n"
    "  subq $0x28, %rsp\n  .seh_stackalloc 0x28\n  .seh_endprologue\n"
    "  cmpb $1, w1236_flag(%rip)\n"
    "  .byte 0x0f, 0x85\n"
    "  .long w1236_cold_blk - (. + 4)\n"
    "  .rept 272\n  nop\n  .endr\n"
    "  addq $0x28, %rsp\n  ret\n"
    "w1236_cold_blk:\n"
    "  call w1236_icb_helper\n"
    "  addq $0x28, %rsp\n  ret\n  .seh_endproc\n");

static void *g_nonexec;
static volatile LONG g_veh_hits;
static LONG CALLBACK w1236_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION &&
        ep->ExceptionRecord->NumberParameters >= 2 &&
        ep->ExceptionRecord->ExceptionInformation[0] == 8 &&
        ep->ExceptionRecord->ExceptionInformation[1] == (ULONG_PTR)g_nonexec) {
        InterlockedIncrement(&g_veh_hits);
        ep->ContextRecord->Rsp += 8;
        ep->ContextRecord->Rip = (DWORD64)(uintptr_t)w1236_icb_resume;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void run_icb_diag(void)
{
    g_w1236_box.mod_base = (void *)g_kb;
    w1236_holder = &g_w1236_box;
    CHECK(w1236_installer() == (void *)w1236_writer);
    nt_sip_t pNtSIP = (nt_sip_t)(void *)GetProcAddress(g_nt, "NtSetInformationProcess");
    CHECK(pNtSIP != NULL);
    g_nonexec = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(g_nonexec != NULL);
    if (!g_nonexec) return;
    memset(g_nonexec, 0xC3, 16);
    void *veh = AddVectoredExceptionHandler(1, w1236_veh);
    struct { ULONG Version; ULONG Reserved; void *Callback; } ic = { 0, 0, (void *)w1236_ic_pass };
    g_check_kb_ra = 0;
    CHECK(pNtSIP(GetCurrentProcess(), 40 /* ProcessInstrumentationCallback */, &ic, sizeof ic) == 0);
    w1236_icb_outer(g_nonexec);
    ic.Callback = NULL;
    pNtSIP(GetCurrentProcess(), 40, &ic, sizeof ic);
    g_check_kb_ra = 1;
    RemoveVectoredExceptionHandler(veh);
    VirtualFree(g_nonexec, 0, MEM_RELEASE);
    g_nonexec = NULL;
    CHECK(g_veh_hits == 1);
    printf("X64_DIAG 1\n");
}
#endif

int main(int argc, char **argv)
{
    int diag_mode = (argc > 1 && strcmp(argv[1], "--diag-check") == 0);
    g_nt = GetModuleHandleW(L"ntdll.dll");
    g_kb = GetModuleHandleW(L"kernelbase.dll");
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    CHECK(g_nt != NULL && g_kb != NULL && k32 != NULL);
    pLdrFindEntryForAddress = (ldr_find_t)(void *)GetProcAddress(g_nt, "LdrFindEntryForAddress");
    CHECK(pLdrFindEntryForAddress != NULL);

#ifdef _WIN64
    verify_kb_iat_has("NtQueryInformationProcess");
    verify_kb_iat_has("NtSetInformationProcess");
    verify_kb_iat_has("NtQueryInformationThread");
    verify_kb_iat_has("NtSetInformationThread");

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

    CHECK(install_one(page, 0, "NtQueryInformationProcess", (void *)hook_qip, &fn_qip, (void **)&orig_qip, saved_qip, &len_qip));
    CHECK(install_one(page, 1, "NtSetInformationProcess",   (void *)hook_sip, &fn_sip, (void **)&orig_sip, saved_sip, &len_sip));
    CHECK(install_one(page, 2, "NtQueryInformationThread",  (void *)hook_qit, &fn_qit, (void **)&orig_qit, saved_qit, &len_qit));
    CHECK(install_one(page, 3, "NtSetInformationThread",    (void *)hook_sit, &fn_sit, (void **)&orig_sit, saved_sit, &len_sit));

    /* 1. SetErrorMode / GetErrorMode -> NtQuery/SetInformationProcess(12) */
    LONG b_sip = hits_sip, b_qip = hits_qip;
    UINT orig_em = SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX);
    CHECK(hits_sip > b_sip && last_cls_sip == 12);
    CHECK(hits_qip > b_qip && last_cls_qip == 12);
    b_qip = hits_qip;
    UINT cur_em = GetErrorMode();
    CHECK(hits_qip > b_qip && last_cls_qip == 12);
    CHECK(cur_em == (SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX));
    SetErrorMode(orig_em);

    /* 2. QueryFullProcessImageNameW / A -> NtQueryInformationProcess(43 / 27) */
    WCHAR wpath[MAX_PATH];
    DWORD wlen = MAX_PATH;
    b_qip = hits_qip;
    CHECK(QueryFullProcessImageNameW(GetCurrentProcess(), 0, wpath, &wlen) && wlen > 0);
    CHECK(hits_qip > b_qip && last_cls_qip == 43);

    wlen = MAX_PATH;
    b_qip = hits_qip;
    CHECK(QueryFullProcessImageNameW(GetCurrentProcess(), PROCESS_NAME_NATIVE, wpath, &wlen) && wlen > 0);
    CHECK(hits_qip > b_qip && last_cls_qip == 27);

    char apath[MAX_PATH];
    DWORD alen = MAX_PATH;
    b_qip = hits_qip;
    CHECK(QueryFullProcessImageNameA(GetCurrentProcess(), 0, apath, &alen) && alen > 0);
    CHECK(hits_qip > b_qip && last_cls_qip == 43);

    /* 3. K32GetProcessImageFileNameW / A -> NtQueryInformationProcess(27) */
    typedef DWORD (WINAPI *gpifn_w_t)(HANDLE, LPWSTR, DWORD);
    typedef DWORD (WINAPI *gpifn_a_t)(HANDLE, LPSTR, DWORD);
    gpifn_w_t pK32GPIFNW = (gpifn_w_t)(void *)GetProcAddress(k32, "K32GetProcessImageFileNameW");
    gpifn_a_t pK32GPIFNA = (gpifn_a_t)(void *)GetProcAddress(k32, "K32GetProcessImageFileNameA");
    CHECK(pK32GPIFNW && pK32GPIFNA);
    if (pK32GPIFNW) {
        b_qip = hits_qip;
        CHECK(pK32GPIFNW(GetCurrentProcess(), wpath, MAX_PATH) > 0);
        CHECK(hits_qip > b_qip && last_cls_qip == 27);
    }
    if (pK32GPIFNA) {
        b_qip = hits_qip;
        CHECK(pK32GPIFNA(GetCurrentProcess(), apath, MAX_PATH) > 0);
        CHECK(hits_qip > b_qip && last_cls_qip == 27);
    }

    /* 4. IsWow64Process / IsWow64Process2 -> NtQueryInformationProcess(26) */
    BOOL wow = FALSE;
    b_qip = hits_qip;
    CHECK(IsWow64Process(GetCurrentProcess(), &wow));
    CHECK(hits_qip > b_qip && last_cls_qip == 26);
#ifdef _WIN64
    CHECK(wow == FALSE);
#else
    CHECK(wow == TRUE);
#endif
    typedef BOOL (WINAPI *iw64p2_t)(HANDLE, USHORT *, USHORT *);
    iw64p2_t pIW64P2 = (iw64p2_t)(void *)GetProcAddress(k32, "IsWow64Process2");
    CHECK(pIW64P2 != NULL);
    if (pIW64P2) {
        USHORT pm = 0xFFFF, nm = 0;
        b_qip = hits_qip;
        CHECK(pIW64P2(GetCurrentProcess(), &pm, &nm));
        CHECK(hits_qip > b_qip && last_cls_qip == 26);
        CHECK(nm == 0x8664);
#ifdef _WIN64
        CHECK(pm == 0);
#else
        CHECK(pm == 0x014C);
#endif
    }

    /* 5. GetProcessMitigationPolicy / SetProcessMitigationPolicy -> NtQuery/SetInformationProcess(52) */
    typedef BOOL (WINAPI *gpmp_t)(HANDLE, int, PVOID, SIZE_T);
    typedef BOOL (WINAPI *spmp_t)(int, PVOID, SIZE_T);
    gpmp_t pGPMP = (gpmp_t)(void *)GetProcAddress(k32, "GetProcessMitigationPolicy");
    spmp_t pSPMP = (spmp_t)(void *)GetProcAddress(k32, "SetProcessMitigationPolicy");
    CHECK(pGPMP && pSPMP);
    if (pGPMP && pSPMP) {
        DWORD mit = 0;
        b_qip = hits_qip;
        CHECK(pGPMP(GetCurrentProcess(), 1 /* ProcessASLRPolicy */, &mit, sizeof mit));
        CHECK(hits_qip > b_qip && last_cls_qip == 52);
        b_sip = hits_sip;
        CHECK(pSPMP(1 /* ProcessASLRPolicy */, &mit, sizeof mit));
        CHECK(hits_sip > b_sip && last_cls_sip == 52);
    }

    /* 6. GetProcessHandleCount / GetProcessIoCounters / GetProcessAffinityMask */
    DWORD hcnt = 0;
    b_qip = hits_qip;
    CHECK(GetProcessHandleCount(GetCurrentProcess(), &hcnt));
    CHECK(hits_qip > b_qip && last_cls_qip == 20);

    IO_COUNTERS ioc;
    memset(&ioc, 0, sizeof ioc);
    b_qip = hits_qip;
    CHECK(GetProcessIoCounters(GetCurrentProcess(), &ioc));
    CHECK(hits_qip > b_qip && last_cls_qip == 2);

    DWORD_PTR pm = 0, sm = 0;
    b_qip = hits_qip;
    CHECK(GetProcessAffinityMask(GetCurrentProcess(), &pm, &sm) && pm != 0 && sm != 0);
    CHECK(hits_qip > b_qip && last_cls_qip == 0);

    /* 7. GetPriorityClass / SetPriorityClass -> NtQuery/SetInformationProcess(18) */
    b_qip = hits_qip;
    DWORD orig_pc = GetPriorityClass(GetCurrentProcess());
    CHECK(orig_pc != 0 && hits_qip > b_qip && last_cls_qip == 18);
    b_sip = hits_sip;
    CHECK(SetPriorityClass(GetCurrentProcess(), BELOW_NORMAL_PRIORITY_CLASS));
    CHECK(hits_sip > b_sip && last_cls_sip == 18);
    CHECK(GetPriorityClass(GetCurrentProcess()) == BELOW_NORMAL_PRIORITY_CLASS);
    CHECK(SetPriorityClass(GetCurrentProcess(), orig_pc));

    /* 8. SetThreadDescription / GetThreadDescription -> NtSet/QueryInformationThread(38) */
    typedef HRESULT (WINAPI *std_t)(HANDLE, PCWSTR);
    typedef HRESULT (WINAPI *gtd_t)(HANDLE, PWSTR *);
    std_t pSTD = (std_t)(void *)GetProcAddress(k32, "SetThreadDescription");
    gtd_t pGTD = (gtd_t)(void *)GetProcAddress(k32, "GetThreadDescription");
    CHECK(pSTD && pGTD);
    if (pSTD && pGTD) {
        LONG b_sit = hits_sit, b_qit = hits_qit;
        HRESULT hr = pSTD(GetCurrentThread(), L"wave1236_thr");
        CHECK(SUCCEEDED(hr) && hits_sit > b_sit && last_cls_sit == 38);
        PWSTR desc = NULL;
        hr = pGTD(GetCurrentThread(), &desc);
        CHECK(SUCCEEDED(hr) && hits_qit > b_qit && last_cls_qit == 38);
        CHECK(desc != NULL && wcscmp(desc, L"wave1236_thr") == 0);
        if (desc) LocalFree(desc);
        CHECK(SUCCEEDED(pSTD(GetCurrentThread(), NULL)));
    }

    /* 9. SetThreadPriority -> NtSetInformationThread(3) & SetThreadAffinityMask -> NtSetInformationThread(4) */
    {
        int orig_tp = GetThreadPriority(GetCurrentThread());
        LONG b_sit = hits_sit;
        CHECK(SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL));
        CHECK(hits_sit > b_sit && last_cls_sit == 3);
        CHECK(GetThreadPriority(GetCurrentThread()) == THREAD_PRIORITY_BELOW_NORMAL);
        CHECK(SetThreadPriority(GetCurrentThread(), orig_tp));

        b_sit = hits_sit;
        DWORD_PTR prev_aff = SetThreadAffinityMask(GetCurrentThread(), (DWORD_PTR)1);
        CHECK(prev_aff != 0 && hits_sit > b_sit && last_cls_sit == 4);
        CHECK(SetThreadAffinityMask(GetCurrentThread(), prev_aff) == (DWORD_PTR)1);
    }

    CHECK(g_bad_ra == 0);

    restore_one(fn_qip, saved_qip, len_qip);
    restore_one(fn_sip, saved_sip, len_sip);
    restore_one(fn_qit, saved_qit, len_qit);
    restore_one(fn_sit, saved_sit, len_sit);
    VirtualFree(page, 0, MEM_RELEASE);

#ifdef _WIN64
    if (diag_mode) run_icb_diag();
#else
    (void)diag_mode;
#endif

    /* Verify unhooked fast path still works after restoring ntdll */
    CHECK(SetErrorMode(orig_em) == orig_em);
    CHECK(IsWow64Process(GetCurrentProcess(), &wow));

    if (fails) {
        printf("WAVE_1236 FAIL (%d)\n", fails);
        return 1;
    }
    printf("WAVE_1236 OK\n");
    return 0;
}
