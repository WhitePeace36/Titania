/* Wave 1235: Loader lifecycle, FLS/APC/TLS/shutdown parity, x64 hookable thread-start chain,
 * and BO4 ntdll .data MEM_IMAGE + forged-RA NtTerminateProcess(self, 0) diagnostics.
 *
 * Single source compiled in three modes:
 *   -DW1235_STATIC_DLL -> wave_1235_static.dll (statically imported by main EXE)
 *   -DW1235_DYN_DLL    -> wave_1235_dyn.dll    (loaded dynamically via LoadLibraryA / ExA)
 *   (default)          -> wave_1235_ldr_lifecycle_hooks.exe */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } USTR_;
typedef struct {
    LIST_ENTRY Modules;
    PVOID ServiceTagList;
    LONG LoadCount;
    ULONG LoadWhileUnloadingCount;
    ULONG LowestLink;
#ifdef _WIN64
    ULONG pad0;
#endif
    PVOID DependenciesTail;
    PVOID IncomingDependenciesTail;
    LONG State;
} LDR_DDAG_NODE_;

typedef struct {
    LIST_ENTRY InLoadOrderLinks, InMemoryOrderLinks, InInitializationOrderLinks;
    PVOID DllBase, EntryPoint;
    ULONG SizeOfImage;
#ifdef _WIN64
    ULONG pad0;
#endif
    USTR_ FullDllName, BaseDllName;
    ULONG Flags;
    USHORT LoadCount, TlsIndex;
    LIST_ENTRY HashLinks;
    ULONG TimeDateStamp;
#ifdef _WIN64
    ULONG pad1;
#endif
    PVOID EntryPointActivationContext;
    PVOID Lock;
    LDR_DDAG_NODE_ *DdagNode;
    LIST_ENTRY NodeModuleLink;
    PVOID LoadContext, ParentDllBase, SwitchBackContext;
    PVOID BaseAddrNode[3];
    PVOID MapInfoNode[3];
    ULONG_PTR OriginalBase;
    LONGLONG LoadTime;
    ULONG BaseNameHashValue;
    ULONG LoadReason;
} LDR_ENTRY_;

typedef struct {
    ULONG Length;
    BOOLEAN Initialized;
    BYTE pad0[3];
    PVOID SsHandle;
    LIST_ENTRY InLoadOrderModuleList, InMemoryOrderModuleList, InInitializationOrderModuleList;
    PVOID EntryInProgress;
    BOOLEAN ShutdownInProgress;
    BYTE pad1[3];
#ifdef _WIN64
    ULONG pad2;
#endif
    HANDLE ShutdownThreadId;
} PEB_LDR_DATA_;

#define LDRP_IMAGE_DLL               0x00000004u
#define LDRP_LOAD_NOTIFICATIONS_SENT 0x00000008u
#define LDRP_PROCESS_STATIC_IMPORT   0x00000020u
#define LDRP_IN_LEGACY_LISTS         0x00000040u
#define LDRP_IN_INDEXES              0x00000080u
#define LDRP_ENTRY_PROCESSED         0x00004000u
#define LDRP_PROCESS_ATTACH_CALLED   0x00080000u

static BYTE *get_teb(void)
{
#ifdef _WIN64
    return (BYTE *)__readgsqword(0x30);
#else
    return (BYTE *)__readfsdword(0x18);
#endif
}

static BYTE *get_peb(void)
{
#ifdef _WIN64
    return (BYTE *)__readgsqword(0x60);
#else
    return (BYTE *)__readfsdword(0x30);
#endif
}

static PEB_LDR_DATA_ *get_peb_ldr(void)
{
#ifdef _WIN64
    return *(PEB_LDR_DATA_ **)(get_peb() + 0x18);
#else
    return *(PEB_LDR_DATA_ **)(get_peb() + 0x0C);
#endif
}

static void *get_teb_fls_slots(void)
{
#ifdef _WIN64
    return *(void **)(get_teb() + 0x17C8);
#else
    return *(void **)(get_teb() + 0xFB4);
#endif
}

static LDR_ENTRY_ *find_ldr(PVOID base)
{
    PEB_LDR_DATA_ *ld = get_peb_ldr();
    if (!ld) return NULL;
    LIST_ENTRY *head = &ld->InLoadOrderModuleList;
    for (LIST_ENTRY *e = head->Flink; e && e != head; e = e->Flink) {
        LDR_ENTRY_ *le = (LDR_ENTRY_ *)((BYTE *)e - offsetof(LDR_ENTRY_, InLoadOrderLinks));
        if (le->DllBase == base) return le;
    }
    return NULL;
}

typedef struct {
    int attach_ran;
    int reserved_nonnull;
    ULONG flags_in_attach;
    LONG ddag_state_in_attach;
    volatile LONG thread_attach_count;
    volatile LONG thread_detach_count;
    volatile LONG process_detach_count;
} W1235_DLL_INFO;

#if defined(W1235_STATIC_DLL) || defined(W1235_DYN_DLL)

static W1235_DLL_INFO g_info;
typedef void (WINAPI *detach_hook_t)(void *fls_slots, DWORD fls_slot_val_ok);
static detach_hook_t g_thread_detach_hook;
static DWORD g_fls_probe_slot = FLS_OUT_OF_INDEXES;
static int g_reenter_ldr_shutdown;

__declspec(dllexport) void w1235_get_info(W1235_DLL_INFO *out) { *out = g_info; }
__declspec(dllexport) void w1235_set_detach_hook(detach_hook_t fn, DWORD fls_slot)
{
    g_fls_probe_slot = fls_slot;
    g_thread_detach_hook = fn;
}
__declspec(dllexport) void w1235_set_reenter_shutdown(int on) { g_reenter_ldr_shutdown = on; }

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID reserved)
{
    if (reason == DLL_PROCESS_ATTACH) {
        g_info.attach_ran = 1;
        g_info.reserved_nonnull = (reserved != NULL) ? 1 : 0;
        LDR_ENTRY_ *le = find_ldr((PVOID)h);
        if (le) {
            g_info.flags_in_attach = le->Flags;
            g_info.ddag_state_in_attach = le->DdagNode ? le->DdagNode->State : -999;
        }
    } else if (reason == DLL_THREAD_ATTACH) {
        InterlockedIncrement(&g_info.thread_attach_count);
    } else if (reason == DLL_THREAD_DETACH) {
        InterlockedIncrement(&g_info.thread_detach_count);
        if (g_thread_detach_hook) {
            void *slots = get_teb_fls_slots();
            DWORD ok = 0;
            if (g_fls_probe_slot != FLS_OUT_OF_INDEXES) {
                SetLastError(0x12345678u);
                (void)FlsGetValue(g_fls_probe_slot);
                ok = (GetLastError() == 0) ? 1u : 0u;
            }
            g_thread_detach_hook(slots, ok);
        }
    } else if (reason == DLL_PROCESS_DETACH) {
        InterlockedIncrement(&g_info.process_detach_count);
        if (g_reenter_ldr_shutdown) {
            typedef void (WINAPI *ldr_sd_t)(void);
            ldr_sd_t pLdrSd = (ldr_sd_t)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "LdrShutdownProcess");
            if (pLdrSd) pLdrSd();
        }
    }
    return TRUE;
}

#else /* Main test EXE */

__declspec(dllimport) void w1235_get_info(W1235_DLL_INFO *out);

static int g_fails;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        printf("FAIL line %d: %s: ", __LINE__, #c); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
        g_fails++; \
    } \
} while (0)

/* ---- H5: EXE TLS callback queues an APC to main thread before main() ---- */
static volatile LONG g_main_apc_ran;
static void WINAPI main_init_apc(ULONG_PTR arg)
{
    if (arg == 0x1235A9C1u) InterlockedIncrement(&g_main_apc_ran);
}
static void WINAPI exe_tls_cb(PVOID base, DWORD reason, PVOID reserved)
{
    (void)base; (void)reserved;
    if (reason == DLL_PROCESS_ATTACH)
        QueueUserAPC(main_init_apc, GetCurrentThread(), 0x1235A9C1u);
}
#ifdef _WIN64
#pragma comment(linker, "/INCLUDE:_tls_used")
__attribute__((used, section(".CRT$XLB")))
PIMAGE_TLS_CALLBACK p_w1235_tls_cb = exe_tls_cb;
#else
__attribute__((used, section(".CRT$XLB")))
PIMAGE_TLS_CALLBACK p_w1235_tls_cb = exe_tls_cb;
#endif

/* ---- H6: Static __thread variable for SKIP_THREAD_ATTACH thread ---- */
static __thread uint32_t tl_magic = 0x1235ABCDu;
typedef struct {
    int tls_ptr_nonnull;
    uint32_t initial_val;
    uint32_t written_val;
} SKIP_ATTACH_RES;

static DWORD WINAPI skip_attach_worker(void *arg)
{
    SKIP_ATTACH_RES *r = (SKIP_ATTACH_RES *)arg;
#ifdef _WIN64
    void *tlsp = *(void **)(get_teb() + 0x58);
#else
    void *tlsp = *(void **)(get_teb() + 0x2C);
#endif
    /* Win11 26100 (sweep110): SKIP_THREAD_ATTACH skips static .tls allocation (TEB->ThreadLocalStoragePointer == NULL). */
    r->tls_ptr_nonnull = (tlsp != NULL) ? 1 : 0;
    if (tlsp) {
        r->initial_val = tl_magic;
        tl_magic = 0x55AA1235u;
        r->written_val = tl_magic;
    }
    return 0;
}

/* ---- M1: FLS callbacks before DLL_THREAD_DETACH, TEB->FlsSlots valid during detach ---- */
static volatile LONG g_m1_seq;
static volatile LONG g_m1_fls_ord;
static volatile LONG g_m1_detach_ord;
static volatile int g_m1_slots_valid_in_detach;
static volatile int g_m1_fls_get_ok_in_detach;
static DWORD g_m1_target_tid;
static DWORD g_m1_fls_slot = FLS_OUT_OF_INDEXES;

static void WINAPI m1_fls_cb(void *val)
{
    if ((uintptr_t)val == 0x1235F151u && GetCurrentThreadId() == g_m1_target_tid)
        g_m1_fls_ord = InterlockedIncrement(&g_m1_seq);
}
static void WINAPI m1_detach_hook(void *fls_slots, DWORD fls_ok)
{
    if (GetCurrentThreadId() == g_m1_target_tid) {
        g_m1_detach_ord = InterlockedIncrement(&g_m1_seq);
        g_m1_slots_valid_in_detach = (fls_slots != NULL) ? 1 : 0;
        g_m1_fls_get_ok_in_detach = (fls_ok != 0) ? 1 : 0;
    }
}
static DWORD WINAPI m1_normal_worker(void *arg)
{
    (void)arg;
    g_m1_target_tid = GetCurrentThreadId();
    FlsSetValue(g_m1_fls_slot, (void *)(uintptr_t)0x1235F151u);
    return 0;
}
static volatile int g_m1_explicit_slots_after = -1;
static DWORD WINAPI m1_explicit_worker(void *arg)
{
    (void)arg;
    g_m1_target_tid = GetCurrentThreadId();
    FlsSetValue(g_m1_fls_slot, (void *)(uintptr_t)0x1235F151u);
    typedef void (WINAPI *ldr_sdt_t)(void);
    ldr_sdt_t pSdt = (ldr_sdt_t)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "LdrShutdownThread");
    if (pSdt) pSdt();
    g_m1_explicit_slots_after = (get_teb_fls_slots() == NULL) ? 1 : 0;
    return 0;
}

/* ---- H7: FLS destructor during ExitProcess / LdrShutdownProcess ---- */
static volatile int g_sd_fls_saw_ldr_flag;
static volatile int g_sd_fls_saw_tid;
static volatile int g_sd_fls_saw_rtl;
static void WINAPI sd_fls_cb(void *val)
{
    (void)val;
    PEB_LDR_DATA_ *ld = get_peb_ldr();
    typedef BOOLEAN (WINAPI *rtl_sd_t)(void);
    rtl_sd_t pRtl = (rtl_sd_t)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlDllShutdownInProgress");
    if (ld) {
        g_sd_fls_saw_ldr_flag = ld->ShutdownInProgress ? 1 : 0;
        g_sd_fls_saw_tid = (ld->ShutdownThreadId == (HANDLE)(uintptr_t)GetCurrentThreadId()) ? 1 : 0;
    }
    if (pRtl) g_sd_fls_saw_rtl = pRtl() ? 1 : 0;
    if (g_sd_fls_saw_ldr_flag && g_sd_fls_saw_tid && g_sd_fls_saw_rtl) {
        printf("W1235_SD_FLS_OK\n");
        fflush(stdout);
    }
}

#ifdef _WIN64
/* ---- H3 & H4 (x64): inline hooks on NtContinue, RtlUserThreadStart, BaseThreadInitThunk ---- */
static unsigned char g_hook_saved[3][12];
void *g_hook_target[3];
static volatile LONG g_hook_hits[3];
static volatile LONG g_h4_attach_before;
static volatile LONG g_h4_attach_in_ntcont;
static volatile LONG g_h3_uts_hit;
static volatile LONG g_h3_btit_hit;

void w1235_unhook(int idx)
{
    DWORD old = 0;
    VirtualProtect(g_hook_target[idx], 12, PAGE_EXECUTE_READWRITE, &old);
    memcpy(g_hook_target[idx], g_hook_saved[idx], 12);
    VirtualProtect(g_hook_target[idx], 12, old, &old);
    FlushInstructionCache(GetCurrentProcess(), g_hook_target[idx], 12);
}

void w1235_on_ntcont(void)
{
    InterlockedIncrement(&g_hook_hits[0]);
    w1235_unhook(0);
    W1235_DLL_INFO info;
    w1235_get_info(&info);
    g_h4_attach_in_ntcont = info.thread_attach_count;
}
void w1235_on_uts(void)
{
    InterlockedIncrement(&g_h3_uts_hit);
    w1235_unhook(1);
}
void w1235_on_btit(void)
{
    InterlockedIncrement(&g_h3_btit_hit);
    w1235_unhook(2);
}

extern void hook_ntcont_asm(void);
extern void hook_uts_asm(void);
extern void hook_btit_asm(void);
__asm__(".text\n"
        ".globl hook_ntcont_asm\nhook_ntcont_asm:\n"
        "    pushq %rcx\n    pushq %rdx\n    subq $0x28, %rsp\n"
        "    call w1235_on_ntcont\n"
        "    addq $0x28, %rsp\n    popq %rdx\n    popq %rcx\n"
        "    jmp *g_hook_target(%rip)\n"
        ".globl hook_uts_asm\nhook_uts_asm:\n"
        "    pushq %rcx\n    pushq %rdx\n    subq $0x28, %rsp\n"
        "    call w1235_on_uts\n"
        "    addq $0x28, %rsp\n    popq %rdx\n    popq %rcx\n"
        "    jmp *g_hook_target+8(%rip)\n"
        ".globl hook_btit_asm\nhook_btit_asm:\n"
        "    pushq %rcx\n    pushq %rdx\n    pushq %r8\n    subq $0x20, %rsp\n"
        "    call w1235_on_btit\n"
        "    addq $0x20, %rsp\n    popq %r8\n    popq %rdx\n    popq %rcx\n"
        "    jmp *g_hook_target+16(%rip)\n");

static int install_hook(int idx, HMODULE mod, const char *name, void (*fn)(void))
{
    unsigned char *t = (unsigned char *)(void *)GetProcAddress(mod, name);
    DWORD old = 0;
    if (!t || !VirtualProtect(t, 12, PAGE_EXECUTE_READWRITE, &old)) return 0;
    g_hook_target[idx] = t;
    g_hook_hits[idx] = 0;
    memcpy(g_hook_saved[idx], t, 12);
    t[0] = 0x48; t[1] = 0xB8; memcpy(t + 2, &fn, 8); t[10] = 0xFF; t[11] = 0xE0;
    VirtualProtect(t, 12, old, &old);
    FlushInstructionCache(GetCurrentProcess(), t, 12);
    return 1;
}

static DWORD WINAPI simple_worker(void *arg) { return (DWORD)(uintptr_t)arg + 7u; }
#endif

static void check_ntdll_image_rw(const char *label, const void *ptr, HMODULE ntdll)
{
    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof mbi);
    SIZE_T got = VirtualQuery(ptr, &mbi, sizeof mbi);
    CHECK(got == sizeof mbi && mbi.State == MEM_COMMIT && mbi.Type == MEM_IMAGE &&
          (mbi.Protect & 0xFF) == PAGE_READWRITE && mbi.AllocationBase == (PVOID)ntdll,
          "%s (%p): got=%lu State=0x%lx Type=0x%lx Protect=0x%lx AllocBase=%p ntdll=%p",
          label, ptr, (unsigned long)got, (unsigned long)mbi.State, (unsigned long)mbi.Type,
          (unsigned long)mbi.Protect, mbi.AllocationBase, (void *)ntdll);
}

static int run_forged_exit(void)
{
    /* Record a probe file in the recent-CreateFileW ring, then call NtTerminateProcess(-1, 0)
     * from an anonymous RWX shellcode stub (non-module / forged return address) with code == 0. */
    HANDLE hf = CreateFileW(L"wave1235_forged_probe_file", GENERIC_READ, FILE_SHARE_READ,
                            NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
    void *pNtTerm = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtTerminateProcess");
    if (!pNtTerm) return 99;
    BYTE *sc = (BYTE *)VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!sc) return 98;
    memset(sc, 0x90, 0x100);
#ifdef _WIN64
    /* sub rsp, 0x28; mov rcx, -1; xor edx, edx; mov rax, pNtTerm; call rax; add rsp, 0x28; ret */
    static const BYTE tmpl[] = {
        0x48, 0x83, 0xEC, 0x28,
        0x48, 0xC7, 0xC1, 0xFF, 0xFF, 0xFF, 0xFF,
        0x31, 0xD2,
        0x48, 0xB8, 0,0,0,0,0,0,0,0,
        0xFF, 0xD0,
        0x48, 0x83, 0xC4, 0x28,
        0xC3
    };
    memcpy(sc + 0x40, tmpl, sizeof tmpl);
    memcpy(sc + 0x40 + 15, &pNtTerm, 8);
    ((void (*)(void))(void *)(sc + 0x40))();
#else
    /* push 0; push -1; mov eax, pNtTerm; call eax; ret */
    static const BYTE tmpl[] = {
        0x6A, 0x00,
        0x6A, 0xFF,
        0xB8, 0,0,0,0,
        0xFF, 0xD0,
        0xC3
    };
    memcpy(sc + 0x40, tmpl, sizeof tmpl);
    memcpy(sc + 0x40 + 5, &pNtTerm, 4);
    ((void (*)(void))(void *)(sc + 0x40))();
#endif
    return 97;
}

int main(int argc, char **argv)
{
    if (argc >= 2 && !strcmp(argv[1], "shutdown")) {
        DWORD slot = FlsAlloc(sd_fls_cb);
        if (slot == FLS_OUT_OF_INDEXES) return 11;
        FlsSetValue(slot, (void *)(uintptr_t)0x1235u);
        ExitProcess(0);
    }
    if (argc >= 2 && !strcmp(argv[1], "ldr-shutdown")) {
        HMODULE hdyn = LoadLibraryA("wave_1235_dyn.dll");
        if (!hdyn) return 21;
        typedef void (*get_info_t)(W1235_DLL_INFO *);
        typedef void (*set_reent_t)(int);
        get_info_t pGet = (get_info_t)(void *)GetProcAddress(hdyn, "w1235_get_info");
        set_reent_t pReent = (set_reent_t)(void *)GetProcAddress(hdyn, "w1235_set_reenter_shutdown");
        if (!pGet || !pReent) return 22;
        pReent(1);
        DWORD slot = FlsAlloc(sd_fls_cb);
        if (slot == FLS_OUT_OF_INDEXES) return 23;
        FlsSetValue(slot, (void *)(uintptr_t)0x1235u);
        typedef void (WINAPI *ldr_sd_t)(void);
        ldr_sd_t pLdrSd = (ldr_sd_t)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "LdrShutdownProcess");
        if (!pLdrSd) return 24;
        pLdrSd();
        pLdrSd();
        W1235_DLL_INFO di;
        pGet(&di);
        PEB_LDR_DATA_ *ld = get_peb_ldr();
        if (!g_sd_fls_saw_ldr_flag || !g_sd_fls_saw_tid || !g_sd_fls_saw_rtl) return 25;
        if (di.process_detach_count != 1) return 26;
        if (!ld || !ld->ShutdownInProgress) return 27;
        printf("W1235_LDR_SD_OK\n");
        fflush(stdout);
        ExitProcess(0);
    }
    if (argc >= 2 && !strcmp(argv[1], "forged-exit")) {
        return run_forged_exit();
    }

    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE hstatic = GetModuleHandleA("wave_1235_static.dll");
    CHECK(ntdll && k32 && hstatic, "core modules loaded");

    /* 1. H5: main-thread APC queued during EXE TLS callback drained before main() */
    CHECK(g_main_apc_ran == 1, "H5: main-thread APC queued in TLS did not drain before main (got %ld)", (long)g_main_apc_ran);

    /* 2. H2 + H8: static DLL got lpvReserved != NULL, State==8 + flags set in DllMain, State==9 after */
    W1235_DLL_INFO si;
    memset(&si, 0, sizeof si);
    w1235_get_info(&si);
    CHECK(si.attach_ran == 1, "H2: static DLL attach_ran=%d", si.attach_ran);
    CHECK(si.reserved_nonnull == 1, "H2: static DLL lpvReserved was NULL");
    CHECK(si.ddag_state_in_attach == 8, "H8: static DLL DdagNode->State in DllMain=%ld (want 8)", (long)si.ddag_state_in_attach);
    /* Win11 26100 (sweep110): LDRP_ENTRY_PROCESSED (0x4000) is clear on Win11 26100 modules. */
    CHECK((si.flags_in_attach & (LDRP_PROCESS_ATTACH_CALLED | LDRP_LOAD_NOTIFICATIONS_SENT |
                                 LDRP_PROCESS_STATIC_IMPORT | LDRP_IN_LEGACY_LISTS | LDRP_IN_INDEXES)) ==
          (LDRP_PROCESS_ATTACH_CALLED | LDRP_LOAD_NOTIFICATIONS_SENT |
           LDRP_PROCESS_STATIC_IMPORT | LDRP_IN_LEGACY_LISTS | LDRP_IN_INDEXES),
          "H8: static DLL flags in DllMain=0x%08lx", (unsigned long)si.flags_in_attach);
    LDR_ENTRY_ *le_static = find_ldr(hstatic);
    CHECK(le_static && le_static->DdagNode && le_static->DdagNode->State == 9,
          "H8: static DLL State after attach=%ld (want 9)",
          (le_static && le_static->DdagNode) ? (long)le_static->DdagNode->State : -999L);

    /* Dynamic DLL: lpvReserved == NULL, State==8 + flags in DllMain, State==9 after */
    HMODULE hdyn = LoadLibraryA("wave_1235_dyn.dll");
    CHECK(hdyn != NULL, "LoadLibraryA(wave_1235_dyn.dll) failed (%lu)", GetLastError());
    typedef void (*get_info_t)(W1235_DLL_INFO *);
    typedef void (*set_hook_t)(void (WINAPI *)(void *, DWORD), DWORD);
    get_info_t pDynInfo = hdyn ? (get_info_t)(void *)GetProcAddress(hdyn, "w1235_get_info") : NULL;
    set_hook_t pDynHook = hdyn ? (set_hook_t)(void *)GetProcAddress(hdyn, "w1235_set_detach_hook") : NULL;
    CHECK(pDynInfo && pDynHook, "dynamic DLL exports found");
    if (pDynInfo) {
        W1235_DLL_INFO di;
        pDynInfo(&di);
        CHECK(di.attach_ran == 1 && di.reserved_nonnull == 0,
              "H2: dynamic DLL attach_ran=%d reserved_nonnull=%d (want 1, 0)", di.attach_ran, di.reserved_nonnull);
        CHECK(di.ddag_state_in_attach == 8,
              "H8: dynamic DLL DdagNode->State in DllMain=%ld (want 8)", (long)di.ddag_state_in_attach);
        CHECK((di.flags_in_attach & (LDRP_PROCESS_ATTACH_CALLED | LDRP_LOAD_NOTIFICATIONS_SENT |
                                     LDRP_IN_LEGACY_LISTS | LDRP_IN_INDEXES)) ==
              (LDRP_PROCESS_ATTACH_CALLED | LDRP_LOAD_NOTIFICATIONS_SENT |
               LDRP_IN_LEGACY_LISTS | LDRP_IN_INDEXES),
              "H8: dynamic DLL flags in DllMain=0x%08lx", (unsigned long)di.flags_in_attach);
        CHECK((di.flags_in_attach & LDRP_PROCESS_STATIC_IMPORT) == 0,
              "H8: dynamic DLL must not have ProcessStaticImport (0x%08lx)", (unsigned long)di.flags_in_attach);
    }
    LDR_ENTRY_ *le_dyn = hdyn ? find_ldr(hdyn) : NULL;
    CHECK(le_dyn && le_dyn->DdagNode && le_dyn->DdagNode->State == 9,
          "H8: dynamic DLL State after attach=%ld (want 9)",
          (le_dyn && le_dyn->DdagNode) ? (long)le_dyn->DdagNode->State : -999L);

    /* Win11 26100 (sweep110): DONT_RESOLVE_DLL_REFERENCES keeps LoadReason == LoadReasonDynamicLoad (4) */
    char tmp_dir[MAX_PATH], copy_path[MAX_PATH];
    GetTempPathA(sizeof tmp_dir, tmp_dir);
    snprintf(copy_path, sizeof copy_path, "%sw1235_nores_%lu.dll", tmp_dir, (unsigned long)GetCurrentProcessId());
    CHECK(CopyFileA("wave_1235_dyn.dll", copy_path, FALSE), "CopyFileA failed (%lu)", GetLastError());
    HMODULE hnores = LoadLibraryExA(copy_path, NULL, DONT_RESOLVE_DLL_REFERENCES);
    CHECK(hnores != NULL, "LoadLibraryExA(DONT_RESOLVE_DLL_REFERENCES) failed (%lu)", GetLastError());
    if (hnores) {
        LDR_ENTRY_ *le_nr = find_ldr(hnores);
        CHECK(le_nr && le_nr->LoadReason == 4u,
              "H8: DONT_RESOLVE_DLL_REFERENCES LoadReason=%lu (want 4 on Win11 26100)", le_nr ? (unsigned long)le_nr->LoadReason : 999UL);
        FreeLibrary(hnores);
    }
    DeleteFileA(copy_path);

    /* 3. H6: Win11 26100 (sweep110): NtCreateThreadEx(SKIP_THREAD_ATTACH=0x02) leaves ThreadLocalStoragePointer == NULL */
    typedef LONG (WINAPI *nt_ctex_t)(PHANDLE, ACCESS_MASK, PVOID, HANDLE, PVOID, PVOID, ULONG, SIZE_T, SIZE_T, SIZE_T, PVOID);
    nt_ctex_t pNtCreateThreadEx = (nt_ctex_t)(void *)GetProcAddress(ntdll, "NtCreateThreadEx");
    CHECK(pNtCreateThreadEx != NULL, "NtCreateThreadEx found");
    if (pNtCreateThreadEx) {
        w1235_get_info(&si);
        LONG before = si.thread_attach_count;
        SKIP_ATTACH_RES res = { -1, 0, 0 };
        HANDLE ht = NULL;
        LONG st = pNtCreateThreadEx(&ht, THREAD_ALL_ACCESS, NULL, GetCurrentProcess(),
                                    (PVOID)skip_attach_worker, &res, 0x02u /* SKIP_THREAD_ATTACH */, 0, 0, 0, NULL);
        CHECK(st == 0 && ht != NULL, "H6: NtCreateThreadEx(SKIP_THREAD_ATTACH) st=0x%lx", (unsigned long)st);
        if (ht) {
            CHECK(WaitForSingleObject(ht, 5000) == WAIT_OBJECT_0, "H6: worker wait failed");
            CloseHandle(ht);
        }
        w1235_get_info(&si);
        CHECK(res.tls_ptr_nonnull == 0,
              "H6: SKIP_THREAD_ATTACH expected ThreadLocalStoragePointer==NULL (got ptr=%d)",
              res.tls_ptr_nonnull);
        CHECK(si.thread_attach_count == before,
              "H6: SKIP_THREAD_ATTACH still called DLL_THREAD_ATTACH (%ld -> %ld)",
              (long)before, (long)si.thread_attach_count);
    }

    /* 4. M1: LdrShutdownThread FLS callbacks before DLL_THREAD_DETACH, TEB->FlsSlots valid during detach */
    g_m1_fls_slot = FlsAlloc(m1_fls_cb);
    CHECK(g_m1_fls_slot != FLS_OUT_OF_INDEXES, "M1: FlsAlloc failed");
    if (g_m1_fls_slot != FLS_OUT_OF_INDEXES && pDynHook) {
        pDynHook(m1_detach_hook, g_m1_fls_slot);
        /* 4a. Normal thread exit */
        g_m1_seq = g_m1_fls_ord = g_m1_detach_ord = 0;
        g_m1_slots_valid_in_detach = g_m1_fls_get_ok_in_detach = 0;
        HANDLE ht = CreateThread(NULL, 0, m1_normal_worker, NULL, 0, NULL);
        CHECK(ht && WaitForSingleObject(ht, 5000) == WAIT_OBJECT_0, "M1: normal worker wait");
        if (ht) CloseHandle(ht);
        CHECK(g_m1_fls_ord == 1 && g_m1_detach_ord == 2,
              "M1: normal thread order fls=%ld detach=%ld (want 1, 2)", (long)g_m1_fls_ord, (long)g_m1_detach_ord);
        CHECK(g_m1_slots_valid_in_detach == 1 && g_m1_fls_get_ok_in_detach == 1,
              "M1: normal thread TEB->FlsSlots invalid during DLL_THREAD_DETACH (%d, %d)",
              g_m1_slots_valid_in_detach, g_m1_fls_get_ok_in_detach);

        /* 4b. Explicit LdrShutdownThread */
        g_m1_seq = g_m1_fls_ord = g_m1_detach_ord = 0;
        g_m1_slots_valid_in_detach = g_m1_fls_get_ok_in_detach = 0;
        g_m1_explicit_slots_after = -1;
        ht = CreateThread(NULL, 0, m1_explicit_worker, NULL, 0, NULL);
        CHECK(ht && WaitForSingleObject(ht, 5000) == WAIT_OBJECT_0, "M1: explicit worker wait");
        if (ht) CloseHandle(ht);
        CHECK(g_m1_fls_ord == 1 && g_m1_detach_ord == 2,
              "M1: explicit LdrShutdownThread order fls=%ld detach=%ld (want 1, 2)", (long)g_m1_fls_ord, (long)g_m1_detach_ord);
        CHECK(g_m1_slots_valid_in_detach == 1 && g_m1_fls_get_ok_in_detach == 1,
              "M1: explicit LdrShutdownThread TEB->FlsSlots invalid during DLL_THREAD_DETACH (%d, %d)",
              g_m1_slots_valid_in_detach, g_m1_fls_get_ok_in_detach);
        CHECK(g_m1_explicit_slots_after == 1,
              "M1: TEB->FlsSlots not cleared after LdrShutdownThread (%d)", g_m1_explicit_slots_after);

        pDynHook(NULL, FLS_OUT_OF_INDEXES);
        FlsFree(g_m1_fls_slot);
    }

    /* 5. BO4 residual: PEB->Ldr, PEB->LoaderLock, PEB->FastPebLock all MEM_IMAGE inside ntdll.dll */
    BYTE *peb = get_peb();
#ifdef _WIN64
    void *peb_ldr = *(void **)(peb + 0x018);
    void *fast_peb = *(void **)(peb + 0x038);
    void *ldr_lock = *(void **)(peb + 0x110);
#else
    void *peb_ldr = *(void **)(peb + 0x00C);
    void *fast_peb = *(void **)(peb + 0x01C);
    void *ldr_lock = *(void **)(peb + 0x0A0);
#endif
    check_ntdll_image_rw("PEB->Ldr", peb_ldr, ntdll);
    check_ntdll_image_rw("PEB->LoaderLock", ldr_lock, ntdll);
    check_ntdll_image_rw("PEB->FastPebLock", fast_peb, ntdll);

#ifdef _WIN64
    /* 6. H4 (x64): DLL_THREAD_ATTACH runs BEFORE NtContinue on secondary thread start */
    w1235_get_info(&si);
    g_h4_attach_before = si.thread_attach_count;
    g_h4_attach_in_ntcont = -1;
    CHECK(install_hook(0, ntdll, "NtContinue", hook_ntcont_asm), "H4: hook NtContinue");
    HANDLE ht4 = CreateThread(NULL, 0, simple_worker, (void *)10, 0, NULL);
    DWORD ec4 = 0;
    CHECK(ht4 && WaitForSingleObject(ht4, 5000) == WAIT_OBJECT_0 && GetExitCodeThread(ht4, &ec4) && ec4 == 17,
          "H4: worker failed ec=%lu", (unsigned long)ec4);
    if (ht4) CloseHandle(ht4);
    CHECK(g_hook_hits[0] == 1, "H4: NtContinue hook hits=%ld", (long)g_hook_hits[0]);
    CHECK(g_h4_attach_in_ntcont == g_h4_attach_before + 1,
          "H4: DLL_THREAD_ATTACH did not run before NtContinue (before=%ld in_ntcont=%ld)",
          (long)g_h4_attach_before, (long)g_h4_attach_in_ntcont);

    /* 7. H3 (x64): inline hooks on ntdll!RtlUserThreadStart & kernel32!BaseThreadInitThunk fire */
    g_h3_uts_hit = g_h3_btit_hit = 0;
    CHECK(install_hook(1, ntdll, "RtlUserThreadStart", hook_uts_asm), "H3: hook RtlUserThreadStart");
    CHECK(install_hook(2, k32, "BaseThreadInitThunk", hook_btit_asm), "H3: hook BaseThreadInitThunk");
    HANDLE ht3 = CreateThread(NULL, 0, simple_worker, (void *)20, 0, NULL);
    DWORD ec3 = 0;
    CHECK(ht3 && WaitForSingleObject(ht3, 5000) == WAIT_OBJECT_0 && GetExitCodeThread(ht3, &ec3) && ec3 == 27,
          "H3: worker failed ec=%lu", (unsigned long)ec3);
    if (ht3) CloseHandle(ht3);
    CHECK(g_h3_uts_hit == 1, "H3: RtlUserThreadStart hook hits=%ld", (long)g_h3_uts_hit);
    CHECK(g_h3_btit_hit == 1, "H3: BaseThreadInitThunk hook hits=%ld", (long)g_h3_btit_hit);
#endif

    if (hdyn) FreeLibrary(hdyn);

    if (g_fails) {
        printf("WAVE_1235 FAIL (%d)\n", g_fails);
        return 1;
    }
    printf("WAVE_1235 OK\n");
    return 0;
}
#endif
