/*
 * Topic 463 dual-arch regression suite (real-game pure-Windows-parity fixes):
 *   1. AION 2 + FragPunk live PEB->Ldr EntryPoint / Flags / InInitializationOrderModuleList
 *      truth, forward thread-attach / reverse thread-detach ordering, and no DLL_PROCESS_DETACH
 *      re-entry when ExitProcess() is called during DLL_PROCESS_ATTACH TLS callback.
 *   2. ARC Raiders direct syscall / int 0x2e / ProcessInstrumentationCallback red-zone-free
 *      host syscall stack (0 bytes below RSP written), XMM0-XMM5 preservation, and R10 scrub.
 *   3. ARC Raiders SEC_IMAGE NtMapViewOfSection(STATUS_IMAGE_NOT_AT_BASE) no double-relocation.
 *   4. FragPunk tbs.dll 21/21 Wine/Windows EAT closure + 8-byte TBS_CONTEXT_PARAMS2 v2 probe
 *      + Tbsip_Submit_Command / TBS API probing & error codes.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <psapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>

static int g_failures = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_failures++; \
    } \
} while (0)

/* ---- Static EXE TLS callback for ExitProcess-in-DLL_PROCESS_ATTACH parity test ---- */
static void append_marker_char(char ch)
{
    char path[MAX_PATH] = { 0 };
    if (GetEnvironmentVariableA("RG463_TLS_MARKER", path, sizeof path) == 0 || !path[0]) return;
    HANDLE f = CreateFileA(path, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f != INVALID_HANDLE_VALUE) {
        DWORD w = 0;
        WriteFile(f, &ch, 1, &w, NULL);
        CloseHandle(f);
    }
}

static void WINAPI exe_tls_cb(PVOID base, DWORD reason, PVOID reserved)
{
    (void)base; (void)reserved;
    char mode[16] = { 0 };
    if (GetEnvironmentVariableA("RG463_TLS_EXIT_MODE", mode, sizeof mode) == 0) return;
    if (reason == DLL_PROCESS_ATTACH) {
        append_marker_char('A');
        if (mode[0] == '1') ExitProcess(42);
    } else if (reason == DLL_PROCESS_DETACH) {
        append_marker_char('D');
    }
}

#ifdef _WIN64
__attribute__((used, section(".CRT$XLB")))
static PIMAGE_TLS_CALLBACK p_exe_tls_cb = exe_tls_cb;
#else
__attribute__((used, section(".CRT$XLB")))
static PIMAGE_TLS_CALLBACK p_exe_tls_cb = exe_tls_cb;
#endif

/* ---- PEB->Ldr structures ---- */
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } USTR_;
typedef struct {
    LIST_ENTRY InLoadOrderLinks, InMemoryOrderLinks, InInitializationOrderLinks;
    PVOID DllBase, EntryPoint;
    ULONG SizeOfImage;
    USTR_ FullDllName, BaseDllName;
    ULONG Flags;
    USHORT LoadCount, TlsIndex;
    LIST_ENTRY HashLinks;
    ULONG TimeDateStamp;
} LDR_ENTRY_;
typedef struct {
    ULONG Length; BOOLEAN Initialized; PVOID SsHandle;
    LIST_ENTRY InLoadOrderModuleList, InMemoryOrderModuleList, InInitializationOrderModuleList;
} PEB_LDR_DATA_;

#define LDRP_IMAGE_DLL              0x00000004u
#define LDRP_ENTRY_PROCESSED        0x00004000u
#define LDRP_DONT_CALL_FOR_THREADS  0x00040000u
#define LDRP_PROCESS_ATTACH_CALLED  0x00080000u

static PEB_LDR_DATA_ *get_peb_ldr(void)
{
#ifdef _WIN64
    return *(PEB_LDR_DATA_ **)(__readgsqword(0x60) + 0x18);
#else
    return *(PEB_LDR_DATA_ **)(__readfsdword(0x30) + 0x0C);
#endif
}

static LDR_ENTRY_ *find_ldr_entry(HMODULE h)
{
    PEB_LDR_DATA_ *ld = get_peb_ldr();
    if (!ld) return NULL;
    LIST_ENTRY *head = &ld->InLoadOrderModuleList;
    for (LIST_ENTRY *e = head->Flink; e && e != head; e = e->Flink) {
        LDR_ENTRY_ *le = (LDR_ENTRY_ *)((BYTE *)e - offsetof(LDR_ENTRY_, InLoadOrderLinks));
        if (le->DllBase == (PVOID)h) return le;
    }
    return NULL;
}

static DWORD WINAPI noop_thread(LPVOID p)
{
    (void)p;
    return 0;
}

static void spawn_and_join_thread(void)
{
    HANDLE th = CreateThread(NULL, 0, noop_thread, NULL, 0, NULL);
    CHECK(th != NULL, "CreateThread failed");
    if (th) {
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }
}

/* ---- Test 1: Live PEB->Ldr EntryPoint / Flags / InitOrder + TLS ExitProcess guard ---- */
static int g_order_events[16];
static int g_order_count = 0;

static void WINAPI record_order(int tag, DWORD reason)
{
    if (g_order_count < 16)
        g_order_events[g_order_count++] = (tag << 8) | (int)(reason & 0xFF);
}

static void copy_helper_dll(const char *src_dll, const char *suffix, char *out_path, size_t out_sz)
{
    char tmp[MAX_PATH];
    GetTempPathA(MAX_PATH, tmp);
    snprintf(out_path, out_sz, "%srg463_%lu_%s.dll", tmp, (unsigned long)GetCurrentProcessId(), suffix);
    BOOL ok = CopyFileA(src_dll, out_path, FALSE);
    CHECK(ok, "CopyFileA(%s -> %s) failed (%lu)", src_dll, out_path, GetLastError());
}

static void test_ldr_live_truth(void)
{
    /* Main EXE must NOT be in PEB->Ldr->InInitializationOrderModuleList (Windows parity). */
    HMODULE self = GetModuleHandleA(NULL);
    PEB_LDR_DATA_ *ld = get_peb_ldr();
    CHECK(ld != NULL, "PEB->Ldr non-NULL");
    if (ld) {
        BOOL exe_in_init = FALSE;
        LIST_ENTRY *head = &ld->InInitializationOrderModuleList;
        int steps = 0;
        for (LIST_ENTRY *e = head->Flink; e && e != head && steps < 1024; e = e->Flink, steps++) {
            LDR_ENTRY_ *le = (LDR_ENTRY_ *)((BYTE *)e - offsetof(LDR_ENTRY_, InInitializationOrderLinks));
            if (le->DllBase == (PVOID)self) exe_in_init = TRUE;
        }
        CHECK(!exe_in_init, "main EXE must not appear in InInitializationOrderModuleList");
    }

    char exe_dir[MAX_PATH], src_dll[MAX_PATH];
    GetModuleFileNameA(NULL, exe_dir, MAX_PATH);
    char *slash = strrchr(exe_dir, '\\');
    if (slash) slash[1] = 0;
    snprintf(src_dll, sizeof src_dll, "%srealgame_463_dll.dll", exe_dir);

    typedef void *(*p_alt)(void);
    typedef void (*p_cnt)(LONG[8]);
    typedef void (*p_cb)(void (WINAPI *)(int, DWORD), int);

    /* 1a. Self-modifying ldr->EntryPoint = DllMain2 during DLL_PROCESS_ATTACH */
    char p_ep[MAX_PATH];
    copy_helper_dll(src_dll, "ep", p_ep, sizeof p_ep);
    SetEnvironmentVariableA("RG463_DLL_MODE", "rewrite_ep");
    HMODULE h_ep = LoadLibraryA(p_ep);
    SetEnvironmentVariableA("RG463_DLL_MODE", NULL);
    CHECK(h_ep != NULL, "LoadLibraryA(rg463_ep) failed (%lu)", GetLastError());
    if (h_ep) {
        p_alt get_alt = (p_alt)(void *)GetProcAddress(h_ep, "rg463_get_alt_entry");
        p_cnt get_cnt = (p_cnt)(void *)GetProcAddress(h_ep, "rg463_get_counts");
        CHECK(get_alt && get_cnt, "helper exports resolved");
        void *alt_ep = get_alt ? get_alt() : NULL;
        LDR_ENTRY_ *le = find_ldr_entry(h_ep);
        CHECK(le != NULL, "LDR entry found for rg463_ep");
        if (le) {
            CHECK(le->EntryPoint == alt_ep, "ldr->EntryPoint reflects guest update");
            CHECK(le->LoadCount == 1, "M-2: dynamic DLL LoadCount == 1 (got %u)", (unsigned)le->LoadCount);
            /* Win11 26100 (sweep110): LDRP_ENTRY_PROCESSED (0x4000) is clear on Win11 26100 modules. */
            CHECK((le->Flags & (LDRP_IMAGE_DLL | LDRP_PROCESS_ATTACH_CALLED)) ==
                  (LDRP_IMAGE_DLL | LDRP_PROCESS_ATTACH_CALLED),
                  "ldr->Flags has IMAGE_DLL|PROCESS_ATTACH_CALLED (got %#lx)",
                  (unsigned long)le->Flags);
            /* M-2: verify LoadCount increments on 2nd LoadLibraryA and decrements on FreeLibrary */
            HMODULE h_ep2 = LoadLibraryA(p_ep);
            CHECK(h_ep2 == h_ep && le->LoadCount == 2, "M-2: LoadCount incremented to 2 (got %u)", (unsigned)le->LoadCount);
            if (h_ep2) FreeLibrary(h_ep2);
            CHECK(le->LoadCount == 1, "M-2: LoadCount decremented back to 1 (got %u)", (unsigned)le->LoadCount);
        }
        /* M-2: main EXE and ntdll.dll have pinned LoadCount == 0xFFFF */
        LDR_ENTRY_ *le_exe = find_ldr_entry(self);
        LDR_ENTRY_ *le_nt = find_ldr_entry(GetModuleHandleA("ntdll.dll"));
        CHECK(le_exe && le_exe->LoadCount == 0xFFFFu, "M-2: main EXE LoadCount == 0xFFFF (got %u)", le_exe ? (unsigned)le_exe->LoadCount : 0u);
        CHECK(le_nt && le_nt->LoadCount == 0xFFFFu, "M-2: ntdll LoadCount == 0xFFFF (got %u)", le_nt ? (unsigned)le_nt->LoadCount : 0u);
        MODULEINFO mi = { 0 };
        CHECK(GetModuleInformation(GetCurrentProcess(), h_ep, &mi, sizeof mi), "GetModuleInformation succeeded");
        CHECK(mi.EntryPoint == alt_ep, "GetModuleInformation reports live ldr->EntryPoint");

        spawn_and_join_thread();
        LONG c[8] = { 0 };
        if (get_cnt) get_cnt(c);
        CHECK(c[0] == 1, "orig DllMain PROCESS_ATTACH == 1 (got %ld)", c[0]);
        CHECK(c[1] == 0 && c[2] == 0, "orig DllMain NOT called for thread attach/detach (%ld/%ld)", c[1], c[2]);
        CHECK(c[4] == 1 && c[5] == 1, "new DllMain2 called for thread attach & detach (%ld/%ld)", c[4], c[5]);
        CHECK((c[7] & LDRP_IMAGE_DLL) != 0, "LDRP_IMAGE_DLL set before DLL_PROCESS_ATTACH");
        /* Win10/11 LdrpInitializeNode sets EntryProcessed | ProcessAttachCalled before invoking DllMain */
        CHECK((c[7] & LDRP_PROCESS_ATTACH_CALLED) != 0, "LDRP_PROCESS_ATTACH_CALLED set during DLL_PROCESS_ATTACH");

        /* Test FreeLibrary calls DllMain2(DLL_PROCESS_DETACH) (cannot read counts after unload,
         * so verify clean unload without faulting). */
        CHECK(FreeLibrary(h_ep), "FreeLibrary(rg463_ep) succeeded");
    }
    DeleteFileA(p_ep);

    /* 1b. Self-clearing ldr->EntryPoint = NULL during DLL_PROCESS_ATTACH */
    char p_null[MAX_PATH];
    copy_helper_dll(src_dll, "null", p_null, sizeof p_null);
    SetEnvironmentVariableA("RG463_DLL_MODE", "clear_ep");
    HMODULE h_null = LoadLibraryA(p_null);
    SetEnvironmentVariableA("RG463_DLL_MODE", NULL);
    CHECK(h_null != NULL, "LoadLibraryA(rg463_null) failed");
    if (h_null) {
        p_cnt get_cnt = (p_cnt)(void *)GetProcAddress(h_null, "rg463_get_counts");
        spawn_and_join_thread();
        LONG c[8] = { 0 };
        if (get_cnt) get_cnt(c);
        CHECK(c[0] == 1 && c[1] == 0 && c[2] == 0 && c[4] == 0 && c[5] == 0,
              "NULL ldr->EntryPoint suppresses thread calls (%ld %ld %ld %ld %ld)", c[0], c[1], c[2], c[4], c[5]);
        CHECK(FreeLibrary(h_null), "FreeLibrary(rg463_null) succeeded");
    }
    DeleteFileA(p_null);

    /* 1c. Setting LDRP_DONT_CALL_FOR_THREADS (0x40000) directly in ldr->Flags */
    char p_fl[MAX_PATH];
    copy_helper_dll(src_dll, "flags", p_fl, sizeof p_fl);
    SetEnvironmentVariableA("RG463_DLL_MODE", "set_no_threads");
    HMODULE h_fl = LoadLibraryA(p_fl);
    SetEnvironmentVariableA("RG463_DLL_MODE", NULL);
    CHECK(h_fl != NULL, "LoadLibraryA(rg463_flags) failed");
    if (h_fl) {
        p_cnt get_cnt = (p_cnt)(void *)GetProcAddress(h_fl, "rg463_get_counts");
        spawn_and_join_thread();
        LONG c[8] = { 0 };
        if (get_cnt) get_cnt(c);
        CHECK(c[0] == 1 && c[1] == 0 && c[2] == 0,
              "LDRP_DONT_CALL_FOR_THREADS in ldr->Flags suppresses thread calls (%ld %ld %ld)", c[0], c[1], c[2]);
        CHECK(FreeLibrary(h_fl), "FreeLibrary(rg463_flags) succeeded");
    }
    DeleteFileA(p_fl);

    /* 1d. Forward InInitializationOrderModuleList on DLL_THREAD_ATTACH & reverse on DLL_THREAD_DETACH,
     * plus DisableThreadLibraryCalls syncing LDRP_DONT_CALL_FOR_THREADS into ldr->Flags */
    char p_o1[MAX_PATH], p_o2[MAX_PATH];
    copy_helper_dll(src_dll, "ord1", p_o1, sizeof p_o1);
    copy_helper_dll(src_dll, "ord2", p_o2, sizeof p_o2);
    HMODULE h_o1 = LoadLibraryA(p_o1);
    HMODULE h_o2 = LoadLibraryA(p_o2);
    CHECK(h_o1 && h_o2, "LoadLibraryA(ord1/ord2) succeeded");
    if (h_o1 && h_o2) {
        p_cb cb1 = (p_cb)(void *)GetProcAddress(h_o1, "rg463_set_order_cb");
        p_cb cb2 = (p_cb)(void *)GetProcAddress(h_o2, "rg463_set_order_cb");
        g_order_count = 0;
        if (cb1) cb1(record_order, 1);
        if (cb2) cb2(record_order, 2);
        spawn_and_join_thread();
        CHECK(g_order_count == 4 &&
              g_order_events[0] == ((1 << 8) | DLL_THREAD_ATTACH) &&
              g_order_events[1] == ((2 << 8) | DLL_THREAD_ATTACH) &&
              g_order_events[2] == ((2 << 8) | DLL_THREAD_DETACH) &&
              g_order_events[3] == ((1 << 8) | DLL_THREAD_DETACH),
              "thread attach forward [1,2] & detach reverse [2,1] (n=%d: %#x %#x %#x %#x)",
              g_order_count, g_order_events[0], g_order_events[1], g_order_events[2], g_order_events[3]);

        /* DisableThreadLibraryCalls must set LDRP_DONT_CALL_FOR_THREADS in ldr->Flags */
        CHECK(DisableThreadLibraryCalls(h_o1), "DisableThreadLibraryCalls(h_o1) succeeded");
        LDR_ENTRY_ *le1 = find_ldr_entry(h_o1);
        CHECK(le1 && (le1->Flags & LDRP_DONT_CALL_FOR_THREADS),
              "DisableThreadLibraryCalls sets LDRP_DONT_CALL_FOR_THREADS in ldr->Flags");
        g_order_count = 0;
        spawn_and_join_thread();
        /* recorded (RUN23 FW 3, sweep353 dtl): no effect on a DLL with a TLS directory, as MinGW gives every DLL */
        CHECK(g_order_count == 4 &&
              g_order_events[0] == ((1 << 8) | DLL_THREAD_ATTACH) &&
              g_order_events[1] == ((2 << 8) | DLL_THREAD_ATTACH) &&
              g_order_events[2] == ((2 << 8) | DLL_THREAD_DETACH) &&
              g_order_events[3] == ((1 << 8) | DLL_THREAD_DETACH),
              "after DisableThreadLibraryCalls(h_o1) both, with a TLS directory, still get thread calls (n=%d)", g_order_count);
        if (cb1) cb1(NULL, 0);
        if (cb2) cb2(NULL, 0);
        FreeLibrary(h_o2);
        FreeLibrary(h_o1);
    }
    DeleteFileA(p_o1);
    DeleteFileA(p_o2);

    /* 1e. ExitProcess inside DLL_PROCESS_ATTACH TLS callback does NOT re-enter DLL_PROCESS_DETACH */
    char self_path[MAX_PATH], tmp[MAX_PATH], m1[MAX_PATH], m2[MAX_PATH];
    GetModuleFileNameA(NULL, self_path, MAX_PATH);
    GetTempPathA(MAX_PATH, tmp);
    snprintf(m1, sizeof m1, "%srg463_tls1_%lu.txt", tmp, (unsigned long)GetCurrentProcessId());
    snprintf(m2, sizeof m2, "%srg463_tls2_%lu.txt", tmp, (unsigned long)GetCurrentProcessId());
    DeleteFileA(m1);
    DeleteFileA(m2);

    for (int mode = 1; mode <= 2; mode++) {
        const char *mf = mode == 1 ? m1 : m2;
        SetEnvironmentVariableA("RG463_TLS_EXIT_MODE", mode == 1 ? "1" : "2");
        SetEnvironmentVariableA("RG463_TLS_MARKER", mf);
        char cmd[MAX_PATH + 32];
        snprintf(cmd, sizeof cmd, "\"%s\" --child-noop", self_path);
        STARTUPINFOA si;
        PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof si); si.cb = sizeof si;
        memset(&pi, 0, sizeof pi);
        BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
        SetEnvironmentVariableA("RG463_TLS_EXIT_MODE", NULL);
        SetEnvironmentVariableA("RG463_TLS_MARKER", NULL);
        CHECK(ok, "CreateProcessA(tls mode %d) succeeded", mode);
        if (ok) {
            WaitForSingleObject(pi.hProcess, 10000);
            DWORD ec = 0;
            GetExitCodeProcess(pi.hProcess, &ec);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            CHECK(ec == (DWORD)(mode == 1 ? 42 : 0), "tls mode %d exit code == %d (got %lu)",
                  mode, mode == 1 ? 42 : 0, (unsigned long)ec);
            char buf[32] = { 0 };
            DWORD got = 0;
            HANDLE f = CreateFileA(mf, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
            if (f != INVALID_HANDLE_VALUE) {
                ReadFile(f, buf, sizeof buf - 1, &got, NULL);
                CloseHandle(f);
            }
            const char *want = mode == 1 ? "A" : "AD";
            CHECK(got == strlen(want) && !strcmp(buf, want),
                  "tls mode %d marker == \"%s\" (got \"%s\", len=%lu)", mode, want, buf, (unsigned long)got);
        }
        DeleteFileA(mf);
    }
}

/* ---- Test 2 (x86_64): Direct syscall / int 0x2e / instrcb red-zone & XMM0-XMM5 hygiene ---- */
#ifdef _WIN64
typedef struct {
    ULONG_PTR status, rcx, rdx, r8, r9, r10, r11, efl, want_rip;
    uint32_t redzone_corrupted;
    uint32_t xmm_corrupted;
} syscall_hygiene_res;

static DWORD find_ssn(const char *name)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    const unsigned char *p = (const unsigned char *)GetProcAddress(nt, name);
    if (!p || p[0] != 0x4C || p[1] != 0x8B || p[2] != 0xD1 || p[3] != 0xB8) return 0xFFFFFFFFu;
    DWORD ssn = 0;
    memcpy(&ssn, p + 4, 4);
    return ssn;
}

/* Runs direct syscall or int 0x2e with a 256-byte sentinel pattern BELOW guest RSP and known
 * patterns in XMM0-XMM5, verifying 0 bytes below RSP modified, XMM0-XMM5 intact, and R10 == 0. */
static __attribute__((noinline)) void probe_syscall_hygiene(DWORD ssn, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3,
                                                            int use_int2e, syscall_hygiene_res *out)
{
    memset(out, 0, sizeof *out);
    alignas(16) uint64_t xmm_in[12], xmm_out[12];
    for (int i = 0; i < 12; i++) xmm_in[i] = 0x1122334455667700ull + (uint64_t)i * 0x0101010101010101ull;
    memset(xmm_out, 0, sizeof xmm_out);

    /* Reserve 512 bytes on our stack; we place RSP at buf+384 so [RSP-256..RSP-1] is our canary! */
    alignas(16) unsigned char redzone_check[256];
    for (int i = 0; i < 256; i++) redzone_check[i] = (unsigned char)(0xA5u ^ (unsigned)i);

    ULONG_PTR got_st = 0, got_rcx = 0, got_rdx = 0, got_r8 = 0, got_r9 = 0, got_r10 = 0, got_r11 = 0, got_efl = 0, want_rip = 0;
    unsigned char after_buf[256];
    memset(after_buf, 0, sizeof after_buf);

    /* Pack args in a struct so inline asm has minimal operands and zero spills */
    struct {
        ULONG_PTR ssn, a1, a2, a3;
        void *xmm_in, *xmm_out, *before, *after;
        ULONG_PTR st, rcx, rdx, r8, r9, r10, r11, efl, want_rip;
    } ctx = { ssn, a1, a2, a3, xmm_in, xmm_out, redzone_check, after_buf, 0, 0, 0, 0, 0, 0, 0, 0, 0 };

    if (!use_int2e) {
        __asm__ volatile(
            "pushq %%rbx\n\t"
            "pushq %%r12\n\t"
            "pushq %%r13\n\t"
            "movq %[p], %%rbx\n\t"
            /* Allocate 512 bytes below current rsp; put 256-byte sentinel at [rsp - 256 .. rsp - 1]
             * (by allocating 256 bytes of buffer BELOW rsp via moving rsp down only after writing,
             *  or simpler: sub $512, rsp; write 256 sentinel bytes at 0(%rsp)..255(%rsp); add $256, rsp!) */
            "subq $512, %%rsp\n\t"
            "movq %%rsp, %%rdi\n\t"
            "movq 48(%%rbx), %%rsi\n\t"       /* before */
            "movl $32, %%ecx\n\t"
            "rep movsq\n\t"
            "addq $256, %%rsp\n\t"            /* NOW [rsp - 256 .. rsp - 1] holds exact 256-byte sentinel! */
            /* Load XMM0-XMM5 */
            "movq 32(%%rbx), %%rax\n\t"       /* xmm_in */
            "movaps 0x00(%%rax), %%xmm0\n\t"
            "movaps 0x10(%%rax), %%xmm1\n\t"
            "movaps 0x20(%%rax), %%xmm2\n\t"
            "movaps 0x30(%%rax), %%xmm3\n\t"
            "movaps 0x40(%%rax), %%xmm4\n\t"
            "movaps 0x50(%%rax), %%xmm5\n\t"
            /* Load syscall args */
            "movq 8(%%rbx), %%r10\n\t"        /* a1 */
            "movq 16(%%rbx), %%rdx\n\t"       /* a2 */
            "movq 24(%%rbx), %%r8\n\t"        /* a3 */
            "xorl %%r9d, %%r9d\n\t"
            "movl 0(%%rbx), %%eax\n\t"        /* ssn */
            "leaq 1f(%%rip), %%r12\n\t"
            "syscall\n\t"
            "1:\n\t"
            /* Capture ALL returned regs & flags BEFORE touching stack! */
            "movq %%rax, 64(%%rbx)\n\t"       /* st */
            "movq %%rcx, 72(%%rbx)\n\t"       /* rcx */
            "movq %%rdx, 80(%%rbx)\n\t"       /* rdx */
            "movq %%r8,  88(%%rbx)\n\t"       /* r8 */
            "movq %%r9,  96(%%rbx)\n\t"       /* r9 */
            "movq %%r10, 104(%%rbx)\n\t"      /* r10 */
            "movq %%r11, 112(%%rbx)\n\t"      /* r11 */
            "movq %%r12, 128(%%rbx)\n\t"      /* want_rip */
            /* Copy [rsp - 256 .. rsp - 1] out BEFORE any push! */
            "cld\n\t"
            "leaq -256(%%rsp), %%rsi\n\t"
            "movq 56(%%rbx), %%rdi\n\t"       /* after */
            "movl $32, %%ecx\n\t"
            "rep movsq\n\t"
            /* Save XMM0-XMM5 */
            "movq 40(%%rbx), %%rax\n\t"       /* xmm_out */
            "movaps %%xmm0, 0x00(%%rax)\n\t"
            "movaps %%xmm1, 0x10(%%rax)\n\t"
            "movaps %%xmm2, 0x20(%%rax)\n\t"
            "movaps %%xmm3, 0x30(%%rax)\n\t"
            "movaps %%xmm4, 0x40(%%rax)\n\t"
            "movaps %%xmm5, 0x50(%%rax)\n\t"
            "pushfq\n\t"
            "popq %%rax\n\t"
            "movq %%rax, 120(%%rbx)\n\t"      /* efl */
            "addq $256, %%rsp\n\t"
            "popq %%r13\n\t"
            "popq %%r12\n\t"
            "popq %%rbx\n\t"
            :
            : [p] "r"(&ctx)
            : "rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11",
              "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "cc", "memory");
    } else {
        __asm__ volatile(
            "pushq %%rbx\n\t"
            "pushq %%r12\n\t"
            "pushq %%r13\n\t"
            "movq %[p], %%rbx\n\t"
            "subq $512, %%rsp\n\t"
            "movq %%rsp, %%rdi\n\t"
            "movq 48(%%rbx), %%rsi\n\t"
            "movl $32, %%ecx\n\t"
            "rep movsq\n\t"
            "addq $256, %%rsp\n\t"
            "movq 32(%%rbx), %%rax\n\t"
            "movaps 0x00(%%rax), %%xmm0\n\t"
            "movaps 0x10(%%rax), %%xmm1\n\t"
            "movaps 0x20(%%rax), %%xmm2\n\t"
            "movaps 0x30(%%rax), %%xmm3\n\t"
            "movaps 0x40(%%rax), %%xmm4\n\t"
            "movaps 0x50(%%rax), %%xmm5\n\t"
            "movq 8(%%rbx), %%rcx\n\t"        /* H-3: int 0x2e takes arg 1 in RCX */
            "movq $0xDEADBEEFCAFE0001, %%r10\n\t" /* distinct garbage in R10: must NOT overwrite arg 1 */
            "movq $0xCAFEBABE11223344, %%r11\n\t" /* sentinel in R11: iretq must preserve it */
            "movq 16(%%rbx), %%rdx\n\t"
            "movq 24(%%rbx), %%r8\n\t"
            "xorl %%r9d, %%r9d\n\t"
            "movl 0(%%rbx), %%eax\n\t"
            "leaq 1f(%%rip), %%r12\n\t"
            "int $0x2e\n\t"
            "1:\n\t"
            "movq %%rax, 64(%%rbx)\n\t"
            "movq %%rcx, 72(%%rbx)\n\t"
            "movq %%rdx, 80(%%rbx)\n\t"
            "movq %%r8,  88(%%rbx)\n\t"
            "movq %%r9,  96(%%rbx)\n\t"
            "movq %%r10, 104(%%rbx)\n\t"
            "movq %%r11, 112(%%rbx)\n\t"
            "movq %%r12, 128(%%rbx)\n\t"
            "cld\n\t"
            "leaq -256(%%rsp), %%rsi\n\t"
            "movq 56(%%rbx), %%rdi\n\t"
            "movl $32, %%ecx\n\t"
            "rep movsq\n\t"
            "movq 40(%%rbx), %%rax\n\t"
            "movaps %%xmm0, 0x00(%%rax)\n\t"
            "movaps %%xmm1, 0x10(%%rax)\n\t"
            "movaps %%xmm2, 0x20(%%rax)\n\t"
            "movaps %%xmm3, 0x30(%%rax)\n\t"
            "movaps %%xmm4, 0x40(%%rax)\n\t"
            "movaps %%xmm5, 0x50(%%rax)\n\t"
            "pushfq\n\t"
            "popq %%rax\n\t"
            "movq %%rax, 120(%%rbx)\n\t"
            "addq $256, %%rsp\n\t"
            "popq %%r13\n\t"
            "popq %%r12\n\t"
            "popq %%rbx\n\t"
            :
            : [p] "r"(&ctx)
            : "rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11",
              "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "cc", "memory");
    }

    got_st = ctx.st; got_rcx = ctx.rcx; got_rdx = ctx.rdx; got_r8 = ctx.r8; got_r9 = ctx.r9;
    got_r10 = ctx.r10; got_r11 = ctx.r11; got_efl = ctx.efl; want_rip = ctx.want_rip;
    out->status = got_st; out->rcx = got_rcx; out->rdx = got_rdx; out->r8 = got_r8;
    out->r9 = got_r9; out->r10 = got_r10; out->r11 = got_r11; out->efl = got_efl; out->want_rip = want_rip;
    for (int i = 0; i < 256; i++) if (after_buf[i] != redzone_check[i]) out->redzone_corrupted++;
    for (int i = 0; i < 12; i++) if (xmm_out[i] != xmm_in[i]) out->xmm_corrupted++;
}

static volatile int g_apc_ran;
static volatile ULONG g_apc_nested_st;
static DWORD g_apc_ssn_qpc;
static LARGE_INTEGER g_apc_cnt, g_apc_freq;
static BYTE *g_apc_priv_stack;

static void WINAPI apc_pivot_fn(ULONG_PTR param)
{
    (void)param;
    ULONG_PTR piv_sp = (ULONG_PTR)(g_apc_priv_stack + 0x3000);
    ULONG_PTR nst = 0;
    __asm__ volatile(
        "movq %%rsp, %%rbx\n\t"
        "movq %[piv], %%rsp\n\t"
        "movq %[a1], %%r10\n\t"
        "movq %[a2], %%rdx\n\t"
        "movl %[ssn], %%eax\n\t"
        "syscall\n\t"
        "movq %%rbx, %%rsp\n\t"
        "movq %%rax, %[st]\n\t"
        : [st] "=&r"(nst)
        : [piv] "r"(piv_sp), [a1] "r"(&g_apc_cnt), [a2] "r"(&g_apc_freq), [ssn] "r"(g_apc_ssn_qpc)
        : "rax", "rbx", "rcx", "rdx", "r8", "r9", "r10", "r11", "cc", "memory");
    g_apc_nested_st = (ULONG)nst;
    g_apc_ran = 1;
}

static void test_syscall_redzone_and_xmm(void)
{
    DWORD ssn_cbr = find_ssn("NtCallbackReturn");
    DWORD ssn_qpc = find_ssn("NtQueryPerformanceCounter");
    DWORD ssn_cls = find_ssn("NtClose");
    CHECK(ssn_cbr != 0xFFFFFFFFu && ssn_qpc != 0xFFFFFFFFu && ssn_cls != 0xFFFFFFFFu,
          "resolved SSNs: cbr=%#lx qpc=%#lx cls=%#lx",
          (unsigned long)ssn_cbr, (unsigned long)ssn_qpc, (unsigned long)ssn_cls);

    syscall_hygiene_res r;

    /* 2a. NtCallbackReturn via direct syscall (exact ARC Raiders Call!) */
    probe_syscall_hygiene(ssn_cbr, 0, 0, 0, 0, &r);
    CHECK((ULONG)r.status == 0xC0000258u /* STATUS_NO_CALLBACK_ACTIVE */,
          "direct syscall NtCallbackReturn status=%#lx", (unsigned long)(ULONG)r.status);
    CHECK(r.redzone_corrupted == 0, "NtCallbackReturn modified %u bytes below guest RSP!", r.redzone_corrupted);
    CHECK(r.xmm_corrupted == 0, "NtCallbackReturn corrupted %u XMM0-XMM5 qwords!", r.xmm_corrupted);
    CHECK(r.rcx == r.want_rip, "NtCallbackReturn RCX == resume RIP");
    CHECK(r.r10 == 0 && r.rdx == 0 && r.r8 == 0 && r.r9 == 0,
          "NtCallbackReturn scrubbed R10/RDX/R8/R9 (%#llx %#llx %#llx %#llx)",
          (unsigned long long)r.r10, (unsigned long long)r.rdx, (unsigned long long)r.r8, (unsigned long long)r.r9);

    /* 2b. NtQueryPerformanceCounter via direct syscall */
    LARGE_INTEGER cnt = { { 0 } }, freq = { { 0 } };
    probe_syscall_hygiene(ssn_qpc, (ULONG_PTR)&cnt, (ULONG_PTR)&freq, 0, 0, &r);
    CHECK((ULONG)r.status == 0 && cnt.QuadPart > 0 && freq.QuadPart > 0,
          "direct syscall NtQueryPerformanceCounter succeeded");
    CHECK(r.redzone_corrupted == 0, "NtQueryPerformanceCounter modified %u bytes below guest RSP!", r.redzone_corrupted);
    CHECK(r.xmm_corrupted == 0, "NtQueryPerformanceCounter corrupted %u XMM0-XMM5 qwords!", r.xmm_corrupted);
    CHECK(r.r10 == 0, "NtQueryPerformanceCounter scrubbed R10 (%#llx)", (unsigned long long)r.r10);

    /* 2c. NtClose via direct syscall AND via int 0x2e (H-3: int 0x2e takes arg 1 in RCX and preserves RCX/R11) */
    for (int i2e = 0; i2e <= 1; i2e++) {
        probe_syscall_hygiene(ssn_cls, 0x7FFFFFF0u, 0, 0, i2e, &r);
        CHECK((ULONG)r.status == 0xC0000008u /* STATUS_INVALID_HANDLE */,
              "NtClose (int2e=%d) status=%#lx", i2e, (unsigned long)(ULONG)r.status);
        CHECK(r.redzone_corrupted == 0, "NtClose (int2e=%d) modified %u bytes below RSP!", i2e, r.redzone_corrupted);
        CHECK(r.xmm_corrupted == 0, "NtClose (int2e=%d) corrupted %u XMM0-XMM5 qwords!", i2e, r.xmm_corrupted);
        CHECK(r.r10 == 0, "NtClose (int2e=%d) scrubbed R10 (%#llx)", i2e, (unsigned long long)r.r10);
        if (i2e) {
            CHECK(r.rcx == 0x7FFFFFF0u, "H-3: int 0x2e preserved RCX (%#llx)", (unsigned long long)r.rcx);
            CHECK(r.r11 == 0xCAFEBABE11223344ull, "H-3: int 0x2e preserved R11 (%#llx)", (unsigned long long)r.r11);
        } else {
            CHECK(r.rcx == r.want_rip, "syscall RCX == resume RIP");
        }
    }
    /* H-3: NtQueryPerformanceCounter via int 0x2e proves arg 1 came from RCX (not garbage R10) */
    LARGE_INTEGER cnt2e = { { 0 } }, freq2e = { { 0 } };
    probe_syscall_hygiene(ssn_qpc, (ULONG_PTR)&cnt2e, (ULONG_PTR)&freq2e, 0, 1, &r);
    CHECK((ULONG)r.status == 0 && cnt2e.QuadPart > 0 && freq2e.QuadPart > 0,
          "H-3: int 0x2e NtQueryPerformanceCounter used RCX arg1 (st=%#lx)", (unsigned long)(ULONG)r.status);
    CHECK(r.rcx == (ULONG_PTR)&cnt2e && r.r11 == 0xCAFEBABE11223344ull,
          "H-3: int 0x2e preserved RCX & R11 across success syscall");

    /* 2d. Hard-fault proof: RSP pointing at exact base of a PAGE_READONLY page with PAGE_NOACCESS below it! */
    BYTE *guard_pair = (BYTE *)VirtualAlloc(NULL, 0x2000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(guard_pair != NULL, "VirtualAlloc guard_pair");
    if (guard_pair) {
        DWORD oldp = 0;
        CHECK(VirtualProtect(guard_pair, 0x1000, PAGE_NOACCESS, &oldp), "protect page 0 NOACCESS");
        CHECK(VirtualProtect(guard_pair + 0x1000, 0x1000, PAGE_READONLY, &oldp), "protect page 1 READONLY");
        ULONG_PTR ro_sp = (ULONG_PTR)(guard_pair + 0x1000);
        ULONG_PTR st_ro = 0;
        __asm__ volatile(
            "movq %%rsp, %%rbx\n\t"
            "movq %[rosp], %%rsp\n\t"
            "xorl %%r10d, %%r10d\n\t"
            "xorl %%edx, %%edx\n\t"
            "xorl %%r8d, %%r8d\n\t"
            "movl %[ssn], %%eax\n\t"
            "syscall\n\t"
            "movq %%rbx, %%rsp\n\t"
            "movq %%rax, %[st]\n\t"
            : [st] "=&r"(st_ro)
            : [rosp] "r"(ro_sp), [ssn] "r"(ssn_cbr)
            : "rax", "rbx", "rcx", "rdx", "r8", "r9", "r10", "r11", "cc", "memory");
        CHECK((ULONG)st_ro == 0xC0000258u,
              "direct syscall with NOACCESS below RSP + READONLY at RSP succeeded cleanly (st=%#lx)",
              (unsigned long)(ULONG)st_ro);
        VirtualFree(guard_pair, 0, MEM_RELEASE);
    }

    /* 2e. Instrumentation callback (tt_instr_nt_entry) preserves XMM0-XMM5 and writes 0 bytes below RSP */
    typedef LONG (WINAPI *pNtSIP)(HANDLE, ULONG, PVOID, ULONG);
    typedef LONG (WINAPI *pNtClose)(HANDLE);
    pNtSIP nt_sip = (pNtSIP)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtSetInformationProcess");
    pNtClose nt_close = (pNtClose)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtClose");
    if (nt_sip && nt_close) {
        /* Tiny callback: jmp *%r10 (41 FF E2) — touches zero stack, preserves all regs */
        unsigned char *cb_code = (unsigned char *)VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
        CHECK(cb_code != NULL, "VirtualAlloc instr cb");
        if (cb_code) {
            cb_code[0] = 0x41; cb_code[1] = 0xFF; cb_code[2] = 0xE2; /* jmp *%r10 */
            struct { ULONG Version; ULONG Reserved; PVOID Callback; } icb = { 0, 0, cb_code };
            LONG sst = nt_sip(GetCurrentProcess(), 40 /* ProcessInstrumentationCallback */, &icb, sizeof icb);
            CHECK(sst == 0, "installed ProcessInstrumentationCallback (st=%#lx)", (unsigned long)sst);
            if (sst == 0) {
                alignas(16) uint64_t xi[12], xo[12];
                for (int i = 0; i < 12; i++) xi[i] = 0xAABBCCDD00112200ull + (uint64_t)i * 0x1010101ull;
                memset(xo, 0, sizeof xo);
                ULONG_PTR ic_st = 0;
                __asm__ volatile(
                    "movaps 0x00(%[xi]), %%xmm0\n\t"
                    "movaps 0x10(%[xi]), %%xmm1\n\t"
                    "movaps 0x20(%[xi]), %%xmm2\n\t"
                    "movaps 0x30(%[xi]), %%xmm3\n\t"
                    "movaps 0x40(%[xi]), %%xmm4\n\t"
                    "movaps 0x50(%[xi]), %%xmm5\n\t"
                    "movq $0x7FFFFFF0, %%rcx\n\t"
                    "subq $0x20, %%rsp\n\t"
                    "call *%[fn]\n\t"
                    "addq $0x20, %%rsp\n\t"
                    "movq %%rax, %[st]\n\t"
                    "movaps %%xmm0, 0x00(%[xo])\n\t"
                    "movaps %%xmm1, 0x10(%[xo])\n\t"
                    "movaps %%xmm2, 0x20(%[xo])\n\t"
                    "movaps %%xmm3, 0x30(%[xo])\n\t"
                    "movaps %%xmm4, 0x40(%[xo])\n\t"
                    "movaps %%xmm5, 0x50(%[xo])\n\t"
                    : [st] "=&r"(ic_st)
                    : [xi] "r"(xi), [xo] "r"(xo), [fn] "r"(nt_close)
                    : "rax", "rcx", "rdx", "r8", "r9", "r10", "r11",
                      "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "cc", "memory");
                CHECK((ULONG)ic_st == 0xC0000008u, "tt_instr_nt_entry NtClose status=%#lx", (unsigned long)(ULONG)ic_st);
                int bad_xmm = 0;
                for (int i = 0; i < 12; i++) if (xo[i] != xi[i]) bad_xmm++;
                CHECK(bad_xmm == 0, "tt_instr_nt_entry preserved XMM0-XMM5 (bad=%d)", bad_xmm);

                /* C-2: verify tt_instr_nt_entry captures exact guest RFLAGS BEFORE any flag-modifying
                 * instruction by entering stub+0x15 (jmp [table + rax*8]) with known CF/PF/ZF/OF flags. */
                const unsigned char *stub_jmp = (const unsigned char *)nt_close + 0x15;
                if (stub_jmp[0] == 0xFF && stub_jmp[1] == 0x24 && stub_jmp[2] == 0xC5) {
                    const ULONG_PTR fmask = 0x08D5u;
                    const ULONG_PTR fwant = 0x0845u; /* CF=1, PF=1, ZF=1, OF=1, SF=0, AF=0 */
                    ULONG_PTR got_r11 = 0, got_efl = 0, got_st = 0;
                    __asm__ volatile(
                        "pushfq\n\t"
                        "popq %%rsi\n\t"
                        "movq %%rsi, %%rdi\n\t"
                        "andq $~0x08D5, %%rdi\n\t"
                        "orq %[fw], %%rdi\n\t"
                        "movq $0x7FFFFFF0, %%rcx\n\t"
                        "movq %%rcx, %%r10\n\t"
                        "movl %[ssn], %%eax\n\t"
                        "subq $0x20, %%rsp\n\t"
                        "pushq %%rdi\n\t"
                        "popfq\n\t"
                        "call *%[target]\n\t"
                        "pushfq\n\t"
                        "popq %[efl]\n\t"
                        "movq %%r11, %[r11]\n\t"
                        "movq %%rax, %[st]\n\t"
                        "addq $0x20, %%rsp\n\t"
                        "pushq %%rsi\n\t"
                        "popfq\n\t"
                        : [st] "=&r"(got_st), [r11] "=&r"(got_r11), [efl] "=&r"(got_efl)
                        : [fw] "r"(fwant), [ssn] "r"(ssn_cls), [target] "r"(stub_jmp)
                        : "rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "cc", "memory");
                    CHECK((ULONG)got_st == 0xC0000008u, "C-2: direct tt_instr_nt_entry status=%#lx", (unsigned long)(ULONG)got_st);
                    CHECK((got_r11 & fmask) == fwant, "C-2: tt_instr_nt_entry R11 preserved RFLAGS (got %#lx want %#lx)",
                          (unsigned long)(got_r11 & fmask), (unsigned long)fwant);
                    CHECK((got_efl & fmask) == fwant, "C-2: tt_instr_nt_entry restored RFLAGS (got %#lx want %#lx)",
                          (unsigned long)(got_efl & fmask), (unsigned long)fwant);
                }

                icb.Callback = NULL;
                nt_sip(GetCurrentProcess(), 40, &icb, sizeof icb);
            }
            VirtualFree(cb_code, 0, MEM_RELEASE);
        }
    }

    /* 2f. H-1: Nested direct syscall after guest stack pivot OFF SYSSTACK inside a user APC
     * delivered during an outer direct syscall (NtDelayExecution alertable). */
    {
        g_apc_ran = 0; g_apc_nested_st = 0xDEADu;
        g_apc_ssn_qpc = ssn_qpc;
        g_apc_cnt.QuadPart = 0; g_apc_freq.QuadPart = 0;
        g_apc_priv_stack = (BYTE *)VirtualAlloc(NULL, 0x4000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(g_apc_priv_stack != NULL, "H-1: VirtualAlloc private pivot stack");
        if (g_apc_priv_stack) {
            DWORD ssn_delay = find_ssn("NtDelayExecution");
            CHECK(ssn_delay != 0xFFFFFFFFu, "H-1: resolved NtDelayExecution SSN");
            DWORD qok = QueueUserAPC(apc_pivot_fn, GetCurrentThread(), 0);
            CHECK(qok != 0, "H-1: QueueUserAPC succeeded");
            LARGE_INTEGER delay;
            delay.QuadPart = -100000LL; /* 10ms relative */
            probe_syscall_hygiene(ssn_delay, 1 /* Alertable=TRUE */, (ULONG_PTR)&delay, 0, 0, &r);
            CHECK((ULONG)r.status == 0x000000C0u /* STATUS_USER_APC */,
                  "H-1: outer direct syscall NtDelayExecution returned STATUS_USER_APC (got %#lx)",
                  (unsigned long)(ULONG)r.status);
            CHECK(g_apc_ran == 1 && g_apc_nested_st == 0 && g_apc_cnt.QuadPart > 0 && g_apc_freq.QuadPart > 0,
                  "H-1: nested syscall on pivoted private stack succeeded without clobbering outer SYSSTACK frame");
            CHECK(r.redzone_corrupted == 0 && r.xmm_corrupted == 0,
                  "H-1: outer red-zone (%u) & XMM0-XMM5 (%u) intact after nested pivoted syscall",
                  r.redzone_corrupted, r.xmm_corrupted);
            VirtualFree(g_apc_priv_stack, 0, MEM_RELEASE);
            g_apc_priv_stack = NULL;
        }
    }

    /* 2g. M-1: RtlRestoreContext / NtContinue writes 0 bytes below target CONTEXT.Rsp */
    {
        typedef LONG (WINAPI *pNtContinue)(PCONTEXT, BOOLEAN);
        pNtContinue fCont = (pNtContinue)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtContinue");
        BYTE *ro_pair = (BYTE *)VirtualAlloc(NULL, 0x2000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(fCont && ro_pair, "M-1: NtContinue + guard pair ready");
        if (fCont && ro_pair) {
            DWORD oldp = 0;
            VirtualProtect(ro_pair, 0x1000, PAGE_NOACCESS, &oldp);
            VirtualProtect(ro_pair + 0x1000, 0x1000, PAGE_READONLY, &oldp);
            static CONTEXT m1_ctx;
            static ULONG_PTR m1_saved_rsp;
            static volatile int m1_landed;
            m1_landed = 0;
            RtlCaptureContext(&m1_ctx);
            if (!m1_landed) {
                /* Jump to a tiny asm trampoline with Rsp = ro_pair + 0x1000 (PAGE_NOACCESS directly below!)
                 * which restores m1_saved_rsp and sets m1_landed = 1! */
                ULONG_PTR landed_flag = 0;
                __asm__ volatile(
                    "movq %%rsp, %[srsp]\n\t"
                    "leaq 1f(%%rip), %%rax\n\t"
                    "movq %%rax, %c[o_rip](%[c])\n\t"
                    "movq %[rosp], %c[o_rsp](%[c])\n\t"
                    "movq %[c], %%rcx\n\t"
                    "xorl %%edx, %%edx\n\t"
                    "subq $0x20, %%rsp\n\t"
                    "call *%[fn]\n\t"
                    "1:\n\t"
                    "movq %[srsp], %%rsp\n\t"
                    "movq $1, %[lf]\n\t"
                    : [srsp] "=m"(m1_saved_rsp), [lf] "=r"(landed_flag)
                    : [c] "r"(&m1_ctx), [rosp] "r"((ULONG_PTR)(ro_pair + 0x1000)),
                      [fn] "r"(fCont), [o_rip] "i"(offsetof(CONTEXT, Rip)), [o_rsp] "i"(offsetof(CONTEXT, Rsp))
                    : "rax", "rcx", "rdx", "r8", "r9", "r10", "r11", "cc", "memory");
                m1_landed = (int)landed_flag;
            }
            CHECK(m1_landed == 1, "M-1: NtContinue to PAGE_READONLY Rsp with PAGE_NOACCESS below wrote 0 bytes below Rsp");
            VirtualFree(ro_pair, 0, MEM_RELEASE);
        }
    }
}
#endif

/* ---- Test 3: SEC_IMAGE NtMapViewOfSection(STATUS_IMAGE_NOT_AT_BASE) no double-relocation ---- */
static void test_sec_image_no_double_reloc(void)
{
    typedef LONG (WINAPI *pNtCreateSection)(HANDLE *, ACCESS_MASK, PVOID, PLARGE_INTEGER, ULONG, ULONG, HANDLE);
    typedef LONG (WINAPI *pNtMapViewOfSection)(HANDLE, HANDLE, PVOID *, ULONG_PTR, SIZE_T, PLARGE_INTEGER, PSIZE_T, ULONG, ULONG, ULONG);
    typedef LONG (WINAPI *pNtUnmapViewOfSection)(HANDLE, PVOID);
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pNtCreateSection pCS = (pNtCreateSection)(void *)GetProcAddress(nt, "NtCreateSection");
    pNtMapViewOfSection pMV = (pNtMapViewOfSection)(void *)GetProcAddress(nt, "NtMapViewOfSection");
    pNtUnmapViewOfSection pUV = (pNtUnmapViewOfSection)(void *)GetProcAddress(nt, "NtUnmapViewOfSection");
    CHECK(pCS && pMV && pUV, "resolved NtCreateSection/NtMapViewOfSection/NtUnmapViewOfSection");
    if (!pCS || !pMV || !pUV) return;

    char tmp[MAX_PATH], path[MAX_PATH];
    GetTempPathA(MAX_PATH, tmp);
    snprintf(path, sizeof path, "%srg463_sec_%lu.dll", tmp, (unsigned long)GetCurrentProcessId());
    HANDLE f = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "create temp PE file");
    if (f == INVALID_HANDLE_VALUE) return;

    const ULONG_PTR pref_base = (ULONG_PTR)(sizeof(void *) == 8 ? 0x180001000ull : 0x10001000u);
    const WORD rel_type = sizeof(void *) == 8 ? IMAGE_REL_BASED_DIR64 : IMAGE_REL_BASED_HIGHLOW;
    DWORD hdr = (DWORD)(sizeof(IMAGE_DOS_HEADER) + sizeof(IMAGE_NT_HEADERS) + 2 * sizeof(IMAGE_SECTION_HEADER) + 0x1FF) & ~0x1FFu;
    DWORD first = (hdr + 0xFFF) & ~0xFFFu;
    DWORD fsize = hdr + 0x1000;
    BYTE *b = (BYTE *)calloc(1, fsize);
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)b;
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = sizeof *dos;
    IMAGE_NT_HEADERS *nth = (IMAGE_NT_HEADERS *)(b + dos->e_lfanew);
    nth->Signature = IMAGE_NT_SIGNATURE;
    nth->FileHeader.Machine = sizeof(void *) == 8 ? IMAGE_FILE_MACHINE_AMD64 : IMAGE_FILE_MACHINE_I386;
    nth->FileHeader.NumberOfSections = 2;
    nth->FileHeader.SizeOfOptionalHeader = sizeof nth->OptionalHeader;
    nth->FileHeader.Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_DLL;
    nth->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR_MAGIC;
    nth->OptionalHeader.ImageBase = pref_base;
    nth->OptionalHeader.SectionAlignment = 0x1000;
    nth->OptionalHeader.FileAlignment = 0x200;
    nth->OptionalHeader.MajorSubsystemVersion = 6;
    nth->OptionalHeader.SizeOfImage = first + 0x2000;
    nth->OptionalHeader.SizeOfHeaders = hdr;
    nth->OptionalHeader.Subsystem = IMAGE_SUBSYSTEM_WINDOWS_CUI;
    nth->OptionalHeader.NumberOfRvaAndSizes = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;
    struct { DWORD page, size; WORD e[2]; } blk = { first, 12, { (WORD)((rel_type << 12) | 0x800), 0 } };
    nth->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress = first;
    nth->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size = sizeof blk;
    IMAGE_SECTION_HEADER *sh = IMAGE_FIRST_SECTION(nth);
    memcpy(sh[0].Name, ".reloc", 6);
    sh[0].Misc.VirtualSize = 0x1000; sh[0].VirtualAddress = first;
    sh[0].SizeOfRawData = 0x1000; sh[0].PointerToRawData = hdr;
    sh[0].Characteristics = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE;
    memcpy(sh[1].Name, ".data", 5);
    sh[1].Misc.VirtualSize = 0x1000; sh[1].VirtualAddress = first + 0x1000;
    sh[1].Characteristics = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ;
    memcpy(b + hdr, &blk, sizeof blk);
    ULONG_PTR raw_ptr = pref_base + first + 0x1000;
    memcpy(b + hdr + 0x800, &raw_ptr, sizeof raw_ptr);
    DWORD w = 0;
    WriteFile(f, b, fsize, &w, NULL);
    free(b);

    HANDLE sec = NULL;
    LONG st = pCS(&sec, SECTION_ALL_ACCESS, NULL, NULL, PAGE_READONLY, SEC_IMAGE, f);
    CHECK(st == 0 && sec != NULL, "NtCreateSection(SEC_IMAGE) st=%#lx", (unsigned long)st);
    if (st == 0 && sec) {
        PVOID view = NULL;
        SIZE_T vsz = 0;
        st = pMV(sec, GetCurrentProcess(), &view, 0, 0, NULL, &vsz, 1, 0x800000 /* MEM_DIFFERENT_IMAGE_BASE_OK */, PAGE_READONLY);
        CHECK((ULONG)st == 0x40000003u /* STATUS_IMAGE_NOT_AT_BASE */,
              "NtMapViewOfSection(SEC_IMAGE) returned STATUS_IMAGE_NOT_AT_BASE (got %#lx)", (unsigned long)st);
        CHECK(view != NULL && (ULONG_PTR)view != pref_base, "mapped at alternate base %p", view);
        if (view) {
            ULONG_PTR val = *(ULONG_PTR *)((BYTE *)view + first + 0x800);
            CHECK(val == raw_ptr,
                  "SEC_IMAGE view is UNRELOCATED (got %#llx, want raw %#llx; double-reloc would have added delta)",
                  (unsigned long long)val, (unsigned long long)raw_ptr);
            /* Simulate user-mode single relocation pass (as Windows loader / manual PE mapper does): */
            ULONG_PTR delta = (ULONG_PTR)view - pref_base;
            ULONG_PTR fixed = val + delta;
            CHECK(fixed == (ULONG_PTR)view + first + 0x1000, "single user-mode relocation lands at exact target");
            CHECK(pUV(GetCurrentProcess(), view) == 0, "NtUnmapViewOfSection succeeded");
        }
        CloseHandle(sec);
    }
    CloseHandle(f);

    /* C-1 (dual-arch): SEC_IMAGE view of a System32/SysWOW64 builtin DLL (ntdll.dll) mapped away
     * from its preferred ImageBase must succeed (tt_builtin_image_view_fill uses OptionalHeader.ImageBase
     * on i386, not the relocated view base). */
    {
        char sys_ntdll[MAX_PATH];
        GetModuleFileNameA(nt, sys_ntdll, MAX_PATH);
        HANDLE nf = CreateFileA(sys_ntdll, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(nf != INVALID_HANDLE_VALUE, "C-1: opened %s", sys_ntdll);
        if (nf != INVALID_HANDLE_VALUE) {
            HANDLE nsec = NULL;
            LONG nst = pCS(&nsec, SECTION_MAP_READ | SECTION_QUERY, NULL, NULL, PAGE_READONLY, SEC_IMAGE, nf);
            CHECK(nst == 0 && nsec != NULL, "C-1: NtCreateSection(SEC_IMAGE, ntdll) st=%#lx", (unsigned long)nst);
            if (nst == 0 && nsec) {
                PVOID nview = NULL;
                SIZE_T nvsz = 0;
                nst = pMV(nsec, GetCurrentProcess(), &nview, 0, 0, NULL, &nvsz, 1, 0, PAGE_READONLY);
                CHECK((nst == 0 || (ULONG)nst == 0x40000003u) && nview != NULL && nview != (PVOID)nt,
                      "C-1: relocated SEC_IMAGE view of builtin ntdll succeeded (st=%#lx view=%p)", (unsigned long)nst, nview);
                if (nview) {
                    const IMAGE_DOS_HEADER *ndos = (const IMAGE_DOS_HEADER *)nview;
                    CHECK(ndos->e_magic == IMAGE_DOS_SIGNATURE, "C-1: builtin ntdll SEC_IMAGE view has valid MZ");
                    CHECK(pUV(GetCurrentProcess(), nview) == 0, "C-1: unmapped builtin ntdll SEC_IMAGE view");
                }
                CloseHandle(nsec);
            }
            CloseHandle(nf);
        }
    }
}

/* ---- Test 4: FragPunk tbs.dll 21/21 Wine/Windows EAT closure + v2 probe + API validation ---- */
static BOOL pe_eat_has_export(HMODULE mod, const char *want)
{
    const BYTE *base = (const BYTE *)mod;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return FALSE;
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return FALSE;
    const IMAGE_DATA_DIRECTORY *dd = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!dd->VirtualAddress || !dd->Size) return FALSE;
    const IMAGE_EXPORT_DIRECTORY *ed = (const IMAGE_EXPORT_DIRECTORY *)(base + dd->VirtualAddress);
    const DWORD *names = (const DWORD *)(base + ed->AddressOfNames);
    for (DWORD i = 0; i < ed->NumberOfNames; i++) {
        const char *n = (const char *)(base + names[i]);
        if (!strcmp(n, want)) return TRUE;
    }
    return FALSE;
}

static void test_tbs_eat_and_apis(void)
{
    HMODULE tbs = LoadLibraryA("tbs.dll");
    CHECK(tbs != NULL, "LoadLibraryA(tbs.dll) failed (%lu)", GetLastError());
    if (!tbs) return;

    static const char *const wine_21[] = {
        "GetDeviceID",
        "GetDeviceIDString",
        "GetDeviceIDWithTimeout",
        "Tbsi_Context_Create",
        "Tbsi_Create_Attestation_From_Log",
        "Tbsi_Create_Windows_Key",
        "Tbsi_FilterLog",
        "Tbsi_GetDeviceInfo",
        "Tbsi_Get_OwnerAuth",
        "Tbsi_Get_TCG_Log",
        "Tbsi_Get_TCG_Log_Ex",
        "Tbsi_Get_TCG_Logs",
        "Tbsi_Physical_Presence_Command",
        "Tbsi_Revoke_Attestation",
        "Tbsi_ShaHash",
        "Tbsip_Cancel_Commands",
        "Tbsip_Context_Close",
        "Tbsip_Submit_Command",
        "Tbsip_Submit_Command_NonBlocking",
        "Tbsip_TestInterruptInformation",
        "Tbsip_TestMorBit",
    };
    for (size_t i = 0; i < sizeof wine_21 / sizeof wine_21[0]; i++) {
        BOOL in_eat = pe_eat_has_export(tbs, wine_21[i]);
        FARPROC fp = GetProcAddress(tbs, wine_21[i]);
        CHECK(in_eat, "tbs.dll PE EAT contains %s", wine_21[i]);
        CHECK(fp != NULL, "GetProcAddress(tbs.dll, %s) non-NULL", wine_21[i]);
    }
    CHECK(pe_eat_has_export(tbs, "Tbsi_Is_Tpm_Present") && GetProcAddress(tbs, "Tbsi_Is_Tpm_Present") != NULL,
          "tbs.dll also exports Win11 Tbsi_Is_Tpm_Present");

    const UINT32 TBS_E_BAD_PARAM    = 0x80284002u;
    const UINT32 TBS_E_INVALID_CTX  = 0x80284004u;
    const UINT32 TBS_E_INVALID_PARM = 0x80284007u;
    const UINT32 TBS_E_TPM_NOT_FND  = 0x8028400Fu;

    /* 4a. 8-byte TBS_CONTEXT_PARAMS2 probe on version == 2 */
    typedef UINT32 (WINAPI *pCtxCreate)(const void *, void **);
    pCtxCreate fCreate = (pCtxCreate)(void *)GetProcAddress(tbs, "Tbsi_Context_Create");
    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 0x2000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc for TBS v2 probe");
    if (pages && fCreate) {
        DWORD oldp = 0;
        VirtualProtect(pages + 0x1000, 0x1000, PAGE_NOACCESS, &oldp);
        /* Only 4 bytes readable before PAGE_NOACCESS: version==1 succeeds to TPM_NOT_FOUND,
         * version==2 MUST detect unreadable bytes 4..7 and return TBS_E_INVALID_CTX_PARAM! */
        UINT32 *tail4 = (UINT32 *)(pages + 0x1000 - 4);
        void *hctx = (void *)0x1234;
        *tail4 = 1;
        CHECK(fCreate(tail4, &hctx) == TBS_E_TPM_NOT_FND && hctx == NULL, "TBS v1 at page end -> TPM_NOT_FOUND");
        *tail4 = 2;
        CHECK(fCreate(tail4, &hctx) == TBS_E_INVALID_PARM, "TBS v2 truncated (4 bytes) -> TBS_E_INVALID_CTX_PARAM");
        /* Full 8-byte v2 struct: opens context when TPM 2.0 is present, else TBS_E_TPM_NOT_FOUND */
        UINT32 *tail8 = (UINT32 *)(pages + 0x1000 - 8);
        tail8[0] = 2; tail8[1] = 0x4; /* includeTpm20 */
        hctx = (void *)0x5678;
        BOOL (WINAPI *fPres0)(void) = (BOOL (WINAPI *)(void))(void *)GetProcAddress(tbs, "Tbsi_Is_Tpm_Present");
        UINT32 (WINAPI *fClose0)(void *) = (UINT32 (WINAPI *)(void *))(void *)GetProcAddress(tbs, "Tbsip_Context_Close");
        if (fPres0 && fPres0()) {
            CHECK(fCreate(tail8, &hctx) == 0u && hctx != NULL, "TBS v2 full 8 bytes -> TBS_SUCCESS (TPM present)");
            if (hctx && fClose0) CHECK(fClose0(hctx) == 0u, "TBS v2 close context");
        } else {
            CHECK(fCreate(tail8, &hctx) == TBS_E_TPM_NOT_FND && hctx == NULL, "TBS v2 full 8 bytes -> TPM_NOT_FOUND");
        }
        VirtualFree(pages, 0, MEM_RELEASE);
    }

    /* 4b. Tbsip_Submit_Command, Tbsip_Cancel_Commands, Tbsip_Context_Close, etc. */
    typedef UINT32 (WINAPI *pSubmit)(void *, UINT32, UINT32, const BYTE *, UINT32, BYTE *, UINT32 *);
    typedef UINT32 (WINAPI *pCtx1)(void *);
    typedef UINT32 (WINAPI *pLog)(void *, BYTE *, UINT32 *);
    typedef UINT32 (WINAPI *pLogEx)(UINT32, BYTE *, UINT32 *);
    typedef UINT32 (WINAPI *pPP)(void *, const BYTE *, UINT32, BYTE *, UINT32 *);
    typedef UINT32 (WINAPI *pOwner)(void *, UINT32, BYTE *, UINT32 *);
    typedef UINT32 (WINAPI *pRevoke)(void);
    typedef UINT32 (WINAPI *pWinKey)(UINT32);
    typedef BOOL   (WINAPI *pIsPresent)(void);
    typedef HRESULT (WINAPI *pDevId)(BYTE *, UINT32, UINT32 *, BOOL *);
    typedef HRESULT (WINAPI *pDevIdTo)(BYTE *, UINT32, UINT32 *, BOOL *, UINT32);

    pSubmit fSub = (pSubmit)(void *)GetProcAddress(tbs, "Tbsip_Submit_Command");
    pCtx1 fCancel = (pCtx1)(void *)GetProcAddress(tbs, "Tbsip_Cancel_Commands");
    pCtx1 fClose = (pCtx1)(void *)GetProcAddress(tbs, "Tbsip_Context_Close");
    pLog fLog = (pLog)(void *)GetProcAddress(tbs, "Tbsi_Get_TCG_Log");
    pLogEx fLogEx = (pLogEx)(void *)GetProcAddress(tbs, "Tbsi_Get_TCG_Log_Ex");
    pPP fPP = (pPP)(void *)GetProcAddress(tbs, "Tbsi_Physical_Presence_Command");
    pOwner fOwner = (pOwner)(void *)GetProcAddress(tbs, "Tbsi_Get_OwnerAuth");
    pRevoke fRevoke = (pRevoke)(void *)GetProcAddress(tbs, "Tbsi_Revoke_Attestation");
    pWinKey fWinKey = (pWinKey)(void *)GetProcAddress(tbs, "Tbsi_Create_Windows_Key");
    pIsPresent fIsPres = (pIsPresent)(void *)GetProcAddress(tbs, "Tbsi_Is_Tpm_Present");
    pDevId fDevId = (pDevId)(void *)GetProcAddress(tbs, "GetDeviceID");
    pDevIdTo fDevIdTo = (pDevIdTo)(void *)GetProcAddress(tbs, "GetDeviceIDWithTimeout");

    BYTE cmd[10] = { 0x80, 0x01 }, res[64] = { 0 };
    UINT32 rlen = sizeof res;
    CHECK(fSub((void *)1, 0, 200, NULL, 10, res, &rlen) == TBS_E_BAD_PARAM, "Tbsip_Submit_Command NULL cmd -> BAD_PARAMETER");
    CHECK(fSub((void *)1, 0, 200, cmd, 10, res, NULL) == TBS_E_BAD_PARAM, "Tbsip_Submit_Command NULL pcbResult -> BAD_PARAMETER");
    CHECK(fSub((void *)1, 0, 200, cmd, 10, NULL, &rlen) == TBS_E_BAD_PARAM, "Tbsip_Submit_Command NULL res -> BAD_PARAMETER");
    CHECK(fSub((void *)1, 0, 200, cmd, 10, res, &rlen) == TBS_E_INVALID_CTX, "Tbsip_Submit_Command valid bufs -> INVALID_CONTEXT");
    CHECK(fCancel((void *)1) == TBS_E_INVALID_CTX, "Tbsip_Cancel_Commands -> INVALID_CONTEXT");
    CHECK(fClose((void *)1) == TBS_E_INVALID_CTX, "Tbsip_Context_Close -> INVALID_CONTEXT");
    CHECK(fLog((void *)1, res, &rlen) == TBS_E_TPM_NOT_FND, "Tbsi_Get_TCG_Log -> TPM_NOT_FOUND");
    CHECK(fLog((void *)1, res, NULL) == TBS_E_BAD_PARAM, "Tbsi_Get_TCG_Log NULL len -> BAD_PARAMETER");
    CHECK(fLogEx(0, res, &rlen) == TBS_E_TPM_NOT_FND, "Tbsi_Get_TCG_Log_Ex -> TPM_NOT_FOUND");
    CHECK(fPP((void *)1, cmd, 10, res, &rlen) == TBS_E_INVALID_CTX, "Tbsi_Physical_Presence_Command -> INVALID_CONTEXT");
    CHECK(fOwner((void *)1, 1, res, &rlen) == TBS_E_INVALID_CTX, "Tbsi_Get_OwnerAuth -> INVALID_CONTEXT");
    CHECK(fRevoke() == TBS_E_TPM_NOT_FND, "Tbsi_Revoke_Attestation -> TPM_NOT_FOUND");
    CHECK(fWinKey(0) == TBS_E_TPM_NOT_FND, "Tbsi_Create_Windows_Key -> TPM_NOT_FOUND");
    {
        typedef UINT32 (WINAPI *pGetDevInfo)(UINT32, void *);
        pGetDevInfo fDevInfo = (pGetDevInfo)(void *)GetProcAddress(tbs, "Tbsi_GetDeviceInfo");
        BOOL tpm_present = fIsPres();
        UINT32 dinfo[4] = { 0 };
        UINT32 di_rc = fDevInfo ? fDevInfo(sizeof dinfo, dinfo) : 0xFFFFFFFFu;
        CHECK(tpm_present == FALSE || tpm_present == TRUE, "Tbsi_Is_Tpm_Present -> BOOL");
        if (tpm_present) {
            CHECK(di_rc == 0u && dinfo[0] == 1u && (dinfo[1] == 1u || dinfo[1] == 2u) && dinfo[2] == 1u,
                  "Tbsi_GetDeviceInfo agrees with Tbsi_Is_Tpm_Present == TRUE");
        } else {
            CHECK(di_rc == TBS_E_TPM_NOT_FND, "Tbsi_GetDeviceInfo agrees with Tbsi_Is_Tpm_Present == FALSE");
        }
    }
    UINT32 dlen = 77; BOOL prot = TRUE;
    CHECK(fDevId(NULL, 0, &dlen, &prot) == (HRESULT)TBS_E_TPM_NOT_FND && dlen == 0 && !prot, "GetDeviceID -> TPM_NOT_FOUND");
    dlen = 88; prot = TRUE;
    CHECK(fDevIdTo(NULL, 0, &dlen, &prot, 1000) == (HRESULT)TBS_E_TPM_NOT_FND && dlen == 0 && !prot, "GetDeviceIDWithTimeout -> TPM_NOT_FOUND");

    FreeLibrary(tbs);
}

int main(int argc, char **argv)
{
    if (argc >= 2 && !strcmp(argv[1], "--child-noop")) ExitProcess(0);

    test_ldr_live_truth();
#ifdef _WIN64
    test_syscall_redzone_and_xmm();
#endif
    test_sec_image_no_double_reloc();
    test_tbs_eat_and_apis();

    if (g_failures) {
        fprintf(stderr, "REALGAME_PARITY_463 FAILED: %d failure(s)\n", g_failures);
        return 1;
    }
    printf("REALGAME_PARITY_463 OK\n");
    return 0;
}
