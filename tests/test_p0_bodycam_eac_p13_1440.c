/*
 * Dual-arch regression test for BODYCAM-EAC-P13 (w1440-bodycam-eac-p13):
 *  (a) x64 EOS low PEB (0x7FFDF000) & TEB arena [0x7FDE0000, 0x7FFDE000) (< 2 GiB, top-down
 *      from 0x7FFDC000), >255-thread overflow fallback + slot reuse, and debugapi HWBP + SEH
 *      with decoupled host_blk (tt_thread_sig_top).
 *  (b) [0x7FFE2000, 0x7FFED000) unmapped/---p (not r--), standalone 1-page 0x7FFE1000 VMA
 *      (rw- on EOS, r-- on non-EOS), and live ntdll + win32u dispatch via static tables.
 *  (c) Zero pre-PRCTL #3 libc!mmap calls from VM init / tt_vm_mmap_user on EOS (verified by
 *      the LD_PRELOAD harness in tests/run_tests.sh).
 *  (d) x64 EOS SUD armed: native Linux syscall from anonymous RWX memory (SYS_getpid) passes
 *      through transparently while direct syscall from inside a loaded PE image dispatches
 *      to Windows NT (NtClose -> STATUS_INVALID_HANDLE).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static unsigned long win_to_linux_pid(DWORD win_pid)
{
    return (win_pid >= 8 && (win_pid & 3u) == 0) ? (unsigned long)((win_pid - 4u) / 4u) : (unsigned long)win_pid;
}

static uintptr_t cur_teb(void)
{
    uintptr_t v = 0;
#ifdef _WIN64
    __asm__ __volatile__("movq %%gs:0x30, %0" : "=r"(v));
#else
    __asm__ __volatile__("movl %%fs:0x18, %0" : "=r"(v));
#endif
    return v;
}

static uintptr_t cur_peb(void)
{
    uintptr_t v = 0;
#ifdef _WIN64
    __asm__ __volatile__("movq %%gs:0x60, %0" : "=r"(v));
#else
    __asm__ __volatile__("movl %%fs:0x30, %0" : "=r"(v));
#endif
    return v;
}

static volatile LONG g_veh_av_hits = 0;
static volatile LONG g_veh_ss_hits = 0;
static volatile int g_hwbp_target = 0;

#ifdef _WIN64
static __attribute__((noinline)) int trigger_null_read(volatile int *p)
{
    int v;
    __asm__ __volatile__("movl (%1), %0" : "=r"(v) : "c"(p) : "memory");
    return v;
}
#endif

static LONG CALLBACK p13_veh(EXCEPTION_POINTERS *ep)
{
    if (!ep || !ep->ExceptionRecord || !ep->ContextRecord)
        return EXCEPTION_CONTINUE_SEARCH;
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code == EXCEPTION_SINGLE_STEP) {
        InterlockedIncrement(&g_veh_ss_hits);
        ep->ContextRecord->Dr7 = 0;
        ep->ContextRecord->Dr6 = 0;
        ep->ContextRecord->EFlags &= ~0x100u;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (code == EXCEPTION_ACCESS_VIOLATION) {
        InterlockedIncrement(&g_veh_av_hits);
#ifdef _WIN64
        ep->ContextRecord->Rcx = (DWORD64)(uintptr_t)&g_hwbp_target;
#else
        /* On i386 cdecl, argument is at [esp+4]; point eax/edx/ecx or skip via valid pointer. */
        ep->ContextRecord->Eax = (DWORD)(uintptr_t)&g_hwbp_target;
        *(DWORD *)(uintptr_t)(ep->ContextRecord->Esp + 4) = (DWORD)(uintptr_t)&g_hwbp_target;
#endif
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static DWORD WINAPI hwbp_seh_worker(LPVOID arg)
{
    (void)arg;
    /* 1. Trigger HW write watchpoint set by parent via SetThreadContext(Dr0/Dr7) before ResumeThread. */
    g_hwbp_target = 0x1337;
    /* 2. Trigger SEH/VEH AV on this thread (runs on decoupled altstack/host_blk). */
#ifdef _WIN64
    trigger_null_read((volatile int *)(uintptr_t)0);
#endif
    return 0;
}

static void check_hwbp_and_seh(const char *tag)
{
    PVOID vh = AddVectoredExceptionHandler(1, p13_veh);
    CHECK(vh != NULL, "%s: AddVectoredExceptionHandler failed", tag);
    if (!vh) return;
    g_veh_ss_hits = 0;
    g_veh_av_hits = 0;
    g_hwbp_target = 0;

    HANDLE th = CreateThread(NULL, 65536, hwbp_seh_worker, NULL, CREATE_SUSPENDED, NULL);
    CHECK(th != NULL, "%s: CreateThread(CREATE_SUSPENDED) failed", tag);
    if (th) {
        CONTEXT ctx;
        memset(&ctx, 0, sizeof ctx);
        ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
        BOOL gok = GetThreadContext(th, &ctx);
        CHECK(gok, "%s: GetThreadContext(DR) failed err=%lu", tag, (unsigned long)GetLastError());
        ctx.Dr0 = (uintptr_t)&g_hwbp_target;
        ctx.Dr6 = 0;
        /* Local enable Dr0 (bit 0) + write-only (bits 16-17 = 01) + 4-byte length (bits 18-19 = 11) */
        ctx.Dr7 = 0x1u | (0x1u << 16) | (0x3u << 18);
        BOOL sok = SetThreadContext(th, &ctx);
        CHECK(sok, "%s: SetThreadContext(DR) failed err=%lu", tag, (unsigned long)GetLastError());
        ResumeThread(th);
        DWORD w = WaitForSingleObject(th, 10000);
        CHECK(w == WAIT_OBJECT_0, "%s: hwbp_seh_worker wait=%lu", tag, (unsigned long)w);
        CloseHandle(th);
    }
    CHECK(g_veh_ss_hits >= 1, "%s: HWBP single-step did not fire (hits=%ld)", tag, (long)g_veh_ss_hits);
#ifdef _WIN64
    CHECK(g_veh_av_hits >= 1, "%s: SEH/VEH AV did not fire on decoupled thread (hits=%ld)", tag, (long)g_veh_av_hits);
#endif
    RemoveVectoredExceptionHandler(vh);
}

static void check_nt_and_win32u_dispatch(const char *tag)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef LONG (WINAPI *nt_close_t)(HANDLE);
    nt_close_t pClose = nt ? (nt_close_t)(void *)GetProcAddress(nt, "NtClose") : NULL;
    CHECK(pClose != NULL && pClose((HANDLE)(uintptr_t)0x12345678u) == (LONG)0xC0000008u,
          "%s: ntdll!NtClose dispatch failed", tag);

    HMODULE w32u = LoadLibraryA("win32u.dll");
    CHECK(w32u != NULL, "%s: LoadLibraryA(win32u.dll) failed err=%lu", tag, (unsigned long)GetLastError());
    if (w32u) {
        typedef DWORD (WINAPI *nt_gdi_flush_t)(void);
        nt_gdi_flush_t pFlush = (nt_gdi_flush_t)(void *)GetProcAddress(w32u, "NtGdiFlush");
        CHECK(pFlush != NULL, "%s: GetProcAddress(win32u, NtGdiFlush) NULL", tag);
        if (pFlush) (void)pFlush();
        FreeLibrary(w32u);
    }
}

#ifdef _WIN64
static int find_vma(uintptr_t addr, unsigned long long *out_lo, unsigned long long *out_hi,
                    char perms_out[8], char *line_out, size_t line_cap)
{
    FILE *f = fopen("Z:\\proc\\self\\maps", "rb");
    if (!f) return 0;
    char line[1024];
    int found = 0;
    while (fgets(line, sizeof line, f)) {
        unsigned long long lo = 0, hi = 0;
        char perms[8] = "";
        if (sscanf(line, "%llx-%llx %7s", &lo, &hi, perms) == 3 &&
            (uintptr_t)lo <= addr && addr < (uintptr_t)hi) {
            if (out_lo) *out_lo = lo;
            if (out_hi) *out_hi = hi;
            if (perms_out) snprintf(perms_out, 8, "%s", perms);
            if (line_out && line_cap) snprintf(line_out, line_cap, "%.*s", (int)(line_cap - 1), line);
            found = 1;
            break;
        }
    }
    fclose(f);
    return found;
}

static void check_x64_vma_layout(const char *tag, int is_eos)
{
    unsigned long long lo = 0, hi = 0;
    char p[8] = "", line[256] = "";
    int f1 = find_vma(0x7FFE1000ull, &lo, &hi, p, line, sizeof line);
    CHECK(f1 == 1 && lo == 0x7FFE1000ull && hi == 0x7FFE2000ull &&
          strncmp(p, is_eos ? "rw-" : "r--", 3) == 0,
          "%s: 0x7FFE1000 expected standalone 1-page %s VMA, got f1=%d %llx-%llx %s (%s)",
          tag, is_eos ? "rw-" : "r--", f1, lo, hi, p, line);

    const uintptr_t probes[3] = { 0x7FFE2000ull, 0x7FFE9000ull, 0x7FFEC000ull };
    for (int i = 0; i < 3; i++) {
        lo = hi = 0; p[0] = 0; line[0] = 0;
        int f = find_vma(probes[i], &lo, &hi, p, line, sizeof line);
        CHECK(!f || strncmp(p, "---", 3) == 0,
              "%s: 0x%llx expected unmapped/---p (not r--), got f=%d %llx-%llx %s (%s)",
              tag, (unsigned long long)probes[i], f, lo, hi, p, line);
    }
}

/* Direct Windows NT syscall from INSIDE the loaded PE image (test_p0_bodycam_eac_p13_1440.exe). */
static __attribute__((noinline)) LONG pe_image_direct_ntclose(uint32_t ssn, HANDLE h)
{
    register HANDLE r10 __asm__("r10") = h;
    LONG ret;
    __asm__ __volatile__(
        "syscall"
        : "=a"(ret)
        : "a"((uint64_t)ssn), "r"(r10)
        : "rcx", "r11", "memory"
    );
    return ret;
}

static void check_x64_sud_dual_path(const char *tag, int is_eos)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    const uint8_t *ntclose = nt ? (const uint8_t *)(void *)GetProcAddress(nt, "NtClose") : NULL;
    CHECK(ntclose != NULL && ntclose[0] == 0x4C && ntclose[1] == 0x8B && ntclose[2] == 0xD1 && ntclose[3] == 0xB8,
          "%s: unexpected NtClose prologue", tag);
    if (!ntclose) return;
    uint32_t ssn = 0;
    memcpy(&ssn, ntclose + 4, 4);

    /* 1. Direct syscall from inside loaded PE image MUST dispatch to Windows NT on both normal & EOS. */
    LONG st = pe_image_direct_ntclose(ssn, (HANDLE)(uintptr_t)0x13371337u);
    CHECK((DWORD)st == 0xC0000008u,
          "%s: PE-image direct NtClose syscall returned 0x%08lx (want STATUS_INVALID_HANDLE)",
          tag, (unsigned long)(DWORD)st);

    if (is_eos) {
        /* 2. Raw Linux SYS_getpid (39) from anonymous RWX memory MUST pass through natively on EOS. */
        uint8_t *stub = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        CHECK(stub != NULL, "%s: VirtualAlloc RWX failed", tag);
        if (stub) {
            stub[0] = 0xB8; stub[1] = 39; stub[2] = 0; stub[3] = 0; stub[4] = 0;
            stub[5] = 0x0F; stub[6] = 0x05;
            stub[7] = 0xC3;
            FlushInstructionCache(GetCurrentProcess(), stub, 8);
            typedef long (*raw_getpid_t)(void);
            long got = ((raw_getpid_t)(void *)stub)();
            unsigned long expect = win_to_linux_pid(GetCurrentProcessId());
            CHECK(got > 0 && (unsigned long)got == expect,
                  "%s: anonymous RWX Linux SYS_getpid returned %ld (want host pid %lu)",
                  tag, got, expect);
            VirtualFree(stub, 0, MEM_RELEASE);
        }
    }
}

enum { OVERFLOW_THREADS = 260 };
struct teb_slot_arg {
    HANDLE ready_ev;
    HANDLE go_ev;
    uintptr_t teb;
    uintptr_t peb;
    volatile LONG *ready_cnt;
};

static DWORD WINAPI teb_arena_worker(LPVOID p)
{
    struct teb_slot_arg *a = (struct teb_slot_arg *)p;
    a->teb = cur_teb();
    a->peb = cur_peb();
    if (InterlockedIncrement(a->ready_cnt) == OVERFLOW_THREADS)
        SetEvent(a->ready_ev);
    WaitForSingleObject(a->go_ev, 30000);
    return 0;
}

static DWORD WINAPI teb_reuse_worker(LPVOID p)
{
    *(uintptr_t *)p = cur_teb();
    return 0;
}

static void check_x64_eos_peb_teb_arena(const char *tag)
{
    const uintptr_t arena_lo = 0x7FDE0000ull;
    const uintptr_t arena_hi = 0x7FFDE000ull;
    const uintptr_t peb_addr = 0x7FFDF000ull;

    uintptr_t peb = cur_peb();
    uintptr_t mteb = cur_teb();
    CHECK(peb == peb_addr, "%s: PEB=%p (want 0x7FFDF000)", tag, (void *)peb);
    CHECK(mteb >= arena_lo && mteb + 0x2000ull <= arena_hi && (mteb & 0x1FFFull) == 0,
          "%s: main TEB=%p not in [0x7FDE0000, 0x7FFDE000)", tag, (void *)mteb);

    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof mbi);
    CHECK(VirtualQuery((void *)peb_addr, &mbi, sizeof mbi) == sizeof mbi &&
          mbi.State == MEM_COMMIT && mbi.Protect == PAGE_READWRITE && mbi.Type == MEM_PRIVATE,
          "%s: VirtualQuery(PEB) state=0x%lx prot=0x%lx type=0x%lx",
          tag, (unsigned long)mbi.State, (unsigned long)mbi.Protect, (unsigned long)mbi.Type);

    memset(&mbi, 0, sizeof mbi);
    CHECK(VirtualQuery((void *)arena_hi, &mbi, sizeof mbi) == sizeof mbi &&
          mbi.State == MEM_RESERVE && mbi.Protect == 0 && mbi.Type == MEM_PRIVATE,
          "%s: VirtualQuery(guard 0x7FFDE000) state=0x%lx prot=0x%lx type=0x%lx",
          tag, (unsigned long)mbi.State, (unsigned long)mbi.Protect, (unsigned long)mbi.Type);

    /* Spawn 260 concurrent threads (> 255 arena slots) to verify low TEBs + overflow fallback. */
    HANDLE ready_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE go_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    volatile LONG ready_cnt = 0;
    struct teb_slot_arg args[OVERFLOW_THREADS];
    HANDLE ths[OVERFLOW_THREADS];
    memset(args, 0, sizeof args);
    memset(ths, 0, sizeof ths);

    int spawned = 0;
    for (int i = 0; i < OVERFLOW_THREADS; i++) {
        args[i].ready_ev = ready_ev;
        args[i].go_ev = go_ev;
        args[i].ready_cnt = &ready_cnt;
        ths[i] = CreateThread(NULL, 65536, teb_arena_worker, &args[i], STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
        if (ths[i]) spawned++;
    }
    CHECK(spawned == OVERFLOW_THREADS, "%s: spawned %d/%d threads", tag, spawned, OVERFLOW_THREADS);
    if (spawned == OVERFLOW_THREADS) {
        DWORD w = WaitForSingleObject(ready_ev, 30000);
        CHECK(w == WAIT_OBJECT_0, "%s: timed out waiting for %d threads (ready=%ld)",
              tag, OVERFLOW_THREADS, (long)ready_cnt);
    }
    SetEvent(go_ev);
    for (int i = 0; i < OVERFLOW_THREADS; i++) {
        if (ths[i]) {
            WaitForSingleObject(ths[i], 30000);
            CloseHandle(ths[i]);
        }
    }
    CloseHandle(ready_ev);
    CloseHandle(go_ev);

    int in_arena = 0, overflowed = 0, bad_peb = 0, dup = 0;
    for (int i = 0; i < spawned; i++) {
        uintptr_t t = args[i].teb;
        if (args[i].peb != peb_addr) bad_peb++;
        if (t >= arena_lo && t + 0x2000ull <= arena_hi) in_arena++;
        else if (t != 0) overflowed++;
        for (int j = i + 1; j < spawned; j++) {
            if (t && t == args[j].teb) dup++;
        }
    }
    CHECK(bad_peb == 0 && dup == 0, "%s: bad_peb=%d dup_teb=%d", tag, bad_peb, dup);
    CHECK(in_arena >= 245 && overflowed >= 5,
          "%s: expected >=245 in-arena and >=5 overflow TEBs, got in_arena=%d overflowed=%d",
          tag, in_arena, overflowed);

    /* After freeing all 260 threads, new threads must reuse slots inside [0x7FDE0000, 0x7FFDE000). */
    for (int k = 0; k < 2; k++) {
        uintptr_t rteb = 0;
        HANDLE rt = CreateThread(NULL, 65536, teb_reuse_worker, &rteb, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
        CHECK(rt != NULL, "%s: reuse CreateThread #%d failed", tag, k);
        if (rt) {
            WaitForSingleObject(rt, 10000);
            CloseHandle(rt);
        }
        CHECK(rteb >= arena_lo && rteb + 0x2000ull <= arena_hi,
              "%s: reused thread #%d TEB=%p not in [0x7FDE0000, 0x7FFDE000)", tag, k, (void *)rteb);
    }
}
#endif

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    const char *mode = (argc >= 2) ? argv[1] : "--normal";
    if (strcmp(mode, "--normal") == 0) {
        check_nt_and_win32u_dispatch("normal");
        check_hwbp_and_seh("normal");
#ifdef _WIN64
        check_x64_vma_layout("normal", 0);
        check_x64_sud_dual_path("normal", 0);
#endif
    } else if (strcmp(mode, "--eos-p13") == 0) {
        check_nt_and_win32u_dispatch("eos-p13");
        check_hwbp_and_seh("eos-p13");
#ifdef _WIN64
        check_x64_vma_layout("eos-p13", 1);
        check_x64_eos_peb_teb_arena("eos-p13");
        check_x64_sud_dual_path("eos-p13", 1);
#endif
    } else {
        fprintf(stderr, "unknown mode: %s\n", mode);
        return 2;
    }
    if (g_fail) {
        fprintf(stderr, "TEST_P0_BODYCAM_EAC_P13_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_P0_BODYCAM_EAC_P13_1440 OK (%s)\n", mode);
    return 0;
}
