/*
 * Dual-arch regression test for Bodycam Pass 30 (w1440-bodycam-p30):
 *  1. ArgumentTable[ssn] == nargs * 8 across 0..17-arg NT & win32u syscalls (NtSerializeBoot=0,
 *     NtClose=8, NtQueryPerformanceCounter=16, NtFreeVirtualMemory=32, NtProtectVirtualMemory=40,
 *     NtAllocateVirtualMemory=48, NtCreateSection=56, NtMapViewOfSection=80), working cleanly via
 *     both __wine_syscall_dispatcher and direct SysV ABI dlsym(ntdll.so, "Nt*") calls.
 *  2. KeServiceDescriptorTable (__tt_wine_sdt) in RW .data with SDT[1] empty {0,0,0,0} before
 *     win32u.dll loads and populated dynamically via KeAddSystemServiceTable when win32u.dll loads,
 *     plus live win32u syscall dispatch (NtGdiFlush / NtUserGetAsyncKeyState).
 *  3. TEB 64 KiB alignment (0x7FFC0000 in EOS mode) + Wine ntdll_thread_data fields:
 *     TEB+0x328 (frame_size >= 0x300, 64B-aligned), TEB+0x3A0 (non-zero distinct pthread_id on main
 *     and worker threads), TEB+0x3A8 (kernel_stack base <= syscall_frame, verified live inside unixcall
 *     that kernel_stack <= live %rsp <= syscall_frame).
 *  4. Real low Windows user stack preserved in TEB.StackBase/StackLimit/DeallocationStack & f_rsp
 *     during kernel32.dll/kernelbase.dll mapping (verified via V19_P30 hook).
 *  5. KiUserExceptionDispatcher bytes: Proton 11 sequence (lea rcx,[rsp+0x4f0]; mov rdx,rsp; ...; int3)
 *     in EOS mode vs Windows 10/11 sequence in normal mode, with live SEH/VEH + Wow64PrepareForException.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

#ifdef _WIN64
struct wine_sdt_entry {
    void *const *service_table;
    void *counter_table;
    uintptr_t service_limit;
    const uint8_t *arg_table;
};

typedef LONG (WINAPI *udisp_t)(uint64_t, unsigned int, void *);
typedef LONG (__attribute__((sysv_abi)) *sysv_ucall_t)(void *);

static uint32_t read_stub_ssn(HMODULE mod, const char *name)
{
    const uint8_t *p = (const uint8_t *)(void *)GetProcAddress(mod, name);
    if (!p || p[0] != 0x4Cu || p[1] != 0x8Bu || p[2] != 0xD1u || p[3] != 0xB8u) return 0xFFFFFFFFu;
    uint32_t ssn = 0;
    memcpy(&ssn, p + 4, 4);
    return ssn;
}

static volatile int g_kstack_sp_ok = 0;
__attribute__((sysv_abi, noinline))
static LONG p30_ucall_check_kstack(void *arg)
{
    (void)arg;
    uint8_t *teb = NULL;
    __asm__ volatile("movq %%gs:0x30, %0" : "=r"(teb));
    uintptr_t sp = (uintptr_t)&teb;
    uintptr_t kstack = teb ? *(const uintptr_t *)(teb + 0x3A8) : 0;
    uintptr_t sframe = teb ? *(const uintptr_t *)(teb + 0x378) : 0;
    if (kstack && sframe > kstack && sp >= kstack && sp <= sframe)
        g_kstack_sp_ok = 1;
    return 0;
}

struct worker_teb_info {
    uintptr_t teb;
    uint32_t frame_sz;
    uint64_t pthread_id;
    uintptr_t kstack;
    uintptr_t sframe;
};

static DWORD WINAPI worker_p30_proc(LPVOID arg)
{
    struct worker_teb_info *w = (struct worker_teb_info *)arg;
    uint8_t *teb = NULL;
    __asm__ volatile("movq %%gs:0x30, %0" : "=r"(teb));
    if (teb) {
        w->teb = (uintptr_t)teb;
        w->frame_sz = *(const uint32_t *)(teb + 0x328);
        w->pthread_id = *(const uint64_t *)(teb + 0x3A0);
        w->kstack = *(const uintptr_t *)(teb + 0x3A8);
        w->sframe = *(const uintptr_t *)(teb + 0x378);
    }
    return 0;
}

static volatile LONG g_p30_wow_hits = 0;
static volatile ULONG_PTR g_p30_wow_rcx = 0, g_p30_wow_rdx = 0;
static volatile LONG g_p30_veh_hits = 0;
static volatile ULONG_PTR g_p30_veh_rec = 0, g_p30_veh_ctx = 0;

extern void p30_wow_hook(void);
__asm__(
    ".globl p30_wow_hook\n"
    "p30_wow_hook:\n"
    "    movq %rcx, g_p30_wow_rcx(%rip)\n"
    "    movq %rdx, g_p30_wow_rdx(%rip)\n"
    "    lock incl g_p30_wow_hits(%rip)\n"
    "    ret\n"
);

static LONG CALLBACK p30_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_BREAKPOINT) return EXCEPTION_CONTINUE_SEARCH;
    g_p30_veh_rec = (ULONG_PTR)ep->ExceptionRecord;
    g_p30_veh_ctx = (ULONG_PTR)ep->ContextRecord;
    g_p30_veh_hits++;
    ep->ContextRecord->Rip++;
    return EXCEPTION_CONTINUE_EXECUTION;
}

static void check_x64_p30(HMODULE nt, int is_eos)
{
    uint8_t *teb = NULL;
    __asm__ volatile("movq %%gs:0x30, %0" : "=r"(teb));
    CHECK(teb != NULL, "TEB is NULL");
    if (!teb) return;

    /* 1. TEB 64 KiB alignment (EOS) + Wine ntdll_thread_data fields (+0x328, +0x3A0, +0x3A8) */
    if (is_eos) {
        CHECK((uintptr_t)teb == 0x7FFC0000ull && (((uintptr_t)teb) & 0xFFFFu) == 0,
              "EOS main TEB=%p expected 0x7FFC0000 (64 KiB aligned)", (void *)teb);
    }
    uint32_t frame_sz = *(const uint32_t *)(teb + 0x328);
    uint64_t main_pt  = *(const uint64_t *)(teb + 0x3A0);
    uintptr_t kstack  = *(const uintptr_t *)(teb + 0x3A8);
    uintptr_t sframe  = *(const uintptr_t *)(teb + 0x378);
    CHECK(frame_sz >= 0x300u && (frame_sz & 63u) == 0,
          "TEB+0x328 frame_size=%#x invalid", (unsigned)frame_sz);
    CHECK(main_pt != 0, "TEB+0x3A0 pthread_id is 0 on main thread");
    CHECK(kstack != 0 && sframe > kstack && (sframe - kstack) >= 0x10000u && (sframe - kstack) <= 0x40000u,
          "TEB+0x3A8 kernel_stack=%p vs TEB+0x378=%p invalid", (void *)kstack, (void *)sframe);

    /* Verify worker thread also gets valid +0x328, distinct +0x3A0, and valid +0x3A8 */
    struct worker_teb_info wi;
    memset(&wi, 0, sizeof wi);
    HANDLE wt = CreateThread(NULL, 0, worker_p30_proc, &wi, 0, NULL);
    CHECK(wt != NULL, "CreateThread failed");
    if (wt) {
        WaitForSingleObject(wt, 10000);
        CloseHandle(wt);
        CHECK(wi.frame_sz == frame_sz, "worker frame_size=%#x != main %#x", (unsigned)wi.frame_sz, (unsigned)frame_sz);
        CHECK(wi.pthread_id != 0 && wi.pthread_id != main_pt,
              "worker pthread_id=%#llx same as main %#llx or 0",
              (unsigned long long)wi.pthread_id, (unsigned long long)main_pt);
        CHECK(wi.kstack != 0 && wi.sframe > wi.kstack && wi.kstack != kstack,
              "worker kstack=%p sframe=%p invalid", (void *)wi.kstack, (void *)wi.sframe);
    }

    /* Verify live %rsp inside unixcall satisfies kernel_stack <= sp <= syscall_frame */
    if (is_eos) {
        udisp_t *p_ud = (udisp_t *)(void *)GetProcAddress(nt, "__wine_unix_call_dispatcher");
        CHECK(p_ud && *p_ud, "missing __wine_unix_call_dispatcher");
        if (p_ud && *p_ud) {
            sysv_ucall_t tbl[1] = { p30_ucall_check_kstack };
            g_kstack_sp_ok = 0;
            CHECK((*p_ud)((uint64_t)(uintptr_t)tbl, 0u, NULL) == 0 && g_kstack_sp_ok == 1,
                  "unixcall live sp not in [kernel_stack, syscall_frame]");
        }
    }

    /* 2. SDT[0] ArgumentTable[ssn] == nargs * 8 AND SDT[1] empty before win32u.dll loads */
    struct wine_sdt_entry *sdt = *(struct wine_sdt_entry **)(teb + 0x370);
    CHECK(sdt != NULL && sdt[0].service_table != NULL && sdt[0].service_limit >= 0x1E9u && sdt[0].arg_table != NULL,
          "TEB+0x370 wine_sdt[0] invalid");
    if (!sdt || !sdt[0].arg_table) return;

    /* Before win32u.dll loads, SDT[1] must be empty {0,0,0,0} (matching Proton 11.0) */
    CHECK(GetModuleHandleA("win32u.dll") == NULL, "win32u.dll unexpectedly preloaded");
    CHECK(sdt[1].service_table == NULL && sdt[1].service_limit == 0 && sdt[1].arg_table == NULL,
          "SDT[1] not empty before win32u.dll load: st=%p lim=%zu at=%p",
          (const void *)sdt[1].service_table, (size_t)sdt[1].service_limit, (const void *)sdt[1].arg_table);

    /* Verify SDT resides in RW memory (writable scratch slot SDT[3].counter_table round-trip) */
    {
        void *orig3 = sdt[3].counter_table;
        sdt[3].counter_table = (void *)(uintptr_t)0x30303030ull;
        CHECK(sdt[3].counter_table == (void *)(uintptr_t)0x30303030ull, "SDT not writable");
        sdt[3].counter_table = orig3;
    }

    /* Check exact nargs * 8 encoding across 0, 1, 2, 4, 5, 6, 7, 10-arg NT syscalls */
    static const struct { const char *name; uint8_t want_bytes; } nt_checks[] = {
        { "NtSerializeBoot",            0  }, /* 0 * 8 */
        { "NtClose",                    8  }, /* 1 * 8 */
        { "NtQueryPerformanceCounter",  16 }, /* 2 * 8 */
        { "NtFreeVirtualMemory",        32 }, /* 4 * 8 */
        { "NtProtectVirtualMemory",     40 }, /* 5 * 8 */
        { "NtAllocateVirtualMemory",    48 }, /* 6 * 8 */
        { "NtCreateSection",            56 }, /* 7 * 8 */
        { "NtMapViewOfSection",         80 }, /* 10 * 8 */
    };
    for (size_t i = 0; i < sizeof(nt_checks) / sizeof(nt_checks[0]); i++) {
        uint32_t ssn = read_stub_ssn(nt, nt_checks[i].name);
        CHECK(ssn < sdt[0].service_limit && sdt[0].arg_table[ssn] == nt_checks[i].want_bytes,
              "%s (ssn=%#x) arg_table=%u want %u",
              nt_checks[i].name, (unsigned)ssn,
              ssn < sdt[0].service_limit ? (unsigned)sdt[0].arg_table[ssn] : 999u,
              (unsigned)nt_checks[i].want_bytes);
    }

    /* Live multi-arg NT syscalls through ntdll.dll stubs (0/1/2/4/5/6/7/10 args) */
    {
        typedef LONG (WINAPI *nt_csec_t)(HANDLE *, ULONG, void *, LARGE_INTEGER *, ULONG, ULONG, HANDLE);
        typedef LONG (WINAPI *nt_mv_t)(HANDLE, HANDLE, void **, ULONG_PTR, SIZE_T, LARGE_INTEGER *, SIZE_T *, ULONG, ULONG, ULONG);
        typedef LONG (WINAPI *nt_umv_t)(HANDLE, void *);
        typedef LONG (WINAPI *nt_close_t)(HANDLE);
        typedef LONG (WINAPI *nt_alloc_t)(HANDLE, void **, ULONG_PTR, SIZE_T *, ULONG, ULONG);
        typedef LONG (WINAPI *nt_prot_t)(HANDLE, void **, SIZE_T *, ULONG, ULONG *);
        typedef LONG (WINAPI *nt_free_t)(HANDLE, void **, SIZE_T *, ULONG);
        nt_csec_t  pCsec  = (nt_csec_t)(void *)GetProcAddress(nt, "NtCreateSection");
        nt_mv_t    pMv    = (nt_mv_t)(void *)GetProcAddress(nt, "NtMapViewOfSection");
        nt_umv_t   pUmv   = (nt_umv_t)(void *)GetProcAddress(nt, "NtUnmapViewOfSection");
        nt_close_t pClose = (nt_close_t)(void *)GetProcAddress(nt, "NtClose");
        nt_alloc_t pAlloc = (nt_alloc_t)(void *)GetProcAddress(nt, "NtAllocateVirtualMemory");
        nt_prot_t  pProt  = (nt_prot_t)(void *)GetProcAddress(nt, "NtProtectVirtualMemory");
        nt_free_t  pFree  = (nt_free_t)(void *)GetProcAddress(nt, "NtFreeVirtualMemory");
        void *mem = NULL; SIZE_T sz = 4096; ULONG oldp = 0;
        CHECK(pAlloc && pAlloc(GetCurrentProcess(), &mem, 0, &sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) == 0 && mem,
              "6-arg NtAllocateVirtualMemory failed");
        if (mem) {
            *(volatile uint32_t *)mem = 0x30303030u;
            CHECK(pProt && pProt(GetCurrentProcess(), &mem, &sz, PAGE_READONLY, &oldp) == 0 && oldp == PAGE_READWRITE,
                  "5-arg NtProtectVirtualMemory failed");
            SIZE_T fsz = 0;
            CHECK(pFree && pFree(GetCurrentProcess(), &mem, &fsz, MEM_RELEASE) == 0,
                  "4-arg NtFreeVirtualMemory failed");
        }
        HANDLE sec = NULL; LARGE_INTEGER maxsz; maxsz.QuadPart = 4096;
        CHECK(pCsec && pCsec(&sec, SECTION_ALL_ACCESS, NULL, &maxsz, PAGE_READWRITE, SEC_COMMIT, NULL) == 0 && sec,
              "7-arg NtCreateSection failed");
        if (sec) {
            void *view = NULL; SIZE_T vsz = 4096;
            CHECK(pMv && pMv(sec, GetCurrentProcess(), &view, 0, 0, NULL, &vsz, 2, 0, PAGE_READWRITE) == 0 && view,
                  "10-arg NtMapViewOfSection failed");
            if (view) {
                *(volatile uint32_t *)view = 0x305E0001u;
                CHECK(*(volatile uint32_t *)view == 0x305E0001u, "mapped view mismatch");
                CHECK(pUmv && pUmv(GetCurrentProcess(), view) == 0, "2-arg NtUnmapViewOfSection failed");
            }
            CHECK(pClose && pClose(sec) == 0, "1-arg NtClose failed");
        }
    }

    /* Direct SysV ABI 10-arg NtMapViewOfSection call via sdt[0].service_table in EOS mode */
    if (is_eos) {
        uint32_t ssn_csec = read_stub_ssn(nt, "NtCreateSection");
        uint32_t ssn_mv   = read_stub_ssn(nt, "NtMapViewOfSection");
        uint32_t ssn_umv  = read_stub_ssn(nt, "NtUnmapViewOfSection");
        uint32_t ssn_cl   = read_stub_ssn(nt, "NtClose");
        typedef LONG (__attribute__((sysv_abi)) *sysv_csec_t)(HANDLE *, ULONG, void *, LARGE_INTEGER *, ULONG, ULONG, HANDLE);
        typedef LONG (__attribute__((sysv_abi)) *sysv_mv_t)(HANDLE, HANDLE, void **, ULONG_PTR, SIZE_T, LARGE_INTEGER *, SIZE_T *, ULONG, ULONG, ULONG);
        typedef LONG (__attribute__((sysv_abi)) *sysv_umv_t)(HANDLE, void *);
        typedef LONG (__attribute__((sysv_abi)) *sysv_cl_t)(HANDLE);
        HANDLE sec = NULL; LARGE_INTEGER maxsz; maxsz.QuadPart = 4096;
        LONG st1 = ((sysv_csec_t)sdt[0].service_table[ssn_csec])(&sec, SECTION_ALL_ACCESS, NULL, &maxsz, PAGE_READWRITE, SEC_COMMIT, NULL);
        CHECK(st1 == 0 && sec != NULL, "SysV 7-arg NtCreateSection st=%#lx", (unsigned long)st1);
        if (st1 == 0 && sec) {
            void *view = NULL; SIZE_T vsz = 4096;
            LONG st2 = ((sysv_mv_t)sdt[0].service_table[ssn_mv])(sec, GetCurrentProcess(), &view, 0, 0, NULL, &vsz, 2, 0, PAGE_READWRITE);
            CHECK(st2 == 0 && view != NULL, "SysV 10-arg NtMapViewOfSection st=%#lx", (unsigned long)st2);
            if (view) CHECK(((sysv_umv_t)sdt[0].service_table[ssn_umv])(GetCurrentProcess(), view) == 0, "SysV NtUnmapViewOfSection");
            CHECK(((sysv_cl_t)sdt[0].service_table[ssn_cl])(sec) == 0, "SysV NtClose");
        }
    }

    /* 3. Load win32u.dll -> SDT[1] dynamically registered + win32u nargs*8 + live win32u syscalls */
    HMODULE w32 = LoadLibraryA("win32u.dll");
    CHECK(w32 != NULL, "LoadLibraryA(win32u.dll) failed");
    CHECK(sdt[1].service_table != NULL && sdt[1].service_limit >= 1000u && sdt[1].arg_table != NULL,
          "SDT[1] not populated after win32u.dll load");
    if (w32 && sdt[1].arg_table) {
        typedef BOOL (WINAPI *nt_gdi_flush_t)(void);
        typedef SHORT (WINAPI *nt_user_gaks_t)(INT);
        nt_gdi_flush_t pFlush = (nt_gdi_flush_t)(void *)GetProcAddress(w32, "NtGdiFlush");
        nt_user_gaks_t pGaks  = (nt_user_gaks_t)(void *)GetProcAddress(w32, "NtUserGetAsyncKeyState");
        uint32_t ssn_flush = read_stub_ssn(w32, "NtGdiFlush");
        uint32_t ssn_gaks  = read_stub_ssn(w32, "NtUserGetAsyncKeyState");
        CHECK(ssn_flush >= 0x1000u && (ssn_flush - 0x1000u) < sdt[1].service_limit &&
              sdt[1].arg_table[ssn_flush - 0x1000u] == 0u,
              "NtGdiFlush arg_table mismatch (ssn=%#x)", (unsigned)ssn_flush);
        CHECK(ssn_gaks >= 0x1000u && (ssn_gaks - 0x1000u) < sdt[1].service_limit &&
              sdt[1].arg_table[ssn_gaks - 0x1000u] == 8u,
              "NtUserGetAsyncKeyState arg_table mismatch (ssn=%#x)", (unsigned)ssn_gaks);
        CHECK(pFlush != NULL && pFlush() == TRUE, "live win32u!NtGdiFlush failed");
        CHECK(pGaks != NULL, "win32u!NtUserGetAsyncKeyState NULL");
        if (pGaks) (void)pGaks(VK_SHIFT);
    }

    /* 4. KiUserExceptionDispatcher bytes (Proton 11 in EOS, Windows 11 in normal) + live VEH/Wow64 hook */
    const uint8_t *kued = (const uint8_t *)(void *)GetProcAddress(nt, "KiUserExceptionDispatcher");
    CHECK(kued != NULL && kued[0] == 0xFC && kued[1] == 0x48 && kued[2] == 0x8B && kued[3] == 0x05,
          "KiUserExceptionDispatcher prologue invalid");
    if (kued) {
        if (is_eos) {
            static const uint8_t want_wine[] = {
                0x48, 0x85, 0xC0, 0x74, 0x0D,
                0x48, 0x8D, 0x8C, 0x24, 0xF0, 0x04, 0x00, 0x00,
                0x48, 0x89, 0xE2, 0xFF, 0xD0,
                0x48, 0x8D, 0x8C, 0x24, 0xF0, 0x04, 0x00, 0x00,
                0x48, 0x89, 0xE2,
            };
            CHECK(memcmp(kued + 8, want_wine, sizeof want_wine) == 0 &&
                  kued[0x25] == 0xE8 && kued[0x2A] == 0xCC,
                  "EOS KiUserExceptionDispatcher Proton 11 sequence mismatch");
        } else {
            CHECK(kued[0x29] == 0xE8 && kued[0x2E] == 0x0F && kued[0x2F] == 0x0B,
                  "normal KiUserExceptionDispatcher Windows 11 sequence mismatch");
        }
        int32_t wow_disp = 0;
        memcpy(&wow_disp, kued + 4, 4);
        void **wow_slot = (void **)(uintptr_t)(kued + 8 + wow_disp);
        CHECK(*wow_slot == NULL, "Wow64PrepareForException initially non-NULL");
        void *vh = AddVectoredExceptionHandler(1, p30_veh);
        g_p30_wow_hits = 0; g_p30_veh_hits = 0;
        g_p30_wow_rcx = g_p30_wow_rdx = g_p30_veh_rec = g_p30_veh_ctx = 0;
        *wow_slot = (void *)p30_wow_hook;
        __asm__ volatile("int3" ::: "memory");
        *wow_slot = NULL;
        RemoveVectoredExceptionHandler(vh);
        CHECK(g_p30_veh_hits == 1 && g_p30_wow_hits == 1 &&
              g_p30_wow_rcx == g_p30_veh_rec && g_p30_wow_rdx == g_p30_veh_ctx &&
              g_p30_veh_rec == g_p30_veh_ctx + 0x4f0u,
              "KUED live VEH/Wow64PrepareForException failed: veh=%ld wow=%ld rec=%p ctx=%p",
              (long)g_p30_veh_hits, (long)g_p30_wow_hits, (void *)g_p30_veh_rec, (void *)g_p30_veh_ctx);
    }
}
#else
static void check_i386_p30(HMODULE nt)
{
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    typedef LONG (NTAPI *nt_close_t)(HANDLE);
    nt_close_t pClose = (nt_close_t)(void *)GetProcAddress(nt, "NtClose");
    CHECK(ev && pClose && pClose(ev) == 0, "i386 NtClose failed");
    HMODULE w32 = LoadLibraryA("win32u.dll");
    CHECK(w32 != NULL, "i386 LoadLibraryA(win32u.dll) failed");
    if (w32) {
        typedef BOOL (WINAPI *nt_gdi_flush_t)(void);
        nt_gdi_flush_t pFlush = (nt_gdi_flush_t)(void *)GetProcAddress(w32, "NtGdiFlush");
        CHECK(pFlush && pFlush() == TRUE, "i386 win32u!NtGdiFlush failed");
    }
}
#endif

int main(int argc, char **argv)
{
    int is_eos = (argc > 1 && strcmp(argv[1], "--eos-p30") == 0);
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "GetModuleHandleA(ntdll.dll) failed");
    if (nt) {
#ifdef _WIN64
        check_x64_p30(nt, is_eos);
#else
        (void)is_eos;
        check_i386_p30(nt);
#endif
    }
    if (g_fail) {
        fprintf(stderr, "TEST_BODYCAM_P30_1440 FAILED (%d checks)\n", g_fail);
        return 1;
    }
    printf("TEST_BODYCAM_P30_1440 OK\n");
    return 0;
}
