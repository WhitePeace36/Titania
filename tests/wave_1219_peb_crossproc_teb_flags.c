/* Wave 1219: PEB.CrossProcessFlags (ProcessInJob, ProcessInitializing, ProcessUsingVEH, ProcessUsingVCH),
 * PEB.BitField.IsImageDynamicallyRelocated, and TEB.SameTebFlags (InitialThread, RanProcessInit,
 * InDebugPrint, atomic HasFiberData) on both x64 and x86. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, GetLastError()); \
        g_fail++; \
    } \
} while (0)

#ifdef _WIN64
#define PEB_CPF_OFF       0x050u
#define PEB_LDR_OFF       0x018u
#define LDR_INLOAD_OFF    0x010u
#define LDRE_FLAGS_OFF    0x068u
#define TEB_STF_OFF       0x17EEu
static inline BYTE *get_teb(void) { BYTE *p; __asm__ volatile("mov %%gs:0x30, %0" : "=r"(p)); return p; }
static inline BYTE *get_peb(void) { BYTE *p; __asm__ volatile("mov %%gs:0x60, %0" : "=r"(p)); return p; }
#else
#define PEB_CPF_OFF       0x028u
#define PEB_LDR_OFF       0x00Cu
#define LDR_INLOAD_OFF    0x00Cu
#define LDRE_FLAGS_OFF    0x034u
#define TEB_STF_OFF       0x0FCAu
static inline BYTE *get_teb(void) { BYTE *p; __asm__ volatile("mov %%fs:0x18, %0" : "=r"(p)); return p; }
static inline BYTE *get_peb(void) { BYTE *p; __asm__ volatile("mov %%fs:0x30, %0" : "=r"(p)); return p; }
#endif

#define PEB_BITFIELD_OFF  0x003u
#define PEB_BF_RELOC      0x04u

#define CPF_IN_JOB        0x1u
#define CPF_INITIALIZING  0x2u
#define CPF_USING_VEH     0x4u
#define CPF_USING_VCH     0x8u

#define STF_IN_DBGPRINT   0x0002u
#define STF_HAS_FIBER     0x0004u
#define STF_RAN_PROC_INIT 0x0020u
#define STF_INIT_THREAD   0x0400u

static inline uint32_t peb_cpf(void) { return *(const volatile uint32_t *)(get_peb() + PEB_CPF_OFF); }
static inline uint8_t  peb_bf(void)  { return *(const volatile uint8_t  *)(get_peb() + PEB_BITFIELD_OFF); }
static inline uint16_t teb_stf(void) { return *(const volatile uint16_t *)(get_teb() + TEB_STF_OFF); }

/* ---- EXE TLS callback snapshot (runs inside tt_process_attach_all) ---- */
static volatile int      g_tls_ran = 0;
static volatile uint32_t g_tls_cpf = 0;
static volatile uint16_t g_tls_stf = 0;

static void NTAPI tls_cb(PVOID h, DWORD reason, PVOID res)
{
    (void)h; (void)res;
    if (reason == DLL_PROCESS_ATTACH && !g_tls_ran) {
        g_tls_cpf = peb_cpf();
        g_tls_stf = teb_stf();
        g_tls_ran = 1;
    }
}
extern const IMAGE_TLS_DIRECTORY _tls_used;
__attribute__((section(".CRT$XLB"), used)) const PIMAGE_TLS_CALLBACK w1219_tls_ptr = tls_cb;

/* ---- Worker thread SameTebFlags check ---- */
struct worker_res { uint16_t stf; uint32_t cpf; };
static DWORD WINAPI worker_proc(LPVOID arg)
{
    struct worker_res *r = (struct worker_res *)arg;
    r->stf = teb_stf();
    r->cpf = peb_cpf();
    return 0;
}

/* ---- VEH / VCH / DbgPrintEx / OutputDebugStringA handlers ---- */
static volatile int      g_ods_hits = 0;
static volatile uint32_t g_ods_cpf = 0;
static volatile uint16_t g_ods_stf = 0;
static volatile int      g_dbg_hits = 0;
static volatile uint32_t g_dbg_cpf = 0;
static volatile uint16_t g_dbg_stf = 0;
static volatile int      g_mode_dbg = 0;

static LONG WINAPI dbg_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == 0x40010006u /* DBG_PRINTEXCEPTION_C */) {
        if (g_mode_dbg) {
            g_dbg_cpf = peb_cpf();
            g_dbg_stf = teb_stf();
            g_dbg_hits++;
        } else {
            g_ods_cpf = peb_cpf();
            g_ods_stf = teb_stf();
            g_ods_hits++;
        }
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static LONG WINAPI dummy_veh(EXCEPTION_POINTERS *ep) { (void)ep; return EXCEPTION_CONTINUE_SEARCH; }

static PVOID volatile g_self_veh = NULL;
static volatile int   g_self_hits = 0;
static volatile uint32_t g_self_cpf_during = 0;
static LONG WINAPI self_remove_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == 0xE0121901u) {
        g_self_hits++;
        g_self_cpf_during = peb_cpf();
        RemoveVectoredExceptionHandler(g_self_veh);
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static int run_child_job(int suspended_assign)
{
    char exe[MAX_PATH], cmd[MAX_PATH + 32];
    if (!GetModuleFileNameA(NULL, exe, sizeof exe)) { CHECK(0, "GetModuleFileNameA failed"); return 1; }
    snprintf(cmd, sizeof cmd, "\"%s\" --child-job", exe);

    HANDLE hJob = NULL;
    if (suspended_assign) {
        hJob = CreateJobObjectA(NULL, NULL);
        CHECK(hJob != NULL, "CreateJobObjectA(child) failed");
    }

    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    memset(&pi, 0, sizeof pi);
    DWORD cflags = suspended_assign ? CREATE_SUSPENDED : 0;
    BOOL ok = CreateProcessA(exe, cmd, NULL, NULL, FALSE, cflags, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcessA(suspended=%d) failed", suspended_assign);
    if (!ok) { if (hJob) CloseHandle(hJob); return 1; }

    if (suspended_assign) {
        BOOL aok = AssignProcessToJobObject(hJob, pi.hProcess);
        CHECK(aok, "AssignProcessToJobObject(suspended child) failed");
        DWORD r = ResumeThread(pi.hThread);
        CHECK(r != (DWORD)-1, "ResumeThread failed");
    }

    DWORD wr = WaitForSingleObject(pi.hProcess, 15000);
    DWORD ec = 999;
    GetExitCodeProcess(pi.hProcess, &ec);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    if (hJob) CloseHandle(hJob);
    CHECK(wr == WAIT_OBJECT_0 && ec == 0, "child-job(suspended=%d) wr=%lu ec=0x%lx", suspended_assign, wr, ec);
    return 0;
}

int main(int argc, char **argv)
{
    (void)&_tls_used;

    if (argc >= 2 && strcmp(argv[1], "--child-job") == 0) {
        uint32_t cpf_now = peb_cpf();
        uint16_t stf_now = teb_stf();
        int bad = 0;
        if (!g_tls_ran) bad |= 1;
        if ((g_tls_cpf & CPF_INITIALIZING) == 0) bad |= 2;
        if ((g_tls_cpf & CPF_IN_JOB) == 0) bad |= 4;
        if ((g_tls_stf & (STF_INIT_THREAD | STF_RAN_PROC_INIT)) != (STF_INIT_THREAD | STF_RAN_PROC_INIT)) bad |= 8;
        if ((cpf_now & CPF_INITIALIZING) != 0) bad |= 16;
        if ((cpf_now & CPF_IN_JOB) == 0) bad |= 32;
        if ((stf_now & (STF_INIT_THREAD | STF_RAN_PROC_INIT)) != (STF_INIT_THREAD | STF_RAN_PROC_INIT)) bad |= 64;
        return bad;
    }

    /* (a) Inside EXE TLS callback during tt_process_attach_all */
    CHECK(g_tls_ran == 1, "EXE TLS callback did not run");
    CHECK((g_tls_cpf & CPF_INITIALIZING) != 0,
          "TLS callback: ProcessInitializing not set (cpf=0x%x)", g_tls_cpf);
    CHECK((g_tls_stf & (STF_INIT_THREAD | STF_RAN_PROC_INIT)) == (STF_INIT_THREAD | STF_RAN_PROC_INIT),
          "TLS callback: InitialThread|RanProcessInit missing (stf=0x%x)", g_tls_stf);

    /* (b) Inside main() */
    uint32_t cpf_main = peb_cpf();
    uint16_t stf_main = teb_stf();
    CHECK((cpf_main & CPF_INITIALIZING) == 0,
          "main(): ProcessInitializing still set (cpf=0x%x)", cpf_main);
    CHECK((stf_main & (STF_INIT_THREAD | STF_RAN_PROC_INIT)) == (STF_INIT_THREAD | STF_RAN_PROC_INIT),
          "main(): InitialThread|RanProcessInit missing (stf=0x%x)", stf_main);

    /* PEB.BitField.IsImageDynamicallyRelocated matches main module's LDRP_IMAGE_NOT_AT_BASE */
    BYTE *ldr = *(BYTE **)(get_peb() + PEB_LDR_OFF);
    CHECK(ldr != NULL, "PEB.Ldr is NULL");
    if (ldr) {
        BYTE *main_ldre = *(BYTE **)(ldr + LDR_INLOAD_OFF);
        uint32_t ldr_flags = *(uint32_t *)(main_ldre + LDRE_FLAGS_OFF);
        int ldr_reloc = (ldr_flags & 0x00000002u /* LDRP_IMAGE_NOT_AT_BASE */) != 0;
        int bf_reloc = (peb_bf() & PEB_BF_RELOC) != 0;
        CHECK(bf_reloc == ldr_reloc, "PEB.BitField.Reloc=%d != LDRP_IMAGE_NOT_AT_BASE=%d (bf=0x%x ldr_flags=0x%x)",
              bf_reloc, ldr_reloc, peb_bf(), ldr_flags);
    }

    /* Worker thread: InitialThread == 0 && RanProcessInit == 0 */
    struct worker_res wr = { 0xFFFFu, 0xFFFFFFFFu };
    HANDLE ht = CreateThread(NULL, 0, worker_proc, &wr, 0, NULL);
    CHECK(ht != NULL, "CreateThread failed");
    if (ht) {
        CHECK(WaitForSingleObject(ht, 5000) == WAIT_OBJECT_0, "worker wait failed");
        CloseHandle(ht);
        CHECK((wr.stf & STF_INIT_THREAD) == 0, "worker has InitialThread set (stf=0x%x)", wr.stf);
        CHECK((wr.stf & STF_RAN_PROC_INIT) == 0, "worker has RanProcessInit set (stf=0x%x)", wr.stf);
        CHECK((wr.cpf & CPF_INITIALIZING) == 0, "worker sees ProcessInitializing set (cpf=0x%x)", wr.cpf);
    }

    /* (c) OutputDebugStringA + DbgPrintEx VEH handler: ProcessInitializing == 0, InDebugPrint == 1 during DbgPrintEx */
    PVOID hDbgVeh = AddVectoredExceptionHandler(1, dbg_veh);
    CHECK(hDbgVeh != NULL, "AddVectoredExceptionHandler(dbg_veh) failed");
    CHECK((peb_cpf() & CPF_USING_VEH) != 0, "ProcessUsingVEH not set after AddVectoredExceptionHandler");

    g_mode_dbg = 0;
    OutputDebugStringA("w1219_ods");
    CHECK(g_ods_hits >= 1, "OutputDebugStringA did not hit VEH");
    CHECK((g_ods_cpf & CPF_INITIALIZING) == 0, "ODS VEH saw ProcessInitializing (cpf=0x%x)", g_ods_cpf);

    typedef ULONG (__cdecl *dbgprintex_fn)(ULONG, ULONG, const char *, ...);
    dbgprintex_fn pDbgPrintEx = (dbgprintex_fn)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "DbgPrintEx");
    CHECK(pDbgPrintEx != NULL, "ntdll!DbgPrintEx not found");
    if (pDbgPrintEx) {
        CHECK((teb_stf() & STF_IN_DBGPRINT) == 0, "InDebugPrint set before DbgPrintEx (stf=0x%x)", teb_stf());
        g_mode_dbg = 1;
        pDbgPrintEx(0 /* DPFLTR_SYSTEM_ID */, 0 /* DPFLTR_ERROR_LEVEL */, "w1219_dbgprint\n");
        CHECK(g_dbg_hits == 1, "DbgPrintEx did not hit VEH (hits=%d)", g_dbg_hits);
        CHECK((g_dbg_cpf & CPF_INITIALIZING) == 0, "DbgPrintEx VEH saw ProcessInitializing (cpf=0x%x)", g_dbg_cpf);
        CHECK((g_dbg_stf & STF_IN_DBGPRINT) != 0, "DbgPrintEx VEH did NOT see InDebugPrint=1 (stf=0x%x)", g_dbg_stf);
        CHECK((teb_stf() & STF_IN_DBGPRINT) == 0, "InDebugPrint not cleared after DbgPrintEx (stf=0x%x)", teb_stf());
    }
    CHECK(RemoveVectoredExceptionHandler(hDbgVeh) != 0, "RemoveVectoredExceptionHandler(dbg_veh) failed");

    /* (d) VEH & VCH nested add/remove + self-removing VEH (veh_drop_ref -> veh_unlink_locked) */
    CHECK((peb_cpf() & CPF_USING_VEH) == 0, "ProcessUsingVEH still set with 0 VEH (cpf=0x%x)", peb_cpf());
    CHECK((peb_cpf() & CPF_USING_VCH) == 0, "ProcessUsingVCH still set with 0 VCH (cpf=0x%x)", peb_cpf());

    PVOID v1 = AddVectoredExceptionHandler(1, dummy_veh);
    CHECK(v1 && (peb_cpf() & CPF_USING_VEH) != 0, "VEH add #1 did not set ProcessUsingVEH");
    PVOID v2 = AddVectoredExceptionHandler(0, dummy_veh);
    CHECK(v2 && (peb_cpf() & CPF_USING_VEH) != 0, "VEH add #2 did not keep ProcessUsingVEH");
    CHECK(RemoveVectoredExceptionHandler(v1) != 0, "VEH remove #1 failed");
    CHECK((peb_cpf() & CPF_USING_VEH) != 0, "ProcessUsingVEH cleared prematurely with 1 VEH remaining");
    CHECK(RemoveVectoredExceptionHandler(v2) != 0, "VEH remove #2 failed");
    CHECK((peb_cpf() & CPF_USING_VEH) == 0, "ProcessUsingVEH not cleared after removing both VEH");

    g_self_veh = AddVectoredExceptionHandler(1, self_remove_veh);
    CHECK(g_self_veh && (peb_cpf() & CPF_USING_VEH) != 0, "self_remove_veh add failed");
    RaiseException(0xE0121901u, 0, 0, NULL);
    CHECK(g_self_hits == 1, "self_remove_veh did not fire");
    CHECK((g_self_cpf_during & CPF_USING_VEH) != 0, "ProcessUsingVEH was 0 during self_remove_veh");
    CHECK((peb_cpf() & CPF_USING_VEH) == 0, "ProcessUsingVEH not cleared after deferred veh_drop_ref unlink");

    PVOID c1 = AddVectoredContinueHandler(1, dummy_veh);
    CHECK(c1 && (peb_cpf() & CPF_USING_VCH) != 0, "VCH add #1 did not set ProcessUsingVCH");
    CHECK((peb_cpf() & CPF_USING_VEH) == 0, "VCH add polluted ProcessUsingVEH");
    PVOID c2 = AddVectoredContinueHandler(0, dummy_veh);
    CHECK(c2 && (peb_cpf() & CPF_USING_VCH) != 0, "VCH add #2 did not keep ProcessUsingVCH");
    CHECK(RemoveVectoredContinueHandler(c1) != 0, "VCH remove #1 failed");
    CHECK((peb_cpf() & CPF_USING_VCH) != 0, "ProcessUsingVCH cleared prematurely with 1 VCH remaining");
    CHECK(RemoveVectoredContinueHandler(c2) != 0, "VCH remove #2 failed");
    CHECK((peb_cpf() & CPF_USING_VCH) == 0, "ProcessUsingVCH not cleared after removing both VCH");

    /* (f) ConvertThreadToFiber / ConvertFiberToThread atomic HasFiberData */
    CHECK((teb_stf() & STF_HAS_FIBER) == 0, "HasFiberData set before ConvertThreadToFiber");
    PVOID fib = ConvertThreadToFiber(NULL);
    CHECK(fib != NULL, "ConvertThreadToFiber failed");
    uint16_t stf_fib = teb_stf();
    CHECK((stf_fib & STF_HAS_FIBER) != 0, "HasFiberData not set after ConvertThreadToFiber (stf=0x%x)", stf_fib);
    CHECK((stf_fib & (STF_INIT_THREAD | STF_RAN_PROC_INIT)) == (STF_INIT_THREAD | STF_RAN_PROC_INIT),
          "ConvertThreadToFiber clobbered InitialThread|RanProcessInit (stf=0x%x)", stf_fib);
    CHECK(ConvertFiberToThread() != 0, "ConvertFiberToThread failed");
    uint16_t stf_after_fib = teb_stf();
    CHECK((stf_after_fib & STF_HAS_FIBER) == 0, "HasFiberData not cleared after ConvertFiberToThread (stf=0x%x)", stf_after_fib);
    CHECK((stf_after_fib & (STF_INIT_THREAD | STF_RAN_PROC_INIT)) == (STF_INIT_THREAD | STF_RAN_PROC_INIT),
          "ConvertFiberToThread clobbered InitialThread|RanProcessInit (stf=0x%x)", stf_after_fib);

    /* (e) ProcessInJob: CREATE_SUSPENDED child assigned before resume + self assign + inherited job child */
    run_child_job(1);

    CHECK((peb_cpf() & CPF_IN_JOB) == 0, "ProcessInJob unexpectedly set before AssignProcessToJobObject (cpf=0x%x)", peb_cpf());
    HANDLE hJob = CreateJobObjectA(NULL, NULL);
    CHECK(hJob != NULL, "CreateJobObjectA failed");
    if (hJob) {
        CHECK(AssignProcessToJobObject(hJob, GetCurrentProcess()) != 0, "AssignProcessToJobObject(self) failed");
        CHECK((peb_cpf() & CPF_IN_JOB) != 0, "ProcessInJob not set after AssignProcessToJobObject(self) (cpf=0x%x)", peb_cpf());
        run_child_job(0);
        CloseHandle(hJob);
    }

    if (g_fail) {
        printf("WAVE_1219 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("WAVE_1219 OK\n");
    return 0;
}
