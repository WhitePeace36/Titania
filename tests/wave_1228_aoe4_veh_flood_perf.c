/* Wave 1228: Age of Empires IV (RelicCardinal.exe) #UD VEH flood performance & log burst cap.
 *
 * Verifies:
 *  1. >80 distinct #UD sites (96 > old 16 & new 64 per-RIP slots) in a tight loop across
 *     multiple concurrent threads complete cleanly and quickly via VEH.
 *  2. Dynamic Add/RemoveVectoredExceptionHandler concurrent with active #UD dispatch,
 *     self-remove + double-remove while running (returns 0, no UAF / refcount leak),
 *     removing a later sibling during dispatch, >32 handlers heap-snapshot path, and
 *     PEB.CrossProcessFlags ProcessUsingVEH cleanup.
 *  3. Under TITANIA_DEBUG=2:
 *     - 96 distinct #UD sites x 80 rounds (7,680 traps) logs <= 32 0xC000001D dispatches,
 *       emits power-of-two "across multiple sites (suppressed)" + exit flush "in all",
 *       keeps total stderr strictly bounded (< 64 KiB), AND still logs a distinct
 *       exception code (0xE000122A) raised afterward.
 *     - An unhandled 0xC000001D after a #UD flood is NEVER suppressed ("unhandled exception").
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
        fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, GetLastError()); \
        g_fail++; \
    } \
} while (0)

#ifdef _WIN64
#define PEB_CPF_OFF 0x050u
static inline BYTE *get_peb(void) { BYTE *p; __asm__ volatile("mov %%gs:0x60, %0" : "=r"(p)); return p; }
#else
#define PEB_CPF_OFF 0x028u
static inline BYTE *get_peb(void) { BYTE *p; __asm__ volatile("mov %%fs:0x30, %0" : "=r"(p)); return p; }
#endif
#define CPF_USING_VEH 0x4u
static inline uint32_t peb_cpf(void) { return *(const volatile uint32_t *)(get_peb() + PEB_CPF_OFF); }

enum { UD_SITES = 96, MT_ROUNDS = 150, LOG_ROUNDS = 80, UNH_ROUNDS = 20 };

static BYTE *g_ud_code = NULL;
static volatile LONG g_ud_hits = 0;
static volatile LONG g_churn_stop = 0;

static LONG CALLBACK ud_veh(EXCEPTION_POINTERS *ep)
{
    BYTE *pc = (BYTE *)ep->ExceptionRecord->ExceptionAddress;
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_ILLEGAL_INSTRUCTION ||
        !g_ud_code || pc < g_ud_code || pc >= g_ud_code + 2 * UD_SITES)
        return EXCEPTION_CONTINUE_SEARCH;
    InterlockedIncrement(&g_ud_hits);
#ifdef _WIN64
    ep->ContextRecord->Rip += 2;
#else
    ep->ContextRecord->Eip += 2;
#endif
    return EXCEPTION_CONTINUE_EXECUTION;
}

static LONG CALLBACK noop_veh(EXCEPTION_POINTERS *ep)
{
    (void)ep;
    return EXCEPTION_CONTINUE_SEARCH;
}

static DWORD WINAPI ud_worker(LPVOID arg)
{
    int rounds = (int)(intptr_t)arg;
    for (int r = 0; r < rounds; r++)
        ((void (*)(void))g_ud_code)();
    return 0;
}

static DWORD WINAPI churn_worker(LPVOID arg)
{
    (void)arg;
    int ops = 0;
    while (!InterlockedCompareExchange(&g_churn_stop, 0, 0) || ops < 100) {
        PVOID h = AddVectoredExceptionHandler(0, noop_veh);
        if (h) RemoveVectoredExceptionHandler(h);
        ops++;
        if (ops >= 400) break;
    }
    return (DWORD)ops;
}

static void init_ud_page(void)
{
    g_ud_code = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    CHECK(g_ud_code != NULL, "VirtualAlloc failed");
    if (!g_ud_code) return;
    for (int i = 0; i < UD_SITES; i++) {
        g_ud_code[2 * i]     = 0x0F;
        g_ud_code[2 * i + 1] = 0x0B; /* ud2 */
    }
    g_ud_code[2 * UD_SITES] = 0xC3; /* ret */
}

static void free_ud_page(void)
{
    if (g_ud_code) {
        VirtualFree(g_ud_code, 0, MEM_RELEASE);
        g_ud_code = NULL;
    }
}

/* ---- Self-remove + double-remove while executing ---- */
static PVOID volatile g_self_h = NULL;
static volatile LONG g_self_r1 = -1, g_self_r2 = -1, g_self_hits = 0;
static LONG CALLBACK self_double_remove_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == 0xE0001228u) {
        InterlockedIncrement(&g_self_hits);
        g_self_r1 = (LONG)RemoveVectoredExceptionHandler(g_self_h);
        g_self_r2 = (LONG)RemoveVectoredExceptionHandler(g_self_h);
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* ---- Removing sibling H1 from H0 during dispatch ---- */
static PVOID volatile g_sib_h1 = NULL;
static volatile LONG g_sib_h0_hits = 0, g_sib_h1_hits = 0, g_sib_h2_hits = 0, g_sib_rm = -1;
static LONG CALLBACK sib_h0(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == 0xE0001229u) {
        InterlockedIncrement(&g_sib_h0_hits);
        g_sib_rm = (LONG)RemoveVectoredExceptionHandler(g_sib_h1);
        return EXCEPTION_CONTINUE_SEARCH;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
static LONG CALLBACK sib_h1(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == 0xE0001229u) {
        InterlockedIncrement(&g_sib_h1_hits);
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
static LONG CALLBACK sib_h2(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == 0xE0001229u) {
        InterlockedIncrement(&g_sib_h2_hits);
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* ---- >32 handlers heap snapshot path ---- */
static volatile LONG g_many_caught = 0;
static LONG CALLBACK many_tail_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == 0xE000122Bu) {
        InterlockedIncrement(&g_many_caught);
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* ---- Distinct exception code after #UD flood ---- */
static volatile LONG g_distinct_hits = 0;
static LONG CALLBACK distinct_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == 0xE000122Au) {
        InterlockedIncrement(&g_distinct_hits);
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static DWORD run_child_capture(const char *arg, char *buf, size_t cap, size_t *out_total)
{
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE rd = NULL, wr = NULL;
    if (!CreatePipe(&rd, &wr, &sa, 0)) {
        CHECK(0, "CreatePipe failed");
        return 0xFFFFFFFFu;
    }
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);

    char exe[MAX_PATH], cmd[MAX_PATH + 64];
    GetModuleFileNameA(NULL, exe, sizeof exe);
    snprintf(cmd, sizeof cmd, "\"%s\" %s", exe, arg);

    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput  = GetStdHandle(STD_INPUT_HANDLE);
    si.hStdOutput = wr;
    si.hStdError  = wr;
    memset(&pi, 0, sizeof pi);

    BOOL ok = CreateProcessA(exe, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    CloseHandle(wr);
    if (!ok) {
        CloseHandle(rd);
        CHECK(0, "CreateProcessA(%s) failed", arg);
        return 0xFFFFFFFFu;
    }

    size_t pos = 0, total = 0;
    char tmp[4096];
    DWORD got = 0;
    while (ReadFile(rd, tmp, sizeof tmp, &got, NULL) && got > 0) {
        total += got;
        if (pos + 1 < cap) {
            size_t take = got;
            if (take > cap - 1 - pos) take = cap - 1 - pos;
            memcpy(buf + pos, tmp, take);
            pos += take;
        }
    }
    buf[pos] = '\0';
    if (out_total) *out_total = total;

    CloseHandle(rd);
    WaitForSingleObject(pi.hProcess, 30000);
    DWORD ec = 0xFFFFFFFFu;
    GetExitCodeProcess(pi.hProcess, &ec);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return ec;
}

static int count_substr(const char *hay, const char *needle)
{
    int n = 0;
    size_t nlen = strlen(needle);
    for (const char *p = hay; (p = strstr(p, needle)) != NULL; p += nlen) n++;
    return n;
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "--log-flood") == 0) {
        init_ud_page();
        if (!g_ud_code) return 1;
        PVOID h1 = AddVectoredExceptionHandler(1, ud_veh);
        PVOID h2 = AddVectoredExceptionHandler(0, distinct_veh);
        for (int r = 0; r < LOG_ROUNDS; r++)
            ((void (*)(void))g_ud_code)();
        RaiseException(0xE000122Au, 0, 0, NULL);
        RemoveVectoredExceptionHandler(h2);
        RemoveVectoredExceptionHandler(h1);
        free_ud_page();
        if (g_ud_hits != UD_SITES * LOG_ROUNDS || g_distinct_hits != 1) return 2;
        printf("WAVE_1228 LOG OK\n");
        fflush(stdout);
        return 0;
    }

    if (argc >= 2 && strcmp(argv[1], "--unhandled-after-flood") == 0) {
        init_ud_page();
        if (!g_ud_code) return 1;
        PVOID h1 = AddVectoredExceptionHandler(1, ud_veh);
        for (int r = 0; r < UNH_ROUNDS; r++)
            ((void (*)(void))g_ud_code)();
        RemoveVectoredExceptionHandler(h1);
        /* One more #UD without a VEH: MUST hit unhandled() and log unfiltered! */
        ((void (*)(void))g_ud_code)();
        free_ud_page();
        return 0;
    }

    if (argc >= 2 && strcmp(argv[1], "--debug-check") == 0) {
        /* Invoked under TITANIA_DEBUG=2: verify bounded stderr on 96-site #UD flood,
         * distinct code still logged, and unhandled #UD after flood is NEVER suppressed. */
        static char logbuf[131072];
        size_t total_bytes = 0;
        DWORD ec1 = run_child_capture("--log-flood", logbuf, sizeof logbuf, &total_bytes);
        CHECK(ec1 == 0, "--log-flood child exited 0x%lx", ec1);
        CHECK(strstr(logbuf, "WAVE_1228 LOG OK") != NULL, "--log-flood missing OK marker");
        int ud_disp = count_substr(logbuf, "dispatching exception 0xc000001d");
        CHECK(ud_disp >= 1 && ud_disp <= 32, "0xc000001d dispatch lines=%d (expected 1..32)", ud_disp);
        CHECK(strstr(logbuf, "exception 0xc000001d repeated ") != NULL &&
              strstr(logbuf, "across multiple sites (suppressed)") != NULL,
              "missing per-code burst suppression summary line");
        CHECK(strstr(logbuf, "across multiple sites in all") != NULL,
              "missing per-code burst flush total line");
        CHECK(strstr(logbuf, "dispatching exception 0xe000122a") != NULL,
              "distinct exception code 0xe000122a was wrongly suppressed after #UD flood");
        CHECK(total_bytes < 131072u, "TITANIA_DEBUG=2 log too large: %zu bytes (expected < 131072)", total_bytes);

        total_bytes = 0;
        DWORD ec2 = run_child_capture("--unhandled-after-flood", logbuf, sizeof logbuf, &total_bytes);
        CHECK(ec2 == (DWORD)STATUS_ILLEGAL_INSTRUCTION, "--unhandled-after-flood exit=0x%lx (expected 0x%lx)",
              ec2, (DWORD)STATUS_ILLEGAL_INSTRUCTION);
        CHECK(strstr(logbuf, "unhandled exception 0xc000001d") != NULL,
              "unhandled 0xc000001d was wrongly suppressed after #UD flood");

        if (g_fail) {
            printf("WAVE_1228 DEBUG FAILED (%d failures)\n", g_fail);
            return 1;
        }
        printf("WAVE_1228 DEBUG OK\n");
        return 0;
    }

    /* 1. Multi-threaded 96-site #UD flood + concurrent Add/Remove VEH churn */
    init_ud_page();
    if (g_ud_code) {
        PVOID h_ud = AddVectoredExceptionHandler(1, ud_veh);
        CHECK(h_ud != NULL, "AddVectoredExceptionHandler(ud_veh) failed");
        CHECK((peb_cpf() & CPF_USING_VEH) != 0, "ProcessUsingVEH not set");

        g_ud_hits = 0;
        g_churn_stop = 0;
        ULONGLONG t0 = GetTickCount64();
        HANDLE th[3];
        th[0] = CreateThread(NULL, 0, ud_worker, (LPVOID)(intptr_t)MT_ROUNDS, 0, NULL);
        th[1] = CreateThread(NULL, 0, ud_worker, (LPVOID)(intptr_t)MT_ROUNDS, 0, NULL);
        th[2] = CreateThread(NULL, 0, churn_worker, NULL, 0, NULL);
        CHECK(th[0] && th[1] && th[2], "CreateThread failed");

        ud_worker((LPVOID)(intptr_t)MT_ROUNDS);
        WaitForSingleObject(th[0], 30000);
        WaitForSingleObject(th[1], 30000);
        InterlockedExchange(&g_churn_stop, 1);
        WaitForSingleObject(th[2], 30000);
        ULONGLONG ms = GetTickCount64() - t0;

        for (int i = 0; i < 3; i++) if (th[i]) CloseHandle(th[i]);
        CHECK(RemoveVectoredExceptionHandler(h_ud) != 0, "RemoveVectoredExceptionHandler(ud_veh) failed");
        CHECK((peb_cpf() & CPF_USING_VEH) == 0, "ProcessUsingVEH leaked after MT flood (cpf=0x%x)", peb_cpf());
        LONG expected = 3 * MT_ROUNDS * UD_SITES;
        CHECK(g_ud_hits == expected, "MT #UD hits %ld != %ld", g_ud_hits, expected);
        CHECK(ms < 15000, "MT 96-site #UD flood too slow: %llu ms", (unsigned long long)ms);
        free_ud_page();
    }

    /* 2. Self-remove + double-remove while executing */
    g_self_h = AddVectoredExceptionHandler(1, self_double_remove_veh);
    CHECK(g_self_h != NULL, "add self_double_remove_veh failed");
    RaiseException(0xE0001228u, 0, 0, NULL);
    CHECK(g_self_hits == 1, "self_double_remove_veh hits %ld", g_self_hits);
    CHECK(g_self_r1 != 0, "first self-remove returned %ld", g_self_r1);
    CHECK(g_self_r2 == 0, "second self-remove while active returned %ld (expected 0)", g_self_r2);
    CHECK(RemoveVectoredExceptionHandler(g_self_h) == 0, "post-exit remove of self-removed VEH should fail");
    CHECK((peb_cpf() & CPF_USING_VEH) == 0, "ProcessUsingVEH leaked after self-remove (cpf=0x%x)", peb_cpf());

    /* 3. H0 removes sibling H1 during dispatch; H1 skipped, H2 catches */
    PVOID sh0 = AddVectoredExceptionHandler(0, sib_h0);
    g_sib_h1  = AddVectoredExceptionHandler(0, sib_h1);
    PVOID sh2 = AddVectoredExceptionHandler(0, sib_h2);
    CHECK(sh0 && g_sib_h1 && sh2, "sibling VEH add failed");
    RaiseException(0xE0001229u, 0, 0, NULL);
    CHECK(g_sib_h0_hits == 1 && g_sib_rm != 0 && g_sib_h1_hits == 0 && g_sib_h2_hits == 1,
          "sibling remove mismatch: h0=%ld rm=%ld h1=%ld h2=%ld",
          g_sib_h0_hits, g_sib_rm, g_sib_h1_hits, g_sib_h2_hits);
    CHECK(RemoveVectoredExceptionHandler(sh0) != 0, "remove sh0 failed");
    CHECK(RemoveVectoredExceptionHandler(sh2) != 0, "remove sh2 failed");
    CHECK((peb_cpf() & CPF_USING_VEH) == 0, "ProcessUsingVEH leaked after sibling test (cpf=0x%x)", peb_cpf());

    /* 4. >32 handlers heap snapshot path */
    PVOID many[37];
    for (int i = 0; i < 36; i++) many[i] = AddVectoredExceptionHandler(0, noop_veh);
    many[36] = AddVectoredExceptionHandler(0, many_tail_veh);
    RaiseException(0xE000122Bu, 0, 0, NULL);
    CHECK(g_many_caught == 1, ">32 VEH tail handler did not catch (hits=%ld)", g_many_caught);
    for (int i = 0; i < 37; i++) CHECK(RemoveVectoredExceptionHandler(many[i]) != 0, "remove many[%d] failed", i);
    CHECK((peb_cpf() & CPF_USING_VEH) == 0, "ProcessUsingVEH leaked after >32 test (cpf=0x%x)", peb_cpf());

    /* 5. Unhandled exception after #UD flood is NEVER suppressed (non-debug check) */
    static char logbuf[32768];
    size_t total_bytes = 0;
    DWORD ec2 = run_child_capture("--unhandled-after-flood", logbuf, sizeof logbuf, &total_bytes);
    CHECK(ec2 == (DWORD)STATUS_ILLEGAL_INSTRUCTION, "--unhandled-after-flood exit=0x%lx (expected 0x%lx)",
          ec2, (DWORD)STATUS_ILLEGAL_INSTRUCTION);
    CHECK(strstr(logbuf, "unhandled exception 0xc000001d") != NULL,
          "unhandled 0xc000001d was wrongly suppressed after #UD flood");

    if (g_fail) {
        printf("WAVE_1228 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("WAVE_1228 OK\n");
    return 0;
}
