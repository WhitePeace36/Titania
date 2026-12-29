/* Regression test for P3 SEH/time/CRT wave:
 *  - KR1R-3: MXCSR and x87 control word preserved across a faulting host unwind walk (tt_walk_fault_jump)
 *  - KR1R-4: a walk inside suspend_handler (SIG_SUSPEND blocked) jumps at once without lifting PAGE_GUARD
 *  - TIME-15 (verify): GetTimeZoneInformationForYear(2040/2045) & SystemTimeToTzSpecificLocalTimeEx(2045) have DST on i386 & x64
 *  - CO-2b: _getch fallback (raw_byte after FreeConsole) checks foreground process group (tty_fg) and works on pipes/TTY
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <conio.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)

#define WALK_CODE       0xE0001442u
#define HOOK_WALK_FAULT 0x7E570006u
#define HOOK_WALK_SUSP  0x7E57000Du

static unsigned int read_mxcsr(void) { unsigned int v = 0; __asm__ volatile("stmxcsr %0" : "=m"(v)); return v; }
static void write_mxcsr(unsigned int v) { __asm__ volatile("ldmxcsr %0" : : "m"(v) : "memory"); }
static unsigned short read_fcw(void) { unsigned short v = 0; __asm__ volatile("fnstcw %0" : "=m"(v)); return v; }
static void write_fcw(unsigned short v) { __asm__ volatile("fldcw %0" : : "m"(v) : "memory"); }

static __thread jmp_buf g_jmp;
static volatile unsigned int g_veh_mxcsr;
static volatile unsigned short g_veh_fcw;
static volatile DWORD g_veh_code;
static volatile int g_veh_hit;
static unsigned int g_def_mxcsr = 0x1f80u;
static unsigned short g_def_fcw = 0x027fu;

static LONG CALLBACK test_veh(EXCEPTION_POINTERS *ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code == WALK_CODE) {
        g_veh_mxcsr = read_mxcsr();
        g_veh_fcw = read_fcw();
        g_veh_code = code;
        g_veh_hit = 1;
        write_mxcsr(g_def_mxcsr);
        write_fcw(g_def_fcw);
        longjmp(g_jmp, 1);
    }
    if (code == STATUS_GUARD_PAGE_VIOLATION) {
        g_veh_code = code;
        g_veh_hit = 1;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* KR1R-3: verify MXCSR and x87 CW survive tt_walk_fault_jump */
static void test_kr1r3(DWORD (WINAPI *guard_test)(void *, void *, DWORD))
{
    static const struct { unsigned int mxcsr; unsigned short fcw; } cases[] = {
        { 0x9fc0u, 0x0e7fu }, /* FTZ + DAZ + round-to-zero x87 */
        { 0x5f80u, 0x0a7fu }, /* round-toward-+inf SSE & x87 */
    };
    g_def_mxcsr = read_mxcsr();
    g_def_fcw = read_fcw();
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        g_veh_mxcsr = 0;
        g_veh_fcw = 0;
        g_veh_code = 0;
        g_veh_hit = 0;
        if (setjmp(g_jmp) == 0) {
            write_mxcsr(cases[i].mxcsr);
            write_fcw(cases[i].fcw);
            guard_test(NULL, (void *)(ULONG_PTR)WALK_CODE, HOOK_WALK_FAULT);
            write_mxcsr(g_def_mxcsr);
            write_fcw(g_def_fcw);
        }
        CHECK(g_veh_hit == 1 && g_veh_code == WALK_CODE,
              "KR1R-3 case %u: VEH not reached (hit=%d code=0x%lx)", (unsigned)i, g_veh_hit, (unsigned long)g_veh_code);
        CHECK((g_veh_mxcsr & 0xffc0u) == cases[i].mxcsr,
              "KR1R-3 case %u: VEH MXCSR=0x%x want 0x%x", (unsigned)i, g_veh_mxcsr & 0xffc0u, cases[i].mxcsr);
        CHECK(g_veh_fcw == cases[i].fcw,
              "KR1R-3 case %u: VEH x87 CW=0x%x want 0x%x", (unsigned)i, (unsigned)g_veh_fcw, (unsigned)cases[i].fcw);
    }
}

/* KR1R-4: walk with SIG_SUSPEND blocked must jump immediately without lifting PAGE_GUARD */
static void test_kr1r4(DWORD (WINAPI *guard_test)(void *, void *, DWORD))
{
    unsigned char *page = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(page != NULL, "KR1R-4: VirtualAlloc failed (%lu)", GetLastError());
    if (!page) return;
    page[0] = 0x5Au;

    DWORD old_prot = 0;
    CHECK(VirtualProtect(page, 4096, PAGE_READWRITE | PAGE_GUARD, &old_prot),
          "KR1R-4: VirtualProtect PAGE_GUARD failed (%lu)", GetLastError());

    DWORD r = guard_test(NULL, page, HOOK_WALK_SUSP);
    CHECK(r == 1, "KR1R-4: walk with SIG_SUSPEND blocked returned %lu (expected 1 = jumped)", (unsigned long)r);

    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof mbi);
    CHECK(VirtualQuery(page, &mbi, sizeof mbi) == sizeof mbi && (mbi.Protect & PAGE_GUARD) != 0,
          "KR1R-4: PAGE_GUARD was consumed (Protect=0x%lx)", (unsigned long)mbi.Protect);

    /* Confirm a real guest access still delivers STATUS_GUARD_PAGE_VIOLATION */
    g_veh_hit = 0;
    g_veh_code = 0;
    unsigned char val = *(volatile unsigned char *)page;
    CHECK(g_veh_hit == 1 && g_veh_code == STATUS_GUARD_PAGE_VIOLATION && val == 0x5Au,
          "KR1R-4: guest PAGE_GUARD touch hit=%d code=0x%lx val=0x%x", g_veh_hit, (unsigned long)g_veh_code, (unsigned)val);

    VirtualFree(page, 0, MEM_RELEASE);
}

/* TIME-15: verify post-2037 DST rules on both i386 and x64 (with TZ=Europe/Vienna) */
static void test_time15(void)
{
    typedef BOOL (WINAPI *pGetTziForYear)(USHORT, PDYNAMIC_TIME_ZONE_INFORMATION, LPTIME_ZONE_INFORMATION);
    typedef BOOL (WINAPI *pUtcToLocalEx)(const DYNAMIC_TIME_ZONE_INFORMATION *, const SYSTEMTIME *, LPSYSTEMTIME);
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    pGetTziForYear get_tzi = (pGetTziForYear)(void *)GetProcAddress(k32, "GetTimeZoneInformationForYear");
    pUtcToLocalEx to_local = (pUtcToLocalEx)(void *)GetProcAddress(k32, "SystemTimeToTzSpecificLocalTimeEx");
    CHECK(get_tzi != NULL && to_local != NULL, "TIME-15: missing kernel32 TZ exports");
    if (!get_tzi || !to_local) return;

    TIME_ZONE_INFORMATION tzi;
    memset(&tzi, 0, sizeof tzi);
    CHECK(get_tzi(2040, NULL, &tzi), "TIME-15: GetTimeZoneInformationForYear(2040) failed (%lu)", GetLastError());
    CHECK(tzi.Bias == -60 && tzi.DaylightBias == -60 && tzi.DaylightDate.wMonth == 3 && tzi.StandardDate.wMonth == 10,
          "TIME-15: 2040 Vienna rules wrong: Bias=%ld DstBias=%ld DstMon=%u StdMon=%u",
          (long)tzi.Bias, (long)tzi.DaylightBias, tzi.DaylightDate.wMonth, tzi.StandardDate.wMonth);

    SYSTEMTIME utc = { 2045, 7, 0, 1, 12, 0, 0, 0 }, loc;
    memset(&loc, 0, sizeof loc);
    CHECK(to_local(NULL, &utc, &loc) && loc.wHour == 14,
          "TIME-15: 2045-07-01 12:00 UTC in Vienna -> %02u:%02u (want 14:00)", loc.wHour, loc.wMinute);
}

int main(int argc, char **argv)
{
    if (argc >= 2 && !strcmp(argv[1], "getch-bg")) {
        /* CO-2b probe: detach console so _getch uses raw_byte(), signal readiness, then read */
        FreeConsole();
        fputs("READY\n", stdout);
        fflush(stdout);
        int c = _getch();
        printf("GOT:%d\n", c);
        fflush(stdout);
        return 0;
    }

    DWORD (WINAPI *guard_test)(void *, void *, DWORD) =
        (DWORD (WINAPI *)(void *, void *, DWORD))(void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaSehGuardTest");
    CHECK(guard_test != NULL, "missing TitaniaSehGuardTest");
    if (!guard_test) return 1;

    PVOID vh = AddVectoredExceptionHandler(1, test_veh);
    CHECK(vh != NULL, "AddVectoredExceptionHandler failed");
    test_kr1r3(guard_test);
    test_kr1r4(guard_test);
    RemoveVectoredExceptionHandler(vh);

    test_time15();

    if (fails) {
        printf("TEST_P3_SEH_TIME_CRT_1440 FAIL (%d)\n", fails);
        return 1;
    }
    printf("TEST_P3_SEH_TIME_CRT_1440 OK\n");
    return 0;
}
