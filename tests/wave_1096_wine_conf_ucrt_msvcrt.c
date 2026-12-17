/* Wave 1096: Wine ucrtbase:misc test_clock on Windows 11 26100 terms: clock() counts from the CRT's start (the
 * program's load, its LDR LoadTime), not from Titania's own start-up (bug: a new prefix's seconds of set-up counted
 * as program time, clock() = 5620 where Windows says ~1700). The first calls race from several threads; msvcrt.dll's
 * clock and ucrtbase's agree; clock() advances with real time.
 */
#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include <time.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); g_fail++; } \
} while (0)

typedef clock_t (__cdecl *clock_fn)(void);

static LONGLONG ft_now(void)
{
    FILETIME f;
    GetSystemTimeAsFileTime(&f);
    return ((LONGLONG)f.dwHighDateTime << 32) | f.dwLowDateTime;
}

/* LDR_DATA_TABLE_ENTRY.LoadTime of the exe (the first in memory order), Windows 8+ */
static LONGLONG exe_load_time(void)
{
    PEB *peb = NtCurrentTeb()->ProcessEnvironmentBlock;
    BYTE *e = (BYTE *)peb->Ldr->InMemoryOrderModuleList.Flink - sizeof(LIST_ENTRY);
    return *(LONGLONG *)(e + (sizeof(void *) == 8 ? 0x100 : 0x88));
}

static HANDLE go;
static clock_t first[4];
static DWORD WINAPI first_call(void *arg)
{
    WaitForSingleObject(go, INFINITE);
    first[(INT_PTR)arg] = clock();
    return 0;
}

int main(void)
{
    LONGLONG load = exe_load_time();
    CHECK(load > 0, "exe LoadTime %lld", load);
    clock_fn msvcrt_clock = (clock_fn)GetProcAddress(LoadLibraryA("msvcrt.dll"), "clock");
    CHECK(msvcrt_clock != NULL, "msvcrt.dll clock");

    /* the first calls, from four threads at once: one start for all */
    HANDLE th[4];
    go = CreateEventA(NULL, TRUE, FALSE, NULL);
    for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, first_call, (void *)(INT_PTR)i, 0, NULL);
    SetEvent(go);
    WaitForMultipleObjects(4, th, TRUE, 5000);
    for (int i = 0; i < 4; i++) CloseHandle(th[i]);
    clock_t c = clock();
    LONGLONG age = (ft_now() - load) / 10000;
    /* Windows: the CRT DLL starts a few ms after the exe is mapped, so clock() <= age; Titania starts at the
     * mapping. Before the fix clock() also held Titania's start-up (hundreds of ms to seconds). */
    CHECK(c >= age - 250 && c <= age + 50, "clock() = %ld, exe loaded %lld ms ago", (long)c, age);
    for (int i = 0; i < 4; i++)
        CHECK(first[i] >= 0 && first[i] <= c, "thread %d: first clock() = %ld, later %ld", i, (long)first[i], (long)c);
    if (msvcrt_clock) {
        clock_t m = msvcrt_clock();
        /* Windows' msvcrt.dll clock() ticks with the 15.6 ms system time, the UCRT's with QPC */
        CHECK(m + 20 >= c && m <= c + 50, "msvcrt.dll clock() = %ld, ucrtbase's %ld", (long)m, (long)c);
    }

    /* it advances with real time */
    Sleep(200);
    clock_t c2 = clock();
    CHECK(c2 - c >= 190 && c2 - c < 1200, "clock() after Sleep(200): %ld -> %ld", (long)c, (long)c2);
    CHECK(CLOCKS_PER_SEC == 1000, "CLOCKS_PER_SEC %ld", (long)CLOCKS_PER_SEC);

    if (g_fail) { printf("WAVE_1096 FAILED (%d)\n", g_fail); return 1; }
    printf("WAVE_1096 OK\n");
    return 0;
}
