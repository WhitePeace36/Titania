/*
 * Wave 1294 regression test (serial):
 *   Verify Sleep(ms) / SleepEx / NtDelayExecution / sibling timed waits guarantee
 *   GetTickCount64() (and GetTickCount() / QPC) advance by >= ms:
 *   1. BO4 predicate: (uint64_t)(GetTickCount64() - t0 - 1000) <= 0xc7 around Sleep(1000).
 *   2. Repeated short sleeps (50x Sleep(1), 20x Sleep(5), 10x Sleep(15)) never under-sleep
 *      even during early TSC calibration / rate discipline.
 *   3. Alertable SleepEx(5000, TRUE) still wakes immediately on queued user APC.
 *   4. NtDelayExecution relative timeout guarantees >= requested ms on GetTickCount64().
 *   5. Sibling timed waits (WaitForSingleObject, WaitOnAddress, SleepConditionVariableSRW)
 *      guarantee >= requested ms on WAIT_TIMEOUT / ERROR_TIMEOUT.
 *   6. Sleep(0) / SleepEx(0, FALSE) fast path returns promptly.
 */
#include <windows.h>
#include <stdint.h>
#include <stdio.h>

static int g_fail;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); g_fail++; } } while (0)

typedef LONG (NTAPI *pNtDelayExecution_t)(BOOLEAN, const LARGE_INTEGER *);
typedef BOOL (WINAPI *pWaitOnAddress_t)(volatile void *, void *, SIZE_T, DWORD);

static volatile LONG g_apc_ran;
static void CALLBACK apc_cb(ULONG_PTR arg)
{
    InterlockedExchange(&g_apc_ran, (LONG)arg);
}

int main(void)
{
    LARGE_INTEGER freq;
    CHECK(QueryPerformanceFrequency(&freq) && freq.QuadPart > 0);

    /* 1. Exact BO4 Sleep(1000) check right after startup */
    {
        ULONGLONG t0 = GetTickCount64();
        DWORD tc0 = GetTickCount();
        LARGE_INTEGER q0, q1;
        QueryPerformanceCounter(&q0);
        Sleep(1000);
        ULONGLONG t1 = GetTickCount64();
        DWORD tc1 = GetTickCount();
        QueryPerformanceCounter(&q1);
        ULONGLONG dt = t1 - t0;
        DWORD dtc = tc1 - tc0;
        CHECK(dt >= 1000);
        CHECK((uint64_t)(dt - 1000) <= 0xc7ull);
        CHECK(dtc >= 1000);
        CHECK(q1.QuadPart - q0.QuadPart >= freq.QuadPart);
        if (dt < 1000 || (uint64_t)(dt - 1000) > 0xc7ull)
            printf("  BO4 Sleep(1000): dt=%llu ms\n", (unsigned long long)dt);
    }

    /* 2. Tight repeated short sleeps */
    {
        const struct { DWORD ms; int iters; } cases[] = { { 1, 50 }, { 5, 20 }, { 15, 10 } };
        for (size_t c = 0; c < sizeof(cases) / sizeof(cases[0]); c++) {
            DWORD ms = cases[c].ms;
            LONGLONG want_qpc = (freq.QuadPart * (LONGLONG)ms) / 1000;
            for (int i = 0; i < cases[c].iters; i++) {
                ULONGLONG t0 = GetTickCount64();
                DWORD tc0 = GetTickCount();
                LARGE_INTEGER q0, q1;
                QueryPerformanceCounter(&q0);
                Sleep(ms);
                ULONGLONG t1 = GetTickCount64();
                DWORD tc1 = GetTickCount();
                QueryPerformanceCounter(&q1);
                if (t1 - t0 < ms || (DWORD)(tc1 - tc0) < ms || (q1.QuadPart - q0.QuadPart) < want_qpc) {
                    printf("  FAIL Sleep(%lu) iter %d: dt64=%llu dt32=%lu dqpc=%lld (want %lld)\n",
                           (unsigned long)ms, i, (unsigned long long)(t1 - t0),
                           (unsigned long)(tc1 - tc0),
                           (long long)(q1.QuadPart - q0.QuadPart), (long long)want_qpc);
                    g_fail++;
                    break;
                }
            }
        }
    }

    /* 3. Alertable SleepEx wakes immediately on queued user APC (must NOT wait full timeout) */
    {
        g_apc_ran = 0;
        CHECK(QueueUserAPC(apc_cb, GetCurrentThread(), 42) != 0);
        ULONGLONG t0 = GetTickCount64();
        DWORD r = SleepEx(5000, TRUE);
        ULONGLONG dt = GetTickCount64() - t0;
        CHECK(r == WAIT_IO_COMPLETION);
        CHECK(g_apc_ran == 42);
        CHECK(dt < 500);
    }

    /* 4. NtDelayExecution relative timeout */
    {
        HMODULE ntdll = GetModuleHandleA("ntdll.dll");
        pNtDelayExecution_t pDelay = (pNtDelayExecution_t)(void *)GetProcAddress(ntdll, "NtDelayExecution");
        CHECK(pDelay != NULL);
        if (pDelay) {
            LARGE_INTEGER rel;
            rel.QuadPart = -25LL * 10000LL;
            ULONGLONG t0 = GetTickCount64();
            LONG st = pDelay(FALSE, &rel);
            ULONGLONG dt = GetTickCount64() - t0;
            CHECK(st == 0 && dt >= 25);
        }
    }

    /* 5. Sibling timed waits: WaitForSingleObject, WaitOnAddress, SleepConditionVariableSRW */
    {
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        CHECK(ev != NULL);
        if (ev) {
            ULONGLONG t0 = GetTickCount64();
            DWORD r = WaitForSingleObject(ev, 20);
            ULONGLONG dt = GetTickCount64() - t0;
            CHECK(r == WAIT_TIMEOUT && dt >= 20);
            CloseHandle(ev);
        }

        HMODULE syn = LoadLibraryA("api-ms-win-core-synch-l1-2-0.dll");
        if (!syn) syn = GetModuleHandleA("kernelbase.dll");
        pWaitOnAddress_t pWOA = syn ? (pWaitOnAddress_t)(void *)GetProcAddress(syn, "WaitOnAddress") : NULL;
        CHECK(pWOA != NULL);
        if (pWOA) {
            volatile DWORD val = 7, cmp = 7;
            ULONGLONG t0 = GetTickCount64();
            BOOL ok = pWOA(&val, (void *)&cmp, sizeof val, 20);
            DWORD gle = GetLastError();
            ULONGLONG dt = GetTickCount64() - t0;
            CHECK(!ok && gle == ERROR_TIMEOUT && dt >= 20);
        }

        SRWLOCK srw = SRWLOCK_INIT;
        CONDITION_VARIABLE cv = CONDITION_VARIABLE_INIT;
        AcquireSRWLockExclusive(&srw);
        ULONGLONG t0 = GetTickCount64();
        BOOL ok = SleepConditionVariableSRW(&cv, &srw, 20, 0);
        DWORD gle = GetLastError();
        ULONGLONG dt = GetTickCount64() - t0;
        ReleaseSRWLockExclusive(&srw);
        CHECK(!ok && gle == ERROR_TIMEOUT && dt >= 20);
    }

    /* 6. Zero-duration fast path */
    {
        ULONGLONG t0 = GetTickCount64();
        Sleep(0);
        CHECK(SleepEx(0, FALSE) == 0);
        CHECK(GetTickCount64() - t0 < 200);
    }

    if (g_fail) {
        printf("WAVE_1294_SLEEP_MONOTONIC FAIL (%d)\n", g_fail);
        return 1;
    }
    printf("WAVE_1294_SLEEP_MONOTONIC OK\n");
    return 0;
}
