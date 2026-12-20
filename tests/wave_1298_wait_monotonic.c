/*
 * Wave 1298 regression test (serial):
 *   Verify IOCP (GetQueuedCompletionStatus, NtRemoveIoCompletion), KeyedEvent
 *   (NtWaitForKeyedEvent), and NtWaitForAlertByThreadId guarantee GetTickCount64()
 *   and QPC advance by >= requested timeout on timeout expiry.
 */
#include <windows.h>
#include <stdint.h>
#include <stdio.h>

static int g_fail;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); g_fail++; } } while (0)

typedef LONG NTSTATUS;
typedef struct {
    union { NTSTATUS Status; void *Pointer; };
    ULONG_PTR Information;
} IO_STATUS_BLOCK_;

typedef NTSTATUS (NTAPI *pNtRemoveIoCompletion_t)(HANDLE, ULONG_PTR *, void **, IO_STATUS_BLOCK_ *, LARGE_INTEGER *);
typedef NTSTATUS (NTAPI *pNtCreateKeyedEvent_t)(HANDLE *, ACCESS_MASK, void *, ULONG);
typedef NTSTATUS (NTAPI *pNtWaitForKeyedEvent_t)(HANDLE, void *, BOOLEAN, const LARGE_INTEGER *);
typedef NTSTATUS (NTAPI *pNtWaitForAlertByThreadId_t)(void *, const LARGE_INTEGER *);
typedef NTSTATUS (NTAPI *pNtClose_t)(HANDLE);

int main(void)
{
    LARGE_INTEGER freq;
    CHECK(QueryPerformanceFrequency(&freq) && freq.QuadPart > 0);
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");

    /* 1. GetQueuedCompletionStatus timeout monotonicity (20x 10 ms) */
    HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    CHECK(iocp != NULL);
    if (iocp) {
        LONGLONG want10 = (freq.QuadPart * 10) / 1000;
        for (int i = 0; i < 20; i++) {
            DWORD bytes = 0;
            ULONG_PTR key = 0;
            OVERLAPPED *ov = NULL;
            ULONGLONG t0 = GetTickCount64();
            LARGE_INTEGER q0, q1;
            QueryPerformanceCounter(&q0);
            BOOL ok = GetQueuedCompletionStatus(iocp, &bytes, &key, &ov, 10);
            DWORD gle = GetLastError();
            ULONGLONG t1 = GetTickCount64();
            QueryPerformanceCounter(&q1);
            if (ok || gle != WAIT_TIMEOUT || t1 - t0 < 10 || q1.QuadPart - q0.QuadPart < want10) {
                printf("  FAIL GQCS(10) iter %d: ok=%d gle=%lu dt=%llu dqpc=%lld\n",
                       i, (int)ok, (unsigned long)gle, (unsigned long long)(t1 - t0),
                       (long long)(q1.QuadPart - q0.QuadPart));
                g_fail++;
                break;
            }
        }

        /* 2. NtRemoveIoCompletion timeout monotonicity (10x 20 ms) */
        pNtRemoveIoCompletion_t pRem =
            (pNtRemoveIoCompletion_t)(void *)GetProcAddress(ntdll, "NtRemoveIoCompletion");
        CHECK(pRem != NULL);
        if (pRem) {
            LONGLONG want20 = (freq.QuadPart * 20) / 1000;
            for (int i = 0; i < 10; i++) {
                ULONG_PTR key = 0;
                void *apc = NULL;
                IO_STATUS_BLOCK_ iosb = { { 0 }, 0 };
                LARGE_INTEGER rel;
                rel.QuadPart = -20LL * 10000LL;
                ULONGLONG t0 = GetTickCount64();
                LARGE_INTEGER q0, q1;
                QueryPerformanceCounter(&q0);
                NTSTATUS st = pRem(iocp, &key, &apc, &iosb, &rel);
                ULONGLONG t1 = GetTickCount64();
                QueryPerformanceCounter(&q1);
                if (st != 0x102 /* STATUS_TIMEOUT */ || t1 - t0 < 20 || q1.QuadPart - q0.QuadPart < want20) {
                    printf("  FAIL NtRemoveIoCompletion(20) iter %d: st=%#lx dt=%llu dqpc=%lld\n",
                           i, (unsigned long)st, (unsigned long long)(t1 - t0),
                           (long long)(q1.QuadPart - q0.QuadPart));
                    g_fail++;
                    break;
                }
            }
        }
        CloseHandle(iocp);
    }

    /* 3. NtWaitForKeyedEvent timeout monotonicity (15x 15 ms) */
    pNtCreateKeyedEvent_t pCreateKE = (pNtCreateKeyedEvent_t)(void *)GetProcAddress(ntdll, "NtCreateKeyedEvent");
    pNtWaitForKeyedEvent_t pWaitKE = (pNtWaitForKeyedEvent_t)(void *)GetProcAddress(ntdll, "NtWaitForKeyedEvent");
    pNtClose_t pNtClose = (pNtClose_t)(void *)GetProcAddress(ntdll, "NtClose");
    CHECK(pCreateKE && pWaitKE && pNtClose);
    if (pCreateKE && pWaitKE && pNtClose) {
        HANDLE ke = NULL;
        CHECK(pCreateKE(&ke, 0x001F0003 /* KEYEDEVENT_ALL_ACCESS */, NULL, 0) == 0 && ke != NULL);
        if (ke) {
            LONGLONG want15 = (freq.QuadPart * 15) / 1000;
            int dummy_key = 0;
            for (int i = 0; i < 15; i++) {
                LARGE_INTEGER rel;
                rel.QuadPart = -15LL * 10000LL;
                ULONGLONG t0 = GetTickCount64();
                LARGE_INTEGER q0, q1;
                QueryPerformanceCounter(&q0);
                NTSTATUS st = pWaitKE(ke, &dummy_key, FALSE, &rel);
                ULONGLONG t1 = GetTickCount64();
                QueryPerformanceCounter(&q1);
                if (st != 0x102 /* STATUS_TIMEOUT */ || t1 - t0 < 15 || q1.QuadPart - q0.QuadPart < want15) {
                    printf("  FAIL NtWaitForKeyedEvent(15) iter %d: st=%#lx dt=%llu dqpc=%lld\n",
                           i, (unsigned long)st, (unsigned long long)(t1 - t0),
                           (long long)(q1.QuadPart - q0.QuadPart));
                    g_fail++;
                    break;
                }
            }
            pNtClose(ke);
        }
    }

    /* 4. NtWaitForAlertByThreadId timeout monotonicity (15x 15 ms) */
    pNtWaitForAlertByThreadId_t pWaitAlert =
        (pNtWaitForAlertByThreadId_t)(void *)GetProcAddress(ntdll, "NtWaitForAlertByThreadId");
    CHECK(pWaitAlert != NULL);
    if (pWaitAlert) {
        LONGLONG want15 = (freq.QuadPart * 15) / 1000;
        int dummy_addr = 0;
        for (int i = 0; i < 15; i++) {
            LARGE_INTEGER rel;
            rel.QuadPart = -15LL * 10000LL;
            ULONGLONG t0 = GetTickCount64();
            LARGE_INTEGER q0, q1;
            QueryPerformanceCounter(&q0);
            NTSTATUS st = pWaitAlert(&dummy_addr, &rel);
            ULONGLONG t1 = GetTickCount64();
            QueryPerformanceCounter(&q1);
            if (st != 0x102 /* STATUS_TIMEOUT */ || t1 - t0 < 15 || q1.QuadPart - q0.QuadPart < want15) {
                printf("  FAIL NtWaitForAlertByThreadId(15) iter %d: st=%#lx dt=%llu dqpc=%lld\n",
                       i, (unsigned long)st, (unsigned long long)(t1 - t0),
                       (long long)(q1.QuadPart - q0.QuadPart));
                g_fail++;
                break;
            }
        }
    }

    /* 5. Alertable GetOverlappedResultEx(file_handle, &ov, &got, 15, TRUE) without hEvent (ov_wait_alerted, 15x 15 ms) */
    {
        typedef BOOL (WINAPI *pGetOverlappedResultEx_t)(HANDLE, LPOVERLAPPED, LPDWORD, DWORD, BOOL);
        HMODULE k32 = GetModuleHandleA("kernel32.dll");
        pGetOverlappedResultEx_t pGORE =
            (pGetOverlappedResultEx_t)(void *)GetProcAddress(k32, "GetOverlappedResultEx");
        HANDLE hf = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
        CHECK(pGORE != NULL && hf != INVALID_HANDLE_VALUE);
        if (pGORE && hf != INVALID_HANDLE_VALUE) {
            LONGLONG want15 = (freq.QuadPart * 15) / 1000;
            OVERLAPPED ov;
            memset(&ov, 0, sizeof ov);
            ov.Internal = 0x103 /* STATUS_PENDING */;
            for (int i = 0; i < 15; i++) {
                DWORD got = 0;
                ULONGLONG t0 = GetTickCount64();
                LARGE_INTEGER q0, q1;
                QueryPerformanceCounter(&q0);
                BOOL ok = pGORE(hf, &ov, &got, 15, TRUE);
                DWORD gle = GetLastError();
                ULONGLONG t1 = GetTickCount64();
                QueryPerformanceCounter(&q1);
                if (ok || gle != WAIT_TIMEOUT || t1 - t0 < 15 || q1.QuadPart - q0.QuadPart < want15) {
                    printf("  FAIL GetOverlappedResultEx(15, TRUE) iter %d: ok=%d gle=%lu dt=%llu dqpc=%lld\n",
                           i, (int)ok, (unsigned long)gle, (unsigned long long)(t1 - t0),
                           (long long)(q1.QuadPart - q0.QuadPart));
                    g_fail++;
                    break;
                }
            }
            CloseHandle(hf);
        }
    }

    if (g_fail) {
        printf("WAVE_1298_WAIT_MONOTONIC FAIL (%d)\n", g_fail);
        return 1;
    }
    printf("WAVE_1298_WAIT_MONOTONIC OK\n");
    return 0;
}
