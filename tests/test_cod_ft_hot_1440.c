/* Regression test for CoD Cold War + Frame-Trace Hot-Path fixes (FT-HOT-1/2/3/4):
 *  1. Sleep(0), SleepEx(0, FALSE/TRUE), Sleep(1), SleepEx(1, FALSE),
 *     VirtualAlloc (small fast + commit fast + already-committed fast),
 *     VirtualProtect (fast), VirtualFree (decommit + noop decommit + release)
 *     preserve XMM6-15 on x64 under normal, TITANIA_FRAME_TRACE=1, and TITANIA_DEBUG=1.
 *  2. SleepEx(0, TRUE/FALSE) keeps exact Win11 user-APC delivery semantics.
 *  3. Concurrent multi-thread Sleep(0)/SleepEx(0) + VM fast-path loops stay clean and zero-filled.
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", \
                __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        g_fails++; \
    } \
} while (0)

#ifdef _WIN64
typedef struct { uint64_t lo, hi; } xmm128_t;

static void xmm_load(const xmm128_t want[10])
{
    __asm__ __volatile__(
        "movdqu 0x00(%0), %%xmm6\n\t"
        "movdqu 0x10(%0), %%xmm7\n\t"
        "movdqu 0x20(%0), %%xmm8\n\t"
        "movdqu 0x30(%0), %%xmm9\n\t"
        "movdqu 0x40(%0), %%xmm10\n\t"
        "movdqu 0x50(%0), %%xmm11\n\t"
        "movdqu 0x60(%0), %%xmm12\n\t"
        "movdqu 0x70(%0), %%xmm13\n\t"
        "movdqu 0x80(%0), %%xmm14\n\t"
        "movdqu 0x90(%0), %%xmm15\n\t"
        : : "r"(want) : "memory");
}

static void xmm_store(xmm128_t got[10])
{
    __asm__ __volatile__(
        "movdqu %%xmm6,  0x00(%0)\n\t"
        "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t"
        "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t"
        "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t"
        "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t"
        "movdqu %%xmm15, 0x90(%0)\n\t"
        : : "r"(got) : "memory");
}

static void xmm_verify(const char *tag, const xmm128_t want[10], const xmm128_t got[10])
{
    for (int i = 0; i < 10; i++) {
        CHECK(got[i].lo == want[i].lo && got[i].hi == want[i].hi,
              "%s clobbered xmm%d", tag, i + 6);
    }
}

static void test_xmm_hot_paths(void)
{
    xmm128_t want[10], got[10];
    for (int i = 0; i < 10; i++) {
        want[i].lo = 0xCAFEBABE12345600ULL + (uint64_t)i;
        want[i].hi = 0xDEADBEEF87654300ULL + (uint64_t)i;
    }

    /* 1. Sleep(0) & SleepEx(0, FALSE/TRUE) */
    xmm_load(want);
    for (int i = 0; i < 64; i++) {
        Sleep(0);
        SleepEx(0, FALSE);
        SleepEx(0, TRUE);
    }
    xmm_store(got);
    xmm_verify("Sleep(0)/SleepEx(0)", want, got);

    /* 2. Sleep(1) & SleepEx(1, FALSE) (sleep_ex_cold_ms non-zero path) */
    xmm_load(want);
    Sleep(1);
    DWORD r1 = SleepEx(1, FALSE);
    xmm_store(got);
    CHECK(r1 == 0, "SleepEx(1, FALSE) returned %lu", (unsigned long)r1);
    xmm_verify("Sleep(1)/SleepEx(1)", want, got);

    /* 3. Small pool VirtualAlloc -> VirtualProtect -> VirtualFree(MEM_RELEASE) */
    DWORD oldp = 0;
    xmm_load(want);
    BYTE *sm = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    BOOL vp1 = sm ? VirtualProtect(sm, 4096, PAGE_READONLY, &oldp) : FALSE;
    BOOL vp2 = vp1 ? VirtualProtect(sm, 4096, PAGE_READWRITE, &oldp) : FALSE;
    BOOL vf1 = sm ? VirtualFree(sm, 0, MEM_RELEASE) : FALSE;
    xmm_store(got);
    CHECK(sm != NULL && vp1 && vp2 && vf1, "small pool alloc/protect/release");
    xmm_verify("small pool VM fast paths", want, got);

    /* 4. Reserved region: commit fast, already-committed noop, decommit, noop decommit, release reserved */
    BYTE *res = (BYTE *)VirtualAlloc(NULL, 65536, MEM_RESERVE, PAGE_NOACCESS);
    CHECK(res != NULL, "reserve 64K");
    if (res) {
        xmm_load(want);
        void *c1 = VirtualAlloc(res, 4096, MEM_COMMIT, PAGE_READWRITE);
        void *c2 = VirtualAlloc(res, 4096, MEM_COMMIT, PAGE_READWRITE);
        BOOL d1 = VirtualFree(res, 4096, MEM_DECOMMIT);
        BOOL d2 = VirtualFree(res, 4096, MEM_DECOMMIT);
        BOOL rel = VirtualFree(res, 0, MEM_RELEASE);
        xmm_store(got);
        CHECK(c1 == res && c2 == res && d1 && d2 && rel, "commit/decommit/release reserved");
        xmm_verify("commit/decommit/release fast paths", want, got);
    }
}
#endif

static volatile LONG g_apc_hits = 0;
static void WINAPI test_apc(ULONG_PTR param)
{
    InterlockedAdd(&g_apc_hits, (LONG)param);
}

static void test_sleepex_apc_semantics(void)
{
    g_apc_hits = 0;
    DWORD q = QueueUserAPC(test_apc, GetCurrentThread(), 7);
    CHECK(q != 0, "QueueUserAPC");
    DWORD r0 = SleepEx(0, FALSE);
    CHECK(r0 == 0 && g_apc_hits == 0, "non-alertable SleepEx(0) ran APC (r=%lu hits=%ld)",
          (unsigned long)r0, (long)g_apc_hits);
    DWORD r1 = SleepEx(0, TRUE);
    CHECK(r1 == WAIT_IO_COMPLETION && g_apc_hits == 7,
          "alertable SleepEx(0) r=%lu hits=%ld", (unsigned long)r1, (long)g_apc_hits);
    DWORD r2 = SleepEx(0, TRUE);
    CHECK(r2 == 0 && g_apc_hits == 7, "second alertable SleepEx(0) r=%lu", (unsigned long)r2);
}

static DWORD WINAPI worker_fn(LPVOID arg)
{
    int id = (int)(intptr_t)arg;
    for (int i = 0; i < 1000; i++) {
        Sleep(0);
        SleepEx(0, FALSE);
        if ((i & 31) == 0) {
            BYTE *p = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (!p) return 1;
            if (p[0] != 0 || p[4095] != 0) return 2;
            p[0] = (BYTE)(id + 1);
            p[4095] = (BYTE)(i & 0xFF);
            DWORD old = 0;
            if (!VirtualProtect(p, 4096, PAGE_READONLY, &old) || old != PAGE_READWRITE) return 3;
            if (!VirtualFree(p, 4096, MEM_DECOMMIT)) return 4;
            if (!VirtualFree(p, 4096, MEM_DECOMMIT)) return 5;
            if (!VirtualFree(p, 0, MEM_RELEASE)) return 6;
        }
    }
    return 0;
}

static void test_mt_stress(void)
{
    HANDLE th[4];
    for (int i = 0; i < 4; i++) {
        th[i] = CreateThread(NULL, 0, worker_fn, (LPVOID)(intptr_t)i, 0, NULL);
        CHECK(th[i] != NULL, "CreateThread %d", i);
    }
    for (int i = 0; i < 4; i++) {
        if (!th[i]) continue;
        DWORD w = WaitForSingleObject(th[i], 30000);
        DWORD ec = 99;
        GetExitCodeThread(th[i], &ec);
        CloseHandle(th[i]);
        CHECK(w == WAIT_OBJECT_0 && ec == 0, "worker %d w=%lu ec=%lu", i, (unsigned long)w, (unsigned long)ec);
    }
}

int main(void)
{
#ifdef _WIN64
    test_xmm_hot_paths();
#endif
    test_sleepex_apc_semantics();
    test_mt_stress();
    if (g_fails == 0) {
        puts("TEST_COD_FT_HOT_1440 OK");
        return 0;
    }
    fprintf(stderr, "TEST_COD_FT_HOT_1440 FAILED (%d failures)\n", g_fails);
    return 1;
}
