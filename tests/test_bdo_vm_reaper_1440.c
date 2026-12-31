/*
 * Regression test & latency check for the x86-64 async background vm_away reaper
 * and sub-4 MiB committed VirtualFree burst optimization (BDO 10.5-23.2 ms hitch fix).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
#define CHECK(c, ...) do { if (!(c)) { g_fails++; printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf(" (gle=%lu)\n", (unsigned long)GetLastError()); } } while (0)

static double now_us(void)
{
    LARGE_INTEGER c, f;
    QueryPerformanceCounter(&c);
    QueryPerformanceFrequency(&f);
    return (double)c.QuadPart * 1e6 / (double)f.QuadPart;
}

static void touch_pages(BYTE *p, SIZE_T sz, BYTE v)
{
    for (SIZE_T i = 0; i < sz; i += 4096) p[i] = v;
}

static BOOL verify_pages(const BYTE *p, SIZE_T sz, BYTE v)
{
    for (SIZE_T i = 0; i < sz; i += 4096) {
        if (p[i] != v) return FALSE;
    }
    return TRUE;
}

static ULONGLONG read_rss_bytes(void)
{
    FILE *f = fopen("Z:\\proc\\self\\statm", "r");
    if (!f) return 0;
    unsigned long long sz_pg = 0, rss_pg = 0;
    int n = fscanf(f, "%llu %llu", &sz_pg, &rss_pg);
    fclose(f);
    return n == 2 ? (ULONGLONG)rss_pg * 4096ULL : 0;
}

/* 1. Functional correctness across 64 KiB .. 128 MiB: MEM_DECOMMIT, MEM_RELEASE,
 *    same-VA zero-fill re-allocation, mixed protections, and large UnmapViewOfFile. */
static void test_sizes_and_zero_rebind(void)
{
#ifdef _WIN64
    static const SIZE_T sizes[] = {
        64u << 10, 256u << 10, 1u << 20, 2u << 20, 4u << 20, 32u << 20, 128u << 20
    };
#else
    static const SIZE_T sizes[] = {
        64u << 10, 256u << 10, 1u << 20, 2u << 20, 4u << 20, 32u << 20
    };
#endif
    for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
        SIZE_T sz = sizes[i];
        BYTE *p = (BYTE *)VirtualAlloc(NULL, sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(p != NULL, "VirtualAlloc(%Iu) failed", sz);
        if (!p) continue;
        touch_pages(p, sz, 0xA5);

        /* MEM_DECOMMIT -> MEM_RESERVE -> re-commit must be clean zeroes */
        CHECK(VirtualFree(p, sz, MEM_DECOMMIT), "MEM_DECOMMIT(%Iu) failed", sz);
        MEMORY_BASIC_INFORMATION mbi;
        CHECK(VirtualQuery(p, &mbi, sizeof mbi) == sizeof mbi && mbi.State == MEM_RESERVE,
              "post-decommit state=%lx for %Iu", (unsigned long)mbi.State, sz);
        CHECK(VirtualAlloc(p, sz, MEM_COMMIT, PAGE_READWRITE) == p, "re-commit(%Iu) failed", sz);
        CHECK(verify_pages(p, sz, 0x00), "re-commit(%Iu) had stale non-zero page", sz);

        /* Mixed protections inside >= 4 MiB range (exercises move() EFAULT split + reaper) */
        if (sz == (4u << 20)) {
            DWORD old = 0;
            touch_pages(p, sz, 0x5A);
            CHECK(VirtualProtect(p + (1u << 20), 0x1000, PAGE_READONLY, &old), "VirtualProtect RO");
            CHECK(VirtualProtect(p + (2u << 20), 0x2000, PAGE_NOACCESS, &old), "VirtualProtect NOACCESS");
            CHECK(VirtualFree(p, 0, MEM_RELEASE), "mixed-prot MEM_RELEASE(4 MiB)");
        } else {
            touch_pages(p, sz, 0x5A);
            CHECK(VirtualFree(p, 0, MEM_RELEASE), "MEM_RELEASE(%Iu) failed", sz);
        }

        CHECK(VirtualQuery(p, &mbi, sizeof mbi) == sizeof mbi && mbi.State == MEM_FREE,
              "post-release state=%lx for %Iu", (unsigned long)mbi.State, sz);

        /* Re-allocate the exact same VA and verify every page is clean zeroes */
        BYTE *p2 = (BYTE *)VirtualAlloc(p, sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(p2 == p, "re-alloc same VA(%Iu) got %p != %p", sz, p2, p);
        if (p2) {
            CHECK(verify_pages(p2, sz, 0x00), "re-alloc(%Iu) had stale non-zero page", sz);
            CHECK(VirtualFree(p2, 0, MEM_RELEASE), "final release(%Iu)", sz);
        }
    }

    /* Large mapped view unmap through vm_away reaper */
    const SIZE_T vsz = 8u << 20;
    HANDLE sec = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, (DWORD)vsz, NULL);
    CHECK(sec != NULL, "CreateFileMappingW 8 MiB");
    if (sec) {
        BYTE *v = (BYTE *)MapViewOfFile(sec, FILE_MAP_WRITE, 0, 0, 0);
        CHECK(v != NULL, "MapViewOfFile 8 MiB");
        if (v) {
            touch_pages(v, vsz, 0x77);
            CHECK(UnmapViewOfFile(v), "UnmapViewOfFile 8 MiB");
        }
        BYTE *v2 = (BYTE *)MapViewOfFile(sec, FILE_MAP_READ, 0, 0, 0);
        CHECK(v2 != NULL && verify_pages(v2, vsz, 0x77), "re-map section 8 MiB intact");
        if (v2) CHECK(UnmapViewOfFile(v2), "UnmapViewOfFile 8 MiB #2");
        CloseHandle(sec);
    }
}

/* 2. Concurrent multi-thread alloc/free stress under SuspendThread */
static volatile LONG g_stress_stop;
static volatile LONG g_stress_err;

static DWORD WINAPI stress_worker(void *arg)
{
    unsigned seed = 0x12345678u + (unsigned)(ULONG_PTR)arg * 97u;
    static const SIZE_T szs[] = { 64u << 10, 256u << 10, 1u << 20, 2u << 20, 4u << 20, 8u << 20 };
    while (!InterlockedCompareExchange(&g_stress_stop, 0, 0)) {
        seed = seed * 1664525u + 1013904223u;
        SIZE_T sz = szs[(seed >> 16) % (sizeof(szs) / sizeof(szs[0]))];
        BYTE *p = (BYTE *)VirtualAlloc(NULL, sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (!p) { InterlockedIncrement(&g_stress_err); break; }
        /* Check first & last page clean zero, then dirty */
        if (p[0] != 0 || p[sz - 4096] != 0) {
            InterlockedIncrement(&g_stress_err);
            VirtualFree(p, 0, MEM_RELEASE);
            break;
        }
        for (SIZE_T o = 0; o < sz; o += 65536) p[o] = 0xE1;
        if (seed & 1) {
            if (!VirtualFree(p, sz, MEM_DECOMMIT)) { InterlockedIncrement(&g_stress_err); break; }
        }
        if (!VirtualFree(p, 0, MEM_RELEASE)) { InterlockedIncrement(&g_stress_err); break; }
    }
    return 0;
}

static void test_mt_suspend_stress(void)
{
    g_stress_stop = 0;
    g_stress_err = 0;
    HANDLE th[4];
    for (int i = 0; i < 4; i++) {
        th[i] = CreateThread(NULL, 0, stress_worker, (void *)(INT_PTR)i, 0, NULL);
        CHECK(th[i] != NULL, "CreateThread stress %d", i);
    }
    for (int round = 0; round < 40; round++) {
        HANDLE t = th[round & 3];
        if (!t) continue;
        DWORD sc = SuspendThread(t);
        CHECK(sc != (DWORD)-1, "SuspendThread round %d", round);
        /* Main thread allocates & frees while worker is suspended (no deadlock on mem_lock/reaper_mu) */
        BYTE *p = (BYTE *)VirtualAlloc(NULL, 4u << 20, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(p != NULL, "main VirtualAlloc during suspend round %d", round);
        if (p) {
            p[0] = 1; p[(4u << 20) - 4096] = 2;
            CHECK(VirtualFree(p, 0, MEM_RELEASE), "main VirtualFree during suspend round %d", round);
        }
        Sleep(1);
        if (sc != (DWORD)-1) CHECK(ResumeThread(t) != (DWORD)-1, "ResumeThread round %d", round);
    }
    InterlockedExchange(&g_stress_stop, 1);
    for (int i = 0; i < 4; i++) {
        if (th[i]) {
            CHECK(WaitForSingleObject(th[i], 15000) == WAIT_OBJECT_0, "stress worker %d timeout", i);
            CloseHandle(th[i]);
        }
    }
    CHECK(g_stress_err == 0, "stress workers hit %ld errors", (long)g_stress_err);
}

/* 3. Verify RSS actually drops promptly after a large VirtualFree (proving reaper frees RAM) */
static void test_rss_reclaim(void)
{
    ULONGLONG rss0 = read_rss_bytes();
    if (!rss0) {
        printf("  rss check skipped: Z:\\proc\\self\\statm unavailable\n");
        return;
    }
#ifdef _WIN64
    const SIZE_T sz = 64u << 20;
    const ULONGLONG min_drop = 48ULL << 20;
#else
    const SIZE_T sz = 32u << 20;
    const ULONGLONG min_drop = 24ULL << 20;
#endif
    BYTE *p = (BYTE *)VirtualAlloc(NULL, sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(p != NULL, "RSS test VirtualAlloc(%Iu)", sz);
    if (!p) return;
    touch_pages(p, sz, 0x3C);
    ULONGLONG rss_peak = read_rss_bytes();
    CHECK(rss_peak >= rss0 + min_drop, "RSS did not rise after touch: before=%llu peak=%llu",
          (unsigned long long)(rss0 >> 20), (unsigned long long)(rss_peak >> 20));
    double t0 = now_us();
    CHECK(VirtualFree(p, 0, MEM_RELEASE), "RSS test VirtualFree");
    ULONGLONG rss_now = read_rss_bytes();
    int waited_ms = 0;
    while (waited_ms < 2000 && rss_now + min_drop > rss_peak) {
        Sleep(10);
        waited_ms += 10;
        rss_now = read_rss_bytes();
    }
    double dt_ms = (now_us() - t0) / 1000.0;
    printf("  rss reclaim (%Iu MiB): peak=%llu MiB -> after=%llu MiB in %.1f ms\n",
           sz >> 20, (unsigned long long)(rss_peak >> 20), (unsigned long long)(rss_now >> 20), dt_ms);
    CHECK(rss_peak >= rss_now + min_drop, "RSS did not drop promptly: peak=%llu after=%llu",
          (unsigned long long)(rss_peak >> 20), (unsigned long long)(rss_now >> 20));
}

/* 4. Rapid large-alloc/free pressure loop (exercises unbounded queue + synchronous ENOMEM drain) */
static void test_rapid_large_pressure(void)
{
#ifdef _WIN64
    const SIZE_T sz = 16u << 20;
    const int reps = 40;
#else
    const SIZE_T sz = 8u << 20;
    const int reps = 24;
#endif
    for (int i = 0; i < reps; i++) {
        BYTE *p = (BYTE *)VirtualAlloc(NULL, sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(p != NULL, "rapid pressure VirtualAlloc iter %d", i);
        if (!p) break;
        /* Touch first, middle, last + stride to force resident pages */
        for (SIZE_T o = 0; o < sz; o += 16384) p[o] = (BYTE)(i + 1);
        CHECK(VirtualFree(p, 0, MEM_RELEASE), "rapid pressure VirtualFree iter %d", i);
    }
}

/* 5. Latency check on x86-64: freeing a touched 64 MiB region must return off the slow kernel drop path */
static void test_x64_latency(void)
{
#ifdef _WIN64
    const SIZE_T sz = 64u << 20;
    double best_decommit = 1e9, best_release = 1e9;
    for (int i = 0; i < 5; i++) {
        BYTE *p = (BYTE *)VirtualAlloc(NULL, sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(p != NULL, "latency VirtualAlloc 64 MiB iter %d", i);
        if (!p) break;
        touch_pages(p, sz, 0xCC);
        double a = now_us();
        CHECK(VirtualFree(p, sz, MEM_DECOMMIT), "latency MEM_DECOMMIT 64 MiB");
        double dt = now_us() - a;
        if (dt < best_decommit) best_decommit = dt;

        CHECK(VirtualAlloc(p, sz, MEM_COMMIT, PAGE_READWRITE) == p, "latency re-commit 64 MiB");
        touch_pages(p, sz, 0xDD);
        a = now_us();
        CHECK(VirtualFree(p, 0, MEM_RELEASE), "latency MEM_RELEASE 64 MiB");
        dt = now_us() - a;
        if (dt < best_release) best_release = dt;
    }
    printf("  x64 64 MiB touched best latency: decommit=%.1f us, release=%.1f us\n", best_decommit, best_release);
    /* Before async reaper, 64 MiB touched 4KB-page decommit took 3900-9400 us; with reaper it is ~40-150 us */
    CHECK(best_decommit < 2000.0, "64 MiB decommit too slow: %.1f us (expected < 2000 us)", best_decommit);
    CHECK(best_release < 2000.0, "64 MiB release too slow: %.1f us (expected < 2000 us)", best_release);
#endif
}

int main(void)
{
    test_sizes_and_zero_rebind();
    test_mt_suspend_stress();
    test_rss_reclaim();
    test_rapid_large_pressure();
    test_x64_latency();
    if (g_fails) {
        printf("TEST_BDO_VM_REAPER_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_BDO_VM_REAPER_1440 OK\n");
    return 0;
}
