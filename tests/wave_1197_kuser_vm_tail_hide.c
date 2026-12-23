/*
 * Wave 1197 (Black Ops 4 steam-default.log):
 *   Verify KUSER_SHARED_DATA [0x7FFE0000, 0x7FFF0000) VM reporting:
 *   - 0x7FFE0000 is 0x1000 MEM_COMMIT PAGE_READONLY (AllocationBase == 0x7FFE0000, MEM_PRIVATE).
 *   - [0x7FFE1000, 0x7FFF0000) — including 0x7FFE1000 and 0x7FFED000 — is MEM_FREE
 *     (AllocationBase == 0, AllocationProtect == 0, Protect == PAGE_NOACCESS, Type == 0)
 *     with zero unaligned MEM_RESERVE sliver anywhere in [0x7FFE1000, 0x7FFF0000),
 *     coalesced cleanly into 0x7FFF0000 on 64-bit / LAA and ending cleanly at 0x7FFF0000 on i386 non-LAA.
 *   - Checked via VirtualQuery, VirtualQueryEx, and NtQueryVirtualMemory(MemoryBasicInformation),
 *     plus VirtualProtect rejection on the hidden tail.
 */
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <windows.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

typedef LONG (WINAPI *NtQueryVirtualMemory_t)(HANDLE, const void *, int, void *, SIZE_T, SIZE_T *);

static NtQueryVirtualMemory_t pNtQueryVirtualMemory;

static void check_kuser_page(const char *api, const MEMORY_BASIC_INFORMATION *m)
{
    CHECK((uintptr_t)m->BaseAddress == 0x7FFE0000u);
    CHECK((uintptr_t)m->AllocationBase == 0x7FFE0000u);
    CHECK(m->RegionSize == 0x1000u);
    CHECK(m->State == MEM_COMMIT);
    CHECK(m->Protect == PAGE_READONLY);
    CHECK(m->Type == MEM_PRIVATE);
    if (fails) {
        printf("  %s(0x7FFE0000): base=%p alloc=%p sz=%#zx st=%#lx prot=%#lx type=%#lx\n",
               api, m->BaseAddress, m->AllocationBase, (size_t)m->RegionSize,
               (unsigned long)m->State, (unsigned long)m->Protect, (unsigned long)m->Type);
    }
}

static void check_tail_free(const char *api, uintptr_t page, const MEMORY_BASIC_INFORMATION *m,
                            int has_above_7fff, int free_7fff, uintptr_t end_7fff)
{
    uintptr_t end = (uintptr_t)m->BaseAddress + (uintptr_t)m->RegionSize;
    CHECK((uintptr_t)m->BaseAddress == page);
    CHECK(m->AllocationBase == NULL);
    CHECK(m->AllocationProtect == 0);
    CHECK(m->State == MEM_FREE);
    CHECK(m->Protect == PAGE_NOACCESS);
    CHECK(m->Type == 0);
    if (has_above_7fff) {
        CHECK(end >= (uintptr_t)0x7FFF0000u);
        if (free_7fff) {
            CHECK(end > (uintptr_t)0x7FFF0000u);
            CHECK(end == end_7fff);
        }
    } else {
        CHECK(end == (uintptr_t)0x7FFF0000u);
    }
    if (fails) {
        printf("  %s(%p): base=%p alloc=%p sz=%#zx end=%#zx st=%#lx prot=%#lx type=%#lx (has_above=%d free_7fff=%d end_7fff=%#zx)\n",
               api, (void *)page, m->BaseAddress, m->AllocationBase, (size_t)m->RegionSize, (size_t)end,
               (unsigned long)m->State, (unsigned long)m->Protect, (unsigned long)m->Type,
               has_above_7fff, free_7fff, (size_t)end_7fff);
    }
}

int main(void)
{
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    pNtQueryVirtualMemory = (NtQueryVirtualMemory_t)(void *)GetProcAddress(ntdll, "NtQueryVirtualMemory");
    CHECK(pNtQueryVirtualMemory != NULL);

    SYSTEM_INFO si;
    memset(&si, 0, sizeof si);
    GetSystemInfo(&si);
    int has_above_7fff = (uintptr_t)si.lpMaximumApplicationAddress >= (uintptr_t)0x7FFF0000u;

    /* Probe 0x7FFF0000 first so we can verify exact coalescing across the 64 KiB boundary. */
    MEMORY_BASIC_INFORMATION m7fff;
    memset(&m7fff, 0, sizeof m7fff);
    SetLastError(0);
    SIZE_T got_7fff = VirtualQuery((const void *)(uintptr_t)0x7FFF0000u, &m7fff, sizeof m7fff);
    DWORD err_7fff = GetLastError();
    int free_7fff = (m7fff.State == MEM_FREE);
    uintptr_t end_7fff = (uintptr_t)m7fff.BaseAddress + (uintptr_t)m7fff.RegionSize;
#ifdef _WIN64
    CHECK(got_7fff == sizeof m7fff);
    CHECK(has_above_7fff);
    CHECK(free_7fff);
#else
    /* not large-address aware: nothing can be asked about 0x7FFF0000 (Windows 11 26100 x86: own-tests of this line) */
    if (has_above_7fff) CHECK(got_7fff == sizeof m7fff);
    else CHECK(got_7fff == 0 && err_7fff == ERROR_INVALID_PARAMETER);
#endif

    /* 1. Verify KUSER_SHARED_DATA page 0x7FFE0000 with all three APIs. */
    {
        MEMORY_BASIC_INFORMATION m;
        memset(&m, 0, sizeof m);
        CHECK(VirtualQuery((const void *)(uintptr_t)0x7FFE0000u, &m, sizeof m) == sizeof m);
        check_kuser_page("VirtualQuery", &m);

        memset(&m, 0, sizeof m);
        CHECK(VirtualQueryEx(GetCurrentProcess(), (const void *)(uintptr_t)0x7FFE0000u, &m, sizeof m) == sizeof m);
        check_kuser_page("VirtualQueryEx", &m);

        if (pNtQueryVirtualMemory) {
            SIZE_T ret = 0;
            memset(&m, 0, sizeof m);
            LONG st = pNtQueryVirtualMemory(GetCurrentProcess(), (const void *)(uintptr_t)0x7FFE0000u, 0, &m, sizeof m, &ret);
            CHECK(st == 0 && ret == sizeof m);
            check_kuser_page("NtQueryVirtualMemory", &m);
        }
    }

    /* 2. Verify every 4 KiB page in [0x7FFE1000, 0x7FFF0000) (including 0x7FFE1000 and 0x7FFED000) with all three APIs. */
    for (uintptr_t page = 0x7FFE1000u; page < 0x7FFF0000u; page += 0x1000u) {
        MEMORY_BASIC_INFORMATION m;
        memset(&m, 0, sizeof m);
        CHECK(VirtualQuery((const void *)page, &m, sizeof m) == sizeof m);
        check_tail_free("VirtualQuery", page, &m, has_above_7fff, free_7fff, end_7fff);

        memset(&m, 0, sizeof m);
        CHECK(VirtualQueryEx(GetCurrentProcess(), (const void *)page, &m, sizeof m) == sizeof m);
        check_tail_free("VirtualQueryEx", page, &m, has_above_7fff, free_7fff, end_7fff);

        if (pNtQueryVirtualMemory) {
            SIZE_T ret = 0;
            memset(&m, 0, sizeof m);
            LONG st = pNtQueryVirtualMemory(GetCurrentProcess(), (const void *)page, 0, &m, sizeof m, &ret);
            CHECK(st == 0 && ret == sizeof m);
            check_tail_free("NtQueryVirtualMemory", page, &m, has_above_7fff, free_7fff, end_7fff);
        }
    }

    /* 3. Walk [0x7FFE0000, 0x7FFF0000) sequentially via VirtualQuery: exactly two steps (0x7FFE0000 COMMIT + 0x7FFE1000..>=0x7FFF0000 FREE). */
    {
        MEMORY_BASIC_INFORMATION m;
        uintptr_t cur = 0x7FFE0000u;
        int steps = 0;
        while (cur < 0x7FFF0000u && steps < 32) {
            memset(&m, 0, sizeof m);
            CHECK(VirtualQuery((const void *)cur, &m, sizeof m) == sizeof m);
            if (cur == 0x7FFE0000u) {
                CHECK(m.State == MEM_COMMIT && m.RegionSize == 0x1000u);
            } else {
                CHECK(m.State == MEM_FREE && m.AllocationBase == NULL);
                CHECK((uintptr_t)m.BaseAddress == 0x7FFE1000u);
                CHECK((uintptr_t)m.BaseAddress + (uintptr_t)m.RegionSize >= (uintptr_t)0x7FFF0000u);
            }
            if (!m.RegionSize) break;
            cur = (uintptr_t)m.BaseAddress + (uintptr_t)m.RegionSize;
            steps++;
        }
        CHECK(steps == 2);
        CHECK(cur >= 0x7FFF0000u);
    }

    /* 4. VirtualProtect on the hidden tail must fail (behaves as MEM_FREE, never writable/protectable). */
    {
        DWORD old = 0;
        CHECK(!VirtualProtect((void *)(uintptr_t)0x7FFE1000u, 0x1000u, PAGE_READWRITE, &old));
        CHECK(!VirtualProtect((void *)(uintptr_t)0x7FFED000u, 0x1000u, PAGE_READWRITE, &old));
    }

    if (fails) {
        printf("WAVE_1197 FAIL (%d failures)\n", fails);
        return 1;
    }
    printf("WAVE_1197 OK\n");
    return 0;
}
