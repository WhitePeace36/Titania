/* test_view_others_1440.c: what a program sees that looks at the memory of another process, of itself and of the system
 *   walk          (ANTI-3, ANTI-7) VirtualQueryEx and NtQueryVirtualMemory from 0 to the end of a process of the other bitness.
 *                 Windows 11 26100, recorded (RUN22, sweep346 other.VirtualQueryEx.walk, other.NtQueryVirtualMemory.addresses):
 *                 a 32-bit program ends at FFFF0000 with 87, one free region from the shared data up to there; a 64-bit one
 *                 ends at 7FFFFFFF0000 with 87, 7FFF0000 to FFFFF000 is reserved, the last region is free
 *   memory <file> (ANTI-2) memory resource notifications follow the memory there is (the file: TITANIA_TEST_MEMINFO)
 *   pages         (ANTI-12) QueryWorkingSetEx says the same for many pages at once as for one page at a time
 *   count         4096 neighbouring pages in one call (tests/run_tests.sh counts the system calls) */
#define PSAPI_VERSION 2
#include <windows.h>
#include <psapi.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

typedef LONG (NTAPI *nqvm_t)(HANDLE, const void *, int, void *, SIZE_T, SIZE_T *);

static void walk(void)
{
    nqvm_t nq = (nqvm_t)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryVirtualMemory");
    const ULONGLONG end = sizeof(void *) == 8 ? 0x7FFFFFFF0000ull : 0xFFFF0000ull;
    /* cmd.exe waits for its input, which this pipe never gives */
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE rd = NULL, wr = NULL;
    CHECK(CreatePipe(&rd, &wr, &sa, 0), "pipe %lu", GetLastError());
    SetHandleInformation(wr, HANDLE_FLAG_INHERIT, 0);
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi = { 0 };
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = rd; si.hStdOutput = si.hStdError = CreateFileA("NUL", GENERIC_WRITE, 3, &sa, OPEN_EXISTING, 0, NULL);
    char cmd[] = "cmd.exe /k";
    const char *exe = sizeof(void *) == 8 ? "C:\\windows\\SysWOW64\\cmd.exe" : "C:\\windows\\sysnative\\cmd.exe";
    BOOL ok = CreateProcessA(exe, cmd, NULL, NULL, TRUE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi);
    CHECK(ok, "start of %s: %lu", exe, GetLastError());
    if (!ok) return;
    MEMORY_BASIC_INFORMATION m, last = { 0 }, n;
    /* its broker answers when it runs */
    for (int i = 0; i < 300 && !VirtualQueryEx(pi.hProcess, (void *)0x7FFE0000, &m, sizeof m); i++) Sleep(10);
    CHECK(VirtualQueryEx(pi.hProcess, (void *)0x7FFE0000, &m, sizeof m) == sizeof m && m.State == MEM_COMMIT && m.Protect == PAGE_READONLY,
          "7FFE0000: state %lx protect %lx", m.State, m.Protect);
    BOOL wow = 2;
    CHECK(IsWow64Process(pi.hProcess, &wow) && wow == (sizeof(void *) == 8), "the child has the other bitness: %d", wow);

    HMODULE mods[256]; DWORD need = 0; int nmods = 0;
#ifdef _WIN64
    /* (its modules are listed when they are loaded: the 64-bit ones and the first 32-bit ones) */
    for (int i = 0; i < 300 && nmods < 8; i++) {
        if (EnumProcessModulesEx(pi.hProcess, mods, sizeof mods, &need, LIST_MODULES_ALL)) nmods = (int)(need / sizeof *mods);
        if (nmods < 8) Sleep(10);
    }
    CHECK(nmods >= 8 && nmods <= 256, "%d modules", nmods);
#endif
    char found[256] = { 0 };
    ULONGLONG a = 0; int steps = 0, high = 0;
    DWORD err = 0;
    for (; steps < 20000; steps++) {
        SetLastError(0xdead);
        SIZE_T r = VirtualQueryEx(pi.hProcess, (void *)(ULONG_PTR)a, &m, sizeof m);
        if (!r) { err = GetLastError(); break; }
        const ULONGLONG b = (ULONG_PTR)m.BaseAddress, e = b + m.RegionSize;
        if (b != a || e <= b || e > end) { CHECK(0, "at %llx: base %llx, end %llx", a, b, e); break; }
        for (int i = 0; i < nmods; i++) {
            const ULONGLONG at = (ULONG_PTR)mods[i];
            if (at == b) { found[i] = m.State == MEM_COMMIT && m.Type == MEM_IMAGE && m.AllocationBase == m.BaseAddress; high += found[i] && b >> 32; }
            else if (at > b && at < e) CHECK(0, "the region %llx-%llx (state %lx) goes over the module at %llx", b, e, m.State, at);
        }
        /* the other way to ask gives the same answer (what the child changes in between is below its modules' end) */
        if (b >= 0x7FFE1000) {
            LONG st = nq(pi.hProcess, (void *)(ULONG_PTR)a, 0, &n, sizeof n, NULL);
            CHECK(!st && n.BaseAddress == m.BaseAddress && n.RegionSize == m.RegionSize && n.State == m.State && n.Protect == m.Protect && n.Type == m.Type &&
                  n.AllocationBase == m.AllocationBase, "NtQueryVirtualMemory at %llx: %lx, size %llx, state %lx", a, st, (ULONGLONG)n.RegionSize, n.State);
        }
        last = m;
        a = e;
    }
    CHECK(a == end && err == ERROR_INVALID_PARAMETER, "the walk ends at %llx after %d regions, error %lu", a, steps, err);
    CHECK(last.State == MEM_FREE && last.Protect == PAGE_NOACCESS && !last.Type && !last.AllocationBase, "the last region: state %lx protect %lx type %lx", last.State, last.Protect, last.Type);
    for (int i = 0; i < nmods; i++) CHECK(found[i], "the walk does not find the module at %p", (void *)mods[i]);
    const struct { ULONG_PTR at; LONG st; DWORD state; } rec[] = {
#ifdef _WIN64
        { 0, 0, MEM_FREE }, { 0x7FFE0000, 0, MEM_COMMIT }, { 0x7FFF0000, 0, MEM_RESERVE }, { 0x80000000, 0, MEM_RESERVE },
        { 0xFFFE0000, 0, MEM_RESERVE }, { 0xFFFF0000, 0, MEM_RESERVE }, { 0xFFFFF000, 0, MEM_RESERVE },
        { 0x7FFFFFFEF000, 0, MEM_FREE }, { 0x7FFFFFFF0000, (LONG)0xC000000D, 0 },
#else
        { 0, 0, MEM_FREE }, { 0x7FFE0000, 0, MEM_COMMIT }, { 0x7FFF0000, 0, MEM_FREE }, { 0x80000000, 0, MEM_FREE },
        { 0xFFFE0000, 0, MEM_FREE }, { 0xFFFEF000, 0, MEM_FREE }, { 0xFFFF0000, (LONG)0xC000000D, 0 }, { 0xFFFFF000, (LONG)0xC000000D, 0 },
#endif
    };
    for (unsigned i = 0; i < sizeof rec / sizeof *rec; i++) {
        memset(&n, 0, sizeof n);
        LONG st = nq(pi.hProcess, (void *)rec[i].at, 0, &n, sizeof n, NULL);
        CHECK(st == rec[i].st && n.State == rec[i].state, "NtQueryVirtualMemory at %p: %lx, state %lx", (void *)rec[i].at, st, n.State);
    }
#ifdef _WIN64
    CHECK(high >= 6, "%d modules above 4 GB", high);
    /* reading what is not there still fails, and writing there too */
    char c = 1; SIZE_T done = 7;
    CHECK(!ReadProcessMemory(pi.hProcess, (void *)0xFFFF0000, &c, 1, &done) && !done, "read at FFFF0000");
    CHECK(!WriteProcessMemory(pi.hProcess, (void *)0x100000000, &c, 1, &done), "write at 100000000");
#else
    /* 80000000h to the end is one region */
    CHECK(VirtualQueryEx(pi.hProcess, (void *)0x80000000, &m, sizeof m) == sizeof m && m.RegionSize == 0x7FFF0000, "from 80000000: size %lx", (long)m.RegionSize);
#endif
    TerminateProcess(pi.hProcess, 0);
    WaitForSingleObject(pi.hProcess, 5000);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess); CloseHandle(rd); CloseHandle(wr); CloseHandle(si.hStdOutput);
}

static char mem_file[MAX_PATH];
static void set_free(ULONGLONG kb)   /* of 8 GiB; one write of the same length, so that nobody reads half of it */
{
    char t[256];
    int n = snprintf(t, sizeof t, "MemTotal: 8388608 kB\nMemFree: 32768 kB\nMemAvailable: %10llu kB\nBuffers: 0 kB\nCached: 0 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\nCommitted_AS: 1048576 kB\n", kb);
    HANDLE f = CreateFileA(mem_file, GENERIC_WRITE, 7, NULL, OPEN_EXISTING, 0, NULL);
    DWORD w = 0;
    CHECK(f != INVALID_HANDLE_VALUE && WriteFile(f, t, (DWORD)n, &w, NULL) && w == (DWORD)n, "write %s: %lu", mem_file, GetLastError());
    CloseHandle(f);
    MEMORYSTATUSEX ms = { sizeof ms };
    CHECK(GlobalMemoryStatusEx(&ms) && ms.ullAvailPhys == kb * 1024, "GlobalMemoryStatusEx: %llu", ms.ullAvailPhys);
}
static int state(HANDLE h)
{
    BOOL s = 77;
    return QueryMemoryResourceNotification(h, &s) ? s : -1;
}
static BOOL becomes(HANDLE h, DWORD want)   /* the object itself, not the question */
{
    for (int i = 0; i < 400; i++) { if (WaitForSingleObject(h, 0) == want) return TRUE; Sleep(10); }
    return FALSE;
}
static void memory(void)
{
    const ULONGLONG mb = 1024;
    set_free(4096 * mb);
    HANDLE lo = CreateMemoryResourceNotification(LowMemoryResourceNotification), hi = CreateMemoryResourceNotification(HighMemoryResourceNotification);
    HANDLE lo2 = CreateMemoryResourceNotification(LowMemoryResourceNotification);
    CHECK(lo && hi && lo2 && lo != lo2, "create: %lu", GetLastError());
    CHECK(state(lo) == 0 && state(lo2) == 0 && WaitForSingleObject(lo, 0) == WAIT_TIMEOUT, "4 GB free: not low");
    CHECK(CloseHandle(lo2), "close");
    /* Microsoft: low is about 32 MB for 4 GB, at most 64 MB */
    set_free(65 * mb);
    CHECK(state(lo) == 0, "65 MB free of 8 GB: not low yet");
    set_free(63 * mb);
    CHECK(state(lo) == 1, "63 MB free: low at once, for whoever asks");
    CHECK(WaitForSingleObject(lo, 4000) == WAIT_OBJECT_0, "63 MB free: wakes who waits");
    CHECK(state(hi) == 0 && WaitForSingleObject(hi, 0) == WAIT_TIMEOUT, "63 MB free: not much");
    lo2 = CreateMemoryResourceNotification(LowMemoryResourceNotification);
    CHECK(WaitForSingleObject(lo2, 0) == WAIT_OBJECT_0 && state(lo2) == 1, "made while memory is low: signaled");
    set_free(8000 * mb);
    CHECK(state(lo) == 0 && state(lo2) == 0 && state(hi) == 1, "8000 MB free: much, at once");
    CHECK(WaitForSingleObject(hi, 4000) == WAIT_OBJECT_0, "8000 MB free: wakes who waits");
    CHECK(becomes(lo, WAIT_TIMEOUT), "and low is over");
    CHECK(WaitForSingleObject(lo2, 0) == WAIT_TIMEOUT, "for every handle");
    CloseHandle(lo); CloseHandle(lo2);
    SetLastError(0);
    CHECK(state(lo) == -1 && GetLastError() == ERROR_INVALID_HANDLE, "a closed handle: %lu", GetLastError());
    SetLastError(0);
    CHECK(!CreateMemoryResourceNotification((MEMORY_RESOURCE_NOTIFICATION_TYPE)2) && GetLastError() == ERROR_INVALID_PARAMETER, "type 2: %lu", GetLastError());
    CloseHandle(hi);
}

static ULONG_PTR one(void *va)
{
    PSAPI_WORKING_SET_EX_INFORMATION w = { va, { 0 } };
    w.VirtualAttributes.Flags = 0x5555;
    return QueryWorkingSetEx(GetCurrentProcess(), &w, sizeof w) ? w.VirtualAttributes.Flags : ~(ULONG_PTR)0;
}
static void compare(const char *what, PSAPI_WORKING_SET_EX_INFORMATION *w, int n)
{
    CHECK(QueryWorkingSetEx(GetCurrentProcess(), w, (DWORD)(n * sizeof *w)), "%s: %lu", what, GetLastError());
    int bad = 0;
    for (int i = 0; i < n; i++) {
        ULONG_PTR f = one(w[i].VirtualAddress);
        if (f != w[i].VirtualAttributes.Flags && !bad++) CHECK(0, "%s: entry %d (%p): %llx, alone %llx", what, i, w[i].VirtualAddress, (ULONGLONG)w[i].VirtualAttributes.Flags, (ULONGLONG)f);
    }
}
#define PAGES 4096
static PSAPI_WORKING_SET_EX_INFORMATION ws[PAGES];
static int pages_data[8192] = { 1 };
static void pages(void)
{
    char *p = VirtualAlloc(NULL, PAGES * 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    DWORD old;
    CHECK(p != NULL, "VirtualAlloc");
    for (int i = 0; i < PAGES; i++) if (i % 5 && (i < 2000 || i >= 2300)) p[i * 4096] = 1;
    CHECK(VirtualProtect(p + 100 * 4096, 3 * 4096, PAGE_READONLY, &old) && VirtualProtect(p + 200 * 4096, 4096, PAGE_NOACCESS, &old) &&
          VirtualProtect(p + 300 * 4096, 4096, PAGE_READWRITE | PAGE_GUARD, &old) && VirtualFree(p + 1500 * 4096, 7 * 4096, MEM_DECOMMIT), "set-up");
    for (int i = 0; i < PAGES; i++) ws[i].VirtualAddress = p + (SIZE_T)i * 4096 + i % 4096;
    compare("pages in order", ws, PAGES);
    int bad = 0;
    for (int i = 0; i < PAGES; i++) {
        const ULONG_PTR f = ws[i].VirtualAttributes.Flags;
        const BOOL there = i % 5 && (i < 2000 || i >= 2300) && i != 200 && i != 300 && (i < 1500 || i >= 1507);
        const ULONG_PTR want = !there ? 0 : 1 | (ULONG_PTR)(i >= 100 && i < 103 ? PAGE_READONLY : PAGE_READWRITE) << 4;
        const BOOL untouched = i % 5 == 0 || (i >= 2000 && i < 2300);   /* (Linux may give several pages at one touch: then it is there) */
        if (f != want && !(untouched && i != 200 && i != 300 && (i < 1500 || i >= 1507) && f == (1 | (ULONG_PTR)(i >= 100 && i < 103 ? PAGE_READONLY : PAGE_READWRITE) << 4)) && !bad++) CHECK(0, "page %d: %llx, not %llx", i, (ULONGLONG)f, (ULONGLONG)want);
    }
    for (int i = 0; i < PAGES; i++) ws[i].VirtualAddress = p + (SIZE_T)(PAGES - 1 - i) * 4096;
    compare("backwards", ws, PAGES);
    for (int i = 0; i < PAGES; i++) ws[i].VirtualAddress = p + (SIZE_T)(i / 2 * 2) * 4096 + i % 2;
    compare("every second page twice", ws, PAGES);
    /* its end and what lies behind it, address 0, addresses no program has, a file's view, the program itself */
    HANDLE m = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 16 * 4096, NULL);
    char *v = MapViewOfFile(m, FILE_MAP_WRITE, 0, 0, 0);
    CHECK(v != NULL, "view");
    for (int i = 0; v && i < 16; i += 3) v[i * 4096] = 1;
    pages_data[3000] = 2;
    int n = 0;
    for (int i = 0; i < 8; i++) ws[n++].VirtualAddress = p + (SIZE_T)(PAGES - 4 + i) * 4096;
    for (int i = 0; i < 16; i++) ws[n++].VirtualAddress = v + i * 4096;
    for (int i = 0; i < 8; i++) ws[n++].VirtualAddress = (char *)pages_data + i * 4096;
    for (int i = 0; i < 4; i++) ws[n++].VirtualAddress = (void *)(ULONG_PTR)(i * 4096);
    for (int i = 0; i < 4; i++) ws[n++].VirtualAddress = (void *)(~(ULONG_PTR)0 - (3 - i) * 4096);
    compare("mixed", ws, n);
    UnmapViewOfFile(v); CloseHandle(m); VirtualFree(p, 0, MEM_RELEASE);
}
static void count(void)
{
    char *p = VirtualAlloc(NULL, PAGES * 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    for (int i = 0; i < PAGES; i++) { p[i * 4096] = 1; ws[i].VirtualAddress = p + (SIZE_T)i * 4096; }
    CHECK(QueryWorkingSetEx(GetCurrentProcess(), ws, sizeof ws), "QueryWorkingSetEx: %lu", GetLastError());
    int there = 0;
    for (int i = 0; i < PAGES; i++) there += (int)ws[i].VirtualAttributes.Valid;
    CHECK(there == PAGES, "%d pages of %d", there, PAGES);
}

int main(int argc, char **argv)
{
    const char *part = argc > 1 ? argv[1] : "walk";
    if (!strcmp(part, "walk")) walk();
    else if (!strcmp(part, "memory") && argc > 2) { snprintf(mem_file, sizeof mem_file, "%s", argv[2]); memory(); }
    else if (!strcmp(part, "pages")) pages();
    else if (!strcmp(part, "count")) count();
    else return 2;
    if (!fails) printf("VIEW OTHERS %s OK\n", part);
    return fails != 0;
}
