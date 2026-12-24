/*
 * The memory functions at the edges of the address space, and memory that is closed and opened again.
 *   kuser    (CSV-1) KUSER_SHARED_DATA stays read-only whatever the program asks for
 *   codes    (CSV-3, 4, 5, 10, KR2-4) results, errors and outputs as recorded on Windows 11 (vm_edges_1440.inc), in a large-address-aware
 *            copy of this program and in one that is not
 *   open     (CSV-2) PAGE_NOACCESS memory opened again does not take a signal for each page
 *   valid    (CSV-2) QueryWorkingSetEx still tells the pages that were touched from the others
 */
#define PSAPI_VERSION 2
#include <windows.h>
#include <psapi.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf(" (error %lu)\n", GetLastError()); } } while (0)
#define SEED 0xBADC0DEu
#define SAME SEED

typedef LONG NTS;
static NTS (NTAPI *nt_alloc)(HANDLE, void **, ULONG_PTR, SIZE_T *, ULONG, ULONG);
static NTS (NTAPI *nt_free)(HANDLE, void **, SIZE_T *, ULONG);
static NTS (NTAPI *nt_protect)(HANDLE, void **, SIZE_T *, ULONG, ULONG *);
static NTS (NTAPI *nt_query)(HANDLE, const void *, int, void *, SIZE_T, SIZE_T *);
static NTS (NTAPI *nt_map)(HANDLE, HANDLE, void **, ULONG_PTR, SIZE_T, LARGE_INTEGER *, SIZE_T *, int, ULONG, ULONG);
static NTS (NTAPI *nt_unmap)(HANDLE, void *);

static BYTE *volatile fault_at;
static volatile LONG faults;
static LONG CALLBACK skip_store(EXCEPTION_POINTERS *e)
{
    if (e->ExceptionRecord->ExceptionCode != STATUS_ACCESS_VIOLATION || (BYTE *)e->ExceptionRecord->ExceptionInformation[1] != fault_at) return EXCEPTION_CONTINUE_SEARCH;
    faults++;
#ifdef _WIN64
    e->ContextRecord->Rip += 2;
#else
    e->ContextRecord->Eip += 2;
#endif
    return EXCEPTION_CONTINUE_EXECUTION;
}
static __declspec(noinline) void store(BYTE *p, BYTE v) { __asm__ volatile(".byte 0x88, 0x01" : : "a"(v), "c"(p) : "memory"); }

static void test_kuser(void)
{
    BYTE *k = (BYTE *)(ULONG_PTR)0x7FFE0000;
    static const DWORD prot[] = { PAGE_READWRITE, PAGE_NOACCESS, PAGE_EXECUTE_READWRITE, PAGE_READONLY, PAGE_READWRITE | PAGE_GUARD };
    MEMORY_BASIC_INFORMATION m;
    void *h = AddVectoredExceptionHandler(1, skip_store);
    for (int i = 0; i < 5; i++) {
        DWORD old = 0x5555;
        if (prot[i] == PAGE_READONLY) {   /* what the page has: Titania's answer, Windows was not asked (windows-questions-26.md, 56) */
            CHECK(VirtualProtect(k, 0x1000, prot[i], &old) && old == PAGE_READONLY, "old %lx", old);
            old = 0x5555;
            CHECK(VirtualProtect(k + 0x274, 4, prot[i], &old) && old == PAGE_READONLY, "a part: old %lx", old);
            goto unchanged;
        }
        SetLastError(SEED);
        CHECK(!VirtualProtect(k, 0x1000, prot[i], &old) && GetLastError() == ERROR_INVALID_PARAMETER && old == PAGE_NOACCESS, "protection %lx: old %lx", prot[i], old);
        old = 0x5555;
        SetLastError(SEED);
        CHECK(!VirtualProtect(k + 0x274, 4, prot[i], &old) && GetLastError() == ERROR_INVALID_PARAMETER && old == PAGE_NOACCESS, "a part, %lx: old %lx", prot[i], old);
    unchanged:
        CHECK(VirtualQuery(k, &m, sizeof m) == sizeof m && m.State == MEM_COMMIT && m.Protect == PAGE_READONLY && m.AllocationProtect == PAGE_READONLY &&
              m.Type == MEM_PRIVATE && m.RegionSize == 0x1000, "protection %lx: state %lx protect %lx allocation %lx type %lx", prot[i], m.State, m.Protect, m.AllocationProtect, m.Type);
        BYTE was = k[0x274];
        fault_at = k + 0x274; faults = 0;
        store(k + 0x274, (BYTE)~was);
        CHECK(faults == 1 && k[0x274] == was, "protection %lx: a store: %ld faults, %02x to %02x", prot[i], faults, was, k[0x274]);
    }
    SetLastError(SEED);
    CHECK(!VirtualProtect(k, 0x1000, PAGE_READWRITE, NULL) && GetLastError() == ERROR_NOACCESS, "no place for the old protection");
    RemoveVectoredExceptionHandler(h);
}

static const struct { const char *what; DWORD ret, err; const char *out; } rows[] = {
#include "vm_edges_1440.inc"
};
static ULONG_PTR address(const char *n, ULONG_PTR lim)
{
    if (!strncmp(n, "lim", 3)) return lim + (n[3] == '-' ? 0 - (ULONG_PTR)strtoul(n + 4, NULL, 16) : n[3] == '+' ? strtoul(n + 4, NULL, 16) : 0);
    if (!strncmp(n, "top", 3)) return ~(ULONG_PTR)0 - (n[3] ? strtoul(n + 4, NULL, 16) : 0);
    if (!strcmp(n, "max_app")) return lim - 1;
    return (ULONG_PTR)strtoull(n, NULL, 16);
}
static void test_codes(void)
{
    static BYTE big[0x30000];
    HANDLE self = GetCurrentProcess(), sec = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0x20000, NULL);
    SYSTEM_INFO si;
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)((BYTE *)GetModuleHandleW(NULL) + ((IMAGE_DOS_HEADER *)GetModuleHandleW(NULL))->e_lfanew);
    const char *kind = nt->FileHeader.Characteristics & IMAGE_FILE_LARGE_ADDRESS_AWARE ? "laa" : "nolaa";
    int n = 0;
    GetSystemInfo(&si);
    const ULONG_PTR lim = (ULONG_PTR)si.lpMaximumApplicationAddress + 1;
    for (int i = 0; i < (int)(sizeof rows / sizeof *rows); i++) {
        char name[100], fn[64], out[200] = "", *p[6] = { 0 };
        int k = 0;
        strcpy(name, rows[i].what);
        for (char *t = strtok(name, "."); t && k < 6; t = strtok(NULL, ".")) p[k++] = t;
        if (strcmp(p[0], kind)) continue;
        int at = 2;
        strcpy(fn, p[1]);
        if (!strcmp(p[2], "release") || !strcmp(p[2], "decommit") || !strcmp(p[2], "into")) { strcat(fn, "."); strcat(fn, p[2]); at = 3; }
        const BOOL null = !strcmp(p[at], "null");
        const ULONG_PTR a = null ? 0 : address(p[at], lim);
        const char *zn = p[at + 1] ? p[at + 1] : "0";
        const SIZE_T z = null ? address(zn, lim) : !strcmp(zn, "wrap") ? (SIZE_T)0 - a : !strcmp(zn, "max") ? ~(SIZE_T)0 : strtoul(zn, NULL, 16);
        const DWORD type = p[at + 2] && *p[at + 2] == 'c' ? MEM_COMMIT : MEM_RESERVE, prot = null ? PAGE_NOACCESS : PAGE_READWRITE;
        void *A = (void *)a, *b = A, *r;
        SIZE_T zz = z, got = 0x5555, zero = 0;
        DWORD old = 0x5555, ret, err;
        MEMORY_BASIC_INFORMATION m;
        n++;
        SetLastError(SEED);
#define PLACE(call, undo) do { r = call; err = GetLastError(); ret = r != NULL; if (r) undo; if (!null) sprintf(out, "at=%s", !r ? "-" : r == A ? "asked" : "rounded"); } while (0)
#define CALL(call) do { ret = (DWORD)(call); err = GetLastError(); } while (0)
        if (!strcmp(fn, "VirtualAlloc")) PLACE(VirtualAlloc(A, z, type, prot), VirtualFree(r, 0, MEM_RELEASE));
        else if (!strcmp(fn, "MapViewOfFileEx")) PLACE(MapViewOfFileEx(sec, FILE_MAP_WRITE, 0, 0, z, A), UnmapViewOfFile(r));
        else if (!strcmp(fn, "NtAllocateVirtualMemory")) {
            CALL(nt_alloc(self, &b, 0, &zz, type, prot));
            if (!null) sprintf(out, "base=%s size=%s", b == A ? "asked" : "changed", zz == z ? "asked" : "changed");
            if (!ret) nt_free(self, &b, &zero, MEM_RELEASE);
        } else if (!strcmp(fn, "NtMapViewOfSection")) {
            CALL(nt_map(sec, self, &b, 0, 0, NULL, &zz, 1, 0, PAGE_READWRITE));
            sprintf(out, "base=%s size=%s", b == A ? "asked" : "changed", zz == z ? "asked" : zz == 0x20000 ? "20000" : "other");
            if (!ret) nt_unmap(self, b);
        } else if (!strcmp(fn, "VirtualLock")) { CALL(VirtualLock(A, z)); if (ret) VirtualUnlock(A, z); }
        else if (!strcmp(fn, "VirtualUnlock")) CALL(VirtualUnlock(A, z));
        else if (!strcmp(fn, "VirtualProtect")) { CALL(VirtualProtect(A, z, PAGE_READWRITE, &old)); sprintf(out, "old=%lX", old); }
        else if (!strcmp(fn, "NtProtectVirtualMemory")) {
            CALL(nt_protect(self, &b, &zz, PAGE_READWRITE, &old));
            sprintf(out, "old=%lX base=%s size=%s", old, b == A ? "asked" : "changed", zz == z ? "asked" : "changed");
        } else if (!strcmp(fn, "VirtualFree.release")) CALL(VirtualFree(A, z, MEM_RELEASE));
        else if (!strcmp(fn, "VirtualFree.decommit")) CALL(VirtualFree(A, z, MEM_DECOMMIT));
        else if (!strcmp(fn, "NtFreeVirtualMemory")) CALL(nt_free(self, &b, &zz, MEM_RELEASE));
        else if (!strcmp(fn, "ReadProcessMemory")) { CALL(ReadProcessMemory(self, A, big, z, &got)); sprintf(out, "read=%llX", (unsigned long long)got); }
        else if (!strcmp(fn, "ReadProcessMemory.into")) { CALL(ReadProcessMemory(self, big, A, z, &got)); sprintf(out, "read=%llX", (unsigned long long)got); }
        else if (!strcmp(fn, "WriteProcessMemory")) { CALL(WriteProcessMemory(self, A, big, z, &got)); sprintf(out, "written=%llX", (unsigned long long)got); }
        else if (!strcmp(fn, "NtQueryVirtualMemory")) {
            CALL(nt_query(self, A, 0, &m, sizeof m, NULL));
            if (!ret) sprintf(out, "base=%p alloc=%p size=%llX state=%lX protect=%lX allocprotect=%lX type=%lX", m.BaseAddress, m.AllocationBase,
                              (unsigned long long)m.RegionSize, m.State, m.Protect, m.AllocationProtect, m.Type);
        } else { CHECK(0, "%s: no such function", rows[i].what); continue; }
        if (ret != rows[i].ret || err != rows[i].err || strcmp(out, rows[i].out)) {
            if (++fails <= 40) printf("FAIL %s: %lx %lu %s, Windows %lx %lu %s\n", rows[i].what, ret, err == SEED ? 0 : err, out,
                                      rows[i].ret, rows[i].err == SEED ? 0 : rows[i].err, rows[i].out);
        }
    }
    printf("%s: %d rows, %d differ\n", kind, n, fails);
    CHECK(n > 100, "%d rows", n);
    CloseHandle(sec);
}
/* this program with the other value of the large-address-aware bit, so that both kinds run whatever the linker did */
static void other_kind(const char *mode)
{
    WCHAR me[MAX_PATH], tmp[MAX_PATH], file[MAX_PATH + 40], line[MAX_PATH + 80];
    GetModuleFileNameW(NULL, me, MAX_PATH);
    GetTempPathW(MAX_PATH, tmp);
    swprintf(file, MAX_PATH + 40, L"%lsvm_edges_%lu.exe", tmp, GetCurrentProcessId());
    DWORD pe = 0, n; WORD flags = 0, code;
    HANDLE f = CopyFileW(me, file, FALSE) ? CreateFileW(file, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL) : INVALID_HANDLE_VALUE;
    SetFilePointer(f, 60, NULL, FILE_BEGIN); ReadFile(f, &pe, 4, &n, NULL);
    SetFilePointer(f, pe + 22, NULL, FILE_BEGIN); ReadFile(f, &flags, 2, &n, NULL);
    flags ^= IMAGE_FILE_LARGE_ADDRESS_AWARE;
    SetFilePointer(f, pe + 22, NULL, FILE_BEGIN);
    CHECK(WriteFile(f, &flags, 2, &n, NULL) && n == 2, "the copy");
    CloseHandle(f);
    STARTUPINFOW si = { .cb = sizeof si };
    PROCESS_INFORMATION pi;
    DWORD ended = 99;
    swprintf(line, MAX_PATH + 80, L"\"%ls\" %hs child", file, mode);
    fflush(stdout);
    code = (WORD)CreateProcessW(file, line, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    CHECK(code, "CreateProcess");
    if (code) { WaitForSingleObject(pi.hProcess, INFINITE); GetExitCodeProcess(pi.hProcess, &ended); CloseHandle(pi.hThread); CloseHandle(pi.hProcess); }
    CHECK(ended == 0, "the copy ended with %lu", ended);
    DeleteFileW(file);
}

#define PAGE 4096
#define UNIT 0x10000
/* the access the host gives to the first and the last page of a unit, from its own list: "rw" or "--" each */
static void host_access(BYTE *p, char out[5])
{
    char l[600];
    unsigned long long lo, hi;
    FILE *f = fopen("Z:\\proc\\self\\maps", "r");
    strcpy(out, "????");
    CHECK(f != NULL, "/proc/self/maps");
    while (f && fgets(l, sizeof l, f)) {
        char perm[5];
        if (sscanf(l, "%llx-%llx %4s", &lo, &hi, perm) != 3) continue;
        for (int i = 0; i < 2; i++) if ((ULONG_PTR)p + (i ? UNIT - PAGE : 0) >= lo && (ULONG_PTR)p + (i ? UNIT - PAGE : 0) < hi) memcpy(out + 2 * i, perm, 2);
    }
    if (f) fclose(f);
}
static BOOL valid(void *p)
{
    PSAPI_WORKING_SET_EX_INFORMATION w = { p, { 0 } };
    CHECK(QueryWorkingSetEx(GetCurrentProcess(), &w, sizeof w), "QueryWorkingSetEx");
    return w.VirtualAttributes.Valid;
}
static void close_and_open(BYTE *p)
{
    DWORD old;
    CHECK(VirtualProtect(p, UNIT, PAGE_NOACCESS, &old) && old == PAGE_READWRITE, "close: %lx", old);
    CHECK(VirtualProtect(p, UNIT, PAGE_READWRITE, &old) && old == PAGE_NOACCESS, "open: %lx", old);
}
static void test_open(void)
{
    char acc[5];
    DWORD old;
    /* memory that nobody has touched yet: open at once */
    BYTE *f = VirtualAlloc(NULL, UNIT, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    CHECK(f && VirtualProtect(f, UNIT, PAGE_READWRITE, &old) && old == PAGE_NOACCESS, "open new memory");
    host_access(f, acc);
    CHECK(!strcmp(acc, "rwrw"), "new memory, opened: %s", acc);
    /* memory in use, closed and opened: a program that does it again and again and never asks for its working set gets the unit with its
     * first touch, contents and all, and the neighbours stay as they are */
    BYTE *p = VirtualAlloc(NULL, 3 * UNIT, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    for (int i = 0; i < 3 * UNIT; i += 64) p[i] = (BYTE)(i >> 6 ^ i >> 12);
    BYTE *q = p + UNIT;
    for (int r = 0; r < 8; r++) {
        close_and_open(q);
        for (int i = 0; i < UNIT; i += PAGE) CHECK(q[i] == (BYTE)((UNIT + i) >> 6 ^ (UNIT + i) >> 12), "round %d: page %d", r, i / PAGE);
    }
    CHECK(VirtualProtect(p, UNIT, PAGE_NOACCESS, &old) && VirtualProtect(p, UNIT, PAGE_READWRITE, &old), "the unit before");
    close_and_open(q);
    host_access(q, acc);
    CHECK(!strcmp(acc, "----"), "in use, opened, not touched: %s", acc);
    (void)*(volatile BYTE *)(q + 5 * PAGE);
    host_access(q, acc);
    CHECK(!strcmp(acc, "rwrw"), "in use, opened, page 5 touched: %s", acc);
    host_access(p, acc);
    CHECK(!strcmp(acc, "----"), "the unit before: %s", acc);
    /* part of it closed again: the touch of another page leaves that closed */
    close_and_open(q);
    CHECK(VirtualProtect(q + 8 * PAGE, PAGE, PAGE_NOACCESS, &old) && VirtualProtect(q + 9 * PAGE, PAGE, PAGE_READONLY, &old), "two pages");
    q[0] = 1;
    void *h = AddVectoredExceptionHandler(1, skip_store);
    for (int i = 7; i <= 10; i++) {
        fault_at = q + i * PAGE; faults = 0;
        store(q + i * PAGE, 7);
        CHECK(faults == (i == 8 || i == 9), "page %d: %ld faults", i, faults);
    }
    RemoveVectoredExceptionHandler(h);
    for (int i = 0; i < 3 * UNIT; i += 64) {
        const int pg = i / PAGE - UNIT / PAGE;
        if (pg == 8 || (!(i % PAGE) && (pg == 0 || pg == 7 || pg == 10))) continue;
        if (p[i] != (BYTE)(i >> 6 ^ i >> 12)) { CHECK(0, "the byte at %x", i); break; }
    }
    /* what the program asks from now on is exact */
    VirtualProtect(q + 8 * PAGE, 2 * PAGE, PAGE_READWRITE, &old);
    CHECK(valid(q), "a page in use");
    close_and_open(q);
    (void)*(volatile BYTE *)(q + 5 * PAGE);
    for (int i = 0; i < 16; i++) CHECK(valid(q + i * PAGE) == (i == 5), "after the first question: page %d", i);
    VirtualFree(p, 0, MEM_RELEASE);
    VirtualFree(f, 0, MEM_RELEASE);
}
static void test_valid(void)
{
    DWORD old;
    BYTE *f = VirtualAlloc(NULL, UNIT, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    CHECK(VirtualProtect(f, UNIT, PAGE_READWRITE, &old), "open");
    for (int i = 0; i < 16; i++) CHECK(!valid(f + i * PAGE), "new memory: page %d", i);
    f[3 * PAGE] = 1;
    CHECK(valid(f + 3 * PAGE), "new memory, touched");
    /* a program that asks is told of each page, also after many rounds */
    BYTE *p = VirtualAlloc(NULL, UNIT, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    memset(p, 0x5A, UNIT);
    for (int r = 0; r < 12; r++) {
        close_and_open(p);
        for (int i = 0; i < 16; i++) CHECK(!valid(p + i * PAGE), "round %d, not touched: page %d", r, i);
        for (int i = r % 2; i < 16; i += 2) CHECK(p[i * PAGE] == 0x5A, "round %d: contents", r);
        for (int i = 0; i < 16; i++) CHECK(valid(p + i * PAGE) == (i % 2 == r % 2), "round %d: page %d", r, i);
    }
    VirtualFree(p, 0, MEM_RELEASE);
    VirtualFree(f, 0, MEM_RELEASE);
}
/* (for a count of instructions and cycles) n times: size bytes closed, opened, each page touched; how 1: reserved and committed closed each time */
static int cost(int n, SIZE_T size, int how)
{
    DWORD old;
    BYTE *p = VirtualAlloc(NULL, size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    memset(p, 1, size);
    LARGE_INTEGER t0, t1, fr;
    QueryPerformanceFrequency(&fr); QueryPerformanceCounter(&t0);
    const unsigned long long c0 = __builtin_ia32_rdtsc();
    for (int i = 0; i < n; i++) {
        if (how) { VirtualFree(p, 0, MEM_RELEASE); p = VirtualAlloc(NULL, size, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS); }
        else VirtualProtect(p, size, PAGE_NOACCESS, &old);
        VirtualProtect(p, size, PAGE_READWRITE, &old);
        for (SIZE_T k = 0; k < size; k += PAGE) p[k]++;
    }
    const unsigned long long c1 = __builtin_ia32_rdtsc();
    QueryPerformanceCounter(&t1);
    printf("%d rounds of %lx bytes, %s: %llu cycles each\n", n, (unsigned long)size, how ? "new" : "in use", n ? (c1 - c0) / n : 0);
    return 0;
}

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "";
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    setvbuf(stdout, NULL, _IONBF, 0);
    nt_alloc = (void *)GetProcAddress(nt, "NtAllocateVirtualMemory"); nt_free = (void *)GetProcAddress(nt, "NtFreeVirtualMemory");
    nt_protect = (void *)GetProcAddress(nt, "NtProtectVirtualMemory"); nt_query = (void *)GetProcAddress(nt, "NtQueryVirtualMemory");
    nt_map = (void *)GetProcAddress(nt, "NtMapViewOfSection"); nt_unmap = (void *)GetProcAddress(nt, "NtUnmapViewOfSection");
    if (!strcmp(mode, "cost") && argc > 4) return cost(atoi(argv[2]), strtoul(argv[3], NULL, 16), atoi(argv[4]));
    if (!strcmp(mode, "kuser")) test_kuser();
    else if (!strcmp(mode, "codes")) { test_codes(); if (argc < 3) other_kind(mode); }
    else if (!strcmp(mode, "open")) test_open();
    else if (!strcmp(mode, "valid")) test_valid();
    else { printf("FAIL: mode %s\n", mode); return 2; }
    if (fails) { printf("FAIL: %d checks\n", fails); return 1; }
    if (argc < 3) printf("VM EDGES %s OK\n", mode);
    return 0;
}
