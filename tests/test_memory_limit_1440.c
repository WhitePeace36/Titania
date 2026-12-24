/*
 * The memory of a program and of the runtime at the limit of the address space.
 *   above    (VWC-3)  ReadProcessMemory and WriteProcessMemory do not reach the runtime's own memory above a 32-bit program's limit
 *   full     (MSGQ-6, I32-7) a 32-bit program that has used up its address space goes on and ends with its own exit code
 *   modules  (W32-2)  dbghelp's addresses in a large-address-aware 32-bit program, modules above 2 GiB
 *   notify   (ANTI-2) memory resource notifications with 16 GB, as recorded, and the thread that looks ends with the last handle
 *   protect  (VME-1)  VirtualProtect of one page to a protection and back, for a count of instructions; copy: ReadProcessMemory and WriteProcessMemory
 */
#include <windows.h>
#include <dbghelp.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#define TT_BITS ((int)sizeof(void *) * 8)
static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf(" (error %lu)\n", GetLastError()); } } while (0)
#define SEED 0xBADC0DEu
typedef LONG (NTAPI *nt_copy_t)(HANDLE, void *, void *, SIZE_T, SIZE_T *);

static BOOL is_laa(void)
{
    BYTE *me = (BYTE *)GetModuleHandleW(NULL);
    return (((IMAGE_NT_HEADERS *)(me + ((IMAGE_DOS_HEADER *)me)->e_lfanew))->FileHeader.Characteristics & IMAGE_FILE_LARGE_ADDRESS_AWARE) != 0;
}
/* this program again, large-address-aware or not, whatever the linker did; its exit code */
static DWORD run_as(BOOL laa, const char *args)
{
    WCHAR me[MAX_PATH], tmp[MAX_PATH], file[MAX_PATH + 40], line[MAX_PATH + 120];
    DWORD pe = 0, n, ended = 99;
    WORD flags = 0;
    GetModuleFileNameW(NULL, me, MAX_PATH);
    GetTempPathW(MAX_PATH, tmp);
    swprintf(file, MAX_PATH + 40, L"%lslimit_%lu.exe", tmp, GetCurrentProcessId());
    HANDLE f = CopyFileW(me, file, FALSE) ? CreateFileW(file, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL) : INVALID_HANDLE_VALUE;
    SetFilePointer(f, 60, NULL, FILE_BEGIN); ReadFile(f, &pe, 4, &n, NULL);
    SetFilePointer(f, pe + 22, NULL, FILE_BEGIN); ReadFile(f, &flags, 2, &n, NULL);
    flags = (WORD)((flags & ~IMAGE_FILE_LARGE_ADDRESS_AWARE) | (laa ? IMAGE_FILE_LARGE_ADDRESS_AWARE : 0));
    SetFilePointer(f, pe + 22, NULL, FILE_BEGIN);
    CHECK(WriteFile(f, &flags, 2, &n, NULL) && n == 2, "the copy");
    CloseHandle(f);
    STARTUPINFOW si = { .cb = sizeof si };
    PROCESS_INFORMATION pi;
    swprintf(line, MAX_PATH + 120, L"\"%ls\" %hs", file, args);
    BOOL ok = CreateProcessW(file, line, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcess");
    if (ok) { WaitForSingleObject(pi.hProcess, INFINITE); GetExitCodeProcess(pi.hProcess, &ended); CloseHandle(pi.hThread); CloseHandle(pi.hProcess); }
    DeleteFileW(file);
    return ended;
}

/* ---- above: the host stack of the first thread, from the process's own list */
static ULONG_PTR host_stack(void)
{
    char l[600];
    unsigned long long lo = 0, hi;
    FILE *f = fopen("Z:\\proc\\self\\maps", "r");
    while (f && fgets(l, sizeof l, f)) if (strstr(l, "[stack]") && sscanf(l, "%llx-%llx", &lo, &hi) == 2) break; else lo = 0;
    if (f) fclose(f);
    return (ULONG_PTR)lo;
}
static void raw_bytes(ULONG_PTR at, BYTE *b, DWORD n)   /* what is really there */
{
    HANDLE f = CreateFileW(L"Z:\\proc\\self\\mem", GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    LARGE_INTEGER o = { .QuadPart = (LONGLONG)(ULONGLONG)at };
    DWORD got = 0;
    CHECK(f != INVALID_HANDLE_VALUE && SetFilePointerEx(f, o, NULL, FILE_BEGIN) && ReadFile(f, b, n, &got, NULL) && got == n, "/proc/self/mem");
    CloseHandle(f);
}
static void test_above(void)
{
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    const ULONG_PTR lim = (ULONG_PTR)si.lpMaximumApplicationAddress + 1;
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    nt_copy_t nt_read = (nt_copy_t)(void *)GetProcAddress(nt, "NtReadVirtualMemory"), nt_write = (nt_copy_t)(void *)GetProcAddress(nt, "NtWriteVirtualMemory");
    HANDLE self = GetCurrentProcess(), real = OpenProcess(PROCESS_ALL_ACCESS, FALSE, GetCurrentProcessId());
#ifdef _WIN64
    const DWORD read_err = ERROR_NOACCESS, write_err = ERROR_INVALID_PARAMETER;   /* sweep111 q1440.vm.laa.*.lim+10000 */
    void *at = (void *)(lim + 0x10000);
#else
    const DWORD read_err = ERROR_PARTIAL_COPY, write_err = ERROR_NOACCESS;        /* sweep111 q1440.vm.nolaa.*.{80000000,FFFD0000,FFFE0000} */
    BYTE before[16], after[16];
    void *at = (void *)host_stack();
    CHECK((ULONG_PTR)at > lim, "the host stack is at %p", at);
    raw_bytes((ULONG_PTR)at, before, 16);
#endif
    BYTE mine[16], big[1024];
    for (int i = 0; i < 2; i++) {
        HANDLE p = i ? real : self;
        for (int z = 0; z < 2; z++) {
            const SIZE_T n = z ? 1024 : 16;
            SIZE_T got = 0x5555;
            memset(mine, 0xA5, 16); memset(big, 0xA5, 1024);
            BYTE *b = z ? big : mine;
            SetLastError(SEED);
            CHECK(!WriteProcessMemory(p, at, b, n, &got) && GetLastError() == write_err && got == 0x5555, "write %Ix there: %Ix", n, got);
            SetLastError(SEED);
            CHECK(!ReadProcessMemory(p, b, at, n, &got) && GetLastError() == read_err && got == 0, "read %Ix into it: %Ix", n, got);
            SetLastError(SEED); got = 0x5555;
            CHECK(!ReadProcessMemory(p, at, b, n, &got) && GetLastError() == read_err && got == 0, "read %Ix from there: %Ix", n, got);
            CHECK(!WriteProcessMemory(p, b, at, n, &got), "write %Ix from there", n);
            CHECK(nt_write(p, at, b, n, &got) < 0, "NtWriteVirtualMemory there");
            CHECK(nt_read(p, b, at, n, &got) < 0, "NtReadVirtualMemory into it");
            CHECK(nt_write(p, b, at, n, &got) < 0, "NtWriteVirtualMemory from there");
            CHECK(nt_read(p, at, b, n, &got) < 0, "NtReadVirtualMemory from there");
            for (SIZE_T k = 0; k < n; k++) if (b[k] != 0xA5) { CHECK(0, "byte %Ix of ours is %02x", k, b[k]); break; }
        }
    }
#ifndef _WIN64
    raw_bytes((ULONG_PTR)at, after, 16);
    CHECK(!memcmp(before, after, 16), "the runtime's stack was written: %02x", after[0]);
#endif
    /* what is the program's works as before, up to its last byte */
    BYTE *p = VirtualAlloc(NULL, 0x2000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE), *q = VirtualAlloc(NULL, 0x2000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    SIZE_T got = 0;
    memset(p, 0x3C, 0x2000);
    CHECK(WriteProcessMemory(self, q, p, 0x2000, &got) && got == 0x2000 && q[0x1FFF] == 0x3C, "write: %Ix", got);
    memset(q, 0, 0x2000);
    CHECK(ReadProcessMemory(self, p, q, 0x2000, &got) && got == 0x2000 && q[0x1FFF] == 0x3C, "read: %Ix", got);
    CloseHandle(real);
}

/* ---- full */
static BYTE *taken[70000];
static int ntaken;
static void *taken_too[40000];   /* (what the runtime gave back to malloc in between) */
static void take_all(void)
{
    for (SIZE_T z = 16u << 20; z >= 0x10000; z /= 2)
        while (ntaken < 70000) { BYTE *p = VirtualAlloc(NULL, z, MEM_RESERVE, PAGE_NOACCESS); if (!p) break; taken[ntaken++] = p; }
    SetLastError(SEED);
    CHECK(!VirtualAlloc(NULL, 0x10000, MEM_RESERVE, PAGE_NOACCESS) && GetLastError() == ERROR_NOT_ENOUGH_MEMORY, "after %d pieces", ntaken);
}
static void give_all(void) { while (ntaken) VirtualFree(taken[--ntaken], 0, MEM_RELEASE); }
#define THREADS 12
static HANDLE ready[THREADS], go;
static DWORD tid[THREADS];
static volatile LONG seen, sent;
static DWORD CALLBACK reader(void *a)
{
    MSG m;
    PeekMessageW(&m, NULL, 0, 0, PM_NOREMOVE);
    SetEvent(ready[(INT_PTR)a]);
    WaitForSingleObject(go, INFINITE);
    while (GetMessageW(&m, NULL, 0, 0) > 0) { if (m.message == WM_APP) InterlockedIncrement(&seen); else if (m.message == WM_APP + 1) break; }
    return 0;
}
/* what makes the runtime keep something for each call: messages that wait, atoms with long names (4 MB in all) */
static void post_all(int rounds)
{
    for (int i = 0; i < rounds; i++) for (int t = 0; t < THREADS; t++) if (PostThreadMessageW(tid[t], WM_APP, i, t)) sent++;
}
static ATOM atoms[8000];
static int name_all(void)
{
    int made = 0;
    WCHAR w[256];
    for (int i = 0; i < 255; i++) w[i] = L'a';
    w[255] = 0;
    for (int i = 0; i < 8000; i++) { for (int k = 0, v = i; k < 5; k++, v /= 10) w[k] = (WCHAR)(L'0' + v % 10); made += (atoms[i] = AddAtomW(w)) != 0; }
    return made;
}
static BOOL names_there(void)
{
    WCHAR w[256];
    for (int i = 0; i < 8000; i++) if (atoms[i] && (GetAtomNameW(atoms[i], w, 256) != 255 || w[0] != L'0' + i % 10 || w[254] != L'a')) return FALSE;
    return TRUE;
}
/* MLV-1: what the runtime's reserve gave back is ordinary memory for whoever gets it next, a new thread's TEB here */
static HANDLE all_run;
static volatile LONG nteb, nhidden;
static DWORD CALLBACK own_teb(void *a)
{
    MEMORY_BASIC_INFORMATION m = { 0 };
    (void)a;
    if (!VirtualQuery(NtCurrentTeb(), &m, sizeof m) || m.State != MEM_COMMIT) InterlockedIncrement(&nhidden);
    InterlockedIncrement(&nteb);
    WaitForSingleObject(all_run, INFINITE);   /* (all of them at once: each has its own place) */
    return 0;
}
static void test_tebs(void)
{
    HANDLE th[40];
    all_run = CreateEventW(NULL, TRUE, FALSE, NULL);
    for (int i = 0; i < 40; i++) { th[i] = CreateThread(NULL, 0, own_teb, NULL, 0, NULL); CHECK(th[i] != NULL, "thread %d", i); }
    SetEvent(all_run);
    for (int i = 0; i < 40; i++) if (th[i]) { WaitForSingleObject(th[i], INFINITE); CloseHandle(th[i]); }
    CloseHandle(all_run);
    CHECK(nteb == 40 && !nhidden, "VirtualQuery does not find the own TEB in %ld of %ld threads", nhidden, nteb);
}
static void test_full(void)
{
    HANDLE th[THREADS];
    go = CreateEventW(NULL, TRUE, FALSE, NULL);
    for (INT_PTR t = 0; t < THREADS; t++) { ready[t] = CreateEventW(NULL, FALSE, FALSE, NULL); th[t] = CreateThread(NULL, 0, reader, (void *)t, 0, &tid[t]); WaitForSingleObject(ready[t], INFINITE); }
    take_all();
    post_all(1500);
    CHECK(sent > 0, "no message could be sent");
    CHECK(name_all() > 0 && names_there(), "the first atoms");
    SetLastError(SEED);
    CHECK(!VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE) && GetLastError() == ERROR_NOT_ENOUGH_MEMORY, "the next VirtualAlloc");
    DWORD old;
    CHECK(VirtualAlloc(taken[0], 0x1000, MEM_COMMIT, PAGE_READWRITE) && (*taken[0] = 1, VirtualProtect(taken[0], 0x1000, PAGE_READONLY, &old)), "reserved memory can still be used");
    /* memory given back can be had again */
    give_all();
    test_tebs();
    BYTE *p = VirtualAlloc(NULL, 16u << 20, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(p != NULL, "after the program gave everything back");
    if (p) { p[0] = 1; VirtualFree(p, 0, MEM_RELEASE); }
    /* and once more, as the reserve is whole again */
    take_all();
    post_all(1500);
    for (int i = 0; i < 8000; i++) DeleteAtom(atoms[i]);
    for (int i = 0; i < 40000; i++) taken_too[i] = HeapAlloc(GetProcessHeap(), 0, 1000);
    CHECK(name_all() > 0 && names_there(), "the second atoms");
    SetEvent(go);
    for (int t = 0; t < THREADS; t++) while (!PostThreadMessageW(tid[t], WM_APP + 1, 0, 0)) Sleep(1);
    CHECK(WaitForMultipleObjects(THREADS, th, TRUE, 10000) == WAIT_OBJECT_0, "the threads");
    CHECK(seen == sent, "%ld messages of %ld", seen, sent);
    /* it ends with everything in use (I32-7) */
}

/* ---- modules */
static int nmod, nhigh, nbad;
static DWORD64 high_base;
static BOOL CALLBACK on_module(PCSTR name, DWORD64 base, ULONG size, PVOID ctx)
{
    (void)size; (void)ctx;
    nmod++;
    if (base > (ULONG_PTR)-1) { if (!nbad++) printf("%s at %llx\n", name, (unsigned long long)base); }
    else if (base >= 0x80000000u && ((IMAGE_DOS_HEADER *)(ULONG_PTR)base)->e_magic == IMAGE_DOS_SIGNATURE) { nhigh++; high_base = base; }
    return TRUE;
}
static void test_modules(void)
{
    HANDLE self = GetCurrentProcess();
    LoadLibraryA("winmm.dll");
    CHECK(EnumerateLoadedModules64(self, on_module, NULL), "EnumerateLoadedModules64");
    CHECK(nmod > 3 && !nbad, "%d modules, %d wrong", nmod, nbad);
    CHECK(SymInitialize(self, NULL, TRUE), "SymInitialize");
    int high = 0;
    static const char *const names[][2] = { { "ntdll.dll", "NtClose" }, { "kernel32.dll", "CreateFileW" }, { "user32.dll", "GetMessageW" }, { "winmm.dll", "timeGetTime" }, { "dbghelp.dll", "SymInitialize" } };
    for (int i = 0; i < 5; i++) {
        HMODULE m = LoadLibraryA(names[i][0]);
        const DWORD64 b = (ULONG_PTR)m, f = (ULONG_PTR)GetProcAddress(m, names[i][1]);
        char buf[sizeof(SYMBOL_INFO) + 256] = { 0 };
        SYMBOL_INFO *s = (SYMBOL_INFO *)buf;
        s->SizeOfStruct = sizeof *s; s->MaxNameLen = 255;
        high += b >= 0x80000000u;
        CHECK(SymGetModuleBase64(self, b + 0x1000) == b, "%s is at %llx, not %llx", names[i][0], (unsigned long long)b, (unsigned long long)SymGetModuleBase64(self, b + 0x1000));
        CHECK(SymFromAddr(self, f, NULL, s) && s->ModBase == b && s->Address == f, "%s: %s at %llx of %llx", names[i][1], s->Name, (unsigned long long)s->Address, (unsigned long long)s->ModBase);
        memset(buf, 0, sizeof buf); s->SizeOfStruct = sizeof *s; s->MaxNameLen = 255;
        char q[80]; snprintf(q, sizeof q, "%.*s!%s", (int)strcspn(names[i][0], "."), names[i][0], names[i][1]);
        CHECK(SymFromName(self, q, s) && s->ModBase == b && s->Address == f, "%s at %llx of %llx, not %llx", q, (unsigned long long)s->Address, (unsigned long long)s->ModBase, (unsigned long long)f);
    }
    CHECK(high > 0, "no module above 2 GB: nothing was tested");
    SymCleanup(self);
    /* a minidump has the same addresses */
    WCHAR tmp[MAX_PATH], file[MAX_PATH + 40];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(file, MAX_PATH + 40, L"%lslimit_%lu.dmp", tmp, GetCurrentProcessId());
    HANDLE f = CreateFileW(file, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(MiniDumpWriteDump(self, GetCurrentProcessId(), f, MiniDumpNormal, NULL, NULL, NULL), "MiniDumpWriteDump");
    HANDLE map = CreateFileMappingW(f, NULL, PAGE_READONLY, 0, 0, NULL);
    BYTE *d = map ? MapViewOfFile(map, FILE_MAP_READ, 0, 0, 0) : NULL;
    MINIDUMP_DIRECTORY *dir;
    void *str; ULONG sz;
    CHECK(d && MiniDumpReadDumpStream(d, ModuleListStream, &dir, &str, &sz), "the modules");
    MINIDUMP_MODULE_LIST *ml = str;
    BOOL found = FALSE;
    for (ULONG i = 0; i < ml->NumberOfModules; i++) {
        CHECK(ml->Modules[i].BaseOfImage <= (ULONG_PTR)-1, "a module at %llx", (unsigned long long)ml->Modules[i].BaseOfImage);
        found |= ml->Modules[i].BaseOfImage == (ULONG_PTR)GetModuleHandleA("ntdll.dll");
    }
    CHECK(found, "ntdll is not in the dump");
    CHECK(MiniDumpReadDumpStream(d, ThreadListStream, &dir, &str, &sz), "the threads");
    MINIDUMP_THREAD_LIST *tl = str;
    found = FALSE;
    for (ULONG i = 0; i < tl->NumberOfThreads; i++) if (tl->Threads[i].ThreadId == GetCurrentThreadId()) { found = TRUE; CHECK(tl->Threads[i].Teb == (ULONG_PTR)NtCurrentTeb(), "TEB %llx, not %p", (unsigned long long)tl->Threads[i].Teb, NtCurrentTeb()); }
    CHECK(found, "this thread is not in the dump");
    UnmapViewOfFile(d); CloseHandle(map); CloseHandle(f);
}

/* ---- notify */
static void set_free(const char *file, ULONGLONG mb)   /* of 16 GB; one write of the same length */
{
    char t[256];
    int n = snprintf(t, sizeof t, "MemTotal: 16777216 kB\nMemFree: 32768 kB\nMemAvailable: %10llu kB\nBuffers: 0 kB\nCached: 0 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\nCommitted_AS: 1048576 kB\n", mb * 1024);
    HANDLE f = CreateFileA(file, GENERIC_WRITE, 7, NULL, OPEN_EXISTING, 0, NULL);
    DWORD w = 0;
    CHECK(f != INVALID_HANDLE_VALUE && WriteFile(f, t, (DWORD)n, &w, NULL) && w == (DWORD)n, "write %s", file);
    CloseHandle(f);
    MEMORYSTATUSEX ms = { sizeof ms };
    CHECK(GlobalMemoryStatusEx(&ms) && ms.ullAvailPhys == mb << 20, "GlobalMemoryStatusEx: %llu", ms.ullAvailPhys);
}
static int host_threads(void)
{
    WIN32_FIND_DATAA d;
    int n = 0;
    HANDLE f = FindFirstFileA("Z:\\proc\\self\\task\\*", &d);
    if (f == INVALID_HANDLE_VALUE) return -1;
    do n += d.cFileName[0] != '.'; while (FindNextFileA(f, &d));
    FindClose(f);
    return n;
}
static int state(HANDLE h) { BOOL s = 77; return QueryMemoryResourceNotification(h, &s) ? s : -1; }
static void test_notify(const char *file)
{
    set_free(file, 1200);
    host_threads();
    const int n0 = host_threads();
    HANDLE hi = CreateMemoryResourceNotification(HighMemoryResourceNotification), lo = CreateMemoryResourceNotification(LowMemoryResourceNotification);
    CHECK(hi && lo && state(hi) == 0 && WaitForSingleObject(hi, 0) == WAIT_TIMEOUT, "1200 MB of 16 GB free: not much");
    CHECK(n0 > 0 && host_threads() == n0 + 1, "one thread that looks: %d, before %d", host_threads(), n0);
    set_free(file, 1300);
    CHECK(state(hi) == 1, "1300 MB of 16 GB free: much");
    CHECK(WaitForSingleObject(hi, 3000) == WAIT_OBJECT_0, "and it wakes who waits");
    set_free(file, 700);
    CHECK(state(lo) == 0 && state(hi) == 0, "700 MB of 16 GB free: neither");
    CloseHandle(hi);
    CHECK(WaitForSingleObject(lo, 0) == WAIT_TIMEOUT, "not low");
    CloseHandle(lo);
    int left = 0;
    for (int i = 0; i < 300 && (left = host_threads()) != n0; i++) Sleep(10);
    CHECK(left == n0, "%d threads after the last handle, before the first %d", left, n0);
    /* a new one after that is right at once, and looks again */
    set_free(file, 8000);
    hi = CreateMemoryResourceNotification(HighMemoryResourceNotification);
    CHECK(state(hi) == 1 && WaitForSingleObject(hi, 0) == WAIT_OBJECT_0, "a new one: signaled");
    CHECK(host_threads() == n0 + 1, "looked at again");
    CloseHandle(hi);
}

/* ---- counts */
/* 1024 allocations of a page each, in turn: how deep one lies in the runtime's tree of them depends on what else there is, their average hardly */
static void protect(int n, DWORD prot)
{
    static BYTE *p[1024];
    DWORD old = 0;
    for (int i = 0; i < 1024; i++) if (!(p[i] = VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE))) { CHECK(0, "VirtualAlloc"); return; }
    for (int i = 0; i < n; i++) { VirtualProtect(p[i & 1023], 0x1000, prot, &old); VirtualProtect(p[i & 1023], 0x1000, PAGE_READWRITE, &old); }
    CHECK(old == prot || !n, "old %lx", old);
}
static void copy(int reads, int writes)
{
    static BYTE a[64], b[64];
    SIZE_T got = 64;
    for (int i = 0; i < reads; i++) ReadProcessMemory(GetCurrentProcess(), a, b, 64, &got);
    for (int i = 0; i < writes; i++) WriteProcessMemory(GetCurrentProcess(), a, b, 64, &got);
    CHECK(got == 64, "%Ix", got);
}

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "";
    const BOOL child = argc > 2 && !strcmp(argv[2], "child");
    setvbuf(stdout, NULL, _IONBF, 0);
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
    if (!strcmp(mode, "above")) {
        if (TT_BITS == 64 || child) { CHECK(TT_BITS == 64 || !is_laa(), "the copy"); test_above(); }
        else { DWORD e = run_as(FALSE, "above child"); CHECK(e == 0, "the program ended with %lx", e); }
    } else if (!strcmp(mode, "full")) {
        if (TT_BITS == 64) { printf("SKIP: a 64-bit program does not use up its address space\n"); return 0; }
        if (child) { CHECK(is_laa() == (argv[3][0] == '1'), "the copy"); test_full(); return fails ? 1 : 42; }
        for (int laa = 0; laa < 2; laa++) { DWORD e = run_as(laa, laa ? "full child 1" : "full child 0"); CHECK(e == 42, "large addresses %d: the program ended with %lx", laa, e); }
    } else if (!strcmp(mode, "modules")) {
        if (TT_BITS == 64 || child) { CHECK(TT_BITS == 64 || is_laa(), "the copy"); test_modules(); }
        else { DWORD e = run_as(TRUE, "modules child"); CHECK(e == 0, "the program ended with %lx", e); }
    } else if (!strcmp(mode, "notify") && argc > 2) test_notify(argv[2]);
    else if (!strcmp(mode, "protect") && argc > 3) protect(atoi(argv[2]), strtoul(argv[3], NULL, 16));
    else if (!strcmp(mode, "copy") && argc > 3) copy(atoi(argv[2]), atoi(argv[3]));
    else { printf("FAIL: mode %s\n", mode); return 2; }
    if (fails) { printf("FAIL: %d checks\n", fails); return 1; }
    if (!child) printf("MEMORY LIMIT %s OK\n", mode);
    return 0;
}
