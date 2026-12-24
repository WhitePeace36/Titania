/*
 * PAGE_GUARD on a program's own stack, and x86 handler records whose handler is no code. One group per run:
 *   stack   a guard page on a committed page of the thread's own stack: no exception, StackLimit goes there and the 3 (x86: 2) pages below it
 *           are guard pages although they were committed, their content stays (W19-25): sweep252 rows q1440.own.*.middle.*, .live_buffer.*
 *   fiber   the same page on a fiber's stack: Titania's answer now, STATUS_GUARD_PAGE_VIOLATION once and ReadFile 998, then the page is open.
 *           Not recorded: question GPG (e) of windows-questions-26.md is open (GPG-1). An overflow of that stack afterwards is STATUS_STACK_OVERFLOW
 *   reset   after an overflow the program sets the guard pages again itself, as the _resetstkoflw of the static C runtime does: the next
 *           overflow is STATUS_STACK_OVERFLOW again, also when the recursion calls an API at each level (BKT-1)
 *   chain   x86, a program without a table of handlers and with DEP: a handler outside of the code of an image is not called and nobody is
 *           asked about it, in the first record or a later one (BKS-5, BKR-2): sweep417 rows q1440.chain.*; without DEP (the same program
 *           without NXCOMPAT) it is called, a page without access can be opened by a vectored handler: q1440.chain_without_DEP.*
 */
#include <windows.h>
#include <malloc.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); fflush(stdout); fails++; } } while (0)
#define NI __attribute__((noinline))
#define GUARDS (sizeof(void *) == 8 ? 3 : 2)
#define LIMIT ((ULONG_PTR)((NT_TIB *)NtCurrentTeb())->StackLimit)

enum { ASKED = 71, FILTER_CALLED = 80, GOES_ON = 90, OVERFLOWED = 0xFD };
static DWORD run_program(const char *file, const char *args)
{
    char cmd[2 * MAX_PATH];
    DWORD code = 99;
    snprintf(cmd, sizeof cmd, "\"%s\" %s", file, args);
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi = { 0 };
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "CreateProcess: %lu", GetLastError());
    CHECK(WaitForSingleObject(pi.hProcess, 10000) == WAIT_OBJECT_0 && GetExitCodeProcess(pi.hProcess, &code), "%s does not end", args);
    TerminateProcess(pi.hProcess, 99);   /* (one that hangs) */
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    return code;
}

/* ---- stack */
static volatile LONG guard_hits;
static LONG CALLBACK guard_veh(EXCEPTION_POINTERS *e)
{
    if (e->ExceptionRecord->ExceptionCode != STATUS_GUARD_PAGE_VIOLATION) return EXCEPTION_CONTINUE_SEARCH;
    guard_hits++;
    return EXCEPTION_CONTINUE_EXECUTION;
}
static DWORD prot_of(ULONG_PTR a) { MEMORY_BASIC_INFORMATION m; return VirtualQuery((void *)a, &m, sizeof m) && m.State == MEM_COMMIT ? m.Protect : 0; }
static NI int grow(int pages) { volatile char b[3600]; b[0] = 1; b[3599] = 1; if (pages > 0) return grow(pages - 1) + b[0]; return b[3599]; }
/* the pages below StackLimit after the program touched its guard page */
static void look(const char *who, const char *what)
{
    ULONG_PTR limit = LIMIT;
    int g = 0;
    while (g < 8 && prot_of(limit - 0x1000 * (g + 1)) == (PAGE_READWRITE | PAGE_GUARD)) g++;
    CHECK(prot_of(limit) == PAGE_READWRITE && g == GUARDS, "%s, %s: %d guard pages below StackLimit, not %d", who, what, g, (int)GUARDS);
    CHECK(prot_of(limit - 0x1000 * (GUARDS + 1)) == PAGE_READWRITE, "%s, %s: the page below them: %lx", who, what, prot_of(limit - 0x1000 * (GUARDS + 1)));
}
static volatile BYTE sink;
static HANDLE in_file;
enum { READ, WRITE, BY_KERNEL };
static NI void middle(const char *who, int op)
{
    static const char *const names[] = { "read", "write", "ReadFile" };
    volatile BYTE here = 0;
    DWORD old = 0, n = 0, err;
    ULONG_PTR page = ((LIMIT + (ULONG_PTR)&here) / 2) & ~(ULONG_PTR)0xFFF;
    CHECK((ULONG_PTR)&here - LIMIT > 0x18000, "%s: the stack did not grow", who);
    for (int i = 0; i < 5; i++) *(volatile DWORD *)(page - 0x1000 * i + 0x100) = 0x1440 + i;
    guard_hits = 0;
    BOOL ok = VirtualProtect((void *)page, 0x1000, PAGE_READWRITE | PAGE_GUARD, &old);
    if (op == READ) sink = *(volatile BYTE *)(page + 0x800);
    else if (op == WRITE) *(volatile BYTE *)(page + 0x800) = 1;
    else { SetFilePointer(in_file, 0, NULL, FILE_BEGIN); ok = ok && ReadFile(in_file, (void *)(page + 0x800), 1, &n, NULL); err = GetLastError(); CHECK(ok && n == 1, "%s: ReadFile into the page: %d, %lu bytes, error %lu", who, ok, n, err); }
    CHECK(ok && old == PAGE_READWRITE && !guard_hits, "%s, %s: %ld exceptions", who, names[op], guard_hits);
    CHECK(LIMIT == page, "%s, %s: StackLimit %+ld pages from the page", who, names[op], (long)(LONG_PTR)(LIMIT - page) / 0x1000);
    look(who, names[op]);
    grow(32);   /* over all of them again */
    CHECK(!guard_hits, "%s, %s: %ld exceptions while the stack grows", who, names[op], guard_hits);
    CHECK(prot_of(page - 0x1000 * GUARDS) == PAGE_READWRITE, "%s, %s: the stack grew, the page is %lx", who, names[op], prot_of(page - 0x1000 * GUARDS));
}
/* the page lies in the buffer of a function that waits for the ones below it */
static NI int live(const char *who)
{
    volatile BYTE buf[0x5000];
    DWORD old;
    for (unsigned i = 0; i < sizeof buf; i += 16) buf[i] = (BYTE)(i >> 4);
    ULONG_PTR page = ((ULONG_PTR)buf + 0x2FFF) & ~(ULONG_PTR)0xFFF;
    guard_hits = 0;
    CHECK(VirtualProtect((void *)page, 0x1000, PAGE_READWRITE | PAGE_GUARD, &old), "VirtualProtect: %lu", GetLastError());
    sink = *(volatile BYTE *)page;
    CHECK(!guard_hits, "%s, live buffer: %ld exceptions", who, guard_hits);
    look(who, "live buffer");
    int wrong = 0;
    for (unsigned i = 0; i < sizeof buf; i += 16) wrong += buf[i] != (BYTE)(i >> 4);
    CHECK(!wrong && !guard_hits, "%s, live buffer: %d bytes changed, %ld exceptions", who, wrong, guard_hits);
    return buf[0];
}
static NI void pages_below(const char *who)
{
    for (int op = READ; op <= BY_KERNEL; op++) { grow(40); middle(who, op); }
    grow(40);
    live(who);
}
static DWORD WINAPI stack_thread(void *who) { pages_below(who); return 0; }
static void open_input(void)
{
    char me[MAX_PATH];
    GetModuleFileNameA(NULL, me, sizeof me);
    in_file = CreateFileA(me, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(in_file != INVALID_HANDLE_VALUE, "CreateFile: %lu", GetLastError());
}
static void test_stack(void)
{
    AddVectoredExceptionHandler(1, guard_veh);
    open_input();
    pages_below("main thread");
    HANDLE t = CreateThread(NULL, 0, stack_thread, (void *)"CreateThread", 0, NULL);
    CHECK(WaitForSingleObject(t, 10000) == WAIT_OBJECT_0, "the thread does not end");
}

/* ---- fiber */
static LONG CALLBACK overflow_veh(EXCEPTION_POINTERS *e)
{
    DWORD c = e->ExceptionRecord->ExceptionCode;
    if (c == STATUS_STACK_OVERFLOW || c == STATUS_ACCESS_VIOLATION) TerminateProcess(GetCurrentProcess(), c == STATUS_STACK_OVERFLOW ? OVERFLOWED : 5);
    return EXCEPTION_CONTINUE_SEARCH;
}
static void *home;
static NI void fiber_page(int op)
{
    volatile BYTE buf[0x5000];
    DWORD old, n = 0;
    for (unsigned i = 0; i < sizeof buf; i += 16) buf[i] = (BYTE)(i >> 4);
    ULONG_PTR page = ((ULONG_PTR)buf + 0x2FFF) & ~(ULONG_PTR)0xFFF;
    guard_hits = 0;
    CHECK(VirtualProtect((void *)page, 0x1000, PAGE_READWRITE | PAGE_GUARD, &old), "VirtualProtect: %lu", GetLastError());
    if (op == READ) sink = *(volatile BYTE *)page;
    else if (op == WRITE) *(volatile BYTE *)page = *(volatile BYTE *)(page + 0x1000);
    else {
        SetLastError(0);
        BOOL ok = ReadFile(in_file, (void *)(page + 1), 1, &n, NULL);
        CHECK(!ok && GetLastError() == ERROR_NOACCESS && !n, "ReadFile into a fiber's guard page: %d, error %lu, %lu bytes", ok, GetLastError(), n);
    }
    int wrong = 0;
    for (unsigned i = 0; i < sizeof buf; i += 16) wrong += buf[i] != (BYTE)(i >> 4);
    CHECK(guard_hits == (op == BY_KERNEL ? 0 : 1) && !wrong && prot_of(page) == PAGE_READWRITE, "fiber, op %d: %ld exceptions, %d bytes changed, protection %lx", op, guard_hits, wrong, prot_of(page));
}
static void WINAPI fiber_main(void *over)
{
    for (int op = READ; op <= BY_KERNEL; op++) fiber_page(op);
    if (over) { AddVectoredExceptionHandler(1, overflow_veh); grow(100000); }
    SwitchToFiber(home);
}
static void on_fiber(void *over)
{
    AddVectoredExceptionHandler(1, guard_veh);
    open_input();
    home = ConvertThreadToFiber(NULL);
    SwitchToFiber(CreateFiber(0x40000, fiber_main, over));
}
static void test_fiber(const char *me)
{
    on_fiber(NULL);
    DWORD got = run_program(me, "fiber_overflow");
    CHECK(got == OVERFLOWED, "a fiber whose stack had a guard page of the program overflows: the process ends with %lx", got);
}

/* ---- reset */
static jmp_buf over_jb;
static volatile LONG overflows;
static int calls_api;
static char own_file[MAX_PATH];
static BOOL CALLBACK one_page(LPWSTR name) { (void)name; return FALSE; }
static LONG CALLBACK reset_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_STACK_OVERFLOW) return EXCEPTION_CONTINUE_SEARCH;
    /* (a call that needs more than is left of the stack, as a handler that writes a log makes: x86 shows the fault only with it) */
    CloseHandle(CreateFileA(own_file, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL));
    if (++overflows == 3) TerminateProcess(GetCurrentProcess(), OVERFLOWED);
    longjmp(over_jb, 1);
}
static NI int deeper(int n)
{
    volatile char frame[600];
    frame[n & 511] = 1;
    if (calls_api) EnumSystemCodePagesW(one_page, CP_INSTALLED);
    return deeper(n + 1) + frame[0];
}
static DWORD WINAPI reset_thread(void *p)
{
    BYTE *lo = *(BYTE **)((BYTE *)NtCurrentTeb() + (sizeof(void *) == 8 ? 0x1478 : 0xE0C));
    DWORD old;
    (void)p;
    if (setjmp(over_jb) && !VirtualProtect(lo + 0x1000, 0x2000, PAGE_READWRITE | PAGE_GUARD, &old)) return 1;
    return deeper(0);
}
static int reset_child(int api)
{
    calls_api = api;
    GetModuleFileNameA(NULL, own_file, sizeof own_file);
    AddVectoredExceptionHandler(1, reset_veh);
    WaitForSingleObject(CreateThread(NULL, 0x100000, reset_thread, NULL, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL), INFINITE);
    return GOES_ON;
}
static void test_reset(const char *me)
{
    for (int api = 0; api < 2; api++) {
        DWORD got = run_program(me, api ? "reset_child 1" : "reset_child 0");
        CHECK(got == OVERFLOWED, "%s: the process ends with %lx, not at the third overflow", api ? "an API at each level" : "plain recursion", got);
    }
}

/* ---- chain */
#ifdef __i386__
static volatile LONG hits;
static BYTE *hp;
static int opens;
__asm__(".section .hcode,\"xr\"\n.balign 4096\n_hcode: incl _hits\nmovl $1,%eax\nret\n.fill 4090,1,0xCC\n.text");
extern BYTE hcode[];
__attribute__((aligned(4096))) static BYTE hdata[8192];
static void body(BYTE *p) { memcpy(p, "\xFF\x05....\xB8\x01\0\0\0\xC3", 12); *(volatile LONG **)(p + 2) = &hits; }
static LONG CALLBACK chain_veh(EXCEPTION_POINTERS *p)
{
    const EXCEPTION_RECORD *r = p->ExceptionRecord;
    DWORD o;
    if (r->ExceptionCode != STATUS_ACCESS_VIOLATION || r->ExceptionInformation[1] != (ULONG_PTR)hp) return EXCEPTION_CONTINUE_SEARCH;
    if (!opens || !VirtualProtect(hp, 16, PAGE_EXECUTE_READWRITE, &o)) TerminateProcess(GetCurrentProcess(), ASKED);
    return EXCEPTION_CONTINUE_EXECUTION;
}
static LONG WINAPI chain_filter(EXCEPTION_POINTERS *p) { (void)p; TerminateProcess(GetCurrentProcess(), FILTER_CALLED + hits); return 0; }
static HANDLE good_called;
static int __cdecl good(EXCEPTION_RECORD *r, void *f, CONTEXT *c, void *d) { (void)f; (void)c; (void)d; if (!(r->ExceptionFlags & 6)) SetEvent(good_called); return 1; }
enum { DATA_PAGE, CODE_NOACCESS, CODE_READONLY, MEM_RW, MEM_RWX, MEM_NOACCESS, NOTHING, UNMAPPED, HEAP, FUNCTION, KINDS };
static const char *const kinds[] = { "data page of the image", "code page without access", "code page READONLY", "VirtualAlloc READWRITE", "VirtualAlloc EXECUTE_READWRITE",
    "VirtualAlloc NOACCESS", "NULL", "address 9000", "heap", "a function" };
static int __cdecl counts(EXCEPTION_RECORD *r, void *f, CONTEXT *c, void *d) { (void)r; (void)f; (void)c; (void)d; hits++; return 1; }
static int chain_child(int kind, int event, int second, int veh)
{
    DWORD o, old;
    volatile DWORD rec[4];
    good_called = OpenEventA(EVENT_MODIFY_STATE, FALSE, "test_guard_page_1440 good");
    body(hdata);
    switch (kind) {
    case DATA_PAGE: hp = hdata; break;
    case CODE_NOACCESS: case CODE_READONLY: hp = hcode; VirtualProtect(hp, 4096, kind == CODE_NOACCESS ? PAGE_NOACCESS : PAGE_READONLY, &o); break;
    case MEM_RW: case MEM_RWX: hp = VirtualAlloc(NULL, 4096, MEM_COMMIT, kind == MEM_RW ? PAGE_READWRITE : PAGE_EXECUTE_READWRITE); body(hp); break;
    case MEM_NOACCESS: hp = VirtualAlloc(NULL, 4096, MEM_COMMIT, PAGE_READWRITE); body(hp); VirtualProtect(hp, 4096, PAGE_NOACCESS, &o); break;
    case UNMAPPED: hp = (BYTE *)0x9000; break;
    case HEAP: hp = HeapAlloc(GetProcessHeap(), 0, 64); body(hp); break;
    case FUNCTION: hp = (BYTE *)counts; break;
    }
    opens = veh == 2;
    if (veh) AddVectoredExceptionHandler(1, chain_veh);
    SetUnhandledExceptionFilter(chain_filter);
    __asm__ volatile("movl %%fs:0, %0" : "=r"(old));
    rec[0] = (DWORD)&rec[2]; rec[1] = second ? (DWORD)good : (DWORD)hp;
    rec[2] = old; rec[3] = second ? (DWORD)hp : (DWORD)good;
    __asm__ volatile("movl %0, %%fs:0" :: "r"(rec) : "memory");
    if (event == 0) RaiseException(0xE0001440, 0, 0, NULL);
    else if (event == 1) *(volatile int *)4 = 1;
    else __asm__ volatile("int3");
    __asm__ volatile("movl %0, %%fs:0" :: "r"(old) : "memory");
    return GOES_ON;
}
/* this program without NXCOMPAT: a 32-bit one has no DEP then */
static void copy_without_nx(const char *me, char *to)
{
    DWORD pe = 0, n;
    WORD flags = 0;
    GetTempPathA(MAX_PATH, to); strcat(to, "test_guard_page_1440_nonx.exe");
    CHECK(CopyFileA(me, to, FALSE), "CopyFile: %lu", GetLastError());
    HANDLE f = CreateFileA(to, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    SetFilePointer(f, 0x3C, NULL, FILE_BEGIN); ReadFile(f, &pe, 4, &n, NULL);
    SetFilePointer(f, pe + 24 + 70, NULL, FILE_BEGIN); ReadFile(f, &flags, 2, &n, NULL);
    CHECK(flags & IMAGE_DLLCHARACTERISTICS_NX_COMPAT, "the test itself is not linked with NXCOMPAT: %x", flags);
    flags &= ~IMAGE_DLLCHARACTERISTICS_NX_COMPAT;
    SetFilePointer(f, pe + 24 + 70, NULL, FILE_BEGIN);
    CHECK(WriteFile(f, &flags, 2, &n, NULL) && n == 2, "WriteFile: %lu", GetLastError());
    CloseHandle(f);
}
static DWORD run_chain(const char *file, int kind, int event, int second, int veh)
{
    char a[40];
    snprintf(a, sizeof a, "chain_child %d %d %d %d", kind, event, second, veh);
    ResetEvent(good_called);
    return run_program(file, a);
}
#endif
static void test_chain(const char *me)
{
#ifdef __i386__
    static const DWORD ends[] = { 0xE0001440, 0xC0000005, 0x4000001F };
    char other[MAX_PATH + 40];
    DWORD got;
    good_called = CreateEventA(NULL, TRUE, FALSE, "test_guard_page_1440 good");
    for (int kind = 0; kind < FUNCTION; kind++) for (int second = 0; second < 2; second++) {
        /* each handler with one event and one answer of the vectored handler; all of them where the answers differ most */
        for (int i = 0; i < (kind == MEM_RWX || kind == CODE_NOACCESS ? 3 : 1); i++) {
            const int event = second ? 0 : (kind + i) % 3, veh = 2 - i;
            got = run_chain(me, kind, event, second, veh);
            CHECK(got == ends[event], "%s, record %d, event %d, vectored handler %d: the process ends with %lx", kinds[kind], second + 1, event, veh, got);
            CHECK(WaitForSingleObject(good_called, 0) == (second ? WAIT_OBJECT_0 : WAIT_TIMEOUT), "%s, record %d: the good record's handler", kinds[kind], second + 1);
        }
    }
    got = run_chain(me, FUNCTION, 0, 0, 1);
    CHECK(got == FILTER_CALLED + 1 && WaitForSingleObject(good_called, 0) == WAIT_OBJECT_0, "a function: %lx", got);
    copy_without_nx(me, other);
    static const struct { int kind, veh; } called[] = { { CODE_NOACCESS, 2 }, { MEM_NOACCESS, 2 }, { MEM_RWX, 0 }, { FUNCTION, 0 } };
    for (int i = 0; i < 4; i++) {
        got = run_chain(other, called[i].kind, 0, 0, called[i].veh);
        CHECK(got == FILTER_CALLED + 1 && WaitForSingleObject(good_called, 0) == WAIT_OBJECT_0, "without DEP, %s: %lx", kinds[called[i].kind], got);
    }
    got = run_chain(other, NOTHING, 0, 0, 1);
    CHECK(got == ASKED, "without DEP, NULL: the vectored handler is asked about the fetch: %lx", got);
    DeleteFileA(other);
#else
    (void)me;
#endif
}

int main(int argc, char **argv)
{
    const char *g = argc > 1 ? argv[1] : "";
    char me[MAX_PATH];
    GetModuleFileNameA(NULL, me, sizeof me);
    SetErrorMode(SEM_NOGPFAULTERRORBOX);
#ifdef __i386__
    if (argc > 5 && !strcmp(g, "chain_child")) return chain_child(atoi(argv[2]), atoi(argv[3]), atoi(argv[4]), atoi(argv[5]));
#endif
    if (!strcmp(g, "fiber_overflow")) { on_fiber(&home); return GOES_ON; }
    if (!strcmp(g, "reset_child")) return reset_child(argc > 2 && atoi(argv[2]));
    if (!strcmp(g, "stack")) test_stack();
    else if (!strcmp(g, "fiber")) test_fiber(me);
    else if (!strcmp(g, "reset")) test_reset(me);
    else if (!strcmp(g, "chain")) test_chain(me);
    else { printf("stack, fiber, reset or chain\n"); return 2; }
    if (fails) return 1;
    printf("TEST_GUARD_PAGE_1440 %s OK\n", g);
    return 0;
}
