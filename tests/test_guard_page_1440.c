/*
 * PAGE_GUARD on a program's own stack, and x86 handler records whose handler is no code. One group per run:
 *   stack   a guard page on a committed page of the thread's own stack: no exception, StackLimit goes there and the 3 (x86: 2) pages below it
 *           are guard pages although they were committed, their content stays (W19-25): sweep252 rows q1440.own.*.middle.*, .live_buffer.*
 *   fiber   the same on the stacks of three fibers and of a thread turned into one; what is committed at the start, a touch two pages below
 *           StackLimit, StackLimit across SwitchToFiber: sweep441 rows q1440.fiber.* of both architectures (GPG-28A: STATUS_GUARD_PAGE_VIOLATION,
 *           ReadFile 998, STATUS_ACCESS_VIOLATION below StackLimit). An overflow of that stack afterwards is STATUS_STACK_OVERFLOW
 *   reset   after an overflow the program sets the guard pages again itself, as the _resetstkoflw of the static C runtime does: the next
 *           overflow is STATUS_STACK_OVERFLOW again, also when the recursion calls an API at each level (BKT-1)
 *   chain   x86, a program without a table of handlers and with DEP: a handler outside of the code of an image is not called and nobody is
 *           asked about it, in the first record or a later one (BKS-5, BKR-2): sweep417 rows q1440.chain.*; without DEP (the same program
 *           without NXCOMPAT) it is called, a page without access can be opened by a vectored handler: q1440.chain_without_DEP.*
 *           GPG-5: the same for one in a view of a section, and for a later one that the image's table does not name (the program with a table);
 *           a misaligned record anywhere: not even the good one before it is asked; a view of an image: called: sweep441 rows q1440.table.*,
 *           no_table.*. GPG-28B: SetProcessDEPPolicy(1) turns DEP on in the program without NXCOMPAT: q1440.no_dep.*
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
    grow(48);   /* over all of them again (the page is up to 24000h down on a fiber with 40000h committed) */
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
#define DEALLOC (*(ULONG_PTR *)((BYTE *)NtCurrentTeb() + (sizeof(void *) == 8 ? 0x1478 : 0xE0C)))
static const char *fiber_name;
static SIZE_T first_commit;   /* 0: the header's */
/* the page lies in the buffer of a function that waits for the ones below it */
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
        SetFilePointer(in_file, 0, NULL, FILE_BEGIN);
        BOOL ok = ReadFile(in_file, (void *)(page + 1), 1, &n, NULL);
        CHECK(ok && n == 1, "ReadFile into a fiber's guard page: %d, error %lu, %lu bytes", ok, GetLastError(), n);
    }
    int wrong = 0;
    for (unsigned i = 0; i < sizeof buf; i += 16) wrong += buf[i] != (BYTE)(i >> 4);
    CHECK(!guard_hits && !wrong && prot_of(page) == PAGE_READWRITE, "fiber, op %d: %ld exceptions, %d bytes changed, protection %lx", op, guard_hits, wrong, prot_of(page));
}
/* two pages below StackLimit, over two of the guard pages: the stack grows to there */
static NI void below_limit(const char *who)
{
    const ULONG_PTR limit = LIMIT, page = limit - 0x2000;
    guard_hits = 0;
    sink = *(volatile BYTE *)(page + 100);
    CHECK(!guard_hits && LIMIT == page, "%s, StackLimit - 2000h: %ld exceptions, StackLimit %+ld pages from the page", who, guard_hits, (long)(LONG_PTR)(LIMIT - page) / 0x1000);
    int g = 0;
    while (g < 8 && prot_of(page - 0x1000 * (g + 1)) == (PAGE_READWRITE | PAGE_GUARD)) g++;
    CHECK(prot_of(page) == PAGE_READWRITE && g == GUARDS && !prot_of(page - 0x1000 * (GUARDS + 1)), "%s, StackLimit - 2000h: %d guard pages, then %lx", who, g, prot_of(page - 0x1000 * (GUARDS + 1)));
    sink = *(volatile BYTE *)(page + 100);
    CHECK(!guard_hits, "%s, StackLimit - 2000h again: %ld exceptions", who, guard_hits);
}
static void WINAPI fiber_main(void *over)
{
    const char *who = fiber_name;
    const SIZE_T commit = (ULONG_PTR)((NT_TIB *)NtCurrentTeb())->StackBase - LIMIT;
    if (first_commit) CHECK(commit == first_commit, "%s: %#llx committed at the start, not %#llx", who, (unsigned long long)commit, (unsigned long long)first_commit);
    below_limit(who);
    pages_below(who);
    for (int op = READ; op <= BY_KERNEL; op++) fiber_page(op);
    const ULONG_PTR mine = LIMIT;
    SwitchToFiber(home);
    CHECK(LIMIT == mine, "%s: StackLimit after a switch: %+ld pages", who, (long)(LONG_PTR)(LIMIT - mine) / 0x1000);
    if (over) { AddVectoredExceptionHandler(1, overflow_veh); grow(100000); }
    SwitchToFiber(home);
}
static void on_fiber(const char *name, SIZE_T commit, SIZE_T reserve, void *over)
{
    fiber_name = name; first_commit = commit;
    const ULONG_PTR mine = LIMIT, end = DEALLOC;
    void *f = reserve ? CreateFiberEx(commit, reserve, 0, fiber_main, over) : CreateFiber(commit, fiber_main, over);
    CHECK(f, "%s: %lu", name, GetLastError());
    if (!f) return;
    SwitchToFiber(f);
    CHECK(LIMIT <= mine && mine - LIMIT < 0x10000 && DEALLOC == end, "%s: the thread's StackLimit after a switch: %+ld pages", name, (long)(LONG_PTR)(LIMIT - mine) / 0x1000);
    SwitchToFiber(f);
    DeleteFiber(f);
}
static void test_fiber(const char *me)
{
    AddVectoredExceptionHandler(1, guard_veh);
    open_input();
    home = ConvertThreadToFiber(NULL);
    pages_below("a thread turned into a fiber");
    on_fiber("CreateFiber(40000h)", 0x40000, 0, NULL);
    on_fiber("CreateFiberEx(20000h, 100000h)", 0x20000, 0x100000, NULL);
    on_fiber("CreateFiber(0)", 0, 0, NULL);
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
__asm__(".section .hcode,\"xr\"\n.balign 4096\n_hcode: incl _hits\nmovl $1,%eax\nret\n_hpass: movl $1,%eax\nret\n.fill 4078,1,0xCC\n.text\n"
        ".section .rdata,\"dr\"\n.balign 4\n_seh_table: .rva _good\n.rva _hcode\n.text");   /* (ascending: test_chain looks) */
extern BYTE hcode[], hpass[] /* (needs no address of its own: for the view of an image) */; extern const DWORD seh_table[2];
/* the load configuration of the copy that has a table of handlers: good and hcode */
__attribute__((used)) static const void *const load_config[18] = { (void *)72, [16] = seh_table, [17] = (void *)2 };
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
enum { DATA_PAGE, CODE_NOACCESS, CODE_READONLY, MEM_RW, MEM_RWX, MEM_NOACCESS, NOTHING, UNMAPPED, HEAP, VIEW_RWX, FUNCTION, MISALIGNED, IMAGE_VIEW, IMAGE_NO_SEH, KINDS };
enum { WITHOUT_NX, WITH_TABLE, NO_SEH };   /* copy_changed */
static const char *const kinds[] = { "data page of the image", "code page without access", "code page READONLY", "VirtualAlloc READWRITE", "VirtualAlloc EXECUTE_READWRITE",
    "VirtualAlloc NOACCESS", "NULL", "address 9000", "heap", "view of a section with FILE_MAP_EXECUTE",
    "a function", "a misaligned record", "view of an image", "image with NO_SEH" };
static void copy_name(char *to, int how) { GetTempPathA(MAX_PATH, to); strcat(to, how == NO_SEH ? "test_guard_page_1440_noseh.exe" : how == WITH_TABLE ? "test_guard_page_1440_table.exe" : "test_guard_page_1440_nonx.exe"); }
static int __cdecl counts(EXCEPTION_RECORD *r, void *f, CONTEXT *c, void *d) { (void)r; (void)f; (void)c; (void)d; hits++; return 1; }
static int chain_child(int kind, int event, int second, int veh, int dep)
{
    DWORD o, old;
    volatile DWORD rec[6];
    HANDLE f, m;
    char me[MAX_PATH];
    good_called = OpenEventA(EVENT_MODIFY_STATE, FALSE, "test_guard_page_1440 good");
    body(hdata);
    switch (kind) {
    case DATA_PAGE: hp = hdata; break;
    case CODE_NOACCESS: case CODE_READONLY: hp = hcode; VirtualProtect(hp, 4096, kind == CODE_NOACCESS ? PAGE_NOACCESS : PAGE_READONLY, &o); break;
    case MEM_RW: case MEM_RWX: hp = VirtualAlloc(NULL, 4096, MEM_COMMIT, kind == MEM_RW ? PAGE_READWRITE : PAGE_EXECUTE_READWRITE); body(hp); break;
    case MEM_NOACCESS: hp = VirtualAlloc(NULL, 4096, MEM_COMMIT, PAGE_READWRITE); body(hp); VirtualProtect(hp, 4096, PAGE_NOACCESS, &o); break;
    case UNMAPPED: hp = (BYTE *)0x9000; break;
    case HEAP: hp = HeapAlloc(GetProcessHeap(), 0, 64); body(hp); break;
    case VIEW_RWX: m = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_EXECUTE_READWRITE, 0, 4096, NULL); hp = MapViewOfFile(m, FILE_MAP_WRITE | FILE_MAP_EXECUTE, 0, 0, 0); body(hp); break;
    case FUNCTION: case MISALIGNED: hp = (BYTE *)counts; break;
    case IMAGE_VIEW:
        GetModuleFileNameA(NULL, me, sizeof me);
        f = CreateFileA(me, GENERIC_READ | GENERIC_EXECUTE, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        m = CreateFileMappingA(f, NULL, PAGE_EXECUTE_READ | SEC_IMAGE, 0, 0, NULL);
        hp = MapViewOfFile(m, FILE_MAP_READ | FILE_MAP_EXECUTE, 0, 0, 0);
        if (!hp) return 1;
        hp += hpass - (BYTE *)GetModuleHandleA(NULL);
        break;
    case IMAGE_NO_SEH:
        copy_name(me, NO_SEH);
        hp = (BYTE *)LoadLibraryA(me);
        if (!hp) return 1;
        hp += hpass - (BYTE *)GetModuleHandleA(NULL);
        break;
    }
    if (dep) {   /* turned on here: once, and for good */
        DWORD flags = 9; BOOL perm = 9;
        if (!SetProcessDEPPolicy(PROCESS_DEP_ENABLE) || !GetProcessDEPPolicy(GetCurrentProcess(), &flags, &perm) || flags != 1 || perm != 1) return 2;
        if (SetProcessDEPPolicy(PROCESS_DEP_ENABLE) || GetLastError() != ERROR_ACCESS_DENIED) return 3;
    }
    opens = veh == 2;
    if (veh) AddVectoredExceptionHandler(1, chain_veh);
    SetUnhandledExceptionFilter(chain_filter);
    __asm__ volatile("movl %%fs:0, %0" : "=r"(old));
    volatile DWORD *next = (volatile DWORD *)((BYTE *)&rec[2] + (kind == MISALIGNED ? 2 : 0));
    rec[0] = (DWORD)next; rec[1] = second ? (DWORD)good : (DWORD)hp;
    next[0] = old; next[1] = second ? (DWORD)hp : (DWORD)good;
    __asm__ volatile("movl %0, %%fs:0" :: "r"(rec) : "memory");
    if (event == 0) RaiseException(0xE0001440, 0, 0, NULL);
    else if (event == 1) *(volatile int *)4 = 1;
    else __asm__ volatile("int3");
    __asm__ volatile("movl %0, %%fs:0" :: "r"(old) : "memory");
    return GOES_ON;
}
/* this program without NXCOMPAT (a 32-bit one has no DEP then), or with a table of handlers */
static void copy_changed(const char *me, char *to, int how)
{
    DWORD pe = 0, n, dir[2] = { (DWORD)((BYTE *)load_config - (BYTE *)GetModuleHandleA(NULL)), 64 };
    WORD flags = 0;
    copy_name(to, how);
    CHECK(CopyFileA(me, to, FALSE), "CopyFile: %lu", GetLastError());
    HANDLE f = CreateFileA(to, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    SetFilePointer(f, 0x3C, NULL, FILE_BEGIN); ReadFile(f, &pe, 4, &n, NULL);
    SetFilePointer(f, pe + 24 + 70, NULL, FILE_BEGIN); ReadFile(f, &flags, 2, &n, NULL);
    CHECK(flags & IMAGE_DLLCHARACTERISTICS_NX_COMPAT, "the test itself is not linked with NXCOMPAT: %x", flags);
    flags = how == NO_SEH ? flags | IMAGE_DLLCHARACTERISTICS_NO_SEH : flags & ~IMAGE_DLLCHARACTERISTICS_NX_COMPAT;
    SetFilePointer(f, pe + 24 + (how == WITH_TABLE ? 96 + 10 * 8 : 70), NULL, FILE_BEGIN);
    CHECK(how == WITH_TABLE ? WriteFile(f, dir, 8, &n, NULL) && n == 8 : WriteFile(f, &flags, 2, &n, NULL) && n == 2, "WriteFile: %lu", GetLastError());
    CloseHandle(f);
}
static DWORD run_chain(const char *file, int kind, int event, int second, int veh, int dep)
{
    char a[40];
    snprintf(a, sizeof a, "chain_child %d %d %d %d %d", kind, event, second, veh, dep);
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
            got = run_chain(me, kind, event, second, veh, 0);
            CHECK(got == ends[event], "%s, record %d, event %d, vectored handler %d: the process ends with %lx", kinds[kind], second + 1, event, veh, got);
            CHECK(WaitForSingleObject(good_called, 0) == (second ? WAIT_OBJECT_0 : WAIT_TIMEOUT), "%s, record %d: the good record's handler", kinds[kind], second + 1);
        }
    }
    got = run_chain(me, FUNCTION, 0, 0, 1, 0);
    CHECK(got == FILTER_CALLED + 1 && WaitForSingleObject(good_called, 0) == WAIT_OBJECT_0, "a function: %lx", got);
    for (int event = 0; event < 3; event++) {
        got = run_chain(me, MISALIGNED, event, 1, 0, 0);
        CHECK(got == ends[event] && WaitForSingleObject(good_called, 0) == WAIT_TIMEOUT, "a misaligned second record, event %d: %lx, or the good one was asked", event, got);
    }
    for (int second = 0; second < 2; second++) {
        got = run_chain(me, IMAGE_VIEW, 0, second, 1, 0);
        CHECK(got == FILTER_CALLED && WaitForSingleObject(good_called, 0) == WAIT_OBJECT_0, "view of an image, record %d: %lx", second + 1, got);
    }
    copy_changed(me, other, NO_SEH);
    got = run_chain(me, IMAGE_NO_SEH, 0, 1, 0, 0);   /* q1440.noseh.program_with_NXCOMPAT.RaiseException.second_record.NO_SEH: exit=E0001440; good(E0001440,0), no filter */
    CHECK(got == 0xE0001440 && WaitForSingleObject(good_called, 0) == WAIT_OBJECT_0, "image with NO_SEH, record 2: %lx", got);
    DeleteFileA(other);
    copy_changed(me, other, WITH_TABLE);
    CHECK(seh_table[0] < seh_table[1], "the table is not in order");
    for (int second = 0; second < 2; second++) {
        got = run_chain(other, FUNCTION, 2 * second, second, 0, 0);
        CHECK(got == ends[2 * second] && WaitForSingleObject(good_called, 0) == (second ? WAIT_OBJECT_0 : WAIT_TIMEOUT), "not in the table, record %d: %lx", second + 1, got);
    }
    got = run_chain(other, CODE_NOACCESS, 0, 0, 2, 0);
    CHECK(got == FILTER_CALLED + 1 && WaitForSingleObject(good_called, 0) == WAIT_OBJECT_0, "in the table, its page is opened by the vectored handler: %lx", got);
    DeleteFileA(other);
    copy_changed(me, other, WITHOUT_NX);
    static const struct { int kind, veh; } called[] = { { CODE_NOACCESS, 2 }, { MEM_NOACCESS, 2 }, { MEM_RWX, 0 }, { FUNCTION, 0 } };
    for (int i = 0; i < 4; i++) {
        got = run_chain(other, called[i].kind, 0, 0, called[i].veh, 0);
        CHECK(got == FILTER_CALLED + 1 && WaitForSingleObject(good_called, 0) == WAIT_OBJECT_0, "without DEP, %s: %lx", kinds[called[i].kind], got);
    }
    got = run_chain(other, NOTHING, 0, 0, 1, 0);
    CHECK(got == ASKED, "without DEP, NULL: the vectored handler is asked about the fetch: %lx", got);
    static const struct { int kind, second; } closed[] = { { CODE_NOACCESS, 0 }, { CODE_READONLY, 1 }, { MEM_RWX, 0 }, { VIEW_RWX, 1 }, { MISALIGNED, 1 } };
    for (int i = 0; i < 5; i++) {
        got = run_chain(other, closed[i].kind, 0, closed[i].second, 2, 1);
        CHECK(got == ends[0] && WaitForSingleObject(good_called, 0) == (closed[i].second && closed[i].kind != MISALIGNED ? WAIT_OBJECT_0 : WAIT_TIMEOUT), "DEP turned on, %s: %lx", kinds[closed[i].kind], got);
    }
    got = run_chain(other, FUNCTION, 0, 0, 0, 1);
    CHECK(got == FILTER_CALLED + 1 && WaitForSingleObject(good_called, 0) == WAIT_OBJECT_0, "DEP turned on, a function: %lx", got);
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
    if (argc > 6 && !strcmp(g, "chain_child")) return chain_child(atoi(argv[2]), atoi(argv[3]), atoi(argv[4]), atoi(argv[5]), atoi(argv[6]));
#endif
    if (!strcmp(g, "fiber_overflow")) { open_input(); home = ConvertThreadToFiber(NULL); on_fiber("CreateFiber(40000h)", 0x40000, 0, &home); return GOES_ON; }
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
