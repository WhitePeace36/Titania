/*
 * The stack of a program's thread is laid out as Windows 11 26100 lays it out, and never too small for the runtime's code.
 *
 * Recorded (tools/win_probe/sweep225_oracle.c, question 295, rows q1440.place.*): the reserve and commit sizes of the
 * program's header or of CreateThread, the committed part at the top, three guard pages below it (WOW64: two), the rest
 * reserved, one allocation; a commit size that fills the reserve: committed as a whole, no guard page. The main thread's
 * stack was the host's (one page of guard at its end, all of it committed), as was that of every thread of a 32-bit program.
 * This program starts copies of itself with other sizes in the header.
 *
 * Drivers run on these stacks, too, and their shader compilers need more than 1 MB: the runtime's test hook uses several
 * megabytes, from small and from large frames, on each of the stacks and near the end of one. The program notices nothing, and
 * its own recursion still ends with one STATUS_STACK_OVERFLOW at the end of what it was told, again after _resetstkoflw, also
 * when its handler calls the runtime. What such a call used goes back with the thread.
 *
 * Who creates a suspended thread finds all of its TEB filled in as soon as the thread has an id.
 *
 * PAGE_GUARD on a committed page of the thread's own stack, below or above its stack pointer. Recorded (sweep252, rows
 * q1440.own.*, q1440.wave_1366.*): VirtualProtect moves StackLimit above that page (WOW64: not at all); the thread's own access,
 * ReadFile's too, raises nothing, the page is stack again and StackLimit goes there; another thread gets 80000001 and moves
 * nothing. (Bug: a 32-bit program's StackLimit went above its handlers' records: its next exception ended it.)
 */
#include <windows.h>
#include <malloc.h>
#include <stdio.h>
#include <string.h>

static int fails;
static const char *header = "";
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d (%s): %s: ", __LINE__, header, #c); printf(__VA_ARGS__); printf("\n"); fflush(stdout); fails++; } } while (0)

#ifdef _WIN64
#define TEB_WORD(x64, x86) __readgsqword(x64)
#define GUARD 0x3000
#else
#define TEB_WORD(x64, x86) __readfsdword(x86)
#define GUARD 0x2000
#endif
#define STACK_BASE ((char *)TEB_WORD(8, 4))
#define STACK_LIMIT ((char *)TEB_WORD(0x10, 8))
#define STACK_LOW ((char *)TEB_WORD(0x1478, 0xE0C))

/* ---- the regions, as the first function of a thread sees them */
struct place { SIZE_T reserve, limit, guard, reserved; int allocations, odd; };
static __attribute__((noinline)) void look(struct place *w)
{
    char *base = STACK_BASE, *limit = STACK_LIMIT, *low = STACK_LOW;
    MEMORY_BASIC_INFORMATION m;
    w->reserve = base - low;
    w->limit = base - limit;
    for (char *p = low; p < base && VirtualQuery(p, &m, sizeof m); p = (char *)m.BaseAddress + m.RegionSize) {
        if (m.AllocationBase != low || m.AllocationProtect != PAGE_READWRITE || m.Type != MEM_PRIVATE) w->allocations++;
        if (m.State == MEM_RESERVE && p == low) w->reserved = m.RegionSize;
        else if (m.State == MEM_COMMIT && m.Protect == (PAGE_READWRITE | PAGE_GUARD) && p == low + w->reserved) w->guard = m.RegionSize;
        else if (m.State != MEM_COMMIT || m.Protect != PAGE_READWRITE || p != STACK_LIMIT || p + m.RegionSize != base) w->odd++;
    }
}
static struct place tls_place, entry_place, main_place;
static DWORD WINAPI look_thread(void *p) { look(p); return 0; }
/* limit: what Windows had committed there; at_most: that depends on what ran on the stack before */
static void is(const char *where, const struct place *w, SIZE_T reserve, SIZE_T limit, BOOL at_most)
{
    CHECK(w->reserve == reserve, "%s: %#lx bytes, Windows %#lx", where, (ULONG)w->reserve, (ULONG)reserve);
    CHECK(at_most ? w->limit && w->limit <= limit : w->limit == limit, "%s: %#lx committed, Windows %#lx", where, (ULONG)w->limit, (ULONG)limit);
    CHECK(w->guard == (limit == reserve ? 0 : GUARD), "%s: %#lx bytes of guard", where, (ULONG)w->guard);
    CHECK(w->reserved + w->guard + w->limit == reserve && !w->allocations && !w->odd, "%s: %#lx reserved, %d regions of another allocation, %d others", where, (ULONG)w->reserved, w->allocations, w->odd);
}
static void thread_is(const char *where, SIZE_T size, DWORD flags, SIZE_T reserve, SIZE_T limit)
{
    struct place w = { 0 };
    HANDLE t = CreateThread(NULL, size, look_thread, &w, flags, NULL);
    CHECK(t && WaitForSingleObject(t, 5000) == WAIT_OBJECT_0, "error %lu", GetLastError());
    CloseHandle(t);
    is(where, &w, reserve, limit, FALSE);
}
static void NTAPI tls_callback(void *h, DWORD reason, void *r) { (void)h; (void)r; if (reason == DLL_PROCESS_ATTACH) look(&tls_place); }
__attribute__((section(".CRT$XLB"), used)) static PIMAGE_TLS_CALLBACK tls_entry = tls_callback;
int mainCRTStartup(void);
int WINAPI program_entry(void *peb) { (void)peb; look(&entry_place); return mainCRTStartup(); }

/* ---- the runtime's code */
static LONGLONG (WINAPI *hook)(int, DWORD);
#define MB (1u << 20)
#ifdef _WIN64
#define DEEP (6 * MB)
#else
#define DEEP (MB + MB / 2)   /* 32-bit threads: 2 MB with the stack */
#endif
static int overflows, reset_ok;
static char *overflow_at;
static volatile LONG guard_hits;
static volatile DWORD guard_hit_by;
static LONG CALLBACK on_exception(EXCEPTION_POINTERS *e)
{
    if (e->ExceptionRecord->ExceptionCode == STATUS_GUARD_PAGE_VIOLATION) { guard_hit_by = GetCurrentThreadId(); InterlockedIncrement(&guard_hits); return EXCEPTION_CONTINUE_EXECUTION; }
    if (e->ExceptionRecord->ExceptionCode == STATUS_STACK_OVERFLOW) { overflows++; overflow_at = (char *)e->ExceptionRecord->ExceptionInformation[1]; }
    return EXCEPTION_CONTINUE_SEARCH;
}
static int calls;   /* the runtime called at each level of the recursion */
static volatile int zero;
static __attribute__((noinline)) int recurse(int n)
{
    volatile char frame[600];
    frame[0] = (char)n;
    if (calls && !hook(55, 2 * MB / 3)) return -1;
    return zero ? 0 : recurse(n + 1) + frame[0];
}
int overflow(void);   /* 1: ended by a frame's handler for STATUS_STACK_OVERFLOW, or for the exception raise_it */
static DWORD raise_it;
__attribute__((used)) static int recurse_from_0(void)
{
    if (raise_it == STATUS_ACCESS_VIOLATION) *(volatile int *)(ULONG_PTR)(zero + 16) = 0;
    if (raise_it) RaiseException(raise_it, 0, 0, NULL);
    return raise_it ? 0 : recurse(0);
}
#ifdef _WIN64
__attribute__((used)) static long CALLBACK overflow_filter(EXCEPTION_POINTERS *e) { return e->ExceptionRecord->ExceptionCode == (raise_it ? raise_it : STATUS_STACK_OVERFLOW); }
__asm__(".text\n.globl overflow\n.def overflow; .scl 2; .type 32; .endef\n.seh_proc overflow\noverflow:\n"
    "\tsubq $40, %rsp\n\t.seh_stackalloc 40\n\t.seh_endprologue\n"
    "ov_begin:\n\tcall recurse_from_0\n\tnop\nov_end:\n\txorl %eax, %eax\n\taddq $40, %rsp\n\tret\n"
    "ov_except:\n\tmovl $1, %eax\n\taddq $40, %rsp\n\tret\n"
    "\t.seh_handler __C_specific_handler, @except\n\t.seh_handlerdata\n\t.long 1\n\t.rva ov_begin, ov_end, overflow_filter, ov_except\n\t.text\n\t.seh_endproc\n");
#else
struct frame { void *next, *handler, *jb[5]; };
static EXCEPTION_DISPOSITION __cdecl on_overflow(EXCEPTION_RECORD *rec, void *fr, CONTEXT *ctx, void *disp)
{
    (void)ctx; (void)disp;
    if (rec->ExceptionFlags & 6 || rec->ExceptionCode != (raise_it ? raise_it : STATUS_STACK_OVERFLOW)) return ExceptionContinueSearch;
    RtlUnwind(fr, NULL, rec, NULL);
    __builtin_longjmp(((struct frame *)fr)->jb, 1);
}
__attribute__((noinline)) int overflow(void)
{
    struct frame f;
    f.handler = (void *)on_overflow;
    if (__builtin_setjmp(f.jb)) { __writefsdword(0, (DWORD)f.next); return 1; }
    f.next = (void *)__readfsdword(0);
    __writefsdword(0, (DWORD)&f);
    recurse_from_0();
    __writefsdword(0, (DWORD)f.next);
    return 0;
}
#endif
static void deep_calls(const char *where, DWORD deep)
{
    char *base = STACK_BASE, *low = STACK_LOW;
    int before = overflows;
    for (int i = 0; i < 6; i++) CHECK(hook(55, deep - 3 * 4096 * i + (i & 1)) == 1 && overflows == before, "%s: call %d, %d overflows", where, i, overflows - before);
    CHECK(STACK_BASE == base && STACK_LOW == low, "%s: %p-%p, was %p-%p", where, STACK_LOW, STACK_BASE, low, base);
}
static DWORD WINAPI deep_thread(void *p)
{
    int own = p != NULL;   /* with overflows of the thread's own */
    char *low = STACK_LOW;
    deep_calls("a thread", DEEP);
    for (int i = 0; own && i < 3; i++) {
        int before = overflows;
        calls = i & 1;
        CHECK(overflow() == 1 && overflows == before + 1, "overflow %d: %d exceptions", i, overflows - before);
        CHECK(overflow_at >= low && overflow_at < low + 0x20000, "overflow %d at %#lx of the stack", i, (long)(overflow_at - low));
        CHECK(hook(55, DEEP) == 1 && overflows == before + 1, "a call after overflow %d: %d exceptions", i, overflows - before);
        CHECK(_resetstkoflw(), "overflow %d", i);
        deep_calls("after _resetstkoflw", DEEP);
    }
    return 7;
}
static DWORD run(LPTHREAD_START_ROUTINE fn, void *arg, SIZE_T size, DWORD flags)
{
    DWORD code = 0;
    HANDLE t = CreateThread(NULL, size, fn, arg, flags, NULL);
    CHECK(t && WaitForSingleObject(t, 10000) == WAIT_OBJECT_0 && GetExitCodeThread(t, &code), "error %lu", GetLastError());
    CloseHandle(t);
    return code;
}
/* a call that ends inside its handler's frame: the stack is used up, the handler calls the runtime */
static LONG CALLBACK deep_in_handler(EXCEPTION_POINTERS *e)
{
    if (e->ExceptionRecord->ExceptionCode != STATUS_STACK_OVERFLOW) return EXCEPTION_CONTINUE_SEARCH;
    if (hook(55, MB / 2) == 1 && hook(55, MB / 2 + 1) == 1 && overflows == 1) reset_ok++;
    ExitThread(8);
}
static DWORD WINAPI handler_thread(void *p) { (void)p; return overflow() + 100; }
static SIZE_T resident(void)
{
    char line[200];
    unsigned long size = 0, pages = 0;
    HANDLE f = CreateFileA("Z:\\proc\\self\\statm", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    DWORD n = 0;
    if (f != INVALID_HANDLE_VALUE) { ReadFile(f, line, sizeof line - 1, &n, NULL); CloseHandle(f); line[n] = 0; sscanf(line, "%lu %lu", &size, &pages); }
    return (SIZE_T)pages * 4096;
}

/* ---- a guard page where the thread's own stack pointer is: VirtualProtect's own frames are on it (bug: a crash in the runtime) */
static DWORD WINAPI guard_own_page(void *arg)
{
    static DWORD old;   /* (not on the page) */
    volatile DWORD here = 42;
    (void)arg;
    if (!VirtualProtect((void *)((ULONG_PTR)&here & ~(ULONG_PTR)0xFFF), 0x1000, PAGE_READWRITE | PAGE_GUARD, &old) || old != PAGE_READWRITE) return 1;
    if ((ULONG_PTR)&here < (ULONG_PTR)((NT_TIB *)NtCurrentTeb())->StackLimit) return 2;   /* the guard was used up: the page is stack again */
    return here;
}
static void guard_own(void)
{
    DWORD code = 0;
    HANDLE t = CreateThread(NULL, 0, guard_own_page, NULL, 0, NULL);
    CHECK(t && WaitForSingleObject(t, 5000) == WAIT_OBJECT_0 && GetExitCodeThread(t, &code) && code == 42, "%#lx", code);
    CloseHandle(t);
}

/* ---- PAGE_GUARD on any page of the thread's own stack */
static HANDLE exe;   /* a file that starts with 'M' */
static __attribute__((noinline)) void use_stack(SIZE_T n) { volatile char *p = _alloca(n); for (SIZE_T i = n; i; i -= 4096) p[i - 1] = 0; }
static DWORD WINAPI read_there(void *p) { return *(volatile BYTE *)p; }
static __attribute__((noinline)) BOOL frames_handler(void)
{
    raise_it = 0xE0001234;
    BOOL ok = overflow();
    raise_it = STATUS_ACCESS_VIOLATION;
    ok &= overflow();
    raise_it = 0;
    return ok;
}
/* page: of the live buffer live, or below the stack pointer. how: 0 read, 1 write, 2 ReadFile, 3 another thread reads */
static __attribute__((noinline)) void guard_there(const char *where, char *page, BOOL above, int how)
{
    char *before = STACK_LIMIT, *set, *after;
    DWORD old = 0, n = 0, code = 0;
    BOOL ok = TRUE;
    OVERLAPPED at = { 0 };
    if (how != 1) page[8] = 'M';
    guard_hits = 0;
    CHECK(page >= before && VirtualProtect(page, 0x1000, PAGE_READWRITE | PAGE_GUARD, &old) && old == PAGE_READWRITE, "%s: old %#lx, error %lu", where, old, GetLastError());
    set = STACK_LIMIT;
    CHECK(set == (sizeof(void *) == 8 ? page + 0x1000 : before), "%s: StackLimit %p after VirtualProtect, was %p, the page %p", where, set, before, page);
    CHECK(frames_handler(), "%s: an exception with the guard page set", where);
    if (how == 0) ok = ((volatile char *)page)[8] == 'M';
    else if (how == 1) ((volatile char *)page)[8] = 'M';
    else if (how == 2) ok = ReadFile(exe, page + 8, 1, &n, &at) && n == 1;
    else {
        HANDLE t = CreateThread(NULL, 0, read_there, page + 8, 0, NULL);
        ok = t && WaitForSingleObject(t, 5000) == WAIT_OBJECT_0 && GetExitCodeThread(t, &code) && code == 'M';
        CloseHandle(t);
    }
    after = STACK_LIMIT;
    CHECK(ok, "%s, access %d: %lu bytes, error %lu, code %#lx", where, how, n, GetLastError(), code);
    if (how == 3) CHECK(guard_hits == 1 && guard_hit_by != GetCurrentThreadId() && after <= set, "%s: %ld exceptions, StackLimit %p, was %p", where, guard_hits, after, set);
    else CHECK(!guard_hits && (above ? after > before && after <= page : after == page), "%s, access %d: %ld exceptions, StackLimit %p, the page %p", where, how, guard_hits, after, page);
    CHECK(frames_handler(), "%s, access %d: an exception afterwards", where, how);
    CHECK(((volatile char *)page)[8] == 'M' && guard_hits == (how == 3), "%s, access %d: again, %ld exceptions", where, how, guard_hits);
}
static __attribute__((noinline)) void guard_live(int page, int how)
{
    char live[6 * 4096], where[40];
    for (int i = 0; i < 6; i++) live[i * 4096] = (char)(i + 1);
    snprintf(where, sizeof where, "page %d of a live buffer", page);
    guard_there(where, (char *)(((ULONG_PTR)live + 0xFFF) & ~(ULONG_PTR)0xFFF) + page * 0x1000, TRUE, how);
    for (int i = 0; i < 6; i++) CHECK(((volatile char *)live)[i * 4096] == i + 1, "%s, access %d: byte %d is %d", where, how, i, live[i * 4096]);
    DWORD n = 0;   /* (Windows: the pages below that one are guard pages now) */
    CHECK(ReadFile(exe, live, sizeof live, &n, &(OVERLAPPED){ 0 }) && n == sizeof live && live[0] == 'M', "%s, access %d: %lu bytes into all of it, error %lu", where, how, n, GetLastError());
}
static DWORD WINAPI guard_any(void *p)
{
    volatile char here = 0;
    const int which = (int)(INT_PTR)p, how = which < 20 ? which / 5 : 3;
    if (which < 20) use_stack(0x20000);   /* (else the stack's own guard pages are near, and in use) */
    if (which % 5 < 4) guard_live(which % 5, how);
    else guard_there("below the stack pointer", (char *)((ULONG_PTR)&here & ~(ULONG_PTR)0xFFF) - 0x10000, FALSE, how);
    CHECK(hook(55, MB / 2 + 1) == 1 && hook(55, DEEP) == 1, "the runtime's code goes on below StackLimit %p, case %d", STACK_LIMIT, which);
    return 7;
}

/* ---- a stack that is committed as a whole has no guard page until _resetstkoflw sets one, also without an overflow; then
 * it ends as any other (recorded: q1440.thread.commit_100000) */
static DWORD WINAPI whole_thread(void *p)
{
    char *low = STACK_LOW;
    (void)p;
    CHECK(STACK_LIMIT == low, "%#lx not committed", (ULONG)(STACK_LIMIT - low));
    CHECK(_resetstkoflw(), "without an overflow");
    for (int i = 0; i < 2; i++) {
        int before = overflows;
        CHECK(overflow() == 1 && overflows == before + 1, "overflow %d: %d exceptions", i, overflows - before);
        CHECK(STACK_LIMIT == low + 0x1000, "overflow %d: StackLimit at %#lx", i, (ULONG)(STACK_LIMIT - low));
        CHECK(_resetstkoflw(), "overflow %d", i);
        MEMORY_BASIC_INFORMATION m = { 0 };
        CHECK(VirtualQuery(low, &m, sizeof m) && m.State == MEM_COMMIT && m.Protect == PAGE_READWRITE, "overflow %d: the lowest page: %#lx, %#lx", i, m.State, m.Protect);
    }
    return 7;
}

/* ---- the TEB of a suspended thread, right after CreateThread (the hook holds the thread where its id has just come out) */
static void teb_at_once(void)
{
    LONG (WINAPI *query)(HANDLE, int, void *, ULONG, ULONG *) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryInformationThread");
    struct { LONG status; char *teb; void *pid, *tid; ULONG_PTR affinity; LONG prio, base_prio; } b = { 0 };
    CONTEXT c = { .ContextFlags = CONTEXT_CONTROL };
    DWORD tid = 0;
    hook(20, 100);
    HANDLE t = CreateThread(NULL, 0, look_thread, &main_place, CREATE_SUSPENDED, &tid);
    CHECK(t && tid && !query(t, 0, &b, sizeof b, NULL) && b.teb, "TEB %p", b.teb);
    if (b.teb) {
#ifdef _WIN64
        char *base = *(char **)(b.teb + 8), *limit = *(char **)(b.teb + 0x10), *low = *(char **)(b.teb + 0x1478);
        ULONG_PTR pid_is = *(ULONG_PTR *)(b.teb + 0x40), tid_is = *(ULONG_PTR *)(b.teb + 0x48);
#else
        char *base = *(char **)(b.teb + 4), *limit = *(char **)(b.teb + 8), *low = *(char **)(b.teb + 0xE0C);
        ULONG_PTR pid_is = *(ULONG_PTR *)(b.teb + 0x20), tid_is = *(ULONG_PTR *)(b.teb + 0x24);
#endif
        CHECK(low && low < limit && limit < base, "a stack of %p-%p-%p", low, limit, base);
        CHECK(pid_is == GetCurrentProcessId() && tid_is == tid, "ids %lu %lu, not %lu %lu", (ULONG)pid_is, (ULONG)tid_is, GetCurrentProcessId(), tid);
        CHECK(GetThreadContext(t, &c), "error %lu", GetLastError());
#ifdef _WIN64
        CHECK((char *)c.Rsp > limit && (char *)c.Rsp < base, "rsp %p", (void *)c.Rsp);
#else
        CHECK((char *)c.Esp > limit && (char *)c.Esp < base, "esp %p", (void *)c.Esp);
#endif
    }
    ResumeThread(t);
    WaitForSingleObject(t, 5000);
    CloseHandle(t);
}

/* ---- the header's sizes */
static const struct { const char *name; SIZE_T reserve, commit; } headers[] = {
    { "1M/4K", MB, 0x1000 }, { "8M/4K", 8 * MB, 0x1000 }, { "1M/1M", MB, MB }, { "8M/1M", 8 * MB, MB },
};
static int child(int h)
{
    const SIZE_T res = headers[h].reserve, com = headers[h].commit;
    const BOOL small = com == 0x1000;
    const SIZE_T first = sizeof(void *) == 8 ? 0x2000 : 0x1000;   /* a thread's, recorded */
    const BOOL x64_entry = sizeof(void *) == 8 && small && res == MB;
    is("TLS callback", &tls_place, res, small ? 0x3000 : com, small);
    is("entry point", &entry_place, res, x64_entry ? 0x4000 : small ? 0x3000 : com, small);
    is("main", &main_place, res, small ? 0x3000 : com, small);
    thread_is("CreateThread", 0, 0, res, small ? first : com);
    thread_is("CreateThread, commit 128K", 0x20000, 0, res, 0x20000);
    thread_is("CreateThread, reserve 3M", 3 * MB, STACK_SIZE_PARAM_IS_A_RESERVATION, 3 * MB, small ? first : com);
    if (!hook) return fails;
    deep_calls("main", 6 * MB);
    run(deep_thread, NULL, 0, 0);
    struct place w = { 0 };
    if (res == com) { look(&w); is("main after deep calls", &w, res, res, FALSE); }
    return fails;
}
static DWORD start(int h)
{
    static char image[1 << 20];
    char me[MAX_PATH], copy[MAX_PATH + 40], dir[MAX_PATH], cmd[MAX_PATH + 60];
    DWORD n = 0, w, code = 99;
    STARTUPINFOA si = { .cb = sizeof si };
    PROCESS_INFORMATION pi;
    GetModuleFileNameA(NULL, me, sizeof me);
    GetTempPathA(sizeof dir, dir);
    snprintf(copy, sizeof copy, "%sstack_layout_%lu_%d.exe", dir, GetCurrentProcessId(), h);
    HANDLE f = CreateFileA(me, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(f != INVALID_HANDLE_VALUE && ReadFile(f, image, sizeof image, &n, NULL) && n > 4096 && n < sizeof image, "%lu bytes", n);
    CloseHandle(f);
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(image + ((IMAGE_DOS_HEADER *)image)->e_lfanew);
    nt->OptionalHeader.SizeOfStackReserve = headers[h].reserve;
    nt->OptionalHeader.SizeOfStackCommit = headers[h].commit;
    f = CreateFileA(copy, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(f != INVALID_HANDLE_VALUE && WriteFile(f, image, n, &w, NULL) && w == n, "error %lu", GetLastError());
    CloseHandle(f);
    snprintf(cmd, sizeof cmd, "\"%s\" child %d", copy, h);
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "error %lu", GetLastError());
    if (WaitForSingleObject(pi.hProcess, 20000) != WAIT_OBJECT_0) TerminateProcess(pi.hProcess, 98);
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    DeleteFileA(copy);
    return code;
}
int main(int argc, char **argv)
{
    look(&main_place);
    hook = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaRegionTest");
    CHECK(hook && hook(55, 100) == 1, "run with TITANIA_TEST_HOOKS=1");
    AddVectoredExceptionHandler(1, on_exception);
    if (argc == 3) { int h = argv[2][0] - '0'; header = headers[h].name; return child(h); }
    teb_at_once();
    guard_own();
    char self[MAX_PATH];
    GetModuleFileNameA(NULL, self, sizeof self);
    exe = CreateFileA(self, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    for (INT_PTR i = 0; i < 24; i++) CHECK((i >= 5 || (use_stack(0x40000), guard_any((void *)i) == 7)) && run(guard_any, (void *)i, 0, 0) == 7, "guard page %d", (int)i);
    CloseHandle(exe);
    CHECK(run(whole_thread, NULL, 2 * MB, 0) == 7, "a stack committed as a whole");
    for (int h = 0; h < 4; h++) { DWORD code = start(h); CHECK(!code, "a program with a stack of %s: %#lx", headers[h].name, code); }
    CHECK(run(deep_thread, (void *)1, MB, STACK_SIZE_PARAM_IS_A_RESERVATION) == 7, "overflows of its own");
    overflows = 0;
    void *v = AddVectoredExceptionHandler(0, deep_in_handler);
    CHECK(run(handler_thread, NULL, MB, STACK_SIZE_PARAM_IS_A_RESERVATION) == 8 && reset_ok == 1, "%d overflows", overflows);
    RemoveVectoredExceptionHandler(v);
    run(deep_thread, NULL, MB, STACK_SIZE_PARAM_IS_A_RESERVATION);
    SIZE_T before = resident();
    for (int i = 0; i < 40; i++) run(deep_thread, NULL, MB, STACK_SIZE_PARAM_IS_A_RESERVATION);
    SIZE_T after = resident();
    CHECK(before && after < before + 16 * MB, "%lu KB more after 40 threads", (ULONG)((after - before) / 1024));
    if (!fails) printf("STACK LAYOUT 1440 OK\n");
    return fails;
}
