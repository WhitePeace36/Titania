/*
 * The main thread's stack belongs to the program from TEB.StackBase down.
 *
 * Wuthering Waves clears it before it goes on: plain stores from StackBase down to the stack pointer. On the main thread
 * StackBase was the top of the host's stack, so the range also held the runtime's frames, every host library's thread
 * variables and libc's own record of the thread: the next call that needed one of them ended the process.
 * The same in the main thread's DllMain, TLS callback, entry point and main, and in a thread pool's callback (a thread
 * the runtime starts): the stack is cleared up to StackBase, and printf, a file, the heap, a new thread and an exception
 * with a handler on the stack go on; then the callers' frames come back and the program ends as programs do.
 * What another thread or the parent pushes on the stack of a thread that has not run yet stays there (x86: the runtime put its
 * first frames there after that).
 * Children: the stack cleared for good in main and ExitProcess, or ExitThread; a function that uses 40 MB of the 64 MB
 * the program's header asks for; and the rows recorded on Windows 11 26100 (tools/win_probe/sweep225_oracle.c, question
 * 295, and sweep228_oracle.c): where a stack begins, what lies on it above the entry point, and how a program ends after the wipe.
 */
#include <windows.h>
#include <malloc.h>
#include <stdio.h>
#include <string.h>
#include "stack_wipe.h"

#ifdef MAIN_STACK_DLL
#define WHERE "DllMain"
#else
#define WHERE "program"
#endif
static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL %s line %d (%s): %s: ", WHERE, __LINE__, stage, #c); printf(__VA_ARGS__); printf("\n"); fflush(stdout); fails++; } } while (0)
static const char *stage;

/* ---- 1 when fn ended with an exception, by a handler in a frame of this function */
#ifdef __x86_64__
__attribute__((used)) static long CALLBACK filter(EXCEPTION_POINTERS *e) { return e->ExceptionRecord->ExceptionCode == STATUS_ACCESS_VIOLATION || e->ExceptionRecord->ExceptionCode == 0xE0001441 ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH; }
int guarded(void (*fn)(void));
__asm__(".text\n.globl guarded\n.def guarded; .scl 2; .type 32; .endef\n.seh_proc guarded\nguarded:\n"
    "\tsubq $40, %rsp\n\t.seh_stackalloc 40\n\t.seh_endprologue\n"
    "gs_begin:\n\tcall *%rcx\n\tnop\ngs_end:\n\txorl %eax, %eax\n\taddq $40, %rsp\n\tret\n"
    "gs_except:\n\tmovl $1, %eax\n\taddq $40, %rsp\n\tret\n"
    "\t.seh_handler __C_specific_handler, @except, @unwind\n\t.seh_handlerdata\n\t.long 1\n\t.rva gs_begin, gs_end, filter, gs_except\n\t.text\n\t.seh_endproc\n");
#else
struct frame { void *next; void *handler; void *jb[5]; };
static EXCEPTION_DISPOSITION __cdecl on_exception(EXCEPTION_RECORD *rec, void *fr, CONTEXT *ctx, void *disp)
{
    (void)ctx; (void)disp;
    if (rec->ExceptionFlags & 6) return ExceptionContinueSearch;   /* EXCEPTION_UNWINDING | EXCEPTION_EXIT_UNWIND */
    RtlUnwind(fr, NULL, rec, NULL);
    __builtin_longjmp(((struct frame *)fr)->jb, 1);
}
static __attribute__((noinline)) int guarded(void (*fn)(void))
{
    struct frame f;
    f.handler = (void *)on_exception;
    if (__builtin_setjmp(f.jb)) { __asm__ volatile("movl %0, %%fs:0" : : "r"(f.next)); return 1; }
    __asm__ volatile("movl %%fs:0, %0" : "=r"(f.next));
    __asm__ volatile("movl %0, %%fs:0" : : "r"(&f) : "memory");
    fn();
    __asm__ volatile("movl %0, %%fs:0" : : "r"(f.next) : "memory");
    return 0;
}
#endif
static int *volatile near_null = (int *)8;
static void write_null(void) { *near_null = 1; }
static volatile LONG vectored;
static LONG CALLBACK on_vectored(EXCEPTION_POINTERS *e)
{
    if (e->ExceptionRecord->ExceptionCode != 0xE0001440) return EXCEPTION_CONTINUE_SEARCH;
    vectored++;
    return EXCEPTION_CONTINUE_EXECUTION;
}
static LONG raise_vectored(void)   /* how often the vectored handler ran for one exception */
{
    static void *v;
    vectored = 0;
    v = AddVectoredExceptionHandler(1, on_vectored);
    RaiseException(0xE0001440, 0, 0, NULL);
    RemoveVectoredExceptionHandler(v);
    return vectored;
}

/* ---- with the stack above cleared */
static HANDLE threads[8];
static int nthreads, waits;
static DWORD WINAPI other_thread(void *p) { char s[32]; return (DWORD)snprintf(s, sizeof s, "%d", (int)(SIZE_T)p); }
static void wait_threads(void)
{
    DWORD code = 0;
    for (; nthreads; CloseHandle(threads[nthreads])) {
        nthreads--;
        CHECK(WaitForSingleObject(threads[nthreads], 5000) == WAIT_OBJECT_0 && GetExitCodeThread(threads[nthreads], &code) && code == 3, "thread: code %lu", code);
    }
}
static void go_on(void)
{
    static char dir[MAX_PATH], path[MAX_PATH], back[8];
    static HANDLE f;
    static DWORD n;
    static void *p;
    static MEMORY_BASIC_INFORMATION m;
    printf("%s: the stack is cleared\n", stage);
    fflush(stdout);
    CHECK(GetTempPathA(sizeof dir, dir) && GetTempFileNameA(dir, "mst", 0, path), "error %lu", GetLastError());
    f = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(f != INVALID_HANDLE_VALUE && WriteFile(f, "stack", 5, &n, NULL) && n == 5, "error %lu", GetLastError());
    CHECK(!SetFilePointer(f, 0, NULL, FILE_BEGIN) && ReadFile(f, back, sizeof back, &n, NULL) && n == 5 && !memcmp(back, "stack", 5), "%lu bytes", n);
    CloseHandle(f);
    p = HeapAlloc(GetProcessHeap(), 0, 100000);
    CHECK(p && VirtualQuery(p, &m, sizeof m) && m.State == MEM_COMMIT, "%p", p);
    HeapFree(GetProcessHeap(), 0, p);
    CHECK(raise_vectored() == 1, "%ld times", vectored);
    if (sizeof(void *) == 8) CHECK(guarded(write_null) == 1, "no exception");   /* (x86: Windows calls no handler of a chain with a cleared record, below) */
    threads[nthreads++] = CreateThread(NULL, 0, other_thread, (void *)123, 0, NULL);
    if (waits) wait_threads();   /* (not under the loader's lock) */
}
static __attribute__((noinline)) void at_stage(const char *name, BOOL may_wait)
{
    char *sp = __builtin_frame_address(0), *base = STACK_BASE, *limit = STACK_LIMIT, *low = STACK_DEALLOC;
    ULONG_PTR qlow = 0, qhigh = 0;
    MEMORY_BASIC_INFORMATION m = { 0 }, top = { 0 };
    void (WINAPI *limits)(ULONG_PTR *, ULONG_PTR *) = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "GetCurrentThreadStackLimits");
    stage = name; waits = may_wait;
    CHECK(sp >= limit && sp < base && limit > low, "sp %p, StackLimit %p, StackBase %p, DeallocationStack %p", sp, limit, base, low);
    limits(&qlow, &qhigh);
    CHECK(qlow == (ULONG_PTR)low && qhigh == (ULONG_PTR)base, "limits %p %p", (void *)qlow, (void *)qhigh);
    CHECK(VirtualQuery(sp, &m, sizeof m) && VirtualQuery(base - 1, &top, sizeof top), "error %lu", GetLastError());
    CHECK(m.State == MEM_COMMIT && m.Protect == PAGE_READWRITE && m.AllocationBase == low && top.AllocationBase == low, "allocation %p, at the top %p, state %lx, protection %lx", m.AllocationBase, top.AllocationBase, m.State, m.Protect);
    CHECK((char *)m.BaseAddress + m.RegionSize == base, "the region ends at %p, StackBase %p", (char *)m.BaseAddress + m.RegionSize, base);
    CHECK(wipe_around(go_on), "no memory");
}

#ifdef MAIN_STACK_DLL
__declspec(dllexport) int main_stack_dll_fails(void) { wait_threads(); return fails; }
BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, void *r)
{
    (void)h; (void)r;
    if (reason == DLL_PROCESS_ATTACH && !strstr(GetCommandLineA(), " child")) at_stage("DllMain", FALSE);
    return TRUE;
}
#else
__declspec(dllimport) int main_stack_dll_fails(void);
static void NTAPI tls_callback(void *h, DWORD reason, void *r)
{
    (void)h; (void)r;
    if (reason == DLL_PROCESS_ATTACH && !strstr(GetCommandLineA(), " child")) at_stage("TLS callback", FALSE);
}
__attribute__((section(".CRT$XLB"), used)) static PIMAGE_TLS_CALLBACK tls_entry = tls_callback;

int mainCRTStartup(void);
static SIZE_T entry_depth, reserve;

/* ---- the recorded rows: how[0] who clears the stack (e the entry point, t a thread, m main), how[1] what (0 nothing, 1 all
 * above its return address, 2 that too), how[2] how it ends (x ExitProcess, r a return, n a return at once, without
 * a call before it, u an uncaught exception, f that with a top-level filter) */
#define RET_AT() ((char *)__builtin_dwarf_cfa() - sizeof(void *))
static const char *row_how;
static LONG WINAPI top_filter(EXCEPTION_POINTERS *e) { (void)e; ExitProcess(77); }
static void raise_1441(void) { RaiseException(0xE0001441, 0, 0, NULL); }
static __attribute__((noinline)) int frames(void) { void *v[62]; int n = RtlCaptureStackBackTrace(0, 62, v, NULL); return n; }
static __attribute__((noinline)) void row(char *ret_at)
{
    static volatile char *p, *end;
    static int before, lost;
    if (row_how[2] != 'n') before = frames();
    end = STACK_BASE;
    if (row_how[1] != '0') for (p = ret_at + (row_how[1] == '1' ? sizeof(void *) : 0); p < end; p++) *p = 0;
    if (row_how[2] == 'n') return;
    lost = before - frames();
    /* the frames of kernel32 and ntdll above a first function: x64 5 of 6 are left, then 4; x86 1 of 3 */
    if (row_how[0] != 'm' && (sizeof(void *) == 8 || row_how[1] < '2') && lost != (row_how[1] - '0') * (sizeof(void *) == 8 ? 1 : 2)) ExitProcess(100 + lost);
    if (raise_vectored() != 1) ExitProcess(90);
    if (guarded(raise_1441) != 1) ExitProcess(91);
    if (row_how[2] == 'x') ExitProcess(42);
    if (row_how[2] == 'r') return;
    if (row_how[2] == 'f') SetUnhandledExceptionFilter(top_filter);
    RaiseException(0xE0001443, 0, 0, NULL);
    ExitProcess(92);
}
static DWORD WINAPI row_thread(void *p) { (void)p; row(RET_AT()); return 43; }

/* ---- what the entry point and a thread's start routine find above their return address */
struct place { SIZE_T depth, align; int own, host, records, last, in_ntdll; };
static __attribute__((noinline)) void look(struct place *w, char *ret_at)
{
    char *base = STACK_BASE, *low = STACK_DEALLOC;
    w->depth = base - ret_at;
    w->align = (ULONG_PTR)base & 0xFFFF;
    for (char **p = (char **)ret_at; (char *)p < base; p++) {
        if (*p >= low && *p < base) w->own++;
        if (*p >= base && *p < base + 0x40000) w->host++;   /* the runtime's frames and libc's data lie there */
    }
#ifndef _WIN64
    IMAGE_DOS_HEADER *nt = (void *)GetModuleHandleA("ntdll.dll");
    char *nt_end = (char *)nt + ((IMAGE_NT_HEADERS *)((char *)nt + nt->e_lfanew))->OptionalHeader.SizeOfImage;
    char **r;
    for (r = (char **)((NT_TIB *)NtCurrentTeb())->ExceptionList; (char *)r > ret_at && (char *)r < base && w->records < 9; r = (char **)r[0]) {
        w->records++;
        w->in_ntdll += r[1] >= (char *)nt && r[1] < nt_end;
    }
    w->last = r == (char **)-1;
#endif
}
static struct place entry_place, thread_place;
static DWORD WINAPI place_thread(void *p) { (void)p; look(&thread_place, RET_AT()); return 0; }
int WINAPI program_entry(void *peb)   /* the image's entry point (Makefile) */
{
    (void)peb;
    entry_depth = STACK_BASE - (char *)__builtin_frame_address(0);
    reserve = STACK_BASE - STACK_DEALLOC;
    if (!strstr(GetCommandLineA(), " child")) at_stage("entry point", TRUE);
    look(&entry_place, RET_AT());
    row_how = strstr(GetCommandLineA(), " child row ");
    if (row_how && *(row_how += 11) == 'e') { row(RET_AT()); return 41; }
    return mainCRTStartup();
}

/* ---- an FLS callback at a thread's end: x86, the chain still ends in the record of ntdll that every thread begins with
 * (bug: after ExitThread the chain was empty). how: 1 a return, 2 ExitThread, 3 ExitThread on a fiber's
 * stack when the thread's own fiber is deleted: the runtime ends it on another stack */
static DWORD end_fls;
static LONG ends, ends_in_ntdll;
static void WINAPI at_end(void *how)
{
    (void)how;
    ends++;
#ifndef _WIN64
    char *nt = (char *)GetModuleHandleA("ntdll.dll"), **last = NULL, **r;
    for (r = (char **)((NT_TIB *)NtCurrentTeb())->ExceptionList; (char *)r >= STACK_LIMIT && (char *)r < STACK_BASE && r > last; r = (char **)r[0]) last = r;
    if (r != (char **)-1 || !last || last[1] < nt || last[1] >= nt + ((IMAGE_NT_HEADERS *)(nt + ((IMAGE_DOS_HEADER *)nt)->e_lfanew))->OptionalHeader.SizeOfImage) return;
#endif
    ends_in_ntdll++;
}
static void CALLBACK end_fiber(void *threads_own) { DeleteFiber(threads_own); FlsSetValue(end_fls, threads_own); ExitThread(0); }
static DWORD WINAPI end_thread(void *how)
{
    if (how == (void *)3) SwitchToFiber(CreateFiber(0, end_fiber, ConvertThreadToFiber(NULL)));
    FlsSetValue(end_fls, how);
    if (how == (void *)2) ExitThread(0);
    return 0;
}
static HANDLE pool_done;
static DWORD WINAPI pool_work(void *p) { (void)p; at_stage("thread pool", TRUE); SetEvent(pool_done); return 0; }

/* the stack cleared down to the stack pointer and never put back, as the game does it */
#ifdef _WIN64
#define CLEAR_ALL() __asm__ volatile("movq %%gs:8, %%rsi\n1: subq $8, %%rsi\n\tcmpq %%rsp, %%rsi\n\tjb 2f\n\tmovq $0, (%%rsi)\n\tjmp 1b\n2:" ::: "rsi", "memory", "cc")
#else
#define CLEAR_ALL() __asm__ volatile("movl %%fs:4, %%esi\n1: subl $4, %%esi\n\tcmpl %%esp, %%esi\n\tjb 2f\n\tmovl $0, (%%esi)\n\tjmp 1b\n2:" ::: "esi", "memory", "cc")
#endif
static __attribute__((noinline, noreturn)) void clear_and_exit_process(void)
{
    guarded(write_null);   /* (a caught write near address 0: from then on the runtime watches the thread for writes to its own data) */
    CLEAR_ALL();
    stage = "cleared for good";
    go_on();
    wait_threads();
    ExitProcess(fails ? 1 : 42);
}
static __attribute__((noinline, noreturn)) void clear_and_exit_thread(void)
{
    CLEAR_ALL();
    ExitThread(43);   /* the last thread: the process ends with its code */
}
static __attribute__((noinline)) int deep(void)
{
    volatile char *p = _alloca(40u << 20);   /* (touches every page) */
    p[0] = 44;
    return p[0];
}
static void check_place(const struct place *w)
{
    CHECK(w->align == 0, "StackBase mod 64 KB: %#lx", (unsigned long)w->align);
    CHECK(w->depth >= 0xA0 && w->depth <= 0x800, "it starts %#lx below StackBase", (unsigned long)w->depth);
    CHECK(w->host == 0, "%d words into the runtime's data", w->host);
#ifdef _WIN64
    CHECK(w->own == 0, "%d words into the stack", w->own);
#else
    CHECK(w->own <= 4, "%d words into the stack", w->own);
    CHECK(w->records == 2 && w->in_ntdll == 2 && w->last, "%d exception records, %d with a handler in ntdll, end of the chain: %d", w->records, w->in_ntdll, w->last);
#endif
}
static DWORD child(const char *how)
{
    char cmd[2 * MAX_PATH];
    STARTUPINFOA si = { .cb = sizeof si };
    PROCESS_INFORMATION pi;
    DWORD code = ~0u;
    char exe[MAX_PATH];
    GetModuleFileNameA(NULL, exe, sizeof exe);
    snprintf(cmd, sizeof cmd, "\"%s\" child %s", exe, how);
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return ~1u;
    if (WaitForSingleObject(pi.hProcess, 10000) == WAIT_OBJECT_0) GetExitCodeProcess(pi.hProcess, &code);
    else TerminateProcess(pi.hProcess, 99);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    return code;
}
/* The suspended thread's first instruction is a "ret" to where it would have started: its return address is pushed on its
 * stack, `below` bytes further down, as injectors and launchers do. */
static BOOL start_through_ret(HANDLE process, HANDLE thread, SIZE_T below)
{
    CONTEXT c = { .ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER };
    BYTE *ret = VirtualAllocEx(process, NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    if (!ret || !WriteProcessMemory(process, ret, "\xC3", 1, NULL) || !GetThreadContext(thread, &c)) return FALSE;
#ifdef _WIN64
    DWORD64 *sp = &c.Rsp, *pc = &c.Rip;
#else
    DWORD *sp = &c.Esp, *pc = &c.Eip;
#endif
    *sp -= sizeof *sp + below;
    if (!WriteProcessMemory(process, (void *)*sp, pc, sizeof *pc, NULL)) return FALSE;
    *pc = (ULONG_PTR)ret;
    return SetThreadContext(thread, &c) && ResumeThread(thread) == 1;
}
static DWORD WINAPI returns_43(void *p) { return p == &pool_done ? 43 : 0; }
static void pushed_before_the_start(void)
{
    STARTUPINFOA si = { .cb = sizeof si };
    PROCESS_INFORMATION pi;
    DWORD code = 0;
    char exe[MAX_PATH], cmd[2 * MAX_PATH];
    int lost = 0;
    stage = "pushed before the start";
    GetModuleFileNameA(NULL, exe, sizeof exe);
    snprintf(cmd, sizeof cmd, "\"%s\" child row e0x", exe);
    for (SIZE_T below = 0; below <= 3072; below += 512) {   /* (the DLLs' initialisation ran 1 KB below the first stack pointer, over it) */
        CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi), "error %lu", GetLastError());
        CHECK(start_through_ret(pi.hProcess, pi.hThread, below), "error %lu", GetLastError());
        if (WaitForSingleObject(pi.hProcess, 10000) != WAIT_OBJECT_0) TerminateProcess(pi.hProcess, 99);
        CHECK(GetExitCodeProcess(pi.hProcess, &code) && code == 42, "%#lx, pushed %lu bytes below", code, (ULONG)below);
        CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    }
    for (int i = 0; i < 100; i++) {
        HANDLE t = CreateThread(NULL, 0, returns_43, &pool_done, CREATE_SUSPENDED, NULL);
        if (!start_through_ret(GetCurrentProcess(), t, i % 7 * 512) || WaitForSingleObject(t, 5000) != WAIT_OBJECT_0 || !GetExitCodeThread(t, &code) || code != 43) lost++;
        CloseHandle(t);
    }
    CHECK(!lost, "%d of 100 threads, the last code %#lx", lost, code);
}
int main(int argc, char **argv)
{
    DWORD code;
    if (argc > 2) {
        if (!strcmp(argv[2], "process")) clear_and_exit_process();
        if (!strcmp(argv[2], "thread")) clear_and_exit_thread();
        if (!strcmp(argv[2], "deep")) return deep();
        if (row_how && row_how[0] == 't') {
            HANDLE t = CreateThread(NULL, 0, row_thread, NULL, 0, NULL);
            WaitForSingleObject(t, INFINITE);
            return GetExitCodeThread(t, &code) && code == 43 ? 44 : 45;
        }
        if (row_how) row(RET_AT());
        return 46;
    }
    at_stage("main", TRUE);
    CHECK(entry_depth < 0x1000, "the entry point starts %#lx below StackBase", (unsigned long)entry_depth);
    CHECK(reserve >= (64u << 20), "%#lx bytes for a program linked with --stack 64 MB", (unsigned long)reserve);
    pool_done = CreateEventA(NULL, TRUE, FALSE, NULL);
    CHECK(QueueUserWorkItem(pool_work, NULL, WT_EXECUTELONGFUNCTION) && WaitForSingleObject(pool_done, 10000) == WAIT_OBJECT_0, "error %lu", GetLastError());
    stage = "children";
    CHECK((code = child("process")) == 42, "%#lx", code);
    CHECK((code = child("thread")) == 43, "%#lx", code);
    CHECK((code = child("deep")) == 44, "%#lx", code);
    WaitForSingleObject(CreateThread(NULL, 0, place_thread, NULL, 0, NULL), 5000);
    stage = "at the entry point"; check_place(&entry_place);
    stage = "at a thread's start"; check_place(&thread_place);
    stage = "at a thread's end";
    end_fls = FlsAlloc(at_end);
    for (LONG how = 1; how <= 3; how++) {
        HANDLE t = CreateThread(NULL, 0, end_thread, (void *)(SIZE_T)how, 0, NULL);
        CHECK(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0 && ends == how && ends_in_ntdll == how, "way %ld: %ld callbacks, %ld with ntdll's record", how, ends, ends_in_ntdll);
        CloseHandle(t);
    }
    static const struct { const char *how; DWORD x64, x86; } rows[] = {
        { "row e0x", 42, 42 }, { "row e0u", 0xE0001443, 0xE0001443 }, { "row e0f", 77, 77 },
        { "row e1x", 42, 0xE0001441 }, { "row e1u", 0xE0001443, 0xE0001441 }, { "row e1f", 0xE0001443, 0xE0001441 },
        { "row e0n", 41, 41 }, { "row e0r", 41, 41 }, { "row e1n", 41, 41 }, { "row e1r", 41, 0xE0001441 },   /* (sweep228: q1440.returns.*) */
        { "row e2x", 42, 0xE0001441 }, { "row e2r", 0xC0000005, 0xE0001441 }, { "row e2f", 0xE0001443, 0xE0001441 },
        { "row t0r", 44, 44 }, { "row t0f", 77, 77 },
        { "row t1x", 42, 0xE0001441 }, { "row t1r", 44, 0xE0001441 }, { "row t1f", 0xE0001443, 0xE0001441 },
        { "row t2r", 0xC0000005, 0xE0001441 }, { "row t2f", 0xE0001443, 0xE0001441 },
        { "row m0u", 0xE0001443, 0xE0001443 }, { "row m0f", 77, 77 },
        { "row m1x", 42, 0xE0001441 }, { "row m1f", 0xE0001443, 0xE0001441 },
    };
    for (unsigned i = 0; i < sizeof rows / sizeof *rows; i++) {
        const DWORD want = sizeof(void *) == 8 ? rows[i].x64 : rows[i].x86;
        stage = rows[i].how;
        CHECK((code = child(rows[i].how)) == want, "%#lx, Windows %#lx", code, want);
    }
    pushed_before_the_start();
#ifndef _WIN64
    /* only a record cleared as a whole is one of those: with a next one behind an empty handler, the handlers before it run */
    stage = "an empty handler";
    struct frame none = { *(void **)NtCurrentTeb(), NULL, { 0 } };
    __asm__ volatile("movl %0, %%fs:0" : : "r"(&none) : "memory");
    CHECK(guarded(raise_1441) == 1, "no exception");
    __asm__ volatile("movl %0, %%fs:0" : : "r"(none.next) : "memory");
#endif
    fails += main_stack_dll_fails();
    if (!fails) printf("MAIN STACK 1440 OK\n");
    return fails ? 1 : 0;
}
#endif
