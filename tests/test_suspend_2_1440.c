/*
 * SuspendThread, GetThreadContext and SetThreadContext of a thread in a system call (wave 1440, SUSPEND-2).
 *
 *  place    SetThreadContext on a thread that waits, by ntdll's function and (x64) by a "syscall" of its own: Windows goes on waiting,
 *           GetThreadContext shows the new place, and when the wait is over the thread goes there and the event or packet is used up.
 *           Recorded on Win11 26100: win-26100-q1440 run29, sweep460, q1440.context.*, x64 and x86, set once and twice.
 *           (Bug: by its own instruction the thread left the wait at once, the event stayed set, a second Set found it ended.)
 *  regs     (x64) only Rip is changed in such a wait: every other register is the program's own (PTB-8; bug: the stack pointer was
 *           that of the runtime's system call stack).
 */
#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)
#define SOON 5000
#ifdef _WIN64
#define PC Rip
#define SP Rsp
#else
#define PC Eip
#define SP Esp
#endif
typedef CONTEXT __attribute__((aligned(16))) context;

static HANDLE port, event;
static int (WINAPI *queued)(HANDLE);
typedef LONG (WINAPI *remove_fn)(HANDLE, ULONG_PTR *, void **, IO_STATUS_BLOCK *, LARGE_INTEGER *);
typedef LONG (WINAPI *wait_fn)(HANDLE, BOOLEAN, LARGE_INTEGER *);
static remove_fn remove_by[2];
static wait_fn wait_by[2];

static void until_waiting(HANDLE t)
{
    if (!queued || queued(t) < 0) { Sleep(100); return; }
    DWORD end = GetTickCount() + SOON;
    while (!queued(t) && (int)(end - GetTickCount()) > 0) Sleep(1);
    CHECK(queued(t) == 1, "the thread does not wait");
}
static void get(HANDLE t, context *c)
{
    CHECK(SuspendThread(t) != (DWORD)-1, "SuspendThread: %lu", GetLastError());
    memset(c, 0, sizeof *c); c->ContextFlags = CONTEXT_FULL;
    CHECK(GetThreadContext(t, c), "GetThreadContext: %lu", GetLastError());
}
static void set(HANDLE t, context *c)
{
    CHECK(SetThreadContext(t, c), "SetThreadContext: %lu", GetLastError());
    ResumeThread(t);
}

#ifdef _WIN64
/* system calls of the program's own (the numbers of 26100) */
LONG WINAPI raw_remove(HANDLE, ULONG_PTR *, void **, IO_STATUS_BLOCK *, LARGE_INTEGER *);
LONG WINAPI raw_wait(HANDLE, BOOLEAN, LARGE_INTEGER *);
extern char raw_remove_back[], raw_wait_back[];
__asm__(".text\nraw_remove:\n movq %rcx, %r10\n movl $9, %eax\n syscall\nraw_remove_back:\n ret\n"
        "raw_wait:\n movq %rcx, %r10\n movl $4, %eax\n syscall\nraw_wait_back:\n ret\n");
#endif

/* ---- place */
static HANDLE landed_event;
static LONG came_back;
static void landed(void) { SetEvent(landed_event); ExitThread(6); }
static DWORD WINAPI waiter(void *p)
{
    int way = (int)(INT_PTR)p;
    ULONG_PTR key; void *ctx; IO_STATUS_BLOCK io;
    if (way & 1) remove_by[way >> 1](port, &key, &ctx, &io, NULL);
    else wait_by[way >> 1](event, FALSE, NULL);
    InterlockedIncrement(&came_back);
    return 0;
}
static void test_place(void)
{
    static const char *const names[] = { "NtWaitForSingleObject", "NtRemoveIoCompletion", "its own syscall 4", "its own syscall 9" };
    context c;
    landed_event = CreateEventA(NULL, FALSE, FALSE, NULL);
    for (int way = 0; way < 4; way++) {
        if (!wait_by[way >> 1]) continue;
        for (int twice = 0; twice < 2; twice++) {
            const char *n = names[way];
            HANDLE t = CreateThread(NULL, 0, waiter, (void *)(INT_PTR)way, 0, NULL);
            until_waiting(t);
            get(t, &c);
#ifdef _WIN64
            if (way >> 1) CHECK(c.Rip == (ULONG_PTR)(way & 1 ? raw_remove_back : raw_wait_back), "%s: Rip %llx", n, c.Rip);
#endif
            c.PC = (ULONG_PTR)landed;
            c.SP = ((c.SP - 0x100) & ~(ULONG_PTR)15) - sizeof(void *);
            set(t, &c);
            CHECK(WaitForSingleObject(landed_event, 60) == WAIT_TIMEOUT, "%s: the wait is over already", n);
            if (twice) {
                context d;
                get(t, &d);
                CHECK(d.PC == c.PC && d.SP == c.SP, "%s: the context after the Set: %p %p", n, (void *)d.PC, (void *)d.SP);
                set(t, &d);
                CHECK(WaitForSingleObject(landed_event, 60) == WAIT_TIMEOUT, "%s, set twice: the wait is over already", n);
            }
            if (way & 1) PostQueuedCompletionStatus(port, 7, 1, NULL); else SetEvent(event);
            CHECK(WaitForSingleObject(landed_event, SOON) == WAIT_OBJECT_0, "%s: not at the new place", n);
            DWORD code = 0;
            CHECK(WaitForSingleObject(t, SOON) == WAIT_OBJECT_0 && GetExitCodeThread(t, &code) && code == 6, "%s: the thread's end: %lx", n, code);
            DWORD len; ULONG_PTR key; OVERLAPPED *ov;
            if (way & 1) CHECK(!GetQueuedCompletionStatus(port, &len, &key, &ov, 0), "%s: the packet is still there", n);
            else CHECK(WaitForSingleObject(event, 0) == WAIT_TIMEOUT, "%s: the event is still set", n);
            ResetEvent(landed_event);
            CloseHandle(t);
        }
    }
    CHECK(!came_back, "%ld waits came back to their caller", came_back);
    CloseHandle(landed_event);
}

#ifdef _WIN64
/* ---- regs: rbx, rbp, rsi, rdi, r12 to r15, rsp and xmm6 before the system call and at the new place */
ULONG_PTR regs_before[9], regs_there[9], xmm_there[2];
void regs_wait(HANDLE h);
void regs_landed(void);
__asm__(".text\n"
        ".macro regs_store to\n"
        " movq %rbx, \\to(%rip)\n movq %rbp, 8+\\to(%rip)\n movq %rsi, 16+\\to(%rip)\n movq %rdi, 24+\\to(%rip)\n"
        " movq %r12, 32+\\to(%rip)\n movq %r13, 40+\\to(%rip)\n movq %r14, 48+\\to(%rip)\n movq %r15, 56+\\to(%rip)\n movq %rsp, 64+\\to(%rip)\n"
        ".endm\n"
        "regs_wait:\n"
        " subq $40, %rsp\n"
        " movq $0x1101, %rbx\n movq $0x1102, %rbp\n movq $0x1103, %rsi\n movq $0x1104, %rdi\n"
        " movq $0x1105, %r12\n movq $0x1106, %r13\n movq $0x1107, %r14\n movq $0x1108, %r15\n movq %r15, %xmm6\n"
        " regs_store regs_before\n"
        " movq %rcx, %r10\n xorl %edx, %edx\n xorl %r8d, %r8d\n movl $4, %eax\n syscall\n"
        " ud2\n"
        "regs_landed:\n"
        " regs_store regs_there\n movdqu %xmm6, xmm_there(%rip)\n"
        " andq $-16, %rsp\n subq $32, %rsp\n movl $6, %ecx\n call ExitThread\n");
static DWORD WINAPI regs_waiter(void *p) { regs_wait(p); return 0; }
static void test_regs(void)
{
    static const char *const names[] = { "rbx", "rbp", "rsi", "rdi", "r12", "r13", "r14", "r15", "rsp" };
    context c;
    HANDLE t = CreateThread(NULL, 0, regs_waiter, event, 0, NULL);
    until_waiting(t);
    get(t, &c);
    ULONG_PTR shown[] = { c.Rbx, c.Rbp, c.Rsi, c.Rdi, c.R12, c.R13, c.R14, c.R15, c.Rsp };
    for (int i = 0; i < 9; i++) CHECK(shown[i] == regs_before[i], "GetThreadContext: %s %llx, not %llx", names[i], shown[i], regs_before[i]);
    c.Rip = (ULONG_PTR)regs_landed;
    set(t, &c);
    SetEvent(event);
    CHECK(WaitForSingleObject(t, SOON) == WAIT_OBJECT_0, "the thread does not end");
    for (int i = 0; i < 9; i++) CHECK(regs_there[i] == regs_before[i], "at the new place: %s %llx, not %llx", names[i], regs_there[i], regs_before[i]);
    CHECK(xmm_there[0] == 0x1108, "at the new place: xmm6 %llx", xmm_there[0]);
    CloseHandle(t);
}
#endif

int main(int argc, char **argv)
{
    HMODULE n = GetModuleHandleA("ntdll.dll");
    const char *part = argc > 1 ? argv[1] : "";
    setvbuf(stdout, NULL, _IONBF, 0);
    queued = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaTestWaitQueued");
    remove_by[0] = (void *)GetProcAddress(n, "NtRemoveIoCompletion");
    wait_by[0] = (void *)GetProcAddress(n, "NtWaitForSingleObject");
#ifdef _WIN64
    remove_by[1] = raw_remove; wait_by[1] = raw_wait;
#endif
    port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    event = CreateEventA(NULL, FALSE, FALSE, NULL);
    if (!strcmp(part, "place")) test_place();
#ifdef _WIN64
    else if (!strcmp(part, "regs")) test_regs();
#endif
    else { printf("which part?\n"); return 2; }
    CloseHandle(event); CloseHandle(port);
    printf(fails ? "SUSPEND 2 1440: %d failed\n" : "SUSPEND 2 1440 OK\n", fails);
    return fails != 0;
}
