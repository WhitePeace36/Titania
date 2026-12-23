/* Programs that write a segment register. The host keeps its thread data behind %fs (x64) or %gs (i386), which the program may
 * write: on Windows FS means nothing in 64-bit code, GS nothing in 32-bit code, and the program goes on.
 * Bugs: "push fs; pop fs", "mov fs, 0" or wrfsbase (x64) and "mov gs, 0" (i386) ended the process at its next API call, exception
 * or suspension, without a word in the log (the fault handler faulted in its own first instruction until its stack was used up);
 * "mov fs, 0x53", the value FS has on Windows, raised an access violation (Linux has no such segment).
 * Expectations: rows q1440.<register>.<form>.<step> recorded on Windows 10.0.26100 (sweep160, x64 and x86); names as there.
 *
 *   test_segment_registers_1440.exe              everything below, "TEST_SEGMENT_REGISTERS_1440 OK", exit code 0
 *   test_segment_registers_1440.exe <row>        one form and step where Windows ends the process with C0000005 */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>

static int fails;
static const char *form = "-", *step = "-";
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d (%s.%s): %s\n", __LINE__, form, step, #c); fails++; } } while (0)
#define CHECKX(v, want) do { ULONG_PTR v_ = (ULONG_PTR)(v), w_ = (ULONG_PTR)(want); if (v_ != w_) { printf("FAIL line %d (%s.%s): %s = %#llx, want %#llx\n", __LINE__, form, step, #v, (unsigned long long)v_, (unsigned long long)w_); fails++; } } while (0)

typedef ULONG_PTR (__fastcall *codefn)(ULONG_PTR);
static BYTE *code;
static size_t code_n;
static codefn emit(const void *b, size_t n)
{
    BYTE *p = code + code_n;
    memcpy(p, b, n);
    p[n] = 0xC3;
    code_n += (n + 16) & ~(size_t)15;
    return (codefn)(void *)p;
}
#define CODE(...) ({ static const BYTE b_[] = { __VA_ARGS__ }; emit(b_, sizeof b_); })

static ULONG_PTR own[512];
static WORD sel53[8] = { 0x53, 0, 0x53, 0, 0x53, 0, 0x53, 0 };
struct form { const char *name; codefn f; ULONG_PTR arg; };
static struct form forms[40];
static int nforms, nharmless;   /* the first ones: every step works; then: those that raise at the write */
static void add(const char *n, codefn f, ULONG_PTR arg) { forms[nforms].name = n; forms[nforms].f = f; forms[nforms++].arg = arg; }
static codefn load_null;        /* mov eax, [xcx]: 2 bytes */

static void make_forms(void)
{
    codefn mov_fs = CODE(0x8E, 0xE1), mov_gs = CODE(0x8E, 0xE9);
    load_null = CODE(0x8B, 0x01);
#ifdef _WIN64
    add("fs.push_pop", CODE(0x0F, 0xA0, 0x0F, 0xA1), 0);
    add("fs.mov_0", mov_fs, 0);
    add("fs.mov_3", mov_fs, 3);
    add("fs.mov_2b", mov_fs, 0x2b);
    add("fs.mov_33", mov_fs, 0x33);
    add("fs.mov_23", mov_fs, 0x23);
    if (IsProcessorFeaturePresent(22 /* PF_RDWRFSGSBASE_AVAILABLE */)) add("fs.wrbase_0", CODE(0xF3, 0x48, 0x0F, 0xAE, 0xD1), 0);
#else
    add("gs.push_pop", CODE(0x0F, 0xA8, 0x0F, 0xA9), 0);
    add("gs.mov_0", mov_gs, 0);
    add("gs.mov_3", mov_gs, 3);
    add("gs.mov_2b", mov_gs, 0x2b);
    add("gs.mov_23", mov_gs, 0x23);
    add("fs.push_pop", CODE(0x0F, 0xA0, 0x0F, 0xA1), 0);
#endif
    /* 53h, every way to write it: the instruction is skipped, so its length and the stack must be right */
    add("fs.mov_53", mov_fs, 0x53);
    add("fs.mov_53 (operand size prefix)", CODE(0x66, 0x8E, 0xE1), 0x53);
    add("fs.mov_53 ([cx])", CODE(0x8E, 0x21), (ULONG_PTR)sel53);
    add("fs.mov_53 ([cx+4])", CODE(0x8E, 0x61, 0x04), (ULONG_PTR)sel53);
    add("fs.mov_53 ([cx-256])", CODE(0x8E, 0xA1, 0x00, 0xFF, 0xFF, 0xFF), (ULONG_PTR)sel53 + 256);
#ifdef _WIN64
    add("fs.mov_53 ([rcx+rdx*4+4])", CODE(0x33, 0xD2, 0x8E, 0x64, 0x91, 0x04), (ULONG_PTR)sel53);
    add("fs.mov_53 (mov r9d, ecx; mov fs, r9w)", CODE(0x44, 0x8B, 0xC9, 0x41, 0x8E, 0xE1), 0x53);
    add("fs.mov_53 ([rsp])", CODE(0x51, 0x8E, 0x24, 0x24, 0x59), 0x53);
    add("fs.mov_53 ([rsp+0])", CODE(0x51, 0x8E, 0x64, 0x24, 0x00, 0x59), 0x53);
    { static const BYTE rip[] = { 0x8E, 0x25, 0x01, 0, 0, 0, 0xC3, 0x53, 0x00 }; add("fs.mov_53 ([rip+1])", emit(rip, sizeof rip), 0); }
    add("fs.pop_53", CODE(0x51, 0x0F, 0xA1), 0x53);
    add("fs.pop_53 (two bytes)", CODE(0x66, 0x51, 0x66, 0x0F, 0xA1), 0x53);
    add("gs.mov_53", mov_gs, 0x53);
    add("gs.pop_53", CODE(0x51, 0x0F, 0xA9), 0x53);
    add("ds.mov_53", CODE(0x8E, 0xD9), 0x53);
    add("es.mov_53", CODE(0x8E, 0xC1), 0x53);
    add("gs.mov_0", mov_gs, 0);
    add("gs.mov_2b", mov_gs, 0x2b);
#else
    add("fs.mov_53 ([ecx*4+disp32])", CODE(0x33, 0xD2, 0x8E, 0x24, 0x95, 0, 0, 0, 0), 0);
    { BYTE *p = (BYTE *)(void *)forms[nforms - 1].f + 5; DWORD a = (DWORD)(ULONG_PTR)sel53; memcpy(p, &a, 4); }
    add("fs.mov_53 ([esp])", CODE(0x51, 0x8E, 0x24, 0x24, 0x59), 0x53);
    add("fs.pop_53", CODE(0x51, 0x0F, 0xA1), 0x53);
    add("fs.pop_53 (two bytes)", CODE(0x66, 0x51, 0x66, 0x0F, 0xA1), 0x53);
#endif
    nharmless = nforms;
    add("fs.mov_1234", mov_fs, 0x1234);
    add("gs.mov_1234", mov_gs, 0x1234);
#ifdef _WIN64
    if (IsProcessorFeaturePresent(22)) add("fs.wrbase_noncanonical", CODE(0xF3, 0x48, 0x0F, 0xAE, 0xD1), (ULONG_PTR)0x8000000000000000ull);
#endif
}

/* ---- handlers ---- */
#ifdef _WIN64
#define IP(c) ((c)->Rip)
#define SEG_CS 0x33
#else
#define IP(c) ((c)->Eip)
#define SEG_CS 0x23
#endif
static volatile LONG veh_mode, veh_calls;       /* 1: note and step over a two-byte access; 2: note only */
static EXCEPTION_RECORD seen;
static CONTEXT seen_ctx;
/* one thread's access under test: the handler notes it and goes on behind it */
struct store { const char *name; codefn f; ULONG_PTR arg; int at, len, pop, again /* so often the handler has it run once more */; int calls; EXCEPTION_RECORD rec; CONTEXT ctx; };
static DWORD tls_store = TLS_OUT_OF_INDEXES;
static LONG veh_store(EXCEPTION_POINTERS *ep, struct store *s)
{
    s->calls++;
    s->rec = *ep->ExceptionRecord;
    s->ctx = *ep->ContextRecord;
    if (s->rec.ExceptionCode == EXCEPTION_SINGLE_STEP && s->rec.ExceptionAddress == (BYTE *)(void *)s->f + s->at) ep->ContextRecord->EFlags |= 0x10000;   /* (a breakpoint at the instruction: over it) */
    if (s->rec.ExceptionCode == EXCEPTION_SINGLE_STEP) return EXCEPTION_CONTINUE_EXECUTION;   /* (a debug register: behind the instruction already) */
    if (s->rec.ExceptionCode != EXCEPTION_ACCESS_VIOLATION) return EXCEPTION_CONTINUE_SEARCH;
    if (s->calls <= s->again) return EXCEPTION_CONTINUE_EXECUTION;
    IP(ep->ContextRecord) += s->len;
#ifdef _WIN64
    ep->ContextRecord->Rsp += s->pop;
#endif
    return EXCEPTION_CONTINUE_EXECUTION;
}
static void do_store(struct store *s) { s->calls = 0; TlsSetValue(tls_store, s); s->f(s->arg); TlsSetValue(tls_store, NULL); }
static LONG CALLBACK veh(EXCEPTION_POINTERS *ep)
{
    if (tls_store != TLS_OUT_OF_INDEXES && TlsGetValue(tls_store)) return veh_store(ep, TlsGetValue(tls_store));
    if (!veh_mode) return EXCEPTION_CONTINUE_SEARCH;
    veh_calls++;
    seen = *ep->ExceptionRecord;
    seen_ctx = *ep->ContextRecord;
    if (veh_mode == 2) return EXCEPTION_CONTINUE_SEARCH;
    if (seen.ExceptionCode == EXCEPTION_ACCESS_VIOLATION) IP(ep->ContextRecord) += 2;
    return EXCEPTION_CONTINUE_EXECUTION;
}
static void check_segs(const CONTEXT *c)        /* CONTEXT always shows these, whatever the registers hold */
{
    CHECKX(c->SegFs, 0x53); CHECKX(c->SegGs, 0x2b); CHECKX(c->SegDs, 0x2b); CHECKX(c->SegEs, 0x2b); CHECKX(c->SegCs, SEG_CS); CHECKX(c->SegSs, 0x2b);
}
/* SetThreadContext takes other segment values without an error and ignores them (q1440.*.SetThreadContext.*) */
static void set_segs(HANDLE suspended, CONTEXT c)
{
    static const WORD v[] = { 0, 3, 0x2b, 0x53, 0x33, 0x1234 };
    size_t i;
    for (i = 0; i < sizeof v / sizeof *v; i++) {
        c.SegFs = c.SegGs = c.SegDs = c.SegEs = v[i];
        CHECK(SetThreadContext(suspended, &c));
        c.SegFs = c.SegGs = c.SegDs = c.SegEs = 0x77;
        CHECK(GetThreadContext(suspended, &c));
        check_segs(&c);
    }
}
/* call f(arg); 1: it raised an exception that a frame's handler caught */
#ifdef _WIN64
int guarded(codefn f, ULONG_PTR arg);
__asm__(".text\n.globl guarded\n.def guarded; .scl 2; .type 32; .endef\n.seh_proc guarded\nguarded:\n"
        "subq $40, %rsp\n.seh_stackalloc 40\n.seh_endprologue\n"
        "movq %rcx, %rax\nmovq %rdx, %rcx\n.Lsr_begin:\ncall *%rax\nnop\n.Lsr_end:\nxorl %eax, %eax\njmp .Lsr_out\n"
        ".Lsr_except:\nmovl $1, %eax\n.Lsr_out:\naddq $40, %rsp\nret\n"
        ".seh_handler __C_specific_handler, @except\n.seh_handlerdata\n.long 1\n.rva .Lsr_begin, .Lsr_end\n.long 1\n.rva .Lsr_except\n"
        ".text\n.seh_endproc\n");
#else
static jmp_buf jb;
struct frame { struct frame *prev; void *handler; };
static EXCEPTION_DISPOSITION __cdecl frame_handler(EXCEPTION_RECORD *rec, struct frame *f, CONTEXT *ctx, void *disp)
{
    (void)f; (void)ctx; (void)disp;
    if (rec->ExceptionFlags & 6) return ExceptionContinueSearch;
    longjmp(jb, 1);
}
static __attribute__((noinline)) int guarded(codefn f, ULONG_PTR arg)
{
    volatile int caught = 0;
    struct frame fr = { (struct frame *)__readfsdword(0), frame_handler };
    __writefsdword(0, (DWORD)&fr);
    if (!setjmp(jb)) f(arg); else caught = 1;
    __writefsdword(0, (DWORD)fr.prev);
    return caught;
}
#endif

/* ---- steps ---- */
static const struct form *F;
static void put(void) { F->f(F->arg); }

static void api(void)
{
    char b[40];
    void *p;
    put();
    SetLastError(1234);
    CHECKX(GetLastError(), 1234);
    p = HeapAlloc(GetProcessHeap(), 0, 5000); CHECK(p); CHECK(HeapFree(GetProcessHeap(), 0, p));
    CHECKX(GetFileAttributesW(L"C:\\q1440\\none"), INVALID_FILE_ATTRIBUTES);
    CHECKX(GetLastError(), ERROR_PATH_NOT_FOUND);
    snprintf(b, sizeof b, "%d %.2f", 17, 2.5); CHECK(!strcmp(b, "17 2.50"));
    put();
    Sleep(1);
}
static void faults(void)
{
    veh_mode = 2; veh_calls = 0;
    put();
    CHECKX(guarded(load_null, 0), 1);
    veh_mode = 0;
    CHECKX(veh_calls, 1); CHECKX(seen.ExceptionCode, EXCEPTION_ACCESS_VIOLATION); CHECKX(seen.ExceptionInformation[0], 0); CHECKX(seen.ExceptionInformation[1], 0);
    veh_mode = 1; veh_calls = 0;
    put();
    load_null(0);
    veh_mode = 0;
    CHECKX(veh_calls, 1); CHECKX(seen.ExceptionCode, EXCEPTION_ACCESS_VIOLATION); CHECKX((ULONG_PTR)seen.ExceptionAddress, (ULONG_PTR)(void *)load_null);
    check_segs(&seen_ctx);
}
static void raised(void)
{
    veh_mode = 1; veh_calls = 0;
    put();
    RaiseException(0xE0001440, 0, 0, NULL);
    veh_mode = 0;
    CHECKX(veh_calls, 1); CHECKX(seen.ExceptionCode, 0xE0001440);
}
static void syscalls(void)
{
    static LONG (WINAPI *ntclose)(HANDLE);
    LONG st = 0;
    if (!ntclose) ntclose = (LONG (WINAPI *)(HANDLE))(void *)GetProcAddress(GetModuleHandleA("ntdll"), "NtClose");
    put();
#ifdef _WIN64
    { static LONG (WINAPI *raw)(HANDLE); if (!raw) raw = (LONG (WINAPI *)(HANDLE))(void *)CODE(0x4C, 0x8B, 0xD1, 0xB8, 0x0F, 0, 0, 0, 0x0F, 0x05); st = raw((HANDLE)(ULONG_PTR)0x7654320); }
#else
    __asm__ volatile("pushl $0x7654320\n\tpushl $0\n\tmovl $0x0F, %%eax\n\tcall *%%fs:0xC0\n\taddl $8, %%esp" : "=a"(st) : : "ecx", "edx", "memory", "cc");
#endif
    CHECKX((DWORD)st, 0xC0000008);
    put();
    CHECKX((DWORD)ntclose((HANDLE)(ULONG_PTR)0x7654320), 0xC0000008);
}
static volatile LONG go, stop;
static DWORD WINAPI spinner(void *p) { (void)p; put(); go = 1; while (!stop) YieldProcessor(); return 7; }
static DWORD WINAPI waiter(void *p) { put(); go = 1; WaitForSingleObject(p, 5000); put(); return 7; }
static DWORD WINAPI brief(void *p) { (void)p; put(); return 7; }   /* the thread's end with it */
static DWORD WINAPI brief2(void *p) { (void)p; put(); ExitThread(7); return 0; }
static void threads(void)
{
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    DWORD (WINAPI *const fn[4])(void *) = { spinner, waiter, brief, brief2 };
    int i, k;
    for (i = 0; i < 4; i++) {
        HANDLE t;
        DWORD x = 0;
        go = stop = 0;
        put();
        ResetEvent(ev);
        t = CreateThread(NULL, 0, fn[i], ev, 0, NULL);
        CHECK(t);
        if (i < 2) {
            CONTEXT c;
            while (!go) Sleep(0);
            for (k = 0; k < 2; k++) {
                CHECKX(SuspendThread(t), 0);
                memset(&c, 0, sizeof c); c.ContextFlags = CONTEXT_FULL | CONTEXT_SEGMENTS;
                CHECK(GetThreadContext(t, &c));
                check_segs(&c);
                if (i == 0) set_segs(t, c);
                CHECKX(ResumeThread(t), 1);
            }
            stop = 1; SetEvent(ev);
        }
        CHECKX(WaitForSingleObject(t, 5000), WAIT_OBJECT_0);
        CHECK(GetExitCodeThread(t, &x)); CHECKX(x, 7);
        CloseHandle(t);
    }
    CloseHandle(ev);
}
static LRESULT CALLBACK wndproc(HWND w, UINT m, WPARAM wp, LPARAM lp) { if (m == WM_APP) { put(); return (LRESULT)(wp + lp); } put(); return DefWindowProcW(w, m, wp, lp); }
static void messages(void)
{
    WNDCLASSW wc = { .lpfnWndProc = wndproc, .hInstance = GetModuleHandleW(NULL), .lpszClassName = L"seg1440" };
    MSG m;
    HWND w;
    RegisterClassW(&wc);
    w = CreateWindowW(L"seg1440", L"", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, wc.hInstance, NULL);
    CHECK(w);
    put();
    CHECKX(SendMessageW(w, WM_APP, 40, 2), 42);
    put();
    CHECK(PostMessageW(w, WM_APP, 1, 2));
    put();
    CHECK(PeekMessageW(&m, w, WM_APP, WM_APP, PM_REMOVE));
    CHECKX(DispatchMessageW(&m), 3);
    CHECK(DestroyWindow(w));
}
static void *main_fiber;
static volatile LONG apcs;
static void CALLBACK fiber(void *p) { for (;;) { ++*(volatile LONG *)p; put(); SwitchToFiber(main_fiber); } }
static void CALLBACK apc(ULONG_PTR p) { put(); apcs += (LONG)p; }
static void fibers_apcs(void)
{
    volatile LONG n = 0;
    void *f = CreateFiber(0, fiber, (void *)&n);
    CHECK(f);
    put(); SwitchToFiber(f); put(); SwitchToFiber(f);
    CHECKX(n, 2);
    put();
    DeleteFiber(f);
    apcs = 0;
    CHECK(QueueUserAPC(apc, GetCurrentThread(), 5));
    put();
    CHECKX(SleepEx(10, TRUE), WAIT_IO_COMPLETION);
    CHECKX(apcs, 5);
}
static const struct { const char *name; void (*f)(void); } steps[] = {
    { "api", api }, { "try_av, veh", faults }, { "RaiseException", raised }, { "syscall", syscalls }, { "threads", threads }, { "messages", messages }, { "fibers_apcs", fibers_apcs },
};
static void run_forms(int from, int to)
{
    int i;
    size_t s;
    for (i = from; i < to; i++)
        for (s = 0; s < sizeof steps / sizeof *steps; s++) {
            F = &forms[i]; form = F->name; step = steps[s].name;
            steps[s].f();
        }
    form = step = "-";
}

/* the write itself raises: C0000005 (0, -1), a frame's handler gets it, everything goes on */
static void raising(void)
{
    int i;
    step = "try_write";
    for (i = nharmless; i < nforms; i++) {
        F = &forms[i]; form = F->name;
        veh_mode = 2; veh_calls = 0;
        CHECKX(guarded(F->f, F->arg), 1);
        veh_mode = 0;
        CHECKX(veh_calls, 1); CHECKX(seen.ExceptionCode, EXCEPTION_ACCESS_VIOLATION); CHECKX(seen.NumberParameters, 2);
        CHECKX(seen.ExceptionInformation[0], 0); CHECKX(seen.ExceptionInformation[1], ~(ULONG_PTR)0);
        CHECKX(GetFileAttributesW(L"C:\\q1440\\none"), INVALID_FILE_ATTRIBUTES);
    }
}

#ifdef _WIN64
/* wrfsbase and wrgsbase with an address of the program's: it can be read, so nothing faults (fs.wrbase_own.*, gs.wrbase_own.*) */
static void own_base(int gs)
{
    static struct form f[2] = { { "fs.wrbase_own", NULL, (ULONG_PTR)&own[256] }, { "gs.wrbase_own", NULL, (ULONG_PTR)&own[256] } };
    ULONG_PTR teb = (ULONG_PTR)NtCurrentTeb();
    int k;
    if (!IsProcessorFeaturePresent(22)) return;
    f[gs].f = gs ? CODE(0xF3, 0x48, 0x0F, 0xAE, 0xD9) : CODE(0xF3, 0x48, 0x0F, 0xAE, 0xD1);
    F = &f[gs]; form = F->name;
    step = "try_av, veh"; faults();
    CHECKX(NtCurrentTeb(), teb);
    step = "GetThreadContext.running, SetThreadContext";
    for (k = 0; k < 2; k++) {
        CONTEXT c;
        HANDLE t;
        go = stop = 0;
        t = CreateThread(NULL, 0, spinner, NULL, 0, NULL);
        while (!go) Sleep(0);
        CHECKX(SuspendThread(t), 0);
        memset(&c, 0, sizeof c); c.ContextFlags = CONTEXT_FULL | CONTEXT_SEGMENTS;
        CHECK(GetThreadContext(t, &c));
        check_segs(&c);
        set_segs(t, c);
        CHECKX(ResumeThread(t), 1);
        stop = 1;
        CHECKX(WaitForSingleObject(t, 5000), WAIT_OBJECT_0);
        CloseHandle(t);
    }
}
/* FS has the base 0: fs:[&variable] is the variable, fs:[0] an access violation (fs.nothing.memory) */
static void base_0(void)
{
    static volatile ULONG_PTR variable = 0x1440;
    codefn load_fs = CODE(0x64, 0x48, 0x8B, 0x01), store_fs = CODE(0x64, 0x48, 0x89, 0x09);
    int k;
    form = "fs.nothing"; step = "memory";
    for (k = 0; k < 3; k++) {
        variable = 0x1440 + k;
        CHECKX(load_fs((ULONG_PTR)&variable), 0x1440 + k);
        if (k) CHECKX(GetFileAttributesW(L"C:\\q1440\\none"), INVALID_FILE_ATTRIBUTES);   /* (the host has its base again) */
        store_fs((ULONG_PTR)&variable); CHECKX(variable, (ULONG_PTR)&variable);
    }
}
/* A store at fs:[0] is a store at address 0 (fs.nothing.memory: the base is 0): C0000005 {1, 0} at the instruction, the registers as
 * before it. Bug: it went into the host's thread data, without an exception; the process died at the next one, without a word
 * (Wuthering Waves: "the fault handler faulted in itself ... address 0xffffffffffffe960"). A watchpoint finds it, from a
 * thread's first access violation on, or from its start in a program that has done it before. */
static struct store stores[] = {
    { .name = "mov fs:[0], rcx", .arg = 0, .len = 9 }, { .name = "mov fs:[0], rcx (a value)", .arg = 0x1122334455667788ull, .len = 9 },
    { .name = "mov qword fs:[0], 0", .arg = 5, .len = 13 }, { .name = "mov dword fs:[0], imm", .arg = 5, .len = 12 }, { .name = "mov byte fs:[0], imm", .arg = 5, .len = 9 },
    { .name = "mov fs:[rcx], rax", .arg = 0, .at = 3, .len = 4 }, { .name = "mov fs:[rcx], ax (66 64)", .arg = 0, .at = 3, .len = 4 }, { .name = "mov fs:[rcx], ax (64 66)", .arg = 0, .at = 3, .len = 4 },
    { .name = "mov fs:[moffs 0], rax", .arg = 5, .at = 3, .len = 11 }, { .name = "mov fs:[r9+rcx*2-6], r10d", .arg = 3, .at = 6, .len = 6 },
    { .name = "xchg fs:[rdx], rcx", .arg = 0xABCD, .at = 2, .len = 4 }, { .name = "xchg fs:[rdx], ecx", .arg = 0xABCD, .at = 2, .len = 3 },
    { .name = "push rcx; pop fs:[0]", .arg = 0x77, .at = 1, .len = 8, .pop = 8 }, { .name = "movups fs:[rcx], xmm0", .arg = 0, .at = 3, .len = 4 },
    { .name = "and fs:[rcx], rcx", .arg = 0, .len = 4 }, { .name = "inc qword fs:[rcx]", .arg = 0, .len = 4 },
    /* a prefix in front of fs:, as MASM writes them */
    { .name = "lock and fs:[rcx], rcx (F0 64)", .arg = 0, .len = 5 }, { .name = "movdqa fs:[rcx], xmm0 (66 64)", .arg = 0, .at = 4, .len = 5 },
    { .name = "xchg fs:[rdx], cx (66 64)", .arg = 0x1111222233334444ull, .at = 2, .len = 4 }, { .name = "push cx; pop word fs:[0] (66 64)", .arg = 0x77, .at = 2, .len = 9, .pop = 2 },
};
enum { NSTORES = sizeof stores / sizeof *stores };
static struct store null_load = { .name = "mov eax, [0]", .len = 2 }, null_store = { .name = "mov [0], eax", .len = 2 };
static void make_stores(void)
{
    codefn f[] = {
        CODE(0x64, 0x48, 0x89, 0x0C, 0x25, 0, 0, 0, 0), CODE(0x64, 0x48, 0x89, 0x0C, 0x25, 0, 0, 0, 0),
        CODE(0x64, 0x48, 0xC7, 0x04, 0x25, 0, 0, 0, 0, 0, 0, 0, 0), CODE(0x64, 0xC7, 0x04, 0x25, 0, 0, 0, 0, 0x64, 0x89, 0x01, 0x66), CODE(0x64, 0xC6, 0x04, 0x25, 0, 0, 0, 0, 0x5A),
        CODE(0x48, 0x33, 0xC0, 0x64, 0x48, 0x89, 0x01), CODE(0x48, 0x33, 0xC0, 0x66, 0x64, 0x89, 0x01), CODE(0x48, 0x33, 0xC0, 0x64, 0x66, 0x89, 0x01),
        CODE(0x48, 0x33, 0xC0, 0x64, 0x48, 0xA3, 0, 0, 0, 0, 0, 0, 0, 0), CODE(0x4D, 0x33, 0xC9, 0x4D, 0x33, 0xD2, 0x64, 0x45, 0x89, 0x54, 0x49, 0xFA),
        CODE(0x33, 0xD2, 0x64, 0x48, 0x87, 0x0A), CODE(0x33, 0xD2, 0x64, 0x87, 0x0A),
        CODE(0x51, 0x64, 0x8F, 0x04, 0x25, 0, 0, 0, 0), CODE(0x0F, 0x57, 0xC0, 0x64, 0x0F, 0x11, 0x01),
        CODE(0x64, 0x48, 0x21, 0x09), CODE(0x64, 0x48, 0xFF, 0x01),
        CODE(0xF0, 0x64, 0x48, 0x21, 0x09), CODE(0x66, 0x0F, 0xEF, 0xC0, 0x66, 0x64, 0x0F, 0x7F, 0x01),
        CODE(0x33, 0xD2, 0x66, 0x64, 0x87, 0x0A), CODE(0x66, 0x51, 0x66, 0x64, 0x8F, 0x04, 0x25, 0, 0, 0, 0),
    };
    int i;
    for (i = 0; i < NSTORES; i++) stores[i].f = f[i];
    null_load.f = load_null; null_store.f = CODE(0x89, 0x01);
}
static void check_store(struct store *s)
{
    CHECKX(s->calls, 1);
    if (s->calls != 1) return;
    CHECKX(s->rec.ExceptionCode, EXCEPTION_ACCESS_VIOLATION); CHECKX(s->rec.NumberParameters, 2); CHECKX(s->rec.ExceptionFlags, 0);
    CHECKX(s->rec.ExceptionInformation[0], 1); CHECKX(s->rec.ExceptionInformation[1], 0);
    CHECKX((ULONG_PTR)s->rec.ExceptionAddress, (ULONG_PTR)(void *)s->f + s->at); CHECKX(s->ctx.Rip, (ULONG_PTR)(void *)s->f + s->at);
    CHECKX(s->ctx.Rcx, s->arg);
    check_segs(&s->ctx);
}
static void check_null_store(const struct store *s) { CHECKX(s->calls, 1); CHECKX(s->rec.ExceptionInformation[0], 1); CHECKX(s->rec.ExceptionInformation[1], 0); }
/* a kernel that gives no watchpoint to a program: the store raises nothing, the program goes on */
static int no_watchpoint(void)
{
    char b[8] = "";
    FILE *f = fopen("Z:\\proc\\sys\\kernel\\perf_event_paranoid", "rb");
    if (f) { if (!fgets(b, sizeof b, f)) b[0] = 0; fclose(f); }
    return atoi(b) > 2;
}
static DWORD WINAPI storer(void *p)
{
    struct store mine[NSTORES], l = null_load, first = null_store;
    int i, k, bad = 0;
    memcpy(mine, stores, sizeof mine);
    if (!p) do_store(&first);   /* (a store at address 0: what gives a thread the watchpoint, else its start in this program does) */
    for (k = 0; k < 12; k++) for (i = 0; i < NSTORES; i++) {
        do_store(&mine[i]);
        if (mine[i].calls != 1 || mine[i].rec.ExceptionInformation[0] != 1 || mine[i].rec.ExceptionInformation[1] || mine[i].ctx.Rcx != mine[i].arg ||
            mine[i].ctx.Rip != (ULONG_PTR)(void *)mine[i].f + mine[i].at) bad++;
        SetLastError(77 + i);
        if (GetFileAttributesW(L"C:\\q1440\\none") != INVALID_FILE_ATTRIBUTES || GetLastError() != ERROR_PATH_NOT_FOUND) bad += 1000;
        do_store(&l);
        if (l.calls != 1 || l.rec.ExceptionInformation[0]) bad += 100000;
    }
    return bad;
}
static struct store lone;
static DWORD WINAPI lone_storer(void *p) { struct store l = null_load; (void)p; do_store(&lone); GetFileAttributesW(L"C:\\q1440\\none"); do_store(&l); return l.calls == 1 ? 7 : 8; }
/* 16 bytes at fs:[0]: the word behind the pointer is the host's too (its table of thread-local storage), here the first thing a thread does.
 * p: zeros, else ones. The load reads the host's data, not {0, 0} as on Windows (docs/arch/process.md) */
static codefn load_8, wide[2];
static DWORD WINAPI wide_storer(void *p)
{
    ULONG_PTR (*word)(void) = (ULONG_PTR (*)(void))(void *)load_8, before = word();
    struct store s = { .f = wide[p != NULL], .arg = 0, .at = 4, .len = 4 }, l = null_load;
    do_store(&s); do_store(&l);
    return word() == before && l.calls == 1 ? 7 : 8;
}
static void store_0(void)
{
    static struct form none = { "fs.nothing", NULL, 0 };
    int i, k, blind = no_watchpoint();
    HANDLE t[5];
    DWORD x;
    make_stores();
    none.f = CODE(0x90);
    F = &none; form = none.name;
    /* the program's first store at all, in a thread without a violation before it: nothing has armed a watchpoint. The program goes on */
    step = "store, the first one"; lone = stores[0];
    t[0] = CreateThread(NULL, 0, lone_storer, NULL, 0, NULL);
    CHECKX(WaitForSingleObject(t[0], 5000), WAIT_OBJECT_0); CHECK(GetExitCodeThread(t[0], &x)); CHECKX(x, 7); CloseHandle(t[0]);
    do_store(&null_store); check_null_store(&null_store);
    for (k = 0; k < 3; k++) for (i = 0; i < NSTORES; i++) {
        step = stores[i].name;
        do_store(&stores[i]);
        if (!blind) check_store(&stores[i]);
        else do_store(&null_load);   /* (the host's data are put right by the next signal then, not by the store itself) */
        api(); faults();
    }
    step = "store, a thread's first violation"; lone = stores[2];   /* (armed from its start now) */
    t[0] = CreateThread(NULL, 0, lone_storer, NULL, 0, NULL);
    CHECKX(WaitForSingleObject(t[0], 5000), WAIT_OBJECT_0); CHECK(GetExitCodeThread(t[0], &x)); CHECKX(x, 7); CloseHandle(t[0]);
    if (!blind) check_store(&lone);
    step = "stores, five threads";
    for (i = 0; i < 5; i++) t[i] = CreateThread(NULL, 0, storer, (void *)(ULONG_PTR)(i & 1), 0, NULL);
    for (i = 0; i < 5; i++) { CHECKX(WaitForSingleObject(t[i], 20000), WAIT_OBJECT_0); CHECK(GetExitCodeThread(t[i], &x)); if (!blind) CHECKX(x, 0); CloseHandle(t[i]); }
    step = "store, 16 bytes";
    load_8 = CODE(0x64, 0x48, 0x8B, 0x04, 0x25, 8, 0, 0, 0); wide[0] = CODE(0x66, 0x0F, 0xEF, 0xC0, 0x64, 0x0F, 0x11, 0x01); wide[1] = CODE(0x66, 0x0F, 0x76, 0xC0, 0x64, 0x0F, 0x11, 0x01);
    for (i = 0; i < 2; i++) {
        t[0] = CreateThread(NULL, 0, wide_storer, (void *)(ULONG_PTR)i, 0, NULL);
        CHECKX(WaitForSingleObject(t[0], 5000), WAIT_OBJECT_0); CHECK(GetExitCodeThread(t[0], &x)); CHECKX(x, 7); CloseHandle(t[0]);
    }
    /* a load reads the host's data instead of raising {0, 0} (docs/arch/process.md); nothing may break */
    step = "load";
    { struct store l = { .f = CODE(0x64, 0x48, 0x8B, 0x04, 0x25, 0, 0, 0, 0), .len = 9 }; do_store(&l); }
    api(); faults();
    step = "store at 10h";   /* (there too: the second copy of the pointer) */
    { struct store s = { .f = CODE(0x64, 0x48, 0x89, 0x0C, 0x25, 0x10, 0, 0, 0), .arg = 0, .len = 9 }; for (k = 0; k < 3; k++) { do_store(&s); api(); faults(); } }
}
/* The four debug registers are the program's: they do not show the runtime's watchpoint, all four can be used, each is hit; with all four taken a store
 * at fs:[0] raises nothing, and nothing breaks; free again, it raises again. */
static DWORD WINAPI dr_thread(void *p)
{
    static volatile ULONG_PTR var[4];
    static CONTEXT c;
    struct store l = null_store, s = stores[0];
    int i, blind = no_watchpoint();
    (void)p;
    do_store(&l); do_store(&s);
    if (!blind) check_store(&s);
    c.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    CHECK(GetThreadContext(GetCurrentThread(), &c));
    CHECKX(c.Dr0 | c.Dr1 | c.Dr2 | c.Dr3, 0); CHECKX(c.Dr7, 0);
    c.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    c.Dr0 = (ULONG_PTR)&var[0]; c.Dr1 = (ULONG_PTR)&var[1]; c.Dr2 = (ULONG_PTR)&var[2]; c.Dr3 = (ULONG_PTR)&var[3]; c.Dr6 = 0; c.Dr7 = 0x99990055;   /* writes, 8 bytes */
    CHECK(SetThreadContext(GetCurrentThread(), &c));
    for (i = 0; i < 4; i++) {
        struct store w = { .f = CODE(0x48, 0x89, 0x09), .arg = (ULONG_PTR)&var[i] };
        do_store(&w);
        if (!blind) { CHECKX(w.calls, 1); CHECKX(w.rec.ExceptionCode, EXCEPTION_SINGLE_STEP); CHECKX(w.ctx.Dr6 & 15, 1u << i); CHECKX(w.ctx.Dr0, (ULONG_PTR)&var[0]); CHECKX(w.ctx.Dr7 & 0xFFFF0055, 0x99990055); }
        CHECKX(var[i], (ULONG_PTR)&var[i]);
    }
    for (i = 0; i < 3; i++) { do_store(&s); api(); do_store(&s); do_store(&l); CHECKX(l.calls, 1); }   /* (the calls find the overwritten data first, then a fault does) */
    c.ContextFlags = CONTEXT_DEBUG_REGISTERS; c.Dr0 = c.Dr1 = c.Dr2 = c.Dr3 = c.Dr6 = c.Dr7 = 0;
    CHECK(SetThreadContext(GetCurrentThread(), &c));
    do_store(&l); CHECKX(l.calls, 1);
    do_store(&s);
    if (!blind) check_store(&s);
    return 7;
}
/* What sees the stores makes the CPU's fast copy 30 times slower: a program that never stores at address 0 has none of it, and it goes away
 * after a time without such a store (10 s, 400 ms here) */
static double copy_ns(void)
{
    static char from[4096], to[4096];
    LARGE_INTEGER f, a, b;
    double best = 1e18;
    int i, k;
    QueryPerformanceFrequency(&f);
    for (k = 0; k < 60; k++) {
        QueryPerformanceCounter(&a);
        for (i = 0; i < 200; i++) { void *d = to; const void *s = from; size_t n = sizeof from; __asm__ volatile("rep movsb" : "+D"(d), "+S"(s), "+c"(n) : : "memory"); }
        QueryPerformanceCounter(&b);
        if ((double)(b.QuadPart - a.QuadPart) < best) best = (double)(b.QuadPart - a.QuadPart);
    }
    return best * 1e9 / (double)f.QuadPart / 200;
}
/* the instruction being known, a new thread is as fast as any and still gets its violation */
static DWORD WINAPI new_thread(void *p) { *(double *)p = copy_ns(); do_store(&lone); return 7; }
/* A thread that starts when the stores are known has breakpoints at them, no watchpoint; these stores were lost there (review of a75b0ade8).
 * pair: two stores, one directly behind the other */
static struct store pair;
static void check_calls(struct store *s, int calls)
{
    int i = s->calls;
    CHECKX(i, calls);
    if (i != calls) return;
    s->calls = 1; check_store(s); s->calls = i;
}
static void run(const char *what, DWORD (WINAPI *f)(void *), void *arg)
{
    DWORD x = 0;
    HANDLE t = CreateThread(NULL, 0, f, arg, 0, NULL);
    step = what;
    CHECKX(WaitForSingleObject(t, 5000), WAIT_OBJECT_0); CHECK(GetExitCodeThread(t, &x)); CHECKX(x, 7); CloseHandle(t);
}
/* bug: the resume flag of the violation's context switched the breakpoint off, for the same instruction and for the one directly behind it */
static DWORD WINAPI resumer(void *p)
{
    struct store s = p ? pair : stores[0];
    s.again = !p;
    do_store(&s); check_calls(&s, 2);
    return 7;
}
/* bug: so did the one in the frame of a signal that came while the breakpoint's was handled */
static volatile LONG stored, seen_stores;
static DWORD WINAPI raiser(void *p)
{
    struct store s = stores[0];
    (void)p;
    for (go = 1; !stop; stored++) { do_store(&s); seen_stores += s.calls; }
    return 7;
}
static void suspended(void)
{
    HANDLE t;
    DWORD end, x = 0;
    volatile unsigned n;
    unsigned k = 0;
    int i;
    step = "a store loop, suspended again and again";
    for (i = 0; i < 5; i++) {   /* (a thread lost one: from then on it had the watchpoint) */
        go = stop = stored = seen_stores = 0;
        t = CreateThread(NULL, 0, raiser, NULL, 0, NULL);
        while (!go) Sleep(0);
        for (end = GetTickCount() + 60; (int)(end - GetTickCount()) > 0 || (stored <= 50 && (int)(end + 5000 - GetTickCount()) > 0); ) {
            LONG was = stored;
            SuspendThread(t); ResumeThread(t);
            while (stored == was && (int)(end + 5000 - GetTickCount()) > 0) ;   /* (it runs again, then a moment anywhere in the loop) */
            k = k * 1103515245 + 12345;
            for (n = (k >> 16) % 8000; n; n--) ;
        }
        stop = 1;
        CHECKX(WaitForSingleObject(t, 5000), WAIT_OBJECT_0); CHECK(GetExitCodeThread(t, &x)); CHECKX(x, 7); CloseHandle(t);
        CHECK(stored > 50); CHECKX(seen_stores, stored);
    }
}
/* bug: the program's debug registers took one place too many, and all breakpoints were gone, for good. p: the watchpoint is open too */
static volatile ULONG_PTR dr_var[2][3];
static DWORD WINAPI three_registers(void *p)
{
    volatile ULONG_PTR *var = dr_var[p != NULL];
    struct store first = null_store, s = stores[0], two = pair, w = { .f = p ? CODE(0x48, 0x89, 0x09) : CODE(0x48, 0x89, 0x49, 0), .arg = (ULONG_PTR)&var[1] };
    CONTEXT c;
    int i;
    if (p) do_store(&first);
    memset(&c, 0, sizeof c); c.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    c.Dr0 = (ULONG_PTR)&var[0]; c.Dr1 = (ULONG_PTR)&var[1]; c.Dr2 = (ULONG_PTR)&var[2]; c.Dr7 = 0x09990015;   /* writes, 8 bytes */
    CHECK(SetThreadContext(GetCurrentThread(), &c));
    for (i = 0; i < 2; i++) {
        do_store(&s); check_calls(&s, 1); do_store(&two); check_calls(&two, 2);
        do_store(&w); CHECKX(w.calls, 1); CHECKX(w.rec.ExceptionCode, EXCEPTION_SINGLE_STEP);
        if (!i) Sleep(900);   /* (longer than the watchpoint's time) */
    }
    memset(&c, 0, sizeof c); c.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    CHECK(SetThreadContext(GetCurrentThread(), &c));
    do_store(&two); check_calls(&two, 2); do_store(&s); check_calls(&s, 1);
    return 7;
}
/* the program's own breakpoint at such a store is hit first, then the store raises */
static DWORD WINAPI own_breakpoint(void *p)
{
    struct store s = stores[0];
    CONTEXT c;
    (void)p;
    memset(&c, 0, sizeof c); c.ContextFlags = CONTEXT_DEBUG_REGISTERS; c.Dr0 = (ULONG_PTR)(void *)s.f; c.Dr7 = 1;
    CHECK(SetThreadContext(GetCurrentThread(), &c));
    do_store(&s); check_calls(&s, 2);
    return 7;
}
/* bug: other code at the address of a known store cost a signal at each run. Then the store is there again */
static double run_ns(codefn f)
{
    LARGE_INTEGER q, a, b;
    double best = 1e18;
    int i, k;
    QueryPerformanceFrequency(&q);
    for (k = 0; k < 5; k++) {
        QueryPerformanceCounter(&a);
        for (i = 0; i < 5000; i++) f(1);
        QueryPerformanceCounter(&b);
        if ((double)(b.QuadPart - a.QuadPart) < best) best = (double)(b.QuadPart - a.QuadPart);
    }
    return best * 1e9 / (double)q.QuadPart / 5000;
}
static DWORD WINAPI other_code(void *p)
{
    struct store s = stores[0];
    static const BYTE plain[9] = { 0x48, 0x8B, 0xC1, 0x48, 0x8B, 0xC1, 0x48, 0x8B, 0xC1 };
    BYTE was[9];
    double there, here;
    (void)p;
    memcpy(was, (void *)s.f, 9); memcpy((void *)s.f, plain, 9); FlushInstructionCache(GetCurrentProcess(), (void *)s.f, 9);
    there = run_ns(s.f); here = run_ns(emit(plain, 9));
    printf("other code at the address %.0f ns, elsewhere %.0f ns\n", there, here); CHECK(there < here * 10 + 50);
    memcpy((void *)s.f, was, 9); FlushInstructionCache(GetCurrentProcess(), (void *)s.f, 9);
    do_store(&s); check_calls(&s, 1);
    /* the store comes back after the watchpoint's time (bug: the breakpoint there stayed off, the store was lost) */
    memcpy((void *)s.f, plain, 9); FlushInstructionCache(GetCurrentProcess(), (void *)s.f, 9);
    s.f(1); Sleep(900);
    memcpy((void *)s.f, was, 9); FlushInstructionCache(GetCurrentProcess(), (void *)s.f, 9);
    do_store(&s); check_calls(&s, 1);
    return 7;
}
/* The race of suspended() without luck: the hook sends the thread this signal while the breakpoint's is handled: it comes right before the store */
typedef DWORD (WINAPI *guard_t)(void *, void *, DWORD);
static guard_t guard;
static DWORD WINAPI signalled(void *p)
{
    struct store s = stores[0];
    CHECKX(guard(NULL, p, 0x7E57000B), 0);
    do_store(&s); check_calls(&s, 1);
    CHECKX(guard(NULL, NULL, 0x7E57000B), 1);   /* (it was sent) */
    return 7;
}
static void known_stores(void)
{
    HANDLE t;
    run("SIGRTMIN + 4, a suspension's, before the store", signalled, (void *)4);
    run("SIGRTMIN + 6, the timer's, before the store", signalled, (void *)6);
    run("once more", resumer, NULL);
    run("one directly behind the other", resumer, (void *)1);
    suspended();
    run("the program's breakpoint there", own_breakpoint, NULL);
    step = "three debug registers";
    t = CreateThread(NULL, 0, three_registers, NULL, 0, NULL);
    run("three debug registers", three_registers, (void *)1);
    CHECKX(WaitForSingleObject(t, 5000), WAIT_OBJECT_0); CloseHandle(t);
    /* a store that is new long after the others: the first one is lost (docs/arch/process.md), from then on every one raises */
    lone = stores[2]; run("a late store", lone_storer, NULL);
    lone = stores[3]; run("the next late store", lone_storer, NULL); check_store(&lone);
    run("other code at the address", other_code, NULL);
}
/* The CPU has four places: the program's registers and the breakpoints at the known stores can fill them all, and a caught store at address 0
 * asks for the watchpoint (bug: it was refused then, for good, and no store by a new instruction raised any more).
 * p: 0 three registers, a new store; 1 the program's breakpoint at the known store and two registers; 2 one register, a new store */
static DWORD WINAPI full(void *p)
{
    static volatile ULONG_PTR var[3][3];
    size_t what = (size_t)p;
    volatile ULONG_PTR *v = var[what];
    struct store first = null_store, s = stores[what == 0 ? 2 : what == 1 ? 0 : 4];
    CONTEXT c;
    int i;
    memset(&c, 0, sizeof c); c.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    c.Dr0 = what == 1 ? (ULONG_PTR)(void *)s.f : (ULONG_PTR)&v[0]; c.Dr1 = (ULONG_PTR)&v[1]; c.Dr2 = (ULONG_PTR)&v[2];
    c.Dr7 = what == 0 ? 0x09990015 : what == 1 ? 0x09900015 : 0x00090001;
    CHECK(SetThreadContext(GetCurrentThread(), &c));
    do_store(&first); check_null_store(&first);
    for (i = 0; i < 5; i++) { do_store(&s); check_calls(&s, what == 1 ? 2 : 1); }
    return 7;
}
static int descriptors(void)
{
    WIN32_FIND_DATAA d;
    HANDLE h = FindFirstFileA("Z:\\proc\\self\\fd\\*", &d);
    int n = 0;
    CHECK(h != INVALID_HANDLE_VALUE);
    if (h != INVALID_HANDLE_VALUE) { do n++; while (FindNextFileA(h, &d)); FindClose(h); }
    return n;
}
/* Another thread opens this one's watchpoint at the same moment (bug: two were open, and one stayed for good) */
static DWORD WINAPI opened_twice(void *p)
{
    int before, i;
    (void)p;
    descriptors(); before = descriptors();
    CHECKX(guard(NULL, (void *)1, 0x7E570009), 0);
    do_store(&null_store); check_null_store(&null_store);
    CHECKX(guard(NULL, NULL, 0x7E570009), 1);
    CHECKX(descriptors(), before + 1);
    for (i = 0; i < 100 && descriptors() != before; i++) Sleep(20);   /* its time runs out */
    CHECKX(descriptors(), before);
    return 7;
}
/* The watchpoint is open, there is a new reason for it, and right then its timer's signal comes (p 2), or two of a timer that is not its own (3):
 * it stays (bug: the next store by an instruction that is not known raised nothing) */
static DWORD WINAPI ticked(void *p)
{
    struct store s = stores[(size_t)p + 3];
    CHECKX(guard(NULL, p, 0x7E570009), 0);   /* (it is open since the thread began, more stores are known than places: nothing has asked for it since) */
    do_store(&null_store); check_null_store(&null_store);
    CHECKX(guard(NULL, NULL, 0x7E570009), 1);
    do_store(&s); check_store(&s);
    return 7;
}
static int places(void)
{
    struct store s;
    make_stores(); s = stores[0];
    form = "fs.nothing"; step = "places";
    guard = (guard_t)(void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaSehGuardTest");
    CHECK(guard && guard(NULL, (void *)400, 0x7E570007) == 0);
    if (no_watchpoint()) { printf("SEGMENT PLACES SKIP\n"); return 0; }
    run("opened by two at once", opened_twice, NULL); step = "places";
    do_store(&null_store); do_store(&s); check_store(&s);   /* one is known */
    Sleep(500);                                             /* (a new thread has the watchpoint too for this time) */
    run("one known store, the program's breakpoint there and two registers", full, (void *)1);
    run("one known store, three registers", full, (void *)0);
    s = stores[3]; step = "places";
    do_store(&null_store); do_store(&s); check_store(&s);   /* three */
    Sleep(500);
    run("three known stores, one register", full, (void *)2);
    run("its timer's signal while there is a new reason", ticked, (void *)2);
    run("another timer's signals", ticked, (void *)3);
    if (!fails) printf("SEGMENT PLACES OK\n");
    return fails != 0;
}
/* A program that writes to address 0 again and again and never through FS (bug: each of them kept the watchpoint) */
static DWORD WINAPI null_writer(void *p)
{
    int i;
    do_store(&null_store); check_null_store(&null_store);
    Sleep(250);
    for (i = 0; i < 31; i++) { do_store(&null_store); check_null_store(&null_store); }
    *(double *)p = copy_ns();
    return 7;
}
static int window(void)
{
    HANDLE t;
    double before, after;
    int i, blind = no_watchpoint();
    struct store s;
    make_stores(); s = stores[0];
    form = "fs.nothing"; step = "window";
    guard = (guard_t)(void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaSehGuardTest");
    CHECK(guard && guard(NULL, (void *)400, 0x7E570007) == 0);
    before = copy_ns();
    for (i = 0; i < 50; i++) do_store(&null_load);
    after = copy_ns();
    printf("4 KB: %.0f ns, after caught loads %.0f ns", before, after); CHECK(after < before * 5);
    run("stores at address 0, none through FS", null_writer, &after); step = "window";
    printf(", after caught stores %.0f ns", after); CHECK(after < before * 5);
    for (i = 0; i < 9; i++) { do_store(&null_store); check_null_store(&null_store); do_store(&s); if (!blind) check_store(&s);
        if (!i) {   /* bug: one store known, a new thread had no watchpoint: another one there raised nothing */
            pair = (struct store){ .name = "two stores", .f = CODE(0x64, 0x48, 0x89, 0x0C, 0x25, 0, 0, 0, 0, 0x64, 0x48, 0x89, 0x0C, 0x25, 0, 0, 0, 0), .arg = 0, .at = 9, .len = 9 };
            lone = pair; run("a new thread, another store", lone_storer, NULL);
            do_store(&pair);
            if (!blind) { check_calls(&lone, 2); check_calls(&pair, 2); }
            step = "window";
        }
        Sleep(100); }   /* longer than the time: it stays */
    lone = stores[0];
    t = CreateThread(NULL, 0, new_thread, &after, 0, NULL);
    CHECKX(WaitForSingleObject(t, 5000), WAIT_OBJECT_0); CloseHandle(t);
    printf(", a new thread %.0f ns", after); CHECK(after < before * 5);
    if (!blind) check_store(&lone);
    Sleep(1000);
    after = copy_ns();
    printf(", after the time %.0f ns\n", after); CHECK(after < before * 5);
    do_store(&null_store); do_store(&s);
    if (!blind) check_store(&s);
    if (!blind) known_stores();
    if (!fails) printf("SEGMENT WINDOW OK\n");
    return fails != 0;
}
static void debug_registers(void)
{
    HANDLE t = CreateThread(NULL, 0, dr_thread, NULL, 0, NULL);
    DWORD x = 0;
    form = "fs.nothing"; step = "debug registers";
    CHECKX(WaitForSingleObject(t, 10000), WAIT_OBJECT_0); CHECK(GetExitCodeThread(t, &x)); CHECKX(x, 7);
    CloseHandle(t);
}
#else
/* The host's thread data begin at gs:[0]: a program that stores there goes on, without an exception (recorded: the 64-bit TEB is there).
 * Bug: a chain of host faults, exit code 5 */
static void store_0(void)
{
    static struct form none = { "gs.nothing", NULL, 0 };
    codefn f[] = { CODE(0x65, 0x89, 0x0D, 0, 0, 0, 0), CODE(0x65, 0x89, 0x0D, 0x08, 0, 0, 0) };
    int i, k;
    none.f = CODE(0x90);
    F = &none; form = none.name; step = "store";
    for (k = 0; k < 3; k++) for (i = 0; i < 2; i++) { struct store s = { .f = f[i], .arg = 0, .len = 7 }; do_store(&s); api(); faults(); CHECKX(s.calls, 0); }
    /* 8 bytes: the word behind the pointer is the host's too, its table of thread-local storage (bug: it kept the program's) */
    step = "store, 8 bytes";
    {
        struct store s = { .f = CODE(0x66, 0x0F, 0x76, 0xC0, 0x65, 0x66, 0x0F, 0xD6, 0x05, 0, 0, 0, 0), .len = 9, .at = 4 };   /* pcmpeqd xmm0, xmm0; movq gs:[0], xmm0 */
        codefn word = CODE(0x65, 0xA1, 4, 0, 0, 0);
        ULONG_PTR before = word(0);
        do_store(&s); api(); faults();
        CHECKX(word(0), before); CHECKX(s.calls, 0);
    }
}
/* FS in 32-bit code is the TEB: these end the process (or not), as the rows say */
static int die(const char *row)
{
    WORD v = !strncmp(row, "fs.mov_0.", 9) ? 0 : !strncmp(row, "fs.mov_3.", 9) ? 3 : !strncmp(row, "fs.mov_33.", 10) ? 0x33 : 0x2b;
    const char *what = strrchr(row, '.') + 1;
    codefn mov_fs = CODE(0x8E, 0xE1);
    AddVectoredExceptionHandler(1, veh);
    veh_mode = strcmp(what, "api") ? 1 : 0;
    mov_fs(v);
    if (veh_mode) load_null(0); else { SetLastError(1); Sleep(50); }
    TerminateProcess(GetCurrentProcess(), 0);
    return 1;
}
static void rows(void)
{
    static const struct { const char *row; DWORD x; } r[] = {
        { "fs.mov_0.veh", 0xC0000005 }, { "fs.mov_3.veh", 0xC0000005 }, { "fs.mov_33.veh", 0xC0000005 }, { "fs.mov_2b.veh", 0 },
        { "fs.mov_0.api", 0xC0000005 }, { "fs.mov_33.api", 0xC0000005 }, { "fs.mov_2b.api", 0xC0000005 },
    };
    size_t i;
    step = "exit code";
    for (i = 0; i < sizeof r / sizeof *r; i++) {
        char self[MAX_PATH], cmd[MAX_PATH + 40];
        STARTUPINFOA si = { .cb = sizeof si };
        PROCESS_INFORMATION pi;
        DWORD x = 0xdead;
        form = r[i].row;
        GetModuleFileNameA(NULL, self, sizeof self);
        snprintf(cmd, sizeof cmd, "\"%s\" %s", self, form);
        CHECK(CreateProcessA(self, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi));
        CHECKX(WaitForSingleObject(pi.hProcess, 20000), WAIT_OBJECT_0);
        CHECK(GetExitCodeProcess(pi.hProcess, &x)); CHECKX(x, r[i].x);
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    }
    /* a suspension puts the TEB back into FS, like every thread switch: fs.mov_*.GetThreadContext.running */
    {
        static const struct form f[] = { { "fs.mov_0", NULL, 0 }, { "fs.mov_3", NULL, 3 }, { "fs.mov_33", NULL, 0x33 }, { "fs.mov_2b", NULL, 0x2b }, { "fs.mov_23", NULL, 0x23 } };
        codefn mov_fs = CODE(0x8E, 0xE1);
        step = "GetThreadContext.running";
        for (i = 0; i < sizeof f / sizeof *f; i++) {
            struct form g = f[i];
            HANDLE t;
            CONTEXT c;
            g.f = mov_fs; F = &g; form = g.name;
            go = stop = 0;
            t = CreateThread(NULL, 0, spinner, NULL, 0, NULL);
            while (!go) Sleep(0);
            CHECKX(SuspendThread(t), 0);
            memset(&c, 0, sizeof c); c.ContextFlags = CONTEXT_FULL | CONTEXT_SEGMENTS;
            CHECK(GetThreadContext(t, &c));
            check_segs(&c);
            CHECKX(ResumeThread(t), 1);
            stop = 1;
            CHECKX(WaitForSingleObject(t, 5000), WAIT_OBJECT_0);
            CloseHandle(t);
        }
    }
}
#endif

/* The program's own violation in a host function, some time after such a store (bug: a null pointer lies near the small number that was stored and
 * was taken for an address of the host's thread data: no exception, for good) */
static void *(__cdecl *volatile copy)(void *, const void *, size_t);
static size_t (__cdecl *volatile length)(const char *);
static ULONG_PTR __fastcall copy_1(ULONG_PTR from) { char b[4]; copy(b, (const void *)from, 1); return 0; }
static ULONG_PTR __fastcall length_of(ULONG_PTR s) { return length((const char *)s); }
static void own_violation(codefn f)
{
    veh_mode = 2; veh_calls = 0;
    CHECKX(guarded(f, 0), 1);
    CHECKX(veh_calls, 1); CHECKX(seen.ExceptionCode, EXCEPTION_ACCESS_VIOLATION); CHECKX(seen.ExceptionInformation[0], 0); CHECKX(seen.ExceptionInformation[1], 0);
    veh_mode = 0;
}
/* f(a, b, c) with v in the registers that a call keeps: the bits that are different afterwards */
ULONG_PTR __cdecl kept(void *f, ULONG_PTR a, ULONG_PTR b, ULONG_PTR c, ULONG_PTR v) __asm__("kept");
#ifdef _WIN64
__asm__(".text\n.globl kept\nkept:\npush %rbx\npush %rsi\npush %rdi\npush %rbp\npush %r12\npush %r13\npush %r14\npush %r15\nsubq $40, %rsp\n"
        "movq %rcx, %rax\nmovq %rdx, %rcx\nmovq %r8, %rdx\nmovq %r9, %r8\nmovq 0x90(%rsp), %rbx\n"
        "movq %rbx, %rsi\nmovq %rbx, %rdi\nmovq %rbx, %rbp\nmovq %rbx, %r12\nmovq %rbx, %r13\nmovq %rbx, %r14\nmovq %rbx, %r15\ncall *%rax\n"
        "movq 0x90(%rsp), %rcx\nxorq %rcx, %rbx\nmovq %rbx, %rax\nxorq %rcx, %rsi\norq %rsi, %rax\nxorq %rcx, %rdi\norq %rdi, %rax\nxorq %rcx, %rbp\norq %rbp, %rax\n"
        "xorq %rcx, %r12\norq %r12, %rax\nxorq %rcx, %r13\norq %r13, %rax\nxorq %rcx, %r14\norq %r14, %rax\nxorq %rcx, %r15\norq %r15, %rax\n"
        "addq $40, %rsp\npop %r15\npop %r14\npop %r13\npop %r12\npop %rbp\npop %rdi\npop %rsi\npop %rbx\nret\n");
#else
__asm__(".text\n.globl kept\nkept:\npush %ebp\nmovl %esp, %ebp\npush %ebx\npush %esi\npush %edi\n"
        "movl 24(%ebp), %ebx\nmovl %ebx, %esi\nmovl %ebx, %edi\npushl 20(%ebp)\npushl 16(%ebp)\npushl 12(%ebp)\ncall *8(%ebp)\n"
        "movl 24(%ebp), %ecx\nxorl %ecx, %ebx\nmovl %ebx, %eax\nxorl %ecx, %esi\norl %esi, %eax\nxorl %ecx, %edi\norl %edi, %eax\n"
        "leal -12(%ebp), %esp\npop %edi\npop %esi\npop %ebx\npop %ebp\nret\n");   /* (stdcall, cdecl) */
#endif
#ifdef _WIN64
/* The FS base is an address of the program's own memory during a call that uses errno, or waits; its first and third word differ. A call may
 * raise (it reads the program's words, docs/arch/process.md), the process lives. Bug: the host's base came back in the middle of a function
 * whose stack check value was read through the other one: "stack smashing detected" */
static ULONG_PTR __fastcall on_own_base(ULONG_PTR what)
{
    static ULONG_PTR block[0x4000];
    static HANDLE ev;
    long (__cdecl *to_long)(const char *, char **, int) = (long (__cdecl *)(const char *, char **, int))(void *)GetProcAddress(GetModuleHandleA("msvcrt.dll"), "strtol");
    codefn base = CODE(0xF3, 0x48, 0x0F, 0xAE, 0xD1);
    ULONG_PTR r;
    if (!ev) ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    block[0x2000] = 0x100; block[0x2002] = 0x200;
    base((ULONG_PTR)&block[0x2000]);
    r = what ? WaitForSingleObject(ev, 5) : (ULONG_PTR)to_long("77", NULL, 10);
    base(0);
    CHECKX(r, what ? WAIT_TIMEOUT : 77);
    return 0;
}
static DWORD WINAPI own_base_calls(void *p)
{
    ULONG_PTR i;
    (void)p;
    for (i = 0; i < 2; i++) { guarded(on_own_base, i); CHECKX(GetFileAttributesW(L"C:\\q1440\\none"), INVALID_FILE_ATTRIBUTES); }
    return 7;
}
#endif
/* A store at address 0 of the segment that nothing sees (x64: the program has all four debug registers) while a host function has the address of
 * its thread data in more than one place. Bug: only the first of them was put right: _wfopen of a missing file and a locale's name were an
 * access violation, and the end of a 32-bit thread took the process with it */
static DWORD WINAPI unseen(void *p)
{
    static volatile ULONG_PTR var[4];
    codefn over = sizeof(void *) == 8 ? CODE(0x64, 0x48, 0x89, 0x0C, 0x25, 0, 0, 0, 0) : CODE(0x65, 0x89, 0x0D, 0, 0, 0, 0);
    CONTEXT c;
    int i;
    memset(&c, 0, sizeof c); c.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    c.Dr0 = (ULONG_PTR)&var[0]; c.Dr1 = (ULONG_PTR)&var[1]; c.Dr2 = (ULONG_PTR)&var[2]; c.Dr3 = (ULONG_PTR)&var[3]; c.Dr7 = 0x55 | (sizeof(void *) == 8 ? 0x99990000 : 0xDDDD0000);
    CHECK(SetThreadContext(GetCurrentThread(), &c));
    if (p) {
        static ULONG_PTR block[0x8000];   /* (the pointer to it can be read: no fault says that it is wrong) */
        for (i = 0; i < 0x8000; i++) block[i] = 0x10;
        over((ULONG_PTR)&block[0x4000]); CHECK(GetVersion());   /* (bug: the relay's trampoline went through its variable in there) */
        for (i = -300; i >= -49000; i -= 2500) {   /* (bug: a register of the program with such a number was taken for an address too) */
            over(0); CHECKX(kept((void *)DeleteObject, 0x1234, 0, 0, (ULONG_PTR)(LONG_PTR)i), 0);
            over(0); CHECKX(kept((void *)strtoul, (ULONG_PTR)"99999999999999999999999", 0, 10, (ULONG_PTR)(LONG_PTR)i), 0);
        }
        over(1); CHECKX(GetFileAttributesW(L"C:\\q1440\\none"), INVALID_FILE_ATTRIBUTES);
        own_violation(copy_1); Sleep(1200); own_violation(copy_1);
        over(0x100); CHECKX(GetFileAttributesW(L"C:\\q1440\\none"), INVALID_FILE_ATTRIBUTES); own_violation(length_of);
        {
            static EXCEPTION_RECORD r = { .ExceptionCode = 0xE0001440 };
            void (WINAPI *raise)(EXCEPTION_RECORD *) = (void (WINAPI *)(EXCEPTION_RECORD *))(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlRaiseException");
            veh_mode = 1; veh_calls = 0;   /* (it goes on) */
            over(0x10010); raise(&r); CHECKX(veh_calls, 1); CHECKX(seen.ExceptionCode, 0xE0001440);
            over(0x10010); RaiseException(0xE0001440, 0, 0, NULL); CHECKX(veh_calls, 2); CHECKX(seen.ExceptionCode, 0xE0001440);
            veh_mode = 0;
        }
        over(0); OutputDebugStringA("q1440");   /* (bug, x86: a register with the offset of a variable was taken for its address) */
        over(0); CHECK(!_wfopen(L"C:\\q1440\\none\\x", L"r"));
        { FILE *f; over(0); f = tmpfile(); CHECK(f); if (f) fclose(f); }   /* (errno kept in a register while another function used it) */
        over(0); CHECK(IsValidLocaleName(L"de-DE")); over(0); CHECK(!IsValidLocaleName(L"q1440"));   /* (a loop over an array of its thread) */
        for (i = 0; i < 2; i++) { HDC dc; over(0); dc = CreateCompatibleDC(NULL); CHECK(dc); over(0); CHECK(DeleteDC(dc)); }   /* (addresses of two variables, x86: one on the stack, then read under a lock) */
        over(0); CHECK(!CreateDirectoryW(L"C:\\windows", NULL)); CHECKX(GetLastError(), ERROR_ALREADY_EXISTS);   /* (the look at the registers fails and keeps errno) */
        /* the value is near the numbers that are in registers: they stay (seen while this was repaired) */
        for (i = 1; i < 0x10000; i += 0x123) { over((ULONG_PTR)i); CHECKX(GetFileAttributesW(L"C:\\q1440\\none"), INVALID_FILE_ATTRIBUTES); CHECKX(GetLastError(), ERROR_PATH_NOT_FOUND); }
    }
    over(0);
    return 7;
}
static void unseen_stores(void)
{
    ULONG_PTR i;
    form = "nothing"; step = "a store that nothing sees";
    copy = (void *(__cdecl *)(void *, const void *, size_t))(void *)GetProcAddress(GetModuleHandleA("msvcrt.dll"), "memcpy");
    length = (size_t (__cdecl *)(const char *))(void *)GetProcAddress(GetModuleHandleA("msvcrt.dll"), "strlen");
    for (i = 0; i < 2; i++) {
        DWORD x = 0;
        HANDLE t = CreateThread(NULL, 0, unseen, (void *)i, 0, NULL);
        CHECKX(WaitForSingleObject(t, 5000), WAIT_OBJECT_0); CHECK(GetExitCodeThread(t, &x)); CHECKX(x, 7); CloseHandle(t);
    }
}
/* Signals from outside (tests/run_tests.sh) while the program writes FS (x64), GS (i386) and calls: bug: one between the host's fault and its
 * handler put the register right first, the handler found nothing to repair, and the program got the fault */
static int storm(void)
{
    codefn write = sizeof(void *) == 8 ? CODE(0x8E, 0xE1) : CODE(0x8E, 0xE9);   /* mov fs, ecx; mov gs, ecx */
    codefn over = sizeof(void *) == 8 ? write : CODE(0x65, 0x89, 0x0D, 0, 0, 0, 0);   /* mov gs:[0], ecx (x64 raises a violation there) */
    DWORD n, end;
    int loops = 0;
    form = "storm";
    AllocConsole();
    CHECK(GetNumberOfConsoleInputEvents(CreateFileA("CONIN$", GENERIC_READ | GENERIC_WRITE, 3, NULL, OPEN_EXISTING, 0, NULL), &n));   /* (from here on the runtime handles SIGWINCH) */
    for (end = GetTickCount() + 1000; (int)(end - GetTickCount()) > 0; loops++) {
        write(0); SetLastError(5); CHECKX(GetLastError(), 5);
        write(0); CHECKX(GetFileAttributesW(L"C:\\q1440\\none"), INVALID_FILE_ATTRIBUTES);
        over(0); CHECKX(GetFileAttributesW(L"C:\\q1440\\none"), INVALID_FILE_ATTRIBUTES);
    }
    printf("%d loops\n", loops);
    if (!fails) printf("SEGMENT STORM OK\n");
    return fails != 0;
}
int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    SetErrorMode(SEM_NOGPFAULTERRORBOX | SEM_FAILCRITICALERRORS);
    code = VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    own[0] = own[256] = 0x51AB51AB;
    make_forms();
    if (argc > 1 && !strcmp(argv[1], "storm")) return storm();
#ifndef _WIN64
    if (argc > 1) return die(argv[1]);
#endif
    AddVectoredExceptionHandler(1, veh);
    tls_store = TlsAlloc();
#ifdef _WIN64
    if (argc > 1) return strcmp(argv[1], "places") ? window() : places();
#endif
    main_fiber = ConvertThreadToFiber(NULL);
    CHECK(main_fiber);
    run_forms(0, nharmless);
    raising();
#ifdef _WIN64
    own_base(0);
    own_base(1);
    if (IsProcessorFeaturePresent(22)) { form = "fs.wrbase_own"; run("strtol, WaitForSingleObject", own_base_calls, NULL); }
    base_0();
    store_0();
    debug_registers();
    unseen_stores();
#else
    store_0();
    unseen_stores();
    rows();
#endif
    if (fails) printf("%d failures\n", fails);
    else printf("TEST_SEGMENT_REGISTERS_1440 OK\n");
    return fails != 0;
}
