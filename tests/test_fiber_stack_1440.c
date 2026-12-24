/*
 * How large the stacks are that a program gets, linked with a reserve of 8 MB (Makefile: --stack), and the floating point words
 * of a fiber.
 *   sizes   what CreateFiber, CreateFiberEx and CreateThread make of the sizes given to them, linked with 1 MB and with 8 MB: recorded
 *           on Windows 11 26100, sweep365, rows q1440.fiber.linked_with_* (EHR-1: the commit size was taken for the reserve; WWS2-3:
 *           a small reserve of a thread became 1 MB). A fiber's below 256 KB may be larger here: EHR-2
 *   words   MXCSR and the x87 control word across SwitchToFiber: recorded on Windows 11 26100, sweep202, rows
 *           q1440.back.SwitchToFiber.* of both architectures (EHR-4)
 *   header closed, guard, zeroed, reserve_2MB, commit_256KB   the program's own PE header is PAGE_NOACCESS, has PAGE_GUARD, is all zero
 *           or names other sizes, in memory: what each way to a stack makes of that, as recorded: sweep364, rows q1440.u.stack.* of
 *           both architectures (UNL-7: the next thread ended the process)
 *   remote  another process whose header is closed, guarded or wiped: CreateRemoteThread gives the same errors (inferred from those
 *           for the own process) and that process lives on (FBR-1: a closed header ended it)
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)

enum { MB = 1 << 20, LINKED = 8 * MB };
static void *home;
static SIZE_T size, commit;
static HANDLE done;

static void look(void)
{
    ULONG_PTR lo, hi;
    GetCurrentThreadStackLimits(&lo, &hi);
    size = hi - lo; commit = hi - (ULONG_PTR)((NT_TIB *)NtCurrentTeb())->StackLimit;
}
static __attribute__((noinline)) int use(int bytes)
{
    volatile char part[4096];
    part[0] = 1;
    return bytes > 0 ? use(bytes - 4096) + part[0] : part[0];
}
/* p: how much of the stack to use */
static void WINAPI fiber(void *p) { look(); if (p) use((int)(INT_PTR)p); SwitchToFiber(home); }
static void run_fiber(void *f) { size = 0; if (f) { SwitchToFiber(f); DeleteFiber(f); } }
/* (Titania's own guard at a fiber's low end comes on top) */
#define IS_FIBER(want, ...) CHECK(size >= (want) && size <= (SIZE_T)(want) + 0x10000, __VA_ARGS__)

static DWORD WINAPI on_thread(void *p) { (void)p; look(); SetEvent(done); return 0; }
static VOID CALLBACK on_timer(void *p, BOOLEAN fired) { (void)fired; on_thread(p); }
static VOID CALLBACK on_work(PTP_CALLBACK_INSTANCE i, void *p, PTP_WORK w) { (void)i; (void)w; on_thread(p); }
static unsigned __stdcall on_crt_thread(void *p) { return on_thread(p); }

static IMAGE_NT_HEADERS *headers;
static BYTE saved[0x1000];
static DWORD open_header(DWORD prot) { DWORD old = 0; CHECK(VirtualProtect(GetModuleHandleA(NULL), 0x1000, prot, &old), "gle %lu", GetLastError()); return old; }
static void name_sizes(SIZE_T reserve, SIZE_T com)
{
    open_header(PAGE_READWRITE);
    if (reserve) headers->OptionalHeader.SizeOfStackReserve = reserve;
    if (com) headers->OptionalHeader.SizeOfStackCommit = com;
    open_header(PAGE_READONLY);
}

static void test_sizes(void)
{
    enum { K = 1 << 10, H = 0 /* the header's */ };
    static const struct { SIZE_T com, res; } fib[] = {   /* CreateFiber(com): res -1 */
        { 0, -1 }, { 4 * K, -1 }, { 64 * K, -1 }, { 256 * K, -1 }, { 512 * K, -1 }, { MB, -1 }, { 2 * MB, -1 }, { 4 * K, 0 }, { 4 * K, 4 * K }, { 4 * K, 64 * K }, { 4 * K, 68 * K },
        { 4 * K, 256 * K }, { 4 * K, MB }, { 64 * K, 64 * K }, { MB, 64 * K }, { 0, 2 * MB }, { 2 * MB, 2 * MB } };
    static const SIZE_T fib_is[] = { H, H, H, H, H, H, H, H, MB, 64 * K, 128 * K, 256 * K, MB, MB, MB, 2 * MB, 2 * MB };
    static const struct { SIZE_T given, res_is, com_is; } thr[] = { { 0x10000, 0x10000, 0x10000 }, { 0x20000, 0x20000, 0x20000 }, { 0x40001, 0x50000, 0x41000 } };
    for (int k = 0; k < 2; k++) {
        const SIZE_T linked = k ? LINKED : MB;
        name_sizes(linked, 0);
        for (unsigned i = 0; i < sizeof fib / sizeof *fib; i++) {
            const SIZE_T c = fib[i].com, r = fib[i].res, want = fib_is[i] != H ? fib_is[i] : c > linked ? c : linked;
            SetLastError(0);
            void *f = r == (SIZE_T)-1 ? CreateFiber(c, fiber, NULL) : CreateFiberEx(c, r, 0, fiber, NULL);
            CHECK(f, "gle %lu", GetLastError());
            run_fiber(f);
            CHECK(size >= want, "%#llx", (unsigned long long)size);
            if (want >= 256 * K) IS_FIBER(want, "linked with %#llx, commit %#llx, reserve %#llx: %#llx", (unsigned long long)linked, (unsigned long long)c, (unsigned long long)r, (unsigned long long)size);
        }
        SetLastError(0);
        CHECK(!CreateFiberEx(0, 1, 4, fiber, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "gle %lu", GetLastError());
        for (int i = 0; i < 6; i++) {
            const DWORD flags = i & 1 ? 0 : STACK_SIZE_PARAM_IS_A_RESERVATION;
            const SIZE_T com = flags ? 0x1000 : thr[i / 2].com_is;
            HANDLE t = CreateThread(NULL, thr[i / 2].given, on_thread, NULL, flags, NULL);
            CHECK(t && !WaitForSingleObject(t, 5000), "gle %lu", GetLastError());
            ResetEvent(done);
            CHECK(size == (flags ? thr[i / 2].res_is : linked), "linked with %#llx, CreateThread %d: %#llx", (unsigned long long)linked, i, (unsigned long long)size);
            CHECK(commit >= com && commit <= com + 0x1000, "CreateThread %d: commit %#llx", i, (unsigned long long)commit);
            CloseHandle(t);
        }
    }
    run_fiber(CreateFiber(0x80000, fiber, (void *)(3 * MB)));   /* 3 MB used: no C00000FD */
    IS_FIBER(LINKED, "%#llx", (unsigned long long)size);
    SetLastError(0);
    CHECK(!CreateFiber((SIZE_T)-0x1000, fiber, NULL) && GetLastError() == ERROR_NOT_ENOUGH_MEMORY, "gle %lu", GetLastError());
}

/* ------------------------------------------------------------------ header */

typedef LONG (WINAPI *ntcte_t)(HANDLE *, DWORD, void *, HANDLE, void *, void *, ULONG, SIZE_T, SIZE_T, SIZE_T, void *);
typedef LONG (WINAPI *rtlcut_t)(HANDLE, void *, BOOLEAN, ULONG, SIZE_T, SIZE_T, void *, void *, HANDLE *, void *);
typedef LONG (WINAPI *ntqip_t)(HANDLE, ULONG, void *, ULONG, ULONG *);
typedef LONG (WINAPI *tpalloc_t)(PTP_POOL *, void *);
typedef uintptr_t (__cdecl *beginthreadex_t)(void *, unsigned, unsigned (__stdcall *)(void *), void *, unsigned, unsigned *);
static const char *const ops[] = { "CreateThread", "CreateThread.commit_1MB", "CreateRemoteThread", "NtCreateThreadEx", "RtlCreateUserThread", "_beginthreadex",
    "CreateThreadpool", "CreateFiber", "TpAllocPool", "QueueUserWorkItem", "CreateTimerQueueTimer", "NtQueryInformationProcess.37" };
enum { THREADS = 6, POOL = 6, FIBER, TPALLOC, WORK, TIMER, INFO, OPS };   /* the header now: up to FIBER; as it was at the start: from WORK on */
static void test_header(const char *how)
{
    static const struct { const char *how; DWORD thread, other; LONG nt; } state[] = {   /* the errors; none: started */
        { "closed", 998, 193, 0xC0000005 }, { "guard", 0x80000001, 193, 0x80000001 }, { "zeroed", 193, 193, 0xC000007B }, { "reserve_2MB", 0, 0, 0 }, { "commit_256KB", 0, 0, 0 } };
    HMODULE nt = GetModuleHandleA("ntdll");
    ntcte_t cte = (ntcte_t)(void *)GetProcAddress(nt, "NtCreateThreadEx");
    rtlcut_t cut = (rtlcut_t)(void *)GetProcAddress(nt, "RtlCreateUserThread");
    ntqip_t qip = (ntqip_t)(void *)GetProcAddress(nt, "NtQueryInformationProcess");
    beginthreadex_t begin = (beginthreadex_t)(void *)GetProcAddress(LoadLibraryA("ucrtbase"), "_beginthreadex");
    tpalloc_t alloc = (tpalloc_t)(void *)GetProcAddress(nt, "TpAllocPool");
    const HANDLE self = GetCurrentProcess();
    int k = 0;
    while (k < 5 && strcmp(how, state[k].how)) k++;
    CHECK(k < 5 && cte && cut && qip && begin && alloc, "%s", how);
    if (fails) return;
    const SIZE_T was_com = headers->OptionalHeader.SizeOfStackCommit;
    for (int op = 0; op < OPS; op++) {
        HANDLE h = NULL;
        LONG st = 0;
        BOOL ok;
        void *b[12] = { 0 };
        PTP_POOL pool = NULL;
        TP_CALLBACK_ENVIRON env;
        TP_POOL_STACK_INFORMATION info = { 0, 0 };
        if (k == 3) name_sizes(2 * MB, 0);
        if (k == 4) name_sizes(0, 0x40000);
        if (k == 2) { open_header(PAGE_READWRITE); memset((void *)GetModuleHandleA(NULL), 0, sizeof saved); }
        if (k < 3) open_header(k == 0 ? PAGE_NOACCESS : k == 1 ? PAGE_READONLY | PAGE_GUARD : PAGE_READONLY);
        size = commit = 0;
        SetLastError(0);
        switch (op) {
        case 0: ok = (h = CreateThread(NULL, 0, on_thread, NULL, 0, NULL)) != NULL; break;
        case 1: ok = (h = CreateThread(NULL, MB, on_thread, NULL, 0, NULL)) != NULL; break;
        case 2: ok = (h = CreateRemoteThread(self, NULL, 0, on_thread, NULL, 0, NULL)) != NULL; break;
        case 3: ok = !(st = cte(&h, THREAD_ALL_ACCESS, NULL, self, on_thread, NULL, 0, 0, 0, 0, NULL)); break;
        case 4: ok = !(st = cut(self, NULL, FALSE, 0, 0, 0, on_thread, NULL, &h, NULL)); break;
        case 5: ok = (h = (HANDLE)begin(NULL, 0, on_crt_thread, NULL, 0, NULL)) != NULL; break;
        case POOL:
            ok = (pool = CreateThreadpool(NULL)) != NULL;
            if (!ok) break;
            CHECK(QueryThreadpoolStackInformation(pool, &info) && info.StackReserve == (k == 3 ? 2 * MB : LINKED) && info.StackCommit == (k == 4 ? 0x40000 : was_com),
                  "%s: %#llx %#llx", how, (unsigned long long)info.StackReserve, (unsigned long long)info.StackCommit);
            InitializeThreadpoolEnvironment(&env);
            SetThreadpoolCallbackPool(&env, pool);
            PTP_WORK w = CreateThreadpoolWork(on_work, NULL, &env);
            CHECK(w, "gle %lu", GetLastError());
            if (w) SubmitThreadpoolWork(w);
            break;
        case FIBER: { void *f = CreateFiber(0, fiber, NULL); ok = f != NULL; DWORD e = GetLastError(); run_fiber(f); if (f) SetEvent(done); SetLastError(e); } break;
        case TPALLOC:   /* (inferred: CreateThreadpool, which calls it, was recorded with 193) */
            ok = !(st = alloc(&pool, NULL));
            if (ok && QueryThreadpoolStackInformation(pool, &info)) { size = info.StackReserve; commit = info.StackCommit; }
            if (ok) SetEvent(done);
            break;
        case WORK: ok = QueueUserWorkItem(on_thread, NULL, 0); break;
        case TIMER: ok = CreateTimerQueueTimer(&h, NULL, on_timer, NULL, 1, 0, WT_EXECUTEONLYONCE); h = NULL; break;
        default:   /* SECTION_IMAGE_INFORMATION: entry point, zero bits, reserve, commit */
            ok = !(st = qip(self, 37, b, sizeof b[0] == 8 ? 64 : 48, NULL));
            size = (SIZE_T)b[2]; commit = (SIZE_T)b[3];
            SetEvent(done);
        }
        const DWORD e = GetLastError();
        const BOOL live = op < WORK, fail = live && k < 3;
        if (fail) {
            CHECK(!ok, "%s: %s works", how, ops[op]);
            if (op == 3 || op == 4 || op == TPALLOC) CHECK(st == (op == TPALLOC ? (LONG)0xC000007B : state[k].nt), "%s: %s: %lX", how, ops[op], st);
            else CHECK(e == (op < THREADS ? state[k].thread : state[k].other), "%s: %s: error %lu", how, ops[op], e);
        } else CHECK(ok, "%s: %s: error %lu, %lX", how, ops[op], e, st);
        CHECK(!ok || WaitForSingleObject(done, 5000) == WAIT_OBJECT_0, "%s: %s", how, ops[op]);
        if (h) { WaitForSingleObject(h, 5000); CloseHandle(h); }
        CHECK(!ok || WaitForSingleObject(done, 0) == WAIT_TIMEOUT, "%s: %s ran twice", how, ops[op]);
        if (!fail && ok) {
            const SIZE_T want = live && k == 3 ? 2 * MB : LINKED, com = op == 1 ? MB : live && k == 4 ? 0x40000 : 0x1000;
            CHECK(size >= want && size <= want + (op == FIBER ? 0x10000 : 0), "%s: %s: reserve %#llx", how, ops[op], (unsigned long long)size);
            CHECK(op == FIBER || (commit >= com && commit <= com + (op == 1 ? 0 : 0x2000)), "%s: %s: commit %#llx", how, ops[op], (unsigned long long)commit);
        }
        open_header(PAGE_READWRITE);
        memcpy((void *)GetModuleHandleA(NULL), saved, sizeof saved);
        open_header(PAGE_READONLY);
    }
}

/* ------------------------------------------------------------------ remote */

struct shared { HANDLE ready, go; LPTHREAD_START_ROUTINE run; volatile SIZE_T size; };
static struct shared *view;   /* the child's */
static DWORD WINAPI on_remote(void *p) { (void)p; look(); view->size = size; return 77; }
static int child(const char *how, struct shared *s)
{
    const DWORD prot = !strcmp(how, "closed") ? PAGE_NOACCESS : !strcmp(how, "guard") ? PAGE_READONLY | PAGE_GUARD : PAGE_READONLY;
    view = s;
    s->run = on_remote;
    open_header(PAGE_READWRITE);
    if (!strcmp(how, "zeroed")) memset((void *)GetModuleHandleA(NULL), 0, sizeof saved);
    open_header(prot);
    SetEvent(s->ready); WaitForSingleObject(s->go, 5000);
    open_header(PAGE_READWRITE);
    memcpy((void *)GetModuleHandleA(NULL), saved, sizeof saved);
    open_header(PAGE_READONLY);
    SetEvent(s->ready); WaitForSingleObject(s->go, 5000);
    return fails ? 1 : 5;
}
static void test_remote(void)
{
    static const struct { const char *how; DWORD error; } state[] = { { "closed", 998 }, { "guard", 0x80000001 }, { "zeroed", 193 } };
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE map = CreateFileMappingA(INVALID_HANDLE_VALUE, &sa, PAGE_READWRITE, 0, 4096, NULL);
    struct shared *s = MapViewOfFile(map, FILE_MAP_ALL_ACCESS, 0, 0, 0);
    char self[MAX_PATH], cmd[MAX_PATH + 60];
    CHECK(s, "gle %lu", GetLastError());
    if (!s) return;
    GetModuleFileNameA(NULL, self, sizeof self);
    s->ready = CreateEventA(&sa, FALSE, FALSE, NULL); s->go = CreateEventA(&sa, FALSE, FALSE, NULL);
    for (int k = 0; k < 3; k++) {
        STARTUPINFOA si = { .cb = sizeof si };
        PROCESS_INFORMATION pi;
        DWORD code = 0;
        ResetEvent(s->ready); ResetEvent(s->go);
        snprintf(cmd, sizeof cmd, "\"%s\" child %s %lu", self, state[k].how, (ULONG)(ULONG_PTR)map);
        const BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
        CHECK(ok, "gle %lu", GetLastError());
        if (!ok) continue;
        CHECK(!WaitForSingleObject(s->ready, 5000), "%s", state[k].how);
        SetLastError(0);
        HANDLE t = CreateRemoteThread(pi.hProcess, NULL, 0, s->run, NULL, 0, NULL);
        CHECK(!t && GetLastError() == state[k].error, "%s: %p, error %lu", state[k].how, t, GetLastError());
        SetEvent(s->go);
        CHECK(!WaitForSingleObject(s->ready, 5000), "%s: the process is gone", state[k].how);
        s->size = 0;
        t = CreateRemoteThread(pi.hProcess, NULL, 0, s->run, NULL, 0, NULL);
        CHECK(t && !WaitForSingleObject(t, 5000) && GetExitCodeThread(t, &code) && code == 77 && s->size == LINKED, "%s: %p, error %lu, code %lu, %#llx", state[k].how, t, GetLastError(), code, (unsigned long long)s->size);
        SetEvent(s->go);
        CHECK(!WaitForSingleObject(pi.hProcess, 5000) && GetExitCodeProcess(pi.hProcess, &code) && code == 5, "%s: the process ends with %#lx", state[k].how, code);
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    }
}

/* ------------------------------------------------------------------ words */

struct words { DWORD mxcsr; WORD x87; };
static struct words get(void) { struct words w; __asm__ volatile("stmxcsr %0; fnstcw %1" : "=m"(w.mxcsr), "=m"(w.x87)); w.mxcsr &= ~0x3Fu; return w; }
static void set(DWORD mxcsr, WORD x87) { __asm__ volatile("ldmxcsr %0; fldcw %1" : : "m"(mxcsr), "m"(x87)); }
static struct words found;
static void WINAPI words_fiber(void *p) { (void)p; for (;;) { found = get(); set(0x3F80, 0x0F7F); SwitchToFiber(home); } }
static void test_words(void)
{
    static const struct { DWORD flag; DWORD mxcsr; WORD x87; } row[] = {   /* the caller's words; the flag of the called fiber and the caller */
        { 0, 0x1F80, 0x027F }, { 0, 0x9F80, 0x037F }, { FIBER_FLAG_FLOAT_SWITCH, 0x1F80, 0x027F }, { FIBER_FLAG_FLOAT_SWITCH, 0x9F80, 0x037F } };
    ConvertFiberToThread();
    for (int i = 0; i < 4; i++) {
        home = ConvertThreadToFiberEx(NULL, row[i].flag);
        void *f = CreateFiberEx(0, 0, row[i].flag, words_fiber, NULL);
        CHECK(home && f, "gle %lu", GetLastError());
        set(row[i].mxcsr, row[i].x87);
        SwitchToFiber(f);
        struct words back = get();
        set(0x1F80, 0x027F);
        /* x86 without the flag: the thread has one pair, no fiber its own. x64 and with the flag: each fiber its own */
        const BOOL shared = sizeof(void *) == 4 && !row[i].flag;
        const DWORD mxcsr = shared ? row[i].mxcsr : 0x1F80;
        const WORD x87 = shared ? row[i].x87 : 0x027F;
        CHECK(found.mxcsr == mxcsr && found.x87 == x87, "%d: the fiber finds %lX %X", i, found.mxcsr, found.x87);
        CHECK(back.mxcsr == (shared ? 0x3F80 : row[i].mxcsr) && back.x87 == (shared ? 0x0F7F : row[i].x87), "%d: afterwards %lX %X", i, back.mxcsr, back.x87);
        DeleteFiber(f);
        ConvertFiberToThread();
    }
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    done = CreateEventA(NULL, FALSE, FALSE, NULL);
    home = ConvertThreadToFiber(NULL);
    headers = (IMAGE_NT_HEADERS *)((BYTE *)GetModuleHandleA(NULL) + ((IMAGE_DOS_HEADER *)GetModuleHandleA(NULL))->e_lfanew);
    memcpy(saved, (void *)GetModuleHandleA(NULL), sizeof saved);
    CHECK(done && home && argc > 1 && headers->OptionalHeader.SizeOfStackReserve == LINKED, "gle %lu", GetLastError());
    if (argc > 1 && !strcmp(argv[1], "words")) test_words();
    else if (argc > 3) return child(argv[2], MapViewOfFile((HANDLE)(ULONG_PTR)strtoul(argv[3], NULL, 10), FILE_MAP_ALL_ACCESS, 0, 0, 0));
    else if (argc > 1 && !strcmp(argv[1], "remote")) test_remote();
    else if (argc > 2) test_header(argv[2]);
    else test_sizes();
    if (!fails) printf("TEST_FIBER_STACK_1440 OK\n");
    return fails != 0;
}
