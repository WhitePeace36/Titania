/* System calls a program makes itself, bypassing ntdll's functions (review G5; src/syscall.cpp).
 * Games, launchers and DRM (Red Dead Redemption 2, Detroit: Become Human) execute "syscall" with Windows'
 * system call numbers, read the numbers from ntdll's Nt* stubs, run copies of the stubs or jump to the
 * "syscall" inside a stub. 32-bit programs do the same through WOW64's "call dword ptr fs:[0xC0]".
 * Bug: the instruction ran as a Linux system call with the Windows number (0x19, NtQueryInformationProcess, is
 * Linux's mremap), ntdll's exports were Titania's functions without stub bytes, and fs:[0xC0] was NULL. */
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include "test_hooks.h"

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define CHECKX(v, want) do { ULONG_PTR v_ = (ULONG_PTR)(v), w_ = (ULONG_PTR)(want); if (v_ != w_) { printf("FAIL line %d: %s = %#lx, want %#lx\n", __LINE__, #v, (unsigned long)v_, (unsigned long)w_); fails++; } } while (0)
#ifdef __i386__
/* i386 RtlCaptureContext reports the caller's caller (EBP chain, like Windows): the resume-after-capture tests
 * capture through this framed helper so a continue lands right after the call (noipa: callers assume a full clobber) */
__attribute__((noipa, optimize("no-omit-frame-pointer"))) static void capture_here(CONTEXT *c) { RtlCaptureContext(c); }
#define RtlCaptureContext capture_here
#endif

typedef LONG NTSTATUS;
#define ST_SUCCESS 0
#define ST_INVALID_HANDLE ((NTSTATUS)0xC0000008)
#define ST_INVALID_SYSTEM_SERVICE ((NTSTATUS)0xC000001C)
#define ST_NOT_IMPLEMENTED ((NTSTATUS)0xC0000002)
#define ST_INFO_LENGTH_MISMATCH ((NTSTATUS)0xC0000004)
typedef struct { NTSTATUS ExitStatus; void *PebBaseAddress; ULONG_PTR AffinityMask; LONG BasePriority; ULONG_PTR UniqueProcessId, InheritedFrom; } PBI;
typedef struct { void *BaseAddress, *AllocationBase; DWORD AllocationProtect; SIZE_T RegionSize; DWORD State, Protect, Type; } MBI;

/* Windows 11 24H2 (26100) numbers */
enum { N_WAIT_SINGLE = 0x04, N_CLOSE = 0x0F, N_ALLOC = 0x18, N_QUERY_PROCESS = 0x19, N_FREE = 0x1E, N_QUERY_VM = 0x23,
       N_COMMIT_COMPLETE = 0x9A /* NtCommitComplete (implemented in Wave 8) */, N_YIELD = 0x46,
#ifdef _WIN64
       N_OUT_OF_RANGE = 0x1E9 /* first slot past Windows 11 24H2 (26100) 0x000..0x1E8 (489 syscalls) */ };
#else
       N_OUT_OF_RANGE = 0x1FD /* 32-bit: 0x1E9..0x1FC are the NtWow64 calls (0x1E9 = NtWow64CsrClientConnectToServer) */ };
#endif

static unsigned char *code;   /* RWX scratch for generated stubs */
static void *emit(size_t at, const unsigned char *b, size_t n)
{
    memcpy(code + at, b, n);
    FlushInstructionCache(GetCurrentProcess(), code + at, n);
    return code + at;
}

typedef NTSTATUS (WINAPI *f0)(void);
typedef NTSTATUS (WINAPI *f1)(HANDLE);
typedef NTSTATUS (WINAPI *f2)(HANDLE, void *);
typedef NTSTATUS (WINAPI *f3)(HANDLE, BOOLEAN, void *);
typedef NTSTATUS (WINAPI *f4)(HANDLE, void **, SIZE_T *, ULONG);
typedef NTSTATUS (WINAPI *f5)(HANDLE, ULONG, void *, ULONG, ULONG *);
typedef NTSTATUS (WINAPI *f6)(HANDLE, void **, ULONG_PTR, SIZE_T *, ULONG, ULONG);
typedef NTSTATUS (WINAPI *f6q)(HANDLE, void *, ULONG, void *, SIZE_T, SIZE_T *);

#ifdef _WIN64
/* mov r10, rcx; mov eax, n; syscall; ret: a program's own stub (SysWhispers, Hell's Gate) */
static void *raw_stub(size_t slot, DWORD n)
{
    unsigned char b[] = { 0x4C, 0x8B, 0xD1, 0xB8, 0, 0, 0, 0, 0x0F, 0x05, 0xC3 };
    memcpy(b + 4, &n, 4);
    return emit(slot * 64, b, sizeof b);
}
/* ... with "int 0x2e" instead (Windows' stubs' other way into the kernel) */
static void *int2e_stub(size_t slot, DWORD n)
{
    unsigned char b[] = { 0x4C, 0x8B, 0xD1, 0xB8, 0, 0, 0, 0, 0xCD, 0x2E, 0xC3 };
    memcpy(b + 4, &n, 4);
    return emit(slot * 64, b, sizeof b);
}
/* an indirect system call: registers set up here, then a jump to the "syscall; ret" inside ntdll's stub */
static void *indirect_stub(size_t slot, DWORD n, const unsigned char *target)
{
    unsigned char b[] = { 0x4C, 0x8B, 0xD1, 0xB8, 0, 0, 0, 0, 0x49, 0xBB, 0, 0, 0, 0, 0, 0, 0, 0, 0x41, 0xFF, 0xE3 };
    memcpy(b + 4, &n, 4); memcpy(b + 10, &target, 8);
    return emit(slot * 64, b, sizeof b);
}
/* a system call in the middle of the program's code: what follows the instruction must run (no "ret" after it),
 * and the registers Windows' ABI keeps are kept */
static NTSTATUS inline_close(HANDLE h, ULONG_PTR *rbx_out)
{
    NTSTATUS r;
    register HANDLE r10 __asm__("r10") = h;
    ULONG_PTR rbx = 0x1122334455667788ull;
    __asm__ volatile("xchgq %%rbx, %2\n\tsyscall\n\tnop\n\txchgq %%rbx, %2" : "=a"(r), "+r"(r10), "+r"(rbx) : "a"(N_CLOSE)
                     : "rcx", "rdx", "r8", "r9", "r11", "memory");
    *rbx_out = rbx;
    return r;
}
#else
/* Windows 10's WOW64 stub: mov eax, n; call dword ptr fs:[0xC0]; ret 4*args (stdcall) */
static void *raw_stub_args(size_t slot, DWORD n, int args)
{
    unsigned char b[] = { 0xB8, 0, 0, 0, 0, 0x64, 0xFF, 0x15, 0xC0, 0, 0, 0, 0xC2, 0, 0 };
    memcpy(b + 1, &n, 4); b[13] = (unsigned char)(4 * args);
    return emit(slot * 64, b, sizeof b);
}
static const int nargs_of[] = { [N_WAIT_SINGLE] = 3, [N_CLOSE] = 1, [N_ALLOC] = 6, [N_QUERY_PROCESS] = 5, [N_FREE] = 4,
                                 [N_QUERY_VM] = 6, [N_COMMIT_COMPLETE] = 2, [N_YIELD] = 0 };
/* the stub pops what the test's call passes: nothing for the numbers that must fail */
static void *raw_stub(size_t slot, DWORD n) { return raw_stub_args(slot, n, !(n & 0x1000) && (n & 0xFFF) < sizeof nargs_of / sizeof nargs_of[0] ? nargs_of[n & 0xFFF] : 0); }
#endif

static void test_calls(const char *how, void *(*make)(size_t, DWORD))
{
    printf("%s\n", how);
    /* NtQueryInformationProcess(ProcessBasicInformation): 5 arguments, one on the stack */
    PBI pbi; memset(&pbi, 0xAB, sizeof pbi); ULONG len = 0;
    NTSTATUS st = ((f5)make(0, N_QUERY_PROCESS))(GetCurrentProcess(), 0, &pbi, sizeof pbi, &len);
    CHECKX(st, ST_SUCCESS);
    CHECKX(len, sizeof pbi);
    CHECKX(pbi.UniqueProcessId, GetCurrentProcessId());
#ifdef _WIN64
    CHECKX(pbi.PebBaseAddress, ((void **)NtCurrentTeb())[12]);   /* TEB+0x60 */
#else
    CHECKX(pbi.PebBaseAddress, ((void **)NtCurrentTeb())[12]);   /* TEB+0x30 */
#endif
    /* ... too small: STATUS_INFO_LENGTH_MISMATCH, as from ntdll */
    st = ((f5)make(0, N_QUERY_PROCESS))(GetCurrentProcess(), 0, &pbi, 4, &len);
    CHECKX(st, ST_INFO_LENGTH_MISMATCH);
    /* NtClose: an invalid handle (failing case), a real one (success) */
    CHECKX(((f1)make(1, N_CLOSE))((HANDLE)(ULONG_PTR)0x7FFFFFF0), ST_INVALID_HANDLE);
    HANDLE ev = CreateEventA(NULL, TRUE, TRUE, NULL);
    CHECKX(((f3)make(2, N_WAIT_SINGLE))(ev, FALSE, NULL), 0);   /* NtWaitForSingleObject: signalled */
    CHECKX(((f1)make(1, N_CLOSE))(ev), ST_SUCCESS);
    CHECKX(((f1)make(1, N_CLOSE))(ev), ST_INVALID_HANDLE);      /* closed already */
    /* NtAllocateVirtualMemory: 6 arguments (2 on the stack), the memory usable, NtQueryVirtualMemory sees it,
     * NtFreeVirtualMemory takes it back */
    void *base = NULL; SIZE_T size = 0x12345;
    st = ((f6)make(3, N_ALLOC))(GetCurrentProcess(), &base, 0, &size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECKX(st, ST_SUCCESS);
    CHECK(base != NULL && ((ULONG_PTR)base & 0xFFFF) == 0);
    CHECKX(size, 0x13000);
    if (base) {
        memset(base, 0x5A, size);
        MBI m; SIZE_T ret = 0;
        st = ((f6q)make(4, N_QUERY_VM))(GetCurrentProcess(), base, 0, &m, sizeof m, &ret);
        CHECKX(st, ST_SUCCESS);
        CHECKX(ret, sizeof m);
        CHECKX(m.State, MEM_COMMIT); CHECKX(m.Protect, PAGE_READWRITE); CHECKX(m.RegionSize, 0x13000);
        SIZE_T fs = 0;
        CHECKX(((f4)make(5, N_FREE))(GetCurrentProcess(), &base, &fs, MEM_RELEASE), ST_SUCCESS);
        CHECK(VirtualQuery(base, (MEMORY_BASIC_INFORMATION *)&m, sizeof m) && m.State == MEM_FREE);
    }
    /* failing: a size of 0 */
    base = NULL; size = 0;
    CHECK(((f6)make(3, N_ALLOC))(GetCurrentProcess(), &base, 0, &size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE) != ST_SUCCESS);
    /* NtYieldExecution: no arguments */
    st = ((f0)make(6, N_YIELD))();
    CHECK(st == ST_SUCCESS || st == 0x40000024 /* STATUS_NO_YIELD_PERFORMED */);
    /* a number past the table (0x1E9 = first past it, 0x0FFF, 0x1FFF): STATUS_INVALID_SYSTEM_SERVICE */
    /* 32-bit: STATUS_ACCESS_VIOLATION (tests/win_oracle/q1440: "q1440.ssn.gate.1FD OK 0xC0000005", the same for FFF) */
#ifdef _WIN64
    CHECKX(((f0)make(7, N_OUT_OF_RANGE))(), ST_INVALID_SYSTEM_SERVICE);
    CHECKX(((f0)make(7, 0x0FFF))(), ST_INVALID_SYSTEM_SERVICE);
#else
    CHECKX(((f0)make(7, N_OUT_OF_RANGE))(), 0xC0000005);
    CHECKX(((f0)make(7, 0x0FFF))(), 0xC0000005);
#endif
#ifdef _WIN64
    CHECKX(((f0)make(7, 0x1FFF))(), ST_INVALID_SYSTEM_SERVICE);
#else
    CHECKX(((f0)make(7, 0x1FFF))(), 0xC000000D);   /* "q1440.ssn.gate.1FFF OK 0xC000000D" */
#endif
    /* bits above 13 are not the number's (Windows' kernel looks at bits 0-12) */
    CHECKX(((f1)make(8, 0x30000 | N_CLOSE))((HANDLE)(ULONG_PTR)0x7FFFFFF0), ST_INVALID_HANDLE);
    /* NtCommitComplete (0x9a) is now implemented (474/474 ntdll syscalls wired): invalid handle -> ST_INVALID_HANDLE */
    CHECKX(((f2)make(7, N_COMMIT_COMPLETE))((HANDLE)(ULONG_PTR)0x7FFFFFF0, NULL), ST_INVALID_HANDLE);
}

static DWORD WINAPI thread_calls(void *p)
{
    (void)p;
    /* every thread: Syscall User Dispatch is per thread (CreateThread) */
    PBI pbi; ULONG len = 0;
    return ((f5)raw_stub(9, N_QUERY_PROCESS))(GetCurrentProcess(), 0, &pbi, sizeof pbi, &len) == ST_SUCCESS && pbi.UniqueProcessId == GetCurrentProcessId();
}

#ifdef _WIN64
/* ntdll's export directory by hand: the address of a name */
static void *dir_lookup(HMODULE m, const char *name)
{
    unsigned char *b = (unsigned char *)m;
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(b + ((IMAGE_DOS_HEADER *)b)->e_lfanew);
    IMAGE_DATA_DIRECTORY *dd = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!dd->VirtualAddress) return NULL;
    IMAGE_EXPORT_DIRECTORY *ed = (IMAGE_EXPORT_DIRECTORY *)(b + dd->VirtualAddress);
    DWORD *names = (DWORD *)(b + ed->AddressOfNames), *funcs = (DWORD *)(b + ed->AddressOfFunctions);
    WORD *ords = (WORD *)(b + ed->AddressOfNameOrdinals);
    for (DWORD i = 0; i < ed->NumberOfNames; i++) if (!strcmp((char *)b + names[i], name)) return b + funcs[ords[i]];
    return NULL;
}
static void test_stubs(void)
{
    printf("stubs\n");
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL);
    /* KUSER_SHARED_DATA.SystemCall: 0 on SUD-enabled hosts (Windows 10/11 native stubs), 1 on fallback */
    ULONG sc_mode = *(volatile ULONG *)0x7FFE0308;
    CHECK(sc_mode == 0 || sc_mode == 1);
    static const struct { const char *name; DWORD num; } want[] = {
        { "NtClose", N_CLOSE }, { "ZwClose", N_CLOSE }, { "NtQueryInformationProcess", N_QUERY_PROCESS },
        { "NtAllocateVirtualMemory", N_ALLOC }, { "NtProtectVirtualMemory", 0x50 }, { "NtCreateFile", 0x55 },
        { "NtReadVirtualMemory", 0x3F }, { "NtDelayExecution", 0x34 }, { "NtContinue", 0x43 } };
    for (size_t i = 0; i < sizeof want / sizeof want[0]; i++) {
        unsigned char *p = (unsigned char *)GetProcAddress(nt, want[i].name);
        CHECK(p != NULL);
        if (!p) continue;
        /* Windows' bytes: mov r10, rcx; mov eax, n; test byte [0x7FFE0308], 1; jne; syscall; ret (Hell's Gate's check) */
        static const unsigned char head[] = { 0x4C, 0x8B, 0xD1, 0xB8 }, mid[] = { 0xF6, 0x04, 0x25, 0x08, 0x03, 0xFE, 0x7F, 0x01, 0x75, 0x03, 0x0F, 0x05, 0xC3 };
        static const unsigned char tail_win[] = { 0xCD, 0x2E, 0xC3, 0x0F, 0x1F, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00 };
        if (memcmp(p, head, 4) || memcmp(p + 8, mid, sizeof mid)) { printf("FAIL: %s: not Windows' stub bytes\n", want[i].name); fails++; }
        if (sc_mode == 0 && memcmp(p + 21, tail_win, sizeof tail_win)) { printf("FAIL: %s: tail not Windows' int 2e/nop bytes\n", want[i].name); fails++; }
        DWORD n; memcpy(&n, p + 4, 4);
        if (n != want[i].num) { printf("FAIL: %s: number %#lx, want %#lx\n", want[i].name, (unsigned long)n, (unsigned long)want[i].num); fails++; }
        /* the export directory says the same (review 88 M3 for these names: import, GetProcAddress, directory agree) */
        if (dir_lookup(nt, want[i].name) != p) { printf("FAIL: %s: directory %p, GetProcAddress %p\n", want[i].name, dir_lookup(nt, want[i].name), p); fails++; }
        MEMORY_BASIC_INFORMATION m;
        CHECK(VirtualQuery(p, &m, sizeof m) && m.Type == MEM_IMAGE && m.AllocationBase == nt && m.Protect == PAGE_EXECUTE_READ);
    }
    /* the stubs lie in number order, 32 bytes apart (FreshyCalls sorts Zw exports by address) */
    unsigned char *c0 = (unsigned char *)GetProcAddress(nt, "NtClose"), *c1 = (unsigned char *)GetProcAddress(nt, "NtQueryInformationProcess");
    CHECKX(c1 - c0, 32 * (N_QUERY_PROCESS - N_CLOSE));
    /* a call through the stub: the builtin */
    CHECKX(((f1)c0)((HANDLE)(ULONG_PTR)0x7FFFFFF0), ST_INVALID_HANDLE);
    /* the number read from the stub, in a stub of the program's own */
    DWORD n; memcpy(&n, c0 + 4, 4);
    CHECKX(((f1)raw_stub(10, n))((HANDLE)(ULONG_PTR)0x7FFFFFF0), ST_INVALID_HANDLE);
    /* a copy of the whole stub, run elsewhere */
    f1 copy = (f1)emit(11 * 64, c0, 32);
    CHECKX(copy((HANDLE)(ULONG_PTR)0x7FFFFFF0), ST_INVALID_HANDLE);
    HANDLE ev = CreateEventA(NULL, FALSE, FALSE, NULL);
    CHECKX(copy(ev), ST_SUCCESS);
    /* an indirect system call: the "syscall" at stub + 0x12 */
    CHECKX(((f1)indirect_stub(12, N_CLOSE, c0 + 0x12))((HANDLE)(ULONG_PTR)0x7FFFFFF0), ST_INVALID_HANDLE);
    PBI pbi; ULONG len = 0;
    unsigned char *q = (unsigned char *)GetProcAddress(nt, "NtQueryInformationProcess");
    CHECKX(((f5)indirect_stub(13, N_QUERY_PROCESS, q + 0x12))(GetCurrentProcess(), 0, &pbi, sizeof pbi, &len), ST_SUCCESS);
    CHECKX(pbi.UniqueProcessId, GetCurrentProcessId());
    /* a system call in the middle of code: it goes on after the instruction, rbx kept */
    ULONG_PTR rbx = 0;
    CHECKX(inline_close((HANDLE)(ULONG_PTR)0x7FFFFFF0, &rbx), ST_INVALID_HANDLE);
    CHECKX(rbx, 0x1122334455667788ull);
    /* NtContinue through a system call: the thread goes on with the context */
    static volatile int continued;
    CONTEXT ctx; continued = 0;
    RtlCaptureContext(&ctx);
    if (!continued) {
        continued = 1;
        ((NTSTATUS (WINAPI *)(CONTEXT *, BOOLEAN))raw_stub(14, 0x43))(&ctx, FALSE);
        printf("FAIL: NtContinue returned\n"); fails++;
    }
    /* NtContinue with a NULL context: STATUS_ACCESS_VIOLATION */
    CHECKX(((NTSTATUS (WINAPI *)(CONTEXT *, BOOLEAN))GetProcAddress(nt, "NtContinue"))(NULL, FALSE), (NTSTATUS)0xC0000005);
    /* NtCommitComplete (0x9a) has its export and stub too, now wired (474/474 ntdll syscalls implemented) */
    unsigned char *a = (unsigned char *)GetProcAddress(nt, "ZwCommitComplete");
    CHECK(a != NULL && a == (unsigned char *)GetProcAddress(nt, "NtCommitComplete") && dir_lookup(nt, "ZwCommitComplete") == a);
    if (a) {
        CHECK(!memcmp(a, "\x4C\x8B\xD1\xB8\x9A\x00\x00\x00", 8));
        CHECKX(((f2)a)((HANDLE)(ULONG_PTR)0x7FFFFFF0, NULL), ST_INVALID_HANDLE);
    }
    /* SysWhispers2 / FreshyCalls: the Zw exports sorted by address, the index is the number (every number up to
     * the last has one; NtQuerySystemTime's export, 0x5A, is not a stub but keeps its place) */
    unsigned char *b = (unsigned char *)nt;
    IMAGE_NT_HEADERS *nh = (IMAGE_NT_HEADERS *)(b + ((IMAGE_DOS_HEADER *)b)->e_lfanew);
    IMAGE_EXPORT_DIRECTORY *ed = (IMAGE_EXPORT_DIRECTORY *)(b + nh->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress);
    DWORD *names = (DWORD *)(b + ed->AddressOfNames), *funcs = (DWORD *)(b + ed->AddressOfFunctions);
    WORD *ords = (WORD *)(b + ed->AddressOfNameOrdinals);
    static unsigned char *zw[1024]; size_t nz = 0;
    for (DWORD i = 0; i < ed->NumberOfNames && nz < 1024; i++) {
        const char *en = (char *)b + names[i];
        if (!strncmp(en, "Zw", 2)) zw[nz++] = b + funcs[ords[i]];
    }
    for (size_t i = 1; i < nz; i++) for (size_t j = i; j && zw[j - 1] > zw[j]; j--) { unsigned char *t = zw[j]; zw[j] = zw[j - 1]; zw[j - 1] = t; }
    CHECKX(nz, 489);   /* Windows 11 24H2 (26100) 489 syscalls 0x000..0x1E8 */
    int bad = 0;
    for (size_t i = 0; i < nz; i++) {
        DWORD num;
        if (!memcmp(zw[i], "\x4C\x8B\xD1\xB8", 4)) memcpy(&num, zw[i] + 4, 4);
        else if (zw[i][0] == 0xB8) memcpy(&num, zw[i] + 1, 4);
        else { num = 0xFFFF; }
        if (num != i && bad++ < 3) printf("FAIL: Zw export %u by address says number %#lx\n", (unsigned)i, (unsigned long)num);
    }
    CHECK(!bad);
    CHECK(nz > 0x5A && zw[0x5A] == (unsigned char *)GetProcAddress(nt, "ZwQuerySystemTime"));
    LARGE_INTEGER now = { 0 };
    CHECKX(((NTSTATUS (WINAPI *)(LARGE_INTEGER *))GetProcAddress(nt, "NtQuerySystemTime"))(&now), ST_SUCCESS);
    CHECK(now.QuadPart > 0x01D0000000000000ll);
}

/* review 127 */
typedef LONG (WINAPI *region_t)(int, DWORD);
static region_t region;
static volatile LONG hijack_result;
/* where a hijacked thread goes on: a Windows system call of its own, then the end */
static void hijack_target(void)
{
    NTSTATUS st = ((f1)raw_stub(15, N_CLOSE))((HANDLE)(ULONG_PTR)0x7FFFFFF0);
    hijack_result = st == ST_INVALID_HANDLE ? 1 : 2;
    ExitThread(0);
}
static DWORD WINAPI host_loop(void *p) { (void)p; region(41, 10000); return 0; }
static volatile LONG depth_stop, depth_moves, depth_max;
static DWORD depth_entry;
static volatile LONG guard_depth = -1, guard_started = 0;
static DWORD WINAPI guard_loop(void *p)
{
    (void)p;
    InterlockedExchange(&guard_started, 1);
    while (!depth_stop) {
        region(41, 2);
        for (volatile int k = 0; k < 10000; k++) {}   /* guest-code window so SuspendThread finishes instead of spinning 5 s on busy */
    }
    guard_depth = region(43, 0);
    return 0;
}
static DWORD WINAPI depth_loop(void *p) { (void)p; while (!depth_stop) region(41, 20); return 0; }
/* where a moved thread goes on: its resume slots in use (none outside a host call), then host calls again */
static void depth_target(void)
{
    LONG d = region(43, 0);
    if (d > depth_max) depth_max = d;
    InterlockedIncrement(&depth_moves);
    depth_loop(NULL);
    ExitThread(0);
}
/* "int 0x80" in the program's code: an access violation, as Windows' #GP (bug: a Linux system call ran) */
static volatile LONG int80_code, int80_at_ok;
static void *int80_at;
static LONG CALLBACK int80_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ContextRecord->Rip != (DWORD64)(ULONG_PTR)int80_at) return EXCEPTION_CONTINUE_SEARCH;
    int80_code = (LONG)ep->ExceptionRecord->ExceptionCode;
    int80_at_ok = ep->ExceptionRecord->ExceptionAddress == int80_at && ep->ExceptionRecord->NumberParameters == 2
                  && ep->ExceptionRecord->ExceptionInformation[0] == 0 && ep->ExceptionRecord->ExceptionInformation[1] == ~(ULONG_PTR)0;   /* #GP: { 0, ~0 } */
    ep->ContextRecord->Rip += 2;
    ep->ContextRecord->Rax = 0x12345;
    return EXCEPTION_CONTINUE_EXECUTION;
}
static void test_int80(void)
{
    static const unsigned char b[] = { 0xB8, 20, 0, 0, 0, 0xCD, 0x80, 0xC3 };   /* mov eax, 20 (i386 getpid); int 0x80; ret */
    unsigned char *f = emit(64 * 900, b, sizeof b);
    int80_at = f + 5;
    void *h = AddVectoredExceptionHandler(1, int80_veh);
    ULONG_PTR r = ((ULONG_PTR (*)(void))f)();
    RemoveVectoredExceptionHandler(h);
    CHECKX(int80_code, (LONG)0xC0000005);
    CHECK(int80_at_ok && r == 0x12345);
}
/* review 185 M2: program code that jumps to the runtime's own system call instruction (the host entry's) with its own
 * registers gets an execute access violation there (bug: Linux's getpid ran with the selector at ALLOW, then the entry
 * gave up a slot it did not hold and went on at a wild address) */
static volatile LONG stray_code, stray_info_ok;
static ULONG_PTR stray_at;
static LONG CALLBACK stray_veh(EXCEPTION_POINTERS *ep)
{
    if ((ULONG_PTR)ep->ExceptionRecord->ExceptionAddress != stray_at) return EXCEPTION_CONTINUE_SEARCH;
    stray_code = (LONG)ep->ExceptionRecord->ExceptionCode;
    stray_info_ok = ep->ExceptionRecord->NumberParameters == 2 && ep->ExceptionRecord->ExceptionInformation[0] == 8
                    && ep->ExceptionRecord->ExceptionInformation[1] == stray_at;
    ep->ContextRecord->Rip = *(DWORD64 *)ep->ContextRecord->Rsp;   /* back to the caller */
    ep->ContextRecord->Rsp += 8;
    ep->ContextRecord->Rax = 0x777;
    return EXCEPTION_CONTINUE_EXECUTION;
}
static void test_stray(void)
{
    if (!region || region(2, 0) < 0) return;
    stray_at = (ULONG_PTR)(DWORD)region(44, 0) | (ULONG_PTR)(DWORD)region(44, 1) << 32;
    if (!stray_at) { printf("(no dispatch: stray entry skipped)\n"); return; }
    unsigned char b[] = { 0x49, 0xBB, 0, 0, 0, 0, 0, 0, 0, 0, 0xB8, 39, 0, 0, 0, 0x41, 0xFF, 0xD3, 0xC3 };   /* mov r11, at; mov eax, 39 (Linux getpid); call r11; ret */
    memcpy(b + 2, &stray_at, 8);
    unsigned char *f = emit(64 * 950, b, sizeof b);
    void *h = AddVectoredExceptionHandler(1, stray_veh);
    ULONG_PTR r = ((ULONG_PTR (*)(void))f)();
    RemoveVectoredExceptionHandler(h);
    CHECKX(stray_code, (LONG)0xC0000005);
    CHECK(stray_info_ok);
    CHECKX(r, 0x777);
    CHECKX(region(43, 0), 0);   /* no slot taken or given up */
    NTSTATUS y = ((f0)raw_stub(20, N_YIELD))();   /* the program's own system call is still a Windows one */
    CHECK(y == 0 || y == 0x40000024);
}
static void test_review(void)
{
    printf("review\n");
    /* M2: a system call from memory that is neither a module nor allocated with VirtualAlloc (the process heap,
     * made executable) is the program's: a Windows system call (bug: host code, so 0x19 ran as Linux's mremap) */
    unsigned char *h = HeapAlloc(GetProcessHeap(), 0, 0x3000);
    unsigned char *pg = (unsigned char *)(((ULONG_PTR)h + 0xFFF) & ~(ULONG_PTR)0xFFF);
    DWORD old;
    CHECK(h && VirtualProtect(pg, 0x1000, PAGE_EXECUTE_READWRITE, &old));
    if (h) {
        static const unsigned char st[] = { 0x4C, 0x8B, 0xD1, 0xB8, N_QUERY_PROCESS, 0, 0, 0, 0x0F, 0x05, 0xC3 };
        memcpy(pg + 0x100, st, sizeof st);
        FlushInstructionCache(GetCurrentProcess(), pg, 0x1000);
        PBI pbi; ULONG len = 0;
        CHECKX(((f5)(pg + 0x100))(GetCurrentProcess(), 0, &pbi, sizeof pbi, &len), ST_SUCCESS);
        CHECKX(pbi.UniqueProcessId, GetCurrentProcessId());
        VirtualProtect(pg, 0x1000, old, &old);
        HeapFree(GetProcessHeap(), 0, h);
    }
    region = (region_t)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaRegionTest");
    if (!region || region(2, 0) < 0) { CHECK(!test_hooks_on()); printf("(no TITANIA_TEST_HOOKS: host-thread checks skipped)\n"); return; }
    /* H1: a host thread with every signal blocked gets a TEB, then makes system calls outside libc (bug: exit 159) */
    CHECKX(region(40, 0), 1);
    /* M1: a thread stopped while host code's system call is repeated with the selector at ALLOW, moved elsewhere by
     * SetThreadContext: its own "syscall" later is still a Windows one (bug: it stayed at ALLOW, NtClose 0xF ran as
     * Linux's rt_sigreturn) */
    DWORD entry = (DWORD)region(42, 0);
    int hits = 0, tries = 0;
    for (; tries < 400 && hits < 5; tries++) {
        /* Commit 256 KiB upfront so jumping c.Rsp -= 0x4000 lands inside committed stack on Windows-layout x64 win_stack. */
        HANDLE t = CreateThread(NULL, 0x40000, host_loop, NULL, 0, NULL);
        Sleep(2);
        LONG before = region(42, 1);
        CHECK(SuspendThread(t) == 0);
        CONTEXT c; memset(&c, 0, sizeof c); c.ContextFlags = CONTEXT_FULL;
        CHECK(GetThreadContext(t, &c));
        if (region(42, 1) != before) {
            /* mask_host_context hides raw host-ELF tt_sud_host_entry from GetThreadContext */
            CHECK((DWORD)c.Rip - entry >= 64);
            hits++;
        }
        c.Rsp = ((c.Rsp - 0x4000) & ~(DWORD64)15) - 8;
        c.Rip = (DWORD64)(ULONG_PTR)hijack_target;
        hijack_result = 0;
        CHECK(SetThreadContext(t, &c));
        ResumeThread(t);
        CHECK(WaitForSingleObject(t, 10000) == WAIT_OBJECT_0);
        CloseHandle(t);
        if (hijack_result != 1) { printf("FAIL: try %d (rip %#llx): the hijacked thread's system call: %ld\n", tries, (unsigned long long)c.Rip, (long)hijack_result); fails++; break; }
    }
    printf("stops in the host entry: %d of %d\n", hits, tries);
    CHECK(hits > 0);
    /* one thread moved out of the host entry again and again: each move gives up the resume slot of the call it
     * left (bug: a slot leaked per move; the 9th overflowed the 8 slots) */
    depth_entry = entry;
    HANDLE t = CreateThread(NULL, 0x40000, depth_loop, NULL, 0, NULL);
    hits = 0;
    for (tries = 0; tries < 2000 && hits < 12; tries++) {
        Sleep(1);
        LONG before = region(42, 1);
        if (SuspendThread(t) != 0) { CHECK(0); break; }
        CONTEXT c; memset(&c, 0, sizeof c); c.ContextFlags = CONTEXT_FULL;
        CHECK(GetThreadContext(t, &c));
        if (region(42, 1) != before && depth_moves == hits) {
            CHECK((DWORD)c.Rip - entry >= 64);
            hits++;
            c.Rsp = ((c.Rsp - 0x2000) & ~(DWORD64)15) - 8;
            c.Rip = (DWORD64)(ULONG_PTR)depth_target;
            CHECK(SetThreadContext(t, &c));
        }
        ResumeThread(t);
    }
    depth_stop = 1;
    CHECK(WaitForSingleObject(t, 10000) == WAIT_OBJECT_0);
    CloseHandle(t);
    printf("moves out of the host entry: %d (deepest resume stack after one: %ld)\n", hits, (long)depth_max);
    CHECK(hits > 0 && depth_max == 0);
    /* stops inside the host entry whose guarded walk faults (hook op 45): the guard's jump stays inside the stop
     * handler and the interrupted host call goes on (bug: it went through the executable's longjmp, which gave up
     * the slot still in use; the thread then went on at a wild address) */
    depth_stop = 0;
    guard_started = 0;
    region(45, 1);
    t = CreateThread(NULL, 0, guard_loop, NULL, 0, NULL);
    while (!guard_started) SwitchToThread();
    LONG faults = 0;
    for (tries = 0; tries < 3000 && (faults = region(45, 1)) < 20; tries++) {
        if (SuspendThread(t) != 0) { CHECK(0); break; }
        ResumeThread(t);
        if (!(tries & 7)) Sleep(1);
    }
    region(45, 0);
    depth_stop = 1;
    CHECK(WaitForSingleObject(t, 10000) == WAIT_OBJECT_0);
    CloseHandle(t);
    printf("guarded faults in the host entry: %ld (resume stack after: %ld)\n", (long)faults, (long)guard_depth);
    CHECK(faults > 0 && guard_depth == 0);
}
#else
static void test_wow64(void)
{
    printf("wow64\n");
    void *tr = ((void **)NtCurrentTeb())[0xC0 / 4];   /* WOW32Reserved: Wow64Transition */
    CHECK(tr != NULL);
    /* ntdll!Wow64Transition: the same pointer, for code that builds its own stubs */
    void **w = (void **)GetProcAddress(GetModuleHandleA("ntdll.dll"), "Wow64Transition");
    CHECK(w != NULL && *w == tr);
}
#endif

/* The system DLLs' files (src/builtin_programs.cpp, tt_builtin_image_file). Bug: C:\windows\system32\ntdll.dll did not
 * exist; protectors that find no Wine (AION 2's) read the system call numbers from it, integrity checks compare the
 * file with the module in memory. The file's headers are the module's (ImageBase apart), every section's data lies at
 * its RVA; on x86-64 the directory, the thunks and the stubs are the same bytes, and a stub copied from the file makes
 * the call. */
static unsigned char *read_sys_file(const char *name, DWORD *size)
{
    char path[MAX_PATH];
    UINT l = GetSystemDirectoryA(path, MAX_PATH);
    snprintf(path + l, sizeof path - l, "\\%s", name);
    HANDLE f = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) { printf("FAIL: %s: CreateFile error %lu\n", path, GetLastError()); fails++; return NULL; }
    *size = GetFileSize(f, NULL);
    unsigned char *b = VirtualAlloc(NULL, *size + 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    DWORD got = 0;
    CHECK(b && ReadFile(f, b, *size, &got, NULL) && got == *size);
    CloseHandle(f);
    return b;
}
static void *file_export(unsigned char *b, DWORD size, const char *name)
{
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(b + ((IMAGE_DOS_HEADER *)b)->e_lfanew);
    IMAGE_DATA_DIRECTORY *dd = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!dd->VirtualAddress || dd->VirtualAddress >= size) return NULL;   /* file offset == RVA (PointerToRawData == VirtualAddress) */
    IMAGE_EXPORT_DIRECTORY *ed = (IMAGE_EXPORT_DIRECTORY *)(b + dd->VirtualAddress);
    DWORD *names = (DWORD *)(b + ed->AddressOfNames), *funcs = (DWORD *)(b + ed->AddressOfFunctions);
    WORD *ords = (WORD *)(b + ed->AddressOfNameOrdinals);
    for (DWORD i = 0; i < ed->NumberOfNames; i++) if (!strcmp((char *)b + names[i], name)) return b + funcs[ords[i]];
    return NULL;
}
#ifdef _WIN64
/* the name `name` in the file's export directory changed to one no runtime has (its last letter); true: found */
static int f1st_name_patch(unsigned char *b, DWORD size, const char *name)
{
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(b + ((IMAGE_DOS_HEADER *)b)->e_lfanew);
    IMAGE_DATA_DIRECTORY *dd = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!dd->VirtualAddress || dd->VirtualAddress >= size) return 0;
    IMAGE_EXPORT_DIRECTORY *ed = (IMAGE_EXPORT_DIRECTORY *)(b + dd->VirtualAddress);
    DWORD *names = (DWORD *)(b + ed->AddressOfNames);
    for (DWORD i = 0; i < ed->NumberOfNames; i++)
        if (!strcmp((char *)b + names[i], name)) { char *n = (char *)b + names[i]; n[strlen(n) - 1] = 'Q'; return 1; }
    return 0;
}
#endif
static void test_disk(void)
{
    printf("disk\n");
    static const char *const dlls[] = { "ntdll.dll", "kernel32.dll", "kernelbase.dll", "user32.dll", "wtsapi32.dll", "gdi32.dll", "win32u.dll" };
    for (size_t i = 0; i < sizeof dlls / sizeof dlls[0]; i++) {
        DWORD size = 0;
        unsigned char *f = read_sys_file(dlls[i], &size);
        HMODULE m = GetModuleHandleA(dlls[i]);
        if (!m) m = LoadLibraryA(dlls[i]);
        if (!f || !m) { CHECK(m != NULL); continue; }
        unsigned char *b = (unsigned char *)m;
        IMAGE_NT_HEADERS *fh = (IMAGE_NT_HEADERS *)(f + ((IMAGE_DOS_HEADER *)f)->e_lfanew), *mh = (IMAGE_NT_HEADERS *)(b + ((IMAGE_DOS_HEADER *)b)->e_lfanew);
        CHECK(((IMAGE_DOS_HEADER *)f)->e_magic == IMAGE_DOS_SIGNATURE && fh->Signature == IMAGE_NT_SIGNATURE);
        /* what checkers compare: the file header, TimeDateStamp, SizeOfImage, CheckSum, the sections */
        if (memcmp(&fh->FileHeader, &mh->FileHeader, sizeof fh->FileHeader)) { printf("FAIL: %s: file header differs\n", dlls[i]); fails++; continue; }
        CHECK(fh->OptionalHeader.SizeOfImage == mh->OptionalHeader.SizeOfImage && fh->OptionalHeader.CheckSum == mh->OptionalHeader.CheckSum);
        IMAGE_OPTIONAL_HEADER oh = fh->OptionalHeader;
        oh.ImageBase = mh->OptionalHeader.ImageBase;   /* the loader's base in memory, the preferred one on disk */
        if (memcmp(&oh, &mh->OptionalHeader, sizeof oh)) { printf("FAIL: %s: optional header differs\n", dlls[i]); fails++; }
        IMAGE_SECTION_HEADER *fs = IMAGE_FIRST_SECTION(fh), *ms = IMAGE_FIRST_SECTION(mh);
        if (memcmp(fs, ms, fh->FileHeader.NumberOfSections * sizeof *fs)) { printf("FAIL: %s: section table differs\n", dlls[i]); fails++; continue; }
#ifdef _WIN64
        IMAGE_DATA_DIRECTORY iat = fh->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IAT];
        HMODULE nt_mod = GetModuleHandleA("ntdll.dll");
        ULONG_PTR nt_lo = (ULONG_PTR)nt_mod;
        ULONG_PTR nt_hi = nt_lo + ((IMAGE_NT_HEADERS *)((unsigned char *)nt_mod + ((IMAGE_DOS_HEADER *)nt_mod)->e_lfanew))->OptionalHeader.SizeOfImage;
        for (WORD s = 0; s < fh->FileHeader.NumberOfSections; s++) {   /* every read-only section's file data is memory's (save snapped .rdata IAT) */
            DWORD raw = fs[s].SizeOfRawData;
            if (!raw) continue;
            if (fs[s].PointerToRawData + raw > size) { printf("FAIL: %s: section %.8s exceeds file\n", dlls[i], (char *)fs[s].Name); fails++; continue; }
            if (fs[s].Characteristics & IMAGE_SCN_MEM_WRITE) continue;   /* .data holds runtime pointers in memory, sentinels on disk */
            DWORD sec_lo = fs[s].VirtualAddress, sec_hi = sec_lo + raw;
            if (iat.VirtualAddress && iat.Size && iat.VirtualAddress >= sec_lo && iat.VirtualAddress + iat.Size <= sec_hi) {
                /* Read-only .rdata IAT (e.g. kernelbase.dll importing ntdll.dll): disk holds ILT RVAs, memory holds
                 * loader-snapped ntdll VAs; every byte outside DIR_IAT must still match disk identically. */
                DWORD pre = iat.VirtualAddress - sec_lo;
                DWORD post_off = iat.VirtualAddress + iat.Size - sec_lo;
                if ((pre && memcmp(f + fs[s].PointerToRawData, b + sec_lo, pre)) ||
                    (post_off < raw && memcmp(f + fs[s].PointerToRawData + post_off, b + sec_lo + post_off, raw - post_off)))
                { printf("FAIL: %s: section %.8s differs from memory outside IAT\n", dlls[i], (char *)fs[s].Name); fails++; }
                DWORD nslots = iat.Size / 8;
                CHECK(nslots >= 2);
                for (DWORD k = 0; k < nslots; k++) {
                    ULONG_PTR mv = 0, fv = 0;
                    memcpy(&mv, b + iat.VirtualAddress + k * 8, 8);
                    memcpy(&fv, f + fs[s].PointerToRawData + pre + k * 8, 8);
                    if (k + 1 == nslots) CHECK(mv == 0 && fv == 0);
                    else CHECK(mv >= nt_lo && mv < nt_hi && fv >= sec_lo && fv < sec_hi);
                }
            } else if (memcmp(f + fs[s].PointerToRawData, b + sec_lo, raw))
            { printf("FAIL: %s: section %.8s differs from memory\n", dlls[i], (char *)fs[s].Name); fails++; }
        }
#endif
        /* by full path: the module (the file is no DLL of its own) */
        char path[MAX_PATH];
        UINT l = GetSystemDirectoryA(path, MAX_PATH);
        snprintf(path + l, sizeof path - l, "\\%s", dlls[i]);
        CHECK(GetModuleHandleA(path) == m);
        HMODULE again = LoadLibraryA(path);
        CHECK(again == m);
        if (again) FreeLibrary(again);
        VirtualFree(f, 0, MEM_RELEASE);
    }
#ifdef _WIN64
    /* a protector's way: the number from the file's stub, or a copy of the file's stub, makes the call */
    DWORD size = 0;
    unsigned char *f = read_sys_file("ntdll.dll", &size);
    unsigned char *s = f ? file_export(f, size, "NtClose") : NULL, *q = f ? file_export(f, size, "NtQueryInformationProcess") : NULL;
    CHECK(s && q && !memcmp(s, "\x4C\x8B\xD1\xB8", 4) && !memcmp(q, "\x4C\x8B\xD1\xB8", 4));
    if (s && q) {
        DWORD n; memcpy(&n, q + 4, 4);
        CHECKX(n, N_QUERY_PROCESS);
        memcpy(&n, s + 4, 4);
        CHECKX(n, N_CLOSE);
        CHECKX(((f1)raw_stub(900, n))((HANDLE)(ULONG_PTR)0x7FFFFFF0), ST_INVALID_HANDLE);
        CHECKX(((f1)emit(60000, s, 32))((HANDLE)(ULONG_PTR)0x7FFFFFF0), ST_INVALID_HANDLE);
    }
    /* mapped as an image (NtCreateSection SEC_IMAGE), as a clean copy of ntdll: the stub at its RVA */
    char path[MAX_PATH];
    UINT l = GetSystemDirectoryA(path, MAX_PATH);
    snprintf(path + l, sizeof path - l, "\\ntdll.dll");
    HANDLE fh = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    HANDLE sec = fh != INVALID_HANDLE_VALUE ? CreateFileMappingA(fh, NULL, PAGE_READONLY | SEC_IMAGE, 0, 0, NULL) : NULL;
    unsigned char *v = sec ? MapViewOfFile(sec, FILE_MAP_READ, 0, 0, 0) : NULL;
    CHECK(v != NULL);
    if (v && s && f) CHECK(!memcmp(v + (s - f), s, 32));
    /* review 216 M2: the view's thunks work (their table is zeros in the file): an Rtl function called through the view */
    typedef ULONG (WINAPI *status_fn)(LONG);
    status_fn vs = v ? (status_fn)file_export(v, size, "RtlNtStatusToDosError") : NULL;
    CHECK(vs && vs((LONG)0xC0000022) == ERROR_ACCESS_DENIED && vs(0) == 0);
    if (v) UnmapViewOfFile(v);
    if (sec) CloseHandle(sec);
    if (fh != INVALID_HANDLE_VALUE) CloseHandle(fh);
    /* kernel32's file as an image section through NtMapViewOfSection's path (MapViewOfFile): a kernel32 function */
    snprintf(path + l, sizeof path - l, "\\kernel32.dll");
    fh = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    sec = fh != INVALID_HANDLE_VALUE ? CreateFileMappingA(fh, NULL, PAGE_READONLY | SEC_IMAGE, 0, 0, NULL) : NULL;
    v = sec ? MapViewOfFile(sec, FILE_MAP_READ, 0, 0, 0) : NULL;
    CHECK(v != NULL);
    DWORD (WINAPI *kpid)(void) = v ? (DWORD (WINAPI *)(void))file_export(v, ((IMAGE_NT_HEADERS *)(v + ((IMAGE_DOS_HEADER *)v)->e_lfanew))->OptionalHeader.SizeOfImage, "GetCurrentProcessId") : NULL;
    CHECK(kpid && kpid() == GetCurrentProcessId());
    /* its GetProcAddress is code of the image (rtl.c test_gpa_in_image), the same bytes as in memory, and the view's copy
     * jumps through the view's own pointer (zeros in the file) */
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    unsigned char *vg = v ? file_export(v, ((IMAGE_NT_HEADERS *)(v + ((IMAGE_DOS_HEADER *)v)->e_lfanew))->OptionalHeader.SizeOfImage, "GetProcAddress") : NULL;
    unsigned char *mg = (unsigned char *)GetProcAddress(k32, "GetProcAddress");
    CHECK(vg && vg != mg && !memcmp(vg, mg, 30) && vg[0] == 0x4C && vg[30] == 0xCC);
    FARPROC (WINAPI *vgpa)(HMODULE, LPCSTR) = (FARPROC (WINAPI *)(HMODULE, LPCSTR))vg;
    CHECK(vgpa && vgpa(k32, "GetCurrentProcessId") == GetProcAddress(k32, "GetCurrentProcessId") && !vgpa(k32, "NoSuchExportAnywhere"));
    if (v) UnmapViewOfFile(v);
    if (sec) CloseHandle(sec);
    if (fh != INVALID_HANDLE_VALUE) CloseHandle(fh);
    /* "a clean copy of ntdll": the file copied under another name (in a directory with spaces) and loaded: its own module,
     * whose exports work, Rtl thunks and Nt stubs */
    char dir[MAX_PATH], copy[MAX_PATH];
    GetTempPathA(MAX_PATH, dir);
    snprintf(dir + strlen(dir), sizeof dir - strlen(dir), "tt sys copy %lu", GetCurrentProcessId());
    CreateDirectoryA(dir, NULL);
    snprintf(copy, sizeof copy, "%s\\clean ntdll.dll", dir);
    snprintf(path + l, sizeof path - l, "\\ntdll.dll");
    CHECK(CopyFileA(path, copy, FALSE));
    HMODULE c = LoadLibraryA(copy);
    CHECK(c != NULL && c != GetModuleHandleA("ntdll.dll"));
    if (c) {
        status_fn cs = (status_fn)GetProcAddress(c, "RtlNtStatusToDosError");
        CHECK(cs && cs((LONG)0xC0000022) == ERROR_ACCESS_DENIED);
        CHECK(cs && (BYTE *)cs > (BYTE *)c && (BYTE *)cs < (BYTE *)c + size);   /* the copy's thunk, not the builtin */
        f1 cc = (f1)GetProcAddress(c, "NtClose");
        CHECK(cc && cc((HANDLE)(ULONG_PTR)0x7FFFFFF0) == ST_INVALID_HANDLE);
        CHECK(!GetProcAddress(c, "NoSuchExport") && GetLastError() == ERROR_PROC_NOT_FOUND);
        CHECK(FreeLibrary(c));
    }
    /* a copy whose directory names a function this runtime does not have: refused (it would jump to 0) */
    if (f && f1st_name_patch(f, size, "RtlNtStatusToDosError")) {
        snprintf(copy, sizeof copy, "%s\\odd ntdll.dll", dir);
        HANDLE w = CreateFileA(copy, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        DWORD put = 0;
        CHECK(w != INVALID_HANDLE_VALUE && WriteFile(w, f, size, &put, NULL) && put == size);
        if (w != INVALID_HANDLE_VALUE) CloseHandle(w);
        SetLastError(0xdeadbeef);
        HMODULE o = LoadLibraryA(copy);
        CHECK(!o && GetLastError() == ERROR_BAD_EXE_FORMAT);
        if (o) FreeLibrary(o);
        /* the same file as an image section: refused too */
        fh = CreateFileA(copy, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        sec = fh != INVALID_HANDLE_VALUE ? CreateFileMappingA(fh, NULL, PAGE_READONLY | SEC_IMAGE, 0, 0, NULL) : NULL;
        SetLastError(0xdeadbeef);
        v = sec ? MapViewOfFile(sec, FILE_MAP_READ, 0, 0, 0) : NULL;
        CHECK(sec && !v && GetLastError() == ERROR_BAD_EXE_FORMAT);
        if (v) UnmapViewOfFile(v);
        if (sec) CloseHandle(sec);
        if (fh != INVALID_HANDLE_VALUE) CloseHandle(fh);
        CHECK(DeleteFileA(copy));
    }
    snprintf(copy, sizeof copy, "%s\\clean ntdll.dll", dir);
    CHECK(DeleteFileA(copy));
    CHECK(RemoveDirectoryA(dir));
    if (f) VirtualFree(f, 0, MEM_RELEASE);
#endif
}

/* review 216 L1: writing a system DLL file (TitaniaImageWriteTest: as start-up writes system32's) never replaces a file
 * another program put there, and replaces one of its own that a crash left empty, zeroed or cut short */
static DWORD file_bytes(const char *p, unsigned char **out)
{
    HANDLE h = CreateFileA(p, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) { *out = NULL; return 0; }
    DWORD n = GetFileSize(h, NULL), got = 0;
    *out = VirtualAlloc(NULL, n + 1, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!*out || !ReadFile(h, *out, n, &got, NULL) || got != n) n = 0;
    CloseHandle(h);
    return n;
}
static void put_bytes(const char *p, const void *b, DWORD n)
{
    HANDLE h = CreateFileA(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD put = 0;
    CHECK(h != INVALID_HANDLE_VALUE && (!n || (WriteFile(h, b, n, &put, NULL) && put == n)));
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
}
static void test_image_write(void)
{
    printf("image write\n");
    typedef DWORD (WINAPI *iw_t)(const char *, const char *);
    iw_t iw = (iw_t)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaImageWriteTest");
    CHECK(iw != NULL);
    if (!iw) return;
    CHECK(!iw(NULL, "kernel32") && !iw("C:\\x.dll", NULL));
    char dir[MAX_PATH], ref[MAX_PATH], p[MAX_PATH], tmp[MAX_PATH];
    GetTempPathA(MAX_PATH, dir);
    snprintf(dir + strlen(dir), sizeof dir - strlen(dir), "tt image write %lu", GetCurrentProcessId());
    CHECK(CreateDirectoryA(dir, NULL));
    snprintf(ref, sizeof ref, "%s\\ref kernel32.dll", dir);
    snprintf(p, sizeof p, "%s\\kernel32.dll", dir);
    CHECK(iw(ref, "kernel32"));   /* no file yet: written */
    unsigned char *want = NULL, *have = NULL;
    DWORD wn = file_bytes(ref, &want), hn;
    CHECK(wn >= 0x1000 && want && want[0] == 'M' && want[1] == 'Z');
    if (!want || wn < 0x1000) return;
    CHECK(iw(ref, "kernel32"));   /* the same: left */
    hn = file_bytes(ref, &have);
    CHECK(hn == wn && have && !memcmp(have, want, wn));
    if (have) VirtualFree(have, 0, MEM_RELEASE);
    /* ours, broken by a crash: empty, the header page zeros, the first bytes only, the last byte missing */
    static const unsigned char zeros[0x1000];
    const struct { const void *b; DWORD n; const char *what; } broken[] = {
        { "", 0, "empty" }, { zeros, sizeof zeros, "zeros" }, { want, 0x100, "cut after the NT signature" }, { want, 0x200, "cut after 512 bytes" },
        { want, wn - 1, "one byte short" } };
    for (unsigned i = 0; i < sizeof broken / sizeof broken[0]; i++) {
        put_bytes(p, broken[i].b, broken[i].n);
        CHECK(iw(p, "kernel32"));
        hn = file_bytes(p, &have);
        if (hn != wn || !have || memcmp(have, want, wn)) { printf("FAIL: %s file not rewritten (%lu bytes)\n", broken[i].what, hn); fails++; }
        if (have) VirtualFree(have, 0, MEM_RELEASE);
    }
    /* a stale temporary file of this process id (a crash while writing; temp_path's "<path>.tt-<pid>-<seq>" since
     * bc6491b2) does not stop the next write: the name it picks is removed first, any other is never taken */
    snprintf(tmp, sizeof tmp, "%s.tt-%d-%llu", p, (int)GetCurrentProcessId(), 1ull);
    put_bytes(tmp, "stale", 5);
    put_bytes(p, "", 0);
    CHECK(iw(p, "kernel32"));
    hn = file_bytes(p, &have);
    CHECK(hn == wn && have && !memcmp(have, want, wn));
    if (have) VirtualFree(have, 0, MEM_RELEASE);
    DeleteFileA(tmp);   /* (still there unless the write's sequence number was 1: the directory goes at the end) */
    /* Topic 578: an image a runtime of before wrote (a DOS header of "MZ" and e_lfanew 0x40 only, the NT headers
     * there) is ours and rewritten in today's form */
    {
        const DWORD lf = ((IMAGE_DOS_HEADER *)want)->e_lfanew;
        unsigned char *old = VirtualAlloc(NULL, wn, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(old != NULL && lf >= 0x80 && lf < 0x200);
        if (old && lf >= 0x80 && lf < 0x200) {
            memcpy(old + 0x1000, want + 0x1000, wn - 0x1000);
            old[0] = 'M'; old[1] = 'Z'; old[0x3C] = 0x40;
            memcpy(old + 0x40, want + lf, 0x400);
            put_bytes(p, old, wn);
            CHECK(iw(p, "kernel32"));
            hn = file_bytes(p, &have);
            if (hn != wn || !have || memcmp(have, want, wn)) { printf("FAIL: an image of the old form was not rewritten (%lu bytes)\n", hn); fails++; }
            if (have) VirtualFree(have, 0, MEM_RELEASE);
        }
        if (old) VirtualFree(old, 0, MEM_RELEASE);
    }
    /* another program's DLL of that name, never replaced: one link wrote has a Rich header after the DOS stub (ours:
     * zeros), any linker a SizeOfHeaders of FileAlignment's multiple (0x400), MinGW's the NT headers at 0x80; one
     * being written (short) has so far the bytes ours starts with */
    unsigned char native[3][0x400];
    for (unsigned k = 0; k < 3; k++) memcpy(native[k], want, sizeof native[k]);
    memcpy(native[0] + 0x80, "\x71\xfd\x5c\x0d\x35\x9c\x32\x5e", 8); memcpy(native[0] + 0xE0, "Rich", 4);
    ((IMAGE_NT_HEADERS *)(native[1] + ((IMAGE_DOS_HEADER *)want)->e_lfanew))->OptionalHeader.SizeOfHeaders = 0x400;
    memmove(native[2] + 0x80, native[2] + ((IMAGE_DOS_HEADER *)want)->e_lfanew, 0x300); ((IMAGE_DOS_HEADER *)native[2])->e_lfanew = 0x80;
    /* review 578 F6/F2/F7. 3: ours up to one byte before the 0x100 a cut file of ours has at least. 4: lld's NT headers
     * at 0x78. 5: a Wine builtin DLL (its marker at 0x40, NT headers at 0x80). 6: ours but for the TimeDateStamp. 7-9: the
     * form of before (zeros, e_lfanew 0x40) with a DOS header field set, with a linker's SizeOfHeaders, and whole: only
     * that last one is ours */
    const DWORD wlf = ((IMAGE_DOS_HEADER *)want)->e_lfanew;
    unsigned char more[7][0x400];
    for (unsigned k = 0; k < 4; k++) memcpy(more[k], want, sizeof more[k]);
    memmove(more[1] + 0x78, more[1] + wlf, 0x300); ((IMAGE_DOS_HEADER *)more[1])->e_lfanew = 0x78;
    memcpy(more[2], native[2], sizeof more[2]); memcpy(more[2] + 0x40, "Wine builtin DLL", 17);
    ((IMAGE_NT_HEADERS *)(more[3] + wlf))->FileHeader.TimeDateStamp ^= 1;
    for (unsigned k = 4; k < 7; k++) {
        memset(more[k], 0, sizeof more[k]);
        more[k][0] = 'M'; more[k][1] = 'Z'; more[k][0x3C] = 0x40;
        memcpy(more[k] + 0x40, want + wlf, 0x300);
    }
    ((IMAGE_DOS_HEADER *)more[4])->e_cblp = 0x90;
    ((IMAGE_NT_HEADERS *)(more[5] + 0x40))->OptionalHeader.SizeOfHeaders = 0x400;
    const struct { unsigned k; DWORD n; } more_sizes[] = { { 0, 0xFF }, { 1, 0x400 }, { 2, 0x400 }, { 3, 0x400 }, { 4, 0x400 }, { 5, 0x400 } };
    for (unsigned i = 0; i < sizeof more_sizes / sizeof more_sizes[0]; i++) {
        put_bytes(p, more[more_sizes[i].k], more_sizes[i].n);
        CHECK(iw(p, "kernel32"));
        hn = file_bytes(p, &have);
        if (hn != more_sizes[i].n || !have || memcmp(have, more[more_sizes[i].k], hn)) { printf("FAIL: foreign file %u (review 578) was replaced\n", more_sizes[i].k); fails++; }
        if (have) VirtualFree(have, 0, MEM_RELEASE);
    }
    put_bytes(p, more[6], sizeof more[6]);   /* the control of 4 and 5: this header alone makes a file ours */
    CHECK(iw(p, "kernel32"));
    hn = file_bytes(p, &have);
    CHECK(hn == wn && have && !memcmp(have, want, wn));
    if (have) VirtualFree(have, 0, MEM_RELEASE);
    const struct { unsigned k; DWORD n; } sizes[] = { { 0, 3 }, { 0, 0x40 }, { 0, 0x48 }, { 0, 0x80 }, { 0, 0x400 }, { 1, 0x400 }, { 2, 0x400 } };
    for (unsigned i = 0; i < sizeof sizes / sizeof sizes[0]; i++) {
        unsigned char one[0x400];
        memcpy(one, native[sizes[i].k], sizeof one);
        put_bytes(p, one, sizes[i].n);
        CHECK(iw(p, "kernel32"));
        hn = file_bytes(p, &have);
        if (hn != sizes[i].n || !have || memcmp(have, one, sizes[i].n)) { printf("FAIL: a foreign file of %lu bytes was replaced\n", sizes[i].n); fails++; }
        if (have) VirtualFree(have, 0, MEM_RELEASE);
    }
    /* a directory of that name: left, and no file in it */
    CHECK(DeleteFileA(p) && CreateDirectoryA(p, NULL));
    CHECK(iw(p, "kernel32"));
    CHECK(GetFileAttributesA(p) & FILE_ATTRIBUTE_DIRECTORY);
    CHECK(RemoveDirectoryA(p));
    /* a missing directory: fails, nothing left behind */
    snprintf(tmp, sizeof tmp, "%s\\no such dir\\kernel32.dll", dir);
    CHECK(!iw(tmp, "kernel32"));
    CHECK(DeleteFileA(ref) && RemoveDirectoryA(dir));
    VirtualFree(want, 0, MEM_RELEASE);
}

/* win32u.dll (src/syscall.cpp, win32u_table.inc): Windows always has it; programs and anti-cheats load it and read
 * its NtUser and NtGdi stubs. Bug: "module win32u.dll not found", ARC Raiders quit at start.
 * Covers: loaded with user32 and gdi32, concurrent LoadLibrary, x86-64 stubs/direct/indirect calls,
 * unimplemented return values (0 for HWND/BOOL/int calls vs STATUS_NOT_IMPLEMENTED for NTSTATUS families),
 * adapters (NtUserFindWindowEx, NtUserQueryWindow, NtUserBuildHwndList, NtGdiCreateSolidBrush), and i386 stdcall
 * stack alignment for known-arity unimplemented exports and adapters. */
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } W32_US;
typedef struct { HANDLE go; HMODULE mod; SHORT ks; int ok; } w32_thr_arg;
static DWORD WINAPI w32_load_thread(void *p)
{
    w32_thr_arg *a = (w32_thr_arg *)p;
    WaitForSingleObject(a->go, 10000);
    a->mod = LoadLibraryA("win32u.dll");
    if (!a->mod) return 0;
    typedef SHORT (WINAPI *ks_t)(int);
    ks_t ks = (ks_t)GetProcAddress(a->mod, "NtUserGetKeyState");
    if (ks) { a->ks = ks(VK_SHIFT); a->ok = 1; }
    return 1;
}
#ifndef _WIN64
/* call a stdcall export with 0..8 dummy arguments and verify esp is unchanged on return (review 271 M1, L2) */
static ULONG_PTR call_stdcall_check_esp(void *fn, int nargs, const ULONG_PTR *args, int *esp_ok)
{
    ULONG_PTR ret = 0, before = 0, after = 0;
    __asm__ volatile(
        "movl %%esp, %1\n\t"
        "movl %4, %%ecx\n\t"
        "testl %%ecx, %%ecx\n\t"
        "jz 2f\n\t"
        "1:\n\t"
        "decl %%ecx\n\t"
        "pushl (%5,%%ecx,4)\n\t"
        "testl %%ecx, %%ecx\n\t"
        "jnz 1b\n\t"
        "2:\n\t"
        "call *%3\n\t"
        "movl %%esp, %2\n\t"
        "movl %1, %%esp\n\t"
        : "=a"(ret), "=&r"(before), "=&r"(after)
        : "r"(fn), "r"(nargs), "r"(args)
        : "ecx", "edx", "memory", "cc");
    *esp_ok = (before == after);
    return ret;
}
#endif
static void test_win32u(void)
{
    printf("win32u\n");
    /* user32 and gdi32 (this program imports both) bring win32u along, as on Windows 10+ (instrcb.c: a program
     * without them loads it first itself) */
    HMODULE w0 = GetModuleHandleA("win32u.dll");
    CHECK(w0 != NULL);
    /* concurrent loads from 4 threads */
    HANDLE go = CreateEventA(NULL, TRUE, FALSE, NULL);
    w32_thr_arg ta[4];
    HANDLE th[4];
    for (int i = 0; i < 4; i++) {
        memset(&ta[i], 0, sizeof ta[i]);
        ta[i].go = go;
        th[i] = CreateThread(NULL, 0, w32_load_thread, &ta[i], 0, NULL);
        CHECK(th[i] != NULL);
    }
    SetEvent(go);
    WaitForMultipleObjects(4, th, TRUE, 10000);
    HMODULE w = ta[0].mod;
    CHECK(w != NULL);
    for (int i = 0; i < 4; i++) {
        CHECK(ta[i].mod == w && ta[i].ok == 1);
        CloseHandle(th[i]);
    }
    CloseHandle(go);
    if (!w) return;
    CHECK(GetModuleHandleA("WIN32U.DLL") == w && w == w0);
    char path[MAX_PATH] = "", want[MAX_PATH];
    GetModuleFileNameA(w, path, MAX_PATH);
    /* a 32-bit process's system DLLs report system32 too (q1440.exports.*.file, x86) */
    UINT l = GetSystemDirectoryA(want, MAX_PATH);
    snprintf(want + l, sizeof want - l, "\\win32u.dll");
    if (_stricmp(path, want)) { printf("FAIL: win32u's file %s, want %s\n", path, want); fails++; }
    typedef SHORT (WINAPI *ks_t)(int);
    typedef int (WINAPI *dc_t)(HDC, int);
    typedef HBRUSH (WINAPI *csb_t)(COLORREF, HBRUSH);
    typedef HWND (WINAPI *fwe_t)(HWND, HWND, W32_US *, W32_US *, ULONG);
    typedef ULONG_PTR (WINAPI *qw_t)(HWND, ULONG);
    typedef NTSTATUS (WINAPI *bhl_t)(HANDLE, HWND, BOOLEAN, BOOLEAN, ULONG, ULONG, HWND *, ULONG *);
    typedef ULONG_PTR (WINAPI *u0_t)(void);
    typedef ULONG_PTR (WINAPI *u2_t)(ULONG_PTR, ULONG_PTR);
    typedef NTSTATUS (WINAPI *s1_t)(ULONG_PTR);
    typedef NTSTATUS (WINAPI *s4_t)(ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR);
    typedef NTSTATUS (WINAPI *s8_t)(ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR);
    ks_t ks = (ks_t)GetProcAddress(w, "NtUserGetKeyState");
    dc_t dc = (dc_t)GetProcAddress(w, "NtGdiGetDeviceCaps");
    csb_t csb = (csb_t)GetProcAddress(w, "NtGdiCreateSolidBrush");
    fwe_t fwe = (fwe_t)GetProcAddress(w, "NtUserFindWindowEx");
    qw_t qw = (qw_t)GetProcAddress(w, "NtUserQueryWindow");
    bhl_t bhl = (bhl_t)GetProcAddress(w, "NtUserBuildHwndList");
    u0_t zap = (u0_t)GetProcAddress(w, "NtUserZapActiveAndFocus");   /* unimplemented non-NTSTATUS -> 0 */
    u2_t wca = (u2_t)GetProcAddress(w, "NtUserGetWindowCompositionAttribute");   /* NtUser* BOOL, not NTSTATUS -> 0 */
    s1_t ddddi = (s1_t)GetProcAddress(w, "NtGdiDdDDICreateContext");             /* unimplemented NTSTATUS family -> ST_NOT_IMPLEMENTED */
    s4_t bnl = (s4_t)GetProcAddress(w, "NtUserBuildNameList");                   /* NtUserBuild*List -> ST_NOT_IMPLEMENTED */
    NTSTATUS (WINAPI *dcomp)(ULONG_PTR, ULONG_PTR, ULONG_PTR) = (void *)GetProcAddress(w, "NtDCompositionBeginFrame");                /* NtDComposition* -> ST_NOT_IMPLEMENTED */
    s8_t pil = (s8_t)GetProcAddress(w, "NtUserGetPointerInfoList");              /* NTSTATUS -> ST_NOT_IMPLEMENTED */
    CHECK(ks && dc && csb && fwe && qw && bhl && zap && wca && ddddi && bnl && dcomp && pil);
    CHECK(GetProcAddress(w, "NtUserGetAsyncKeyState") && GetProcAddress(w, "NtGdiBitBlt"));
    CHECK(!GetProcAddress(w, "ZwUserGetKeyState") && !GetProcAddress(w, "GetKeyState"));   /* only Windows' names */
    if (!ks || !dc || !csb || !fwe || !qw || !bhl || !zap || !wca || !ddddi || !bnl || !dcomp || !pil) goto out;
    HDC screen = GetDC(NULL);
    CHECKX(ks(VK_SHIFT), GetKeyState(VK_SHIFT));
    CHECKX(dc(screen, HORZRES), GetDeviceCaps(screen, HORZRES));
    CHECKX(dc(screen, BITSPIXEL), GetDeviceCaps(screen, BITSPIXEL));
    /* NtGdiCreateSolidBrush: 2-arg adapter */
    HBRUSH br = csb(RGB(10, 20, 30), NULL);
    CHECK(br != NULL && DeleteObject(br));
    /* unimplemented calls: 0 for non-NTSTATUS, ST_NOT_IMPLEMENTED for NTSTATUS families (review 271 H1) */
    CHECKX(zap(), 0);
    CHECKX(wca(0, 0), 0);
    CHECKX(ddddi(0), ST_NOT_IMPLEMENTED);
    CHECKX(bnl(0, 0, 0, 0), (NTSTATUS)0xC000000D);  /* implemented: NULL ret_size -> STATUS_INVALID_PARAMETER */
    CHECKX(dcomp(0, 0, 0), ST_NOT_IMPLEMENTED);
    CHECKX(pil(0, 0, 0, 0, 0, 0, 0, 0), 0);         /* implemented: NULL entry/pointer counts -> FALSE */

    /* anti-debug window adapters: NtUserFindWindowEx, NtUserQueryWindow, NtUserBuildHwndList */
    {
        WNDCLASSW wc;
        memset(&wc, 0, sizeof wc);
        wc.lpfnWndProc = DefWindowProcW;
        wc.hInstance = GetModuleHandleW(NULL);
        wc.lpszClassName = L"TitaniaW32UTestCls";
        ATOM cls_atom = RegisterClassW(&wc);
        CHECK(cls_atom != 0);
        HWND w1 = CreateWindowExW(0, L"TitaniaW32UTestCls", L"W32U Title One", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, wc.hInstance, NULL);
        HWND w2 = CreateWindowExW(0, L"TitaniaW32UTestCls", L"W32U Title Two", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, wc.hInstance, NULL);
        HWND ch = CreateWindowExW(0, L"TitaniaW32UTestCls", L"W32U Child", WS_CHILD, 0, 0, 50, 50, w1, NULL, wc.hInstance, NULL);
        HWND gc = CreateWindowExW(0, L"TitaniaW32UTestCls", L"W32U Grandchild", WS_CHILD, 0, 0, 20, 20, ch, NULL, wc.hInstance, NULL);
        CHECK(w1 && w2 && ch && gc);

        /* NtUserFindWindowEx: counted UNICODE_STRING (non-NUL-terminated slice), atom, missing -> NULL, invalid -> NULL */
        WCHAR cls_slice[] = L"TitaniaW32UTestClsEXTRA";
        WCHAR tit_slice[] = L"W32U Title OneEXTRA";
        W32_US us_cls = { 18 * 2, 18 * 2, cls_slice };
        W32_US us_tit = { 14 * 2, 14 * 2, tit_slice };
        W32_US us_atom = { 0, 0, (WCHAR *)(ULONG_PTR)cls_atom };
        W32_US us_none = { 12 * 2, 12 * 2, L"NoSuchWindow" };
        W32_US us_empty = { 0, 0, NULL };
        W32_US us_bad = { 8, 8, NULL };
        CHECK(fwe(NULL, NULL, &us_cls, &us_tit, 0) == w1);
        CHECK(fwe(NULL, NULL, &us_atom, &us_tit, 0) == w1);
        CHECK(fwe(NULL, NULL, &us_empty, &us_tit, 0) == w1);
        CHECK(fwe(w1, NULL, &us_cls, NULL, 0) == ch);
        CHECK(fwe(NULL, NULL, &us_none, NULL, 0) == NULL);
        CHECK(fwe(NULL, NULL, &us_bad, NULL, 0) == NULL);

        /* NtUserQueryWindow: WindowProcess (0), WindowProcess2 (1), WindowThread (2), unknown class, invalid HWND */
        CHECKX(qw(w1, 0), GetCurrentProcessId());
        CHECKX(qw(w1, 1), GetCurrentProcessId());
        CHECKX(qw(w1, 2), GetCurrentThreadId());
        CHECKX(qw(w1, 99), 0);
        CHECKX(qw((HWND)(ULONG_PTR)0xdeadbeef, 0), 0);
        CHECKX(qw(NULL, 2), 0);

        /* NtUserBuildHwndList: small buffer -> STATUS_BUFFER_TOO_SMALL + needed; success; child vs recursive; errors */
        ULONG needed = 0xdeadbeef;
        HWND one[1] = { NULL };
        CHECKX(bhl(NULL, NULL, FALSE, TRUE, 0, 0, NULL, &needed), (NTSTATUS)0xC0000023);
        CHECK(needed >= 2);
        ULONG need2 = 0;
        CHECKX(bhl(NULL, NULL, FALSE, TRUE, 0, 1, one, &need2), (NTSTATUS)0xC0000023);
        CHECK(need2 == needed);
        HWND *buf = (HWND *)calloc(needed + 8, sizeof(HWND));
        ULONG got = 0;
        CHECKX(bhl(NULL, NULL, FALSE, TRUE, 0, needed + 8, buf, &got), ST_SUCCESS);
        int found1 = 0, found2 = 0;
        for (ULONG i = 0; i < got; i++) {
            if (buf[i] == w1) found1 = 1;
            if (buf[i] == w2) found2 = 1;
        }
        CHECK(found1 && found2);
        free(buf);
        /* thread-filtered top-level list */
        HWND tbuf[32];
        ULONG tgot = 0;
        CHECKX(bhl(NULL, NULL, FALSE, TRUE, GetCurrentThreadId(), 32, tbuf, &tgot), ST_SUCCESS);
        found1 = found2 = 0;
        for (ULONG i = 0; i < tgot; i++) { if (tbuf[i] == w1) found1 = 1; if (tbuf[i] == w2) found2 = 1; }
        CHECK(found1 && found2);
        /* Windows (Wine win32u.c test_NtUserBuildHwndList; Titania since 4b057bf2): children=FALSE -> the window and
         * its following siblings; children=TRUE -> the descendants in tree order; HWND_BOTTOM ends every list */
        HWND cbuf[8];
        ULONG cgot = 0;
        CHECKX(bhl(NULL, ch, FALSE, TRUE, 0, 8, cbuf, &cgot), ST_SUCCESS);
        CHECK(cgot == 2 && cbuf[0] == ch && cbuf[1] == HWND_BOTTOM);
        cgot = 0;
        CHECKX(bhl(NULL, w1, TRUE, TRUE, 0, 8, cbuf, &cgot), ST_SUCCESS);
        CHECK(cgot == 3 && cbuf[0] == ch && cbuf[1] == gc && cbuf[2] == HWND_BOTTOM);
        /* error/misuse paths: NULL needed, non-zero max_count with NULL list, invalid parent handle */
        CHECKX(bhl(NULL, NULL, FALSE, TRUE, 0, 0, NULL, NULL), (NTSTATUS)0xC000000D);
        CHECKX(bhl(NULL, NULL, FALSE, TRUE, 0, 4, NULL, &cgot), (NTSTATUS)0xC000000D);
        cgot = 0xdeadbeef;
        CHECKX(bhl(NULL, (HWND)(ULONG_PTR)0xdeadbeef, TRUE, TRUE, 0, 8, cbuf, &cgot), ST_INVALID_HANDLE);
        CHECK(cgot == 0xdeadbeef);   /* a bad handle leaves the count, as for a bad desktop (same Wine test) */

        DestroyWindow(gc); DestroyWindow(ch); DestroyWindow(w2); DestroyWindow(w1);
        UnregisterClassW(L"TitaniaW32UTestCls", wc.hInstance);
    }

#ifdef _WIN64
    static const char *const st[] = { "NtUserGetKeyState", "NtGdiGetDeviceCaps", "NtUserZapActiveAndFocus", "NtDCompositionBeginFrame" };
    DWORD num[4] = { 0 };
    for (int i = 0; i < 4; i++) {
        unsigned char *p = (unsigned char *)GetProcAddress(w, st[i]);
        static const unsigned char head[] = { 0x4C, 0x8B, 0xD1, 0xB8 }, mid[] = { 0xF6, 0x04, 0x25, 0x08, 0x03, 0xFE, 0x7F, 0x01, 0x75, 0x03, 0x0F, 0x05, 0xC3 };
        if (memcmp(p, head, 4) || memcmp(p + 8, mid, sizeof mid)) { printf("FAIL: %s: not Windows' stub bytes\n", st[i]); fails++; }
        memcpy(&num[i], p + 4, 4);
        if ((num[i] & ~0xFFFu) != 0x1000) { printf("FAIL: %s: number %#lx, not the win32k table's\n", st[i], (unsigned long)num[i]); fails++; }
        if (dir_lookup(w, st[i]) != p) { printf("FAIL: %s: directory %p, GetProcAddress %p\n", st[i], dir_lookup(w, st[i]), p); fails++; }
        MEMORY_BASIC_INFORMATION m;
        CHECK(VirtualQuery(p, &m, sizeof m) && m.Type == MEM_IMAGE && m.AllocationBase == w && m.Protect == PAGE_EXECUTE_READ);
    }
    /* in number order, 32 bytes apart */
    CHECKX((unsigned char *)GetProcAddress(w, st[1]) - (unsigned char *)GetProcAddress(w, st[0]), 32 * ((LONG_PTR)num[1] - (LONG_PTR)num[0]));
    unsigned char *kp = (unsigned char *)ks;
    typedef ULONG_PTR (WINAPI *u1)(ULONG_PTR);
    SHORT want_ks = GetKeyState(VK_SHIFT);
    CHECKX((SHORT)((u1)emit(20 * 64, kp, 32))(VK_SHIFT), want_ks);                  /* a copy of the stub */
    CHECKX((SHORT)((u1)indirect_stub(21, num[0], kp + 0x12))(VK_SHIFT), want_ks);   /* an indirect system call */
    CHECKX((SHORT)((u1)raw_stub(22, num[0]))(VK_SHIFT), want_ks);                   /* a direct one */
    /* unimplemented direct/indirect: non-NTSTATUS -> 0, NTSTATUS -> ST_NOT_IMPLEMENTED */
    CHECKX(((u0_t)raw_stub(23, num[2]))(), 0);
    CHECKX(((u0_t)indirect_stub(24, num[2], (unsigned char *)zap + 0x12))(), 0);
    CHECKX(((f0)raw_stub(26, num[3]))(), ST_NOT_IMPLEMENTED);
    CHECKX(((f0)indirect_stub(27, num[3], (unsigned char *)dcomp + 0x12))(), ST_NOT_IMPLEMENTED);
    /* NtGdiGetDeviceCaps from a direct system call: two arguments */
    typedef int (WINAPI *dc2)(HDC, int);
    CHECKX(((dc2)raw_stub(25, num[1]))(screen, HORZRES), GetDeviceCaps(screen, HORZRES));
    /* NtUserQueryWindow through a direct system call */
    DWORD qnum = 0;
    memcpy(&qnum, (unsigned char *)qw + 4, 4);
    CHECKX(((qw_t)raw_stub(28, qnum))(NULL, 0), 0);
#else
    void **tr = (void **)GetProcAddress(w, "Wow64Transition");
    CHECK(tr != NULL && *tr == ((void **)NtCurrentTeb())[0xC0 / 4]);
    /* i386 stdcall stack alignment for known-arity unimplemented exports and 2-arg NtGdiCreateSolidBrush (review 271 M1, L2) */
    {
        ULONG_PTR z[8] = { 0, 0, 0, 0, 0, 0, 0, 0 };
        int ok = 0;
        ULONG_PTR r;
        void *eur = (void *)GetProcAddress(w, "NtUserExcludeUpdateRgn"); /* nargs = 2, unimplemented -> returns 0 */
        void *swl = (void *)GetProcAddress(w, "NtUserSetWindowLong");  /* nargs = 4, unimplemented -> returns 0 */
        void *sm = (void *)GetProcAddress(w, "NtUserSetMenu");         /* nargs = 3 adapter */
        CHECK(eur && swl && sm);
        if (eur) { r = call_stdcall_check_esp(eur, 2, z, &ok); CHECK(ok && r == 0); }
        if (swl) { r = call_stdcall_check_esp(swl, 4, z, &ok); CHECK(ok && r == 0); }
        if (sm) { r = call_stdcall_check_esp(sm, 3, z, &ok); CHECK(ok && r == 0); }
        r = call_stdcall_check_esp((void *)ddddi, 1, z, &ok); CHECK(ok && (NTSTATUS)r == ST_NOT_IMPLEMENTED);
        r = call_stdcall_check_esp((void *)bnl, 4, z, &ok); CHECK(ok && (NTSTATUS)r == (NTSTATUS)0xC000000D);
        r = call_stdcall_check_esp((void *)pil, 8, z, &ok); CHECK(ok && r == 0);
        ULONG_PTR bargs[2] = { RGB(1, 2, 3), 0 };
        r = call_stdcall_check_esp((void *)csb, 2, bargs, &ok); CHECK(ok && r != 0 && DeleteObject((HGDIOBJ)r));
    }
#endif
    ReleaseDC(NULL, screen);
out:
    for (int i = 0; i < 4; i++) CHECK(FreeLibrary(w));
}

static void *sys_stub(size_t slot, DWORD n, int args)
{
#ifdef _WIN64
    (void)args;
    return raw_stub(slot, n);
#else
    return raw_stub_args(slot, n, args);
#endif
}

static volatile int sys_raise_caught, sys_raise_want_tf, sys_raise_steps;
static volatile DWORD sys_raise_set_eflags;
static LONG CALLBACK sys_raise_veh(EXCEPTION_POINTERS *ep)
{
    if (ep && ep->ExceptionRecord && ep->ExceptionRecord->ExceptionCode == 0xE0005678u) {
        sys_raise_caught++;
        if (sys_raise_set_eflags && ep->ContextRecord)
            ep->ContextRecord->EFlags |= sys_raise_set_eflags;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (sys_raise_want_tf && ep && ep->ExceptionRecord && ep->ExceptionRecord->ExceptionCode == 0x80000004u /* STATUS_SINGLE_STEP */) {
        sys_raise_steps++;
        if (ep->ContextRecord) ep->ContextRecord->EFlags &= ~0x100u;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void test_p1_6_syscalls(void)
{
    typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } US_;
    typedef struct { ULONG Length; HANDLE RootDirectory; US_ *ObjectName; ULONG Attributes; void *SD, *SQOS; } OA_;
    typedef struct { US_ Name; US_ TypeName; } ODI_;
    typedef NTSTATUS (WINAPI *open_obj_t)(HANDLE *, ACCESS_MASK, OA_ *);
    typedef NTSTATUS (WINAPI *qdir_t)(HANDLE, void *, ULONG, BOOLEAN, BOOLEAN, ULONG *, ULONG *);
    typedef NTSTATUS (WINAPI *qsym_t)(HANDLE, US_ *, ULONG *);

    /* Direct syscall dispatch: NtOpenDirectoryObject (0x0058), NtQueryDirectoryObject (0x014e),
     * NtOpenSymbolicLinkObject (0x0138), NtQuerySymbolicLinkObject (0x016b) */
    open_obj_t sOpenDir = (open_obj_t)sys_stub(30, 0x0058, 3);
    qdir_t sQueryDir = (qdir_t)sys_stub(31, 0x014e, 7);
    open_obj_t sOpenSym = (open_obj_t)sys_stub(32, 0x0138, 3);
    qsym_t sQuerySym = (qsym_t)sys_stub(33, 0x016b, 3);

    WCHAR p_dos[] = L"\\??", p_c[] = L"\\??\\C:";
    US_ u_dos = { sizeof p_dos - 2, sizeof p_dos, p_dos };
    US_ u_c = { sizeof p_c - 2, sizeof p_c, p_c };
    OA_ oa = { sizeof oa, NULL, &u_dos, 0, NULL, NULL };
    HANDLE dir = NULL, sym = NULL;
    CHECKX(sOpenDir(&dir, 1 /* DIRECTORY_QUERY */, &oa), ST_SUCCESS);
    CHECK(dir != NULL);
    if (dir) {
        unsigned char buf[1024];
        ULONG ctx = 0, ret = 0;
        CHECKX(sQueryDir(dir, buf, sizeof buf, TRUE, TRUE, &ctx, &ret), ST_SUCCESS);
        CHECK(ctx == 1 && ret > 2 * sizeof(ODI_));
        CloseHandle(dir);
    }
    oa.ObjectName = &u_c;
    CHECKX(sOpenSym(&sym, 1 /* SYMBOLIC_LINK_QUERY */, &oa), ST_SUCCESS);
    CHECK(sym != NULL);
    if (sym) {
        WCHAR tbuf[128] = {0};
        US_ target = { 0, sizeof tbuf, tbuf };
        ULONG slen = 0;
        CHECKX(sQuerySym(sym, &target, &slen), ST_SUCCESS);
        CHECK(target.Length > 0 && slen == target.Length + 2 && wcsncmp(tbuf, L"\\Device\\", 8) == 0);
        CloseHandle(sym);
    }

    /* Direct syscall dispatch: NtSetInformationVirtualMemory (0x01b0, 6 args),
     * NtGetWriteWatch (0x0104, 7 args), NtResetWriteWatch (0x0188, 3 args) */
    typedef struct { void *VirtualAddress; SIZE_T NumberOfBytes; } VMR_;
    typedef NTSTATUS (WINAPI *setvm_t)(HANDLE, ULONG, ULONG_PTR, void *, void *, ULONG);
    typedef NTSTATUS (WINAPI *gww_t)(HANDLE, ULONG, void *, SIZE_T, void **, ULONG_PTR *, ULONG *);
    typedef NTSTATUS (WINAPI *rww_t)(HANDLE, void *, SIZE_T);
    setvm_t sSetVm = (setvm_t)sys_stub(34, 0x01b0, 6);
    gww_t sGetWW = (gww_t)sys_stub(35, 0x0104, 7);
    rww_t sResetWW = (rww_t)sys_stub(36, 0x0188, 3);
    VMR_ vr = { &vr, sizeof vr };
    ULONG zflag = 0;
    CHECKX(sSetVm(GetCurrentProcess(), 0 /* VmPrefetchInformation */, 1, &vr, &zflag, sizeof zflag), ST_SUCCESS);
    CHECKX(sSetVm(GetCurrentProcess(), 99, 1, &vr, &zflag, sizeof zflag), (NTSTATUS)0xC00000F0);
    unsigned char *ww = (unsigned char *)VirtualAlloc(NULL, 0x4000, MEM_RESERVE | MEM_COMMIT | MEM_WRITE_WATCH, PAGE_READWRITE);
    if (ww) {
        void *a[4]; ULONG_PTR cnt = 4; ULONG gran = 0;
        ww[0x1000] = 7;
        CHECKX(sGetWW(GetCurrentProcess(), 0, ww, 0x4000, a, &cnt, &gran), ST_SUCCESS);
        CHECK(cnt == 1 && a[0] == ww + 0x1000 && gran == 0x1000);
        CHECKX(sResetWW(GetCurrentProcess(), ww, 0x4000), ST_SUCCESS);
        cnt = 4;
        CHECKX(sGetWW(GetCurrentProcess(), 0, ww, 0x4000, a, &cnt, &gran), ST_SUCCESS);
        CHECK(cnt == 0);
        VirtualFree(ww, 0, MEM_RELEASE);
    } else {
        CHECKX(sResetWW(NULL, NULL, 0x1000), ST_INVALID_HANDLE);
    }

    /* Direct syscall dispatch: NtGetNextThread (0x0101, 6 args), NtGetNextProcess (0x0100, 5 args),
     * NtAlertResumeThread (0x006f, 2 args), NtCancelIoFile (0x005d, 2 args), NtCancelIoFileEx (0x0094, 3 args) */
    typedef struct { union { LONG Status; void *Pointer; } u; ULONG_PTR Information; } IOSB_S;
    typedef NTSTATUS (WINAPI *gnt_t)(HANDLE, HANDLE, ACCESS_MASK, ULONG, ULONG, HANDLE *);
    typedef NTSTATUS (WINAPI *gnp_t)(HANDLE, ACCESS_MASK, ULONG, ULONG, HANDLE *);
    typedef NTSTATUS (WINAPI *art_t)(HANDLE, ULONG *);
    typedef NTSTATUS (WINAPI *cio_t)(HANDLE, IOSB_S *);
    typedef NTSTATUS (WINAPI *cioex_t)(HANDLE, IOSB_S *, IOSB_S *);
    gnt_t sGnt = (gnt_t)sys_stub(37, 0x0101, 6);
    gnp_t sGnp = (gnp_t)sys_stub(38, 0x0100, 5);
    art_t sArt = (art_t)sys_stub(39, 0x006f, 2);
    cio_t sCio = (cio_t)sys_stub(40, 0x005d, 2);
    cioex_t sCioEx = (cioex_t)sys_stub(41, 0x0094, 3);

    HANDLE th = NULL, ph = NULL;
    CHECKX(sGnt(GetCurrentProcess(), NULL, THREAD_ALL_ACCESS, 0, 0, &th), ST_SUCCESS);
    CHECK(th != NULL);
    if (th) {
        ULONG prev = 99;
        CHECKX(sArt(th, &prev), ST_SUCCESS);
        CHECKX(prev, 0);
        CloseHandle(th);
    }
    CHECKX(sGnp(NULL, PROCESS_QUERY_LIMITED_INFORMATION, 0, 0, &ph), ST_SUCCESS);
    CHECK(ph != NULL);
    if (ph) CloseHandle(ph);
    IOSB_S iosb = { { 0 }, 0 };
    CHECKX(sCio(NULL, &iosb), ST_INVALID_HANDLE);
    CHECKX(sCioEx(NULL, NULL, &iosb), ST_INVALID_HANDLE);

    /* Direct syscall dispatch: NtRaiseException (0x0174, 3 args), NtCreateDebugObject (0x00ab, 4 args),
     * NtRemoveProcessDebug (0x0180, 2 args), NtDebugActiveProcess (0x00d6, 2 args),
     * NtDebugContinue (0x00d7, 3 args), NtSetInformationDebugObject (0x01a6, 5 args) */
    typedef struct { HANDLE UniqueProcess, UniqueThread; } CID_S;
    typedef NTSTATUS (WINAPI *raise_t)(EXCEPTION_RECORD *, CONTEXT *, BOOLEAN);
    typedef NTSTATUS (WINAPI *cdbg_t)(HANDLE *, ACCESS_MASK, void *, ULONG);
    typedef NTSTATUS (WINAPI *rdbg_t)(HANDLE, HANDLE);
    typedef NTSTATUS (WINAPI *dcont_t)(HANDLE, CID_S *, NTSTATUS);
    typedef NTSTATUS (WINAPI *sdbg_t)(HANDLE, ULONG, void *, ULONG, ULONG *);
    raise_t sRaise = (raise_t)sys_stub(42, 0x0174, 3);
    cdbg_t sCdbg = (cdbg_t)sys_stub(43, 0x00ab, 4);
    rdbg_t sRdbg = (rdbg_t)sys_stub(44, 0x0180, 2);
    rdbg_t sAdbg = (rdbg_t)sys_stub(45, 0x00d6, 2);
    dcont_t sDcont = (dcont_t)sys_stub(46, 0x00d7, 3);
    sdbg_t sSdbg = (sdbg_t)sys_stub(47, 0x01a6, 5);

    CHECKX(sRaise(NULL, NULL, TRUE), (NTSTATUS)0xC0000005);
    void *veh = AddVectoredExceptionHandler(1, sys_raise_veh);
    CHECK(veh != NULL);
    if (veh) {
        EXCEPTION_RECORD rec; memset(&rec, 0, sizeof rec);
        rec.ExceptionCode = 0xE0005678u;
        CONTEXT ctx; memset(&ctx, 0, sizeof ctx);
        sys_raise_caught = 0; sys_raise_want_tf = 0; sys_raise_set_eflags = 0; sys_raise_steps = 0;
        RtlCaptureContext(&ctx);
        if (!sys_raise_caught) sRaise(&rec, &ctx, TRUE);
        CHECK(sys_raise_caught == 1);

        /* H1 + L6: Direct syscall NtRaiseException -> VEH sets TF -> tt_restore_context_iret ->
         * single-step fires */
        sys_raise_caught = 0; sys_raise_want_tf = 1; sys_raise_set_eflags = 0x100u; sys_raise_steps = 0;
        RtlCaptureContext(&ctx);
        if (!sys_raise_caught) sRaise(&rec, &ctx, TRUE);
        sys_raise_want_tf = 0; sys_raise_set_eflags = 0;
        CHECK(sys_raise_caught == 1 && sys_raise_steps == 1);

        /* H1 + L-R2: VEH sets RF (0x10000) -> tt_restore_context_iret returns directly without
         * trapping on TF (so tt_restore_context_asm never runs), then immediately invoke a direct
         * syscall to verify the SUD selector was restored before iretq */
        sys_raise_caught = 0; sys_raise_want_tf = 0; sys_raise_set_eflags = 0x10000u; sys_raise_steps = 0;
        RtlCaptureContext(&ctx);
        if (!sys_raise_caught) sRaise(&rec, &ctx, TRUE);
        sys_raise_set_eflags = 0;
        HANDLE dbg_rf = NULL;
        NTSTATUS st_rf = sCdbg(&dbg_rf, 0x1F000F, NULL, 0);
        CHECK(sys_raise_caught == 1 && sys_raise_steps == 0);
        CHECKX(st_rf, ST_SUCCESS);
        CHECK(dbg_rf != NULL);
        if (dbg_rf) CloseHandle(dbg_rf);
        RemoveVectoredExceptionHandler(veh);
    }
    HANDLE dbg = NULL;
    CHECKX(sCdbg(&dbg, 0x1F000F, NULL, 0), ST_SUCCESS);
    CHECK(dbg != NULL);
    if (dbg) {
        ULONG dflag = 0, drlen = 99;
        CHECKX(sSdbg(dbg, 1 /* DebugObjectFlagsInformation */, &dflag, sizeof dflag, &drlen), ST_SUCCESS);
        CHECK(drlen == 0);
        CHECKX(sRdbg(GetCurrentProcess(), dbg), (NTSTATUS)0xC0000353);
        CHECKX(sAdbg(GetCurrentProcess(), dbg), (NTSTATUS)0xC0000022);
        CID_S cid = { (HANDLE)(ULONG_PTR)GetCurrentProcessId(), (HANDLE)(ULONG_PTR)GetCurrentThreadId() };
        CHECKX(sDcont(dbg, &cid, 0x00010002), (NTSTATUS)0xC000000D);
        CloseHandle(dbg);
    }

    /* Direct syscall dispatch: NtCreateUserProcess (0x00d1, 11 args — verifies 7-stack-arg SUD forwarding on x64
     * and 11-arg WOW64 transition on i386!) */
    {
        typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } US_CUP;
        typedef struct {
            SIZE_T Size;
            ULONG State;
            union {
                struct { ULONG InitFlags; ACCESS_MASK AdditionalFileAccess; } InitState;
                struct { HANDLE FileHandle; } FailSection;
                struct { USHORT DllCharacteristics; } ExeFormat;
                struct { HANDLE IFEOKey; } ExeName;
                struct {
                    ULONG OutputFlags;
                    HANDLE FileHandle;
                    HANDLE SectionHandle;
                    ULONGLONG UserProcessParametersNative;
                    ULONG UserProcessParametersWow64;
                    ULONG CurrentParameterFlags;
                    ULONGLONG PebAddressNative;
                    ULONG PebAddressWow64;
                    ULONGLONG ManifestAddress;
                    ULONG ManifestSize;
                } SuccessState;
            };
        } PS_CI_CUP;
        typedef struct { ULONG_PTR Attribute; SIZE_T Size; union { ULONG_PTR Value; void *ValuePtr; }; SIZE_T *ReturnLength; } PS_A_CUP;
        typedef struct { SIZE_T TotalLength; PS_A_CUP Attributes[3]; } PS_AL_CUP;
        typedef struct {
            PVOID TransferAddress; ULONG ZeroBits; SIZE_T MaximumStackSize, CommittedStackSize;
            ULONG SubSystemType; USHORT MinorSubsystemVersion, MajorSubsystemVersion;
            USHORT MajorOperatingSystemVersion, MinorOperatingSystemVersion;
            USHORT ImageCharacteristics, DllCharacteristics, Machine;
            BOOLEAN ImageContainsCode; UCHAR ImageFlags;
            ULONG LoaderFlags, ImageFileSize, CheckSum;
        } SII_CUP;
        _Static_assert(sizeof(PS_CI_CUP) == (sizeof(void *) == 8 ? 88 : 72), "PS_CREATE_INFO size");
        _Static_assert(sizeof(SII_CUP) == (sizeof(void *) == 8 ? 64 : 48), "SECTION_IMAGE_INFORMATION size");

        typedef NTSTATUS (WINAPI *rcpp_t)(void **, const US_CUP *, const US_CUP *, const US_CUP *, const US_CUP *,
                                          void *, const US_CUP *, const US_CUP *, const US_CUP *, const US_CUP *, ULONG);
        typedef NTSTATUS (WINAPI *rdpp_t)(void *);
        typedef NTSTATUS (WINAPI *cup_t)(HANDLE *, HANDLE *, ACCESS_MASK, ACCESS_MASK, void *, void *,
                                         ULONG, ULONG, void *, PS_CI_CUP *, void *);
        HMODULE nt = GetModuleHandleA("ntdll.dll");
        rcpp_t pCreateParamsEx = (rcpp_t)GetProcAddress(nt, "RtlCreateProcessParametersEx");
        rdpp_t pDestroyParams = (rdpp_t)GetProcAddress(nt, "RtlDestroyProcessParameters");
        CHECK(GetProcAddress(nt, "NtCreateUserProcess") != NULL);
        CHECK(GetProcAddress(nt, "ZwCreateUserProcess") != NULL);
        CHECK(pCreateParamsEx != NULL && pDestroyParams != NULL);

        cup_t sCup = (cup_t)sys_stub(48, 0x00d1, 11);

        WCHAR self_path[MAX_PATH], nt_path[MAX_PATH + 8], cmd_buf[MAX_PATH + 32];
        DWORD slen = GetModuleFileNameW(NULL, self_path, MAX_PATH);
        CHECK(slen > 0 && slen < MAX_PATH);
        wcscpy(nt_path, L"\\??\\");
        wcscat(nt_path, self_path);
        swprintf(cmd_buf, MAX_PATH + 32, L"\"%ls\" --cup-child", self_path);

        US_CUP u_img = { (USHORT)(wcslen(self_path) * 2), (USHORT)((wcslen(self_path) + 1) * 2), self_path };
        US_CUP u_cmd = { (USHORT)(wcslen(cmd_buf) * 2), (USHORT)((wcslen(cmd_buf) + 1) * 2), cmd_buf };
        void *params = NULL;
        CHECKX(pCreateParamsEx(&params, &u_img, NULL, NULL, &u_cmd, NULL, NULL, NULL, NULL, NULL, 1), ST_SUCCESS);
        CHECK(params != NULL);

        if (params) {
            /* 1. Normal child via direct syscall 0xc9 with all 11 arguments */
            PS_CI_CUP ci; memset(&ci, 0, sizeof ci); ci.Size = sizeof ci;
            CID_S out_cid = { NULL, NULL };
            SII_CUP out_sii; memset(&out_sii, 0, sizeof out_sii);
            SIZE_T cid_len = 0, sii_len = 0;
            PS_AL_CUP al; memset(&al, 0, sizeof al);
            al.TotalLength = sizeof al;
            al.Attributes[0].Attribute = 0x20005; /* PS_ATTRIBUTE_IMAGE_NAME */
            al.Attributes[0].Size = wcslen(nt_path) * sizeof(WCHAR);
            al.Attributes[0].ValuePtr = nt_path;
            al.Attributes[1].Attribute = 0x10003; /* PS_ATTRIBUTE_CLIENT_ID */
            al.Attributes[1].Size = sizeof out_cid;
            al.Attributes[1].ValuePtr = &out_cid;
            al.Attributes[1].ReturnLength = &cid_len;
            al.Attributes[2].Attribute = 0x00006; /* PS_ATTRIBUTE_IMAGE_INFO */
            al.Attributes[2].Size = sizeof out_sii;
            al.Attributes[2].ValuePtr = &out_sii;
            al.Attributes[2].ReturnLength = &sii_len;

            HANDLE hproc = NULL, hthr = NULL;
            NTSTATUS st = sCup(&hproc, &hthr, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, NULL,
                               0, 0, params, &ci, &al);
            CHECKX(st, ST_SUCCESS);
            CHECK(hproc != NULL && hthr != NULL);
            CHECKX(ci.State, 6 /* PsCreateSuccess */);
            CHECK(ci.SuccessState.PebAddressNative != 0);
            CHECKX(cid_len, sizeof out_cid);
            CHECKX(sii_len, sizeof out_sii);
            CHECKX(out_sii.Machine, sizeof(void *) == 8 ? 0x8664 : 0x014C);
            if (hproc && hthr) {
                CHECKX((ULONG_PTR)out_cid.UniqueProcess, (ULONG_PTR)GetProcessId(hproc));
                CHECKX((ULONG_PTR)out_cid.UniqueThread, (ULONG_PTR)GetThreadId(hthr));
                CHECK(WaitForSingleObject(hproc, 15000) == WAIT_OBJECT_0);
                DWORD code = 0;
                CHECK(GetExitCodeProcess(hproc, &code) && code == 73);
                CloseHandle(hthr);
                CloseHandle(hproc);
            }

            /* 2. Suspended child via direct syscall 0xc9 (arg 8 ThreadFlags = 1) */
            memset(&ci, 0, sizeof ci); ci.Size = sizeof ci;
            hproc = hthr = NULL;
            st = sCup(&hproc, &hthr, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, NULL,
                      0, 1 /* THREAD_CREATE_FLAGS_CREATE_SUSPENDED */, params, &ci, &al);
            CHECKX(st, ST_SUCCESS);
            CHECKX(ci.State, 6);
            if (hproc && hthr) {
                CHECK(WaitForSingleObject(hproc, 80) == WAIT_TIMEOUT);
                CHECK(ResumeThread(hthr) == 1);
                CHECK(WaitForSingleObject(hproc, 15000) == WAIT_OBJECT_0);
                DWORD code = 0;
                CHECK(GetExitCodeProcess(hproc, &code) && code == 73);
                CloseHandle(hthr);
                CloseHandle(hproc);
            }

            /* 3. Error validation via direct syscall 0xc9 */
            memset(&ci, 0, sizeof ci); ci.Size = sizeof ci;
            CHECKX(sCup(NULL, &hthr, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, NULL, 0, 0, params, &ci, &al), (NTSTATUS)0xC0000005);
            ci.Size = 0;
            CHECKX(sCup(&hproc, &hthr, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, NULL, 0, 0, params, &ci, &al), (NTSTATUS)0xC000000D);
            pDestroyParams(params);
        }
    }
}

#ifdef _WIN64
/* Topic 329: GetProcAddress(ntdll, "Nt*") and win32u "Nt*" must resolve to in-image syscall stubs
 * inside the module's PE image (MEM_IMAGE, PAGE_EXECUTE_READ, matching the PE export directory)
 * both normally and under TITANIA_RELAY=1. */
static void *pe_export_by_name(HMODULE mod, const char *want)
{
    const unsigned char *b = (const unsigned char *)mod;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)b;
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(b + dos->e_lfanew);
    const IMAGE_DATA_DIRECTORY *ed = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!ed->VirtualAddress || !ed->Size) return NULL;
    const IMAGE_EXPORT_DIRECTORY *dir = (const IMAGE_EXPORT_DIRECTORY *)(b + ed->VirtualAddress);
    const DWORD *names = (const DWORD *)(b + dir->AddressOfNames);
    const WORD *ords = (const WORD *)(b + dir->AddressOfNameOrdinals);
    const DWORD *funcs = (const DWORD *)(b + dir->AddressOfFunctions);
    for (DWORD i = 0; i < dir->NumberOfNames; i++) {
        if (!strcmp((const char *)(b + names[i]), want))
            return (void *)(b + funcs[ords[i]]);
    }
    return NULL;
}
static void test_stub_in_image(void)
{
    typedef PVOID (WINAPI *pc2fh_t)(PVOID, PVOID *);
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL);
    if (!nt) return;
    pc2fh_t pRtlPcToFileHeader = (pc2fh_t)GetProcAddress(nt, "RtlPcToFileHeader");
    const IMAGE_NT_HEADERS *nth = (const IMAGE_NT_HEADERS *)((const unsigned char *)nt + ((const IMAGE_DOS_HEADER *)nt)->e_lfanew);
    SIZE_T nt_sz = nth->OptionalHeader.SizeOfImage;

    const char *nt_names[] = { "NtClose", "ZwClose", "NtQuerySystemInformation", "RtlUserThreadStart" };
    for (size_t i = 0; i < sizeof nt_names / sizeof nt_names[0]; i++) {
        void *fn = (void *)GetProcAddress(nt, nt_names[i]);
        void *dir_fn = pe_export_by_name(nt, nt_names[i]);
        CHECK(fn != NULL);
        CHECK((ULONG_PTR)fn >= (ULONG_PTR)nt && (ULONG_PTR)fn < (ULONG_PTR)nt + nt_sz);
        CHECKX(fn, dir_fn);
        MEMORY_BASIC_INFORMATION mbi;
        CHECK(VirtualQuery(fn, &mbi, sizeof mbi) == sizeof mbi);
        CHECKX(mbi.AllocationBase, nt);
        CHECKX(mbi.Type, MEM_IMAGE);
        CHECKX(mbi.Protect, PAGE_EXECUTE_READ);
        if (pRtlPcToFileHeader) {
            void *hdr = NULL;
            CHECKX(pRtlPcToFileHeader(fn, &hdr), nt);
            CHECKX(hdr, nt);
        }
    }
    /* Verify the in-image NtClose stub actually executes cleanly (including under TITANIA_RELAY=1) */
    f1 pNtClose = (f1)GetProcAddress(nt, "NtClose");
    CHECKX(pNtClose((HANDLE)(ULONG_PTR)0xdeadbeef), ST_INVALID_HANDLE);

    /* win32u.dll Nt* stubs must also remain in-image under TITANIA_RELAY=1 */
    HMODULE w32 = LoadLibraryA("win32u.dll");
    CHECK(w32 != NULL);
    if (w32) {
        const IMAGE_NT_HEADERS *wh = (const IMAGE_NT_HEADERS *)((const unsigned char *)w32 + ((const IMAGE_DOS_HEADER *)w32)->e_lfanew);
        SIZE_T w_sz = wh->OptionalHeader.SizeOfImage;
        void *wfn = (void *)GetProcAddress(w32, "NtUserGetDC");
        void *wdir = pe_export_by_name(w32, "NtUserGetDC");
        CHECK(wfn != NULL);
        CHECK((ULONG_PTR)wfn >= (ULONG_PTR)w32 && (ULONG_PTR)wfn < (ULONG_PTR)w32 + w_sz);
        CHECKX(wfn, wdir);
        MEMORY_BASIC_INFORMATION mbi;
        CHECK(VirtualQuery(wfn, &mbi, sizeof mbi) == sizeof mbi);
        CHECKX(mbi.AllocationBase, w32);
        CHECKX(mbi.Type, MEM_IMAGE);
        CHECKX(mbi.Protect, PAGE_EXECUTE_READ);
        FreeLibrary(w32);
    }
    /* Direct raw syscall: invalid Timeout pointer returns STATUS_ACCESS_VIOLATION instead of crashing (ARC Raiders Run 4) */
    {
        typedef NTSTATUS (WINAPI *f2)(BOOLEAN, const void *);
        f3 raw_wait = (f3)raw_stub(40, N_WAIT_SINGLE);
        f2 raw_delay = (f2)raw_stub(41, 0x34 /* NtDelayExecution */);
        SetLastError(0x13572468u);
        CHECKX(raw_wait((HANDLE)(LONG_PTR)-1, FALSE, (void *)(INT_PTR)-10000), (NTSTATUS)0xC0000005);
        CHECKX(GetLastError(), 0x13572468u);
        CHECKX(raw_wait((HANDLE)(LONG_PTR)-1, FALSE, (void *)(ULONG_PTR)0xffffffffff600000ULL), (NTSTATUS)0xC0000005);
        CHECKX(raw_delay(FALSE, NULL), (NTSTATUS)0xC0000005);
        CHECKX(raw_delay(FALSE, (void *)(INT_PTR)-10000), (NTSTATUS)0xC0000005);
        CHECKX(raw_delay(TRUE, (void *)(INT_PTR)-10000), (NTSTATUS)0xC0000005);
        CHECKX(GetLastError(), 0x13572468u);
    }
}

/* Topic 369: Hardware sysretq guarantees RCX = return RIP (instruction immediately after syscall),
 * R11 = guest RFLAGS, and RFLAGS restored on direct syscall return across all paths (normal, error,
 * unimplemented, invalid SSN, DF=1, and int 0x2e). */
struct sysret_probe {
    NTSTATUS status;
    ULONG_PTR rcx, r11, efl, want_rip;
    DWORD probed_bytes;
};
static void run_sysret_probe(DWORD ssn, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR set_flags, int use_int2e, struct sysret_probe *out)
{
    ULONG_PTR got_rcx = 0, got_r11 = 0, got_efl = 0, want_rip = 0;
    NTSTATUS st = 0;
    DWORD probed = 0;
    if (!use_int2e) {
        __asm__ volatile(
            "pushfq\n\t"
            "popq %%rsi\n\t"
            "movq %%rsi, %%rdi\n\t"
            "andq $~0x0CD5, %%rdi\n\t"
            "orq %[flags], %%rdi\n\t"
            "leaq 1f(%%rip), %[want]\n\t"
            "movq %[a1], %%r10\n\t"
            "movq %[a2], %%rdx\n\t"
            "movl %[ssn], %%eax\n\t"
            "pushq %%rdi\n\t"
            "popfq\n\t"
            "syscall\n\t"
            "1:\n\t"
            "pushfq\n\t"
            "cld\n\t"
            "popq %[efl]\n\t"
            "movq %%rcx, %[rcx]\n\t"
            "movq %%r11, %[r11]\n\t"
            "movl %%eax, %[st]\n\t"
            "movl (%%rcx), %[probed]\n\t"
            "pushq %%rsi\n\t"
            "popfq\n\t"
            : [st] "=&r"(st), [rcx] "=&r"(got_rcx), [r11] "=&r"(got_r11),
              [efl] "=&r"(got_efl), [want] "=&r"(want_rip), [probed] "=&r"(probed)
            : [ssn] "rm"(ssn), [a1] "rm"(a1), [a2] "rm"(a2), [flags] "rm"(set_flags)
            : "rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "cc", "memory");
    } else {
        __asm__ volatile(
            "pushfq\n\t"
            "popq %%rsi\n\t"
            "movq %%rsi, %%rdi\n\t"
            "andq $~0x0CD5, %%rdi\n\t"
            "orq %[flags], %%rdi\n\t"
            "leaq 1f(%%rip), %[want]\n\t"
            "movq %[a1], %%rcx\n\t"
            "movq $0x123456789ABCDEF0, %%r11\n\t"
            "movq %[a2], %%rdx\n\t"
            "movl %[ssn], %%eax\n\t"
            "pushq %%rdi\n\t"
            "popfq\n\t"
            "int $0x2e\n\t"
            "1:\n\t"
            "pushfq\n\t"
            "cld\n\t"
            "popq %[efl]\n\t"
            "movq %%rcx, %[rcx]\n\t"
            "movq %%r11, %[r11]\n\t"
            "movl %%eax, %[st]\n\t"
            "movl (%[want]), %[probed]\n\t"
            "pushq %%rsi\n\t"
            "popfq\n\t"
            : [st] "=&r"(st), [rcx] "=&r"(got_rcx), [r11] "=&r"(got_r11),
              [efl] "=&r"(got_efl), [want] "=&r"(want_rip), [probed] "=&r"(probed)
            : [ssn] "rm"(ssn), [a1] "rm"(a1), [a2] "rm"(a2), [flags] "rm"(set_flags)
            : "rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "cc", "memory");
    }
    out->status = st; out->rcx = got_rcx; out->r11 = got_r11; out->efl = got_efl;
    out->want_rip = want_rip; out->probed_bytes = probed;
}
static void test_sysret_regs(void)
{
    printf("sysret regs\n");
    struct sysret_probe p;
    const ULONG_PTR mask = 0x0CD5u; /* CF(0) PF(2) AF(4) ZF(6) SF(7) DF(10) OF(11) */
    const ULONG_PTR f1 = 0x0845u;   /* CF=1, PF=1, ZF=1, OF=1, SF=0, DF=0 */
    const ULONG_PTR f2 = 0x0080u;   /* SF=1, CF=0, PF=0, ZF=0, OF=0, DF=0 */
    const ULONG_PTR fdf = 0x0441u;  /* DF=1, ZF=1, CF=1 */

    /* 1. NtClose(invalid) via direct syscall */
    run_sysret_probe(N_CLOSE, 0x7FFFFFF0, 0, f1, 0, &p);
    CHECKX(p.status, ST_INVALID_HANDLE);
    CHECKX(p.rcx, p.want_rip);
    CHECKX(p.r11 & mask, f1);
    CHECKX(p.efl & mask, f1);
    CHECKX(p.r11 & 0x202u, 0x202u);
    CHECKX(p.r11, p.efl);
    CHECKX(p.probed_bytes, *(const DWORD *)p.want_rip);

    /* 2. NtQueryPerformanceCounter (success path) via direct syscall */
    LARGE_INTEGER cnt = { { 0 } }, freq = { { 0 } };
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    unsigned char *qpc = (unsigned char *)GetProcAddress(nt, "NtQueryPerformanceCounter");
    CHECK(qpc != NULL);
    if (qpc) {
        DWORD n_qpc = 0; memcpy(&n_qpc, qpc + 4, 4);
        run_sysret_probe(n_qpc, (ULONG_PTR)&cnt, (ULONG_PTR)&freq, f2, 0, &p);
        CHECKX(p.status, ST_SUCCESS);
        CHECK(cnt.QuadPart > 0 && freq.QuadPart > 0);
        CHECKX(p.rcx, p.want_rip);
        CHECKX(p.r11 & mask, f2);
        CHECKX(p.efl & mask, f2);
        CHECKX(p.r11, p.efl);
    }

    /* 3. NtCommitComplete (0x96, now wired) + unimplemented win32k NTSTATUS syscall */
    run_sysret_probe(N_COMMIT_COMPLETE, 0x7FFFFFF0, 0, f1, 0, &p);
    CHECKX(p.status, ST_INVALID_HANDLE);
    CHECKX(p.rcx, p.want_rip);
    CHECKX(p.r11 & mask, f1);
    CHECKX(p.efl & mask, f1);
    {
        HMODULE w32 = LoadLibraryA("win32u.dll");
        unsigned char *dc = w32 ? (unsigned char *)GetProcAddress(w32, "NtDCompositionBeginFrame") : NULL;
        if (dc) {
            DWORD n_dc = 0; memcpy(&n_dc, dc + 4, 4);
            run_sysret_probe(n_dc, 0, 0, f1, 0, &p);
            CHECKX(p.status, ST_NOT_IMPLEMENTED);
            CHECKX(p.rcx, p.want_rip);
            CHECKX(p.r11 & mask, f1);
            CHECKX(p.efl & mask, f1);
        }
    }

    /* 4. Invalid SSN (0x0FFF -> STATUS_INVALID_SYSTEM_SERVICE) */
    run_sysret_probe(0x0FFF, 0, 0, f1, 0, &p);
    CHECKX(p.status, ST_INVALID_SYSTEM_SERVICE);
    CHECKX(p.rcx, p.want_rip);
    CHECKX(p.r11 & mask, f1);
    CHECKX(p.efl & mask, f1);
    CHECKX(p.probed_bytes, *(const DWORD *)p.want_rip);

    /* 5. DF=1 preserved across C builtin call */
    run_sysret_probe(N_YIELD, 0, 0, fdf, 0, &p);
    CHECK(p.status == ST_SUCCESS || p.status == 0x40000024);
    CHECKX(p.rcx, p.want_rip);
    CHECKX(p.r11 & mask, fdf);
    CHECKX(p.efl & mask, fdf);

    /* 6. int 0x2e preserves RFLAGS and returns via iretq preserving RCX/R11 */
    run_sysret_probe(N_CLOSE, 0x7FFFFFF0, 0, f1, 1, &p);
    CHECKX(p.status, ST_INVALID_HANDLE);
    CHECKX(p.rcx, 0x7FFFFFF0u);
    CHECKX(p.r11, 0x123456789ABCDEF0ull);
    CHECKX(p.efl & mask, f1);
}
#endif

int main(int argc, char **argv)
{
    if (argc >= 2 && !strcmp(argv[1], "--cup-child")) return 73;
    code = VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    CHECK(code != NULL);
    if (!code) return 1;
#ifdef _WIN64
    test_calls("syscall", raw_stub);
    test_calls("int 0x2e", int2e_stub);
    test_stubs();
    test_review();
    test_int80();
    test_stray();
#else
    test_wow64();
    test_calls("call fs:[0xC0]", raw_stub);
#endif
    test_win32u();
#ifdef _WIN64
    test_stub_in_image();
    test_sysret_regs();
#endif
    test_p1_6_syscalls();
    test_disk();
    test_image_write();
    HANDLE t = CreateThread(NULL, 0, thread_calls, NULL, 0, NULL);
    DWORD ok = 0;
    CHECK(t && WaitForSingleObject(t, 10000) == WAIT_OBJECT_0 && GetExitCodeThread(t, &ok) && ok == 1);
    if (fails) { printf("%d failures\n", fails); return 1; }
    printf("SYSCALL OK\n");
    return 0;
}
