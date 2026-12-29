/*
 * Regression test for Hunt 46 P1 batch:
 *   1. H45-SIB-08 (src/nt_io.cpp, src/file.cpp, src/pipe.cpp):
 *      Delivery-time tt_code_callable guards in nt_apc_thunk, ex_apc_thunk, and
 *      pipe_ex_apc_thunk so flipping an already-queued ApcRoutine/CompletionRoutine
 *      to PAGE_READWRITE or VirtualFree before SleepEx(0, TRUE) never jumps to
 *      NX/unmapped memory from host .text.
 *   2. H46-AV-03 + H46-RMW-12 (src/pipe.cpp):
 *      Byte-mode pipe_pw_append_bytes / pipe_pw_alloc (tt_peek_copy into host
 *      buffers) coalesced writes and concurrent reader/writer fd_inflight stress.
 *   3. H45-SIB-13 (src/mfwriter.cpp):
 *      Writer::Flush drains queued guest IMFSample* back-to-front under armed
 *      chained-SEH-rearming UnwindUndo (unwind_drop_samples) with zero leaks even
 *      when two queued samples raise SEH during Release().
 *   4. H46-UNI-01 + H45-SIB-13 (src/registry.cpp):
 *      Hive save/load (RegLoadKeyW -> mounts + mount_hrefs), value write,
 *      RegNotifyChangeKeyValue watch trigger, handle close (mount_hrefs flock
 *      unlock), RegUnLoadKeyW, and RegLoadAppKeyW lifecycle.
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <ole2.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mfreadwrite.h>
#include <mferror.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", \
                __FILE__, __LINE__, ##__VA_ARGS__, GetLastError()); \
        g_fails++; \
    } \
} while (0)

/* ---- Dual-arch real SEH unwind harness (RtlUnwindEx / RtlUnwind) ---- */

struct seh_node {
    volatile LONG asked;
    volatile DWORD code;
};

#ifdef __x86_64__
int seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
extern char seh_call_land[];
__asm__(
    ".text\n.globl seh_call\n.def seh_call; .scl 2; .type 32; .endef\n.seh_proc seh_call\nseh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_call_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_call_land\nseh_call_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    InterlockedIncrement(&n->asked);
    n->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame { struct seh_frame *prev; void *handler; struct seh_node *n; jmp_buf jb; };
static EXCEPTION_DISPOSITION __cdecl seh_call_handler(EXCEPTION_RECORD *r, struct seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    InterlockedIncrement(&f->n->asked);
    f->n->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_call(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct seh_frame f;
    f.prev = (struct seh_frame *)__readfsdword(0);
    f.handler = seh_call_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

/* ---- 1. H45-SIB-08: delivery-time tt_code_callable APC guards ---- */

typedef struct {
    union {
        LONG Status;
        PVOID Pointer;
    };
    ULONG_PTR Information;
} IO_STATUS_BLOCK_T;

typedef LONG (WINAPI *pfn_NtReadFile)(
    HANDLE, HANDLE, PVOID, PVOID, IO_STATUS_BLOCK_T *, void *, ULONG, LARGE_INTEGER *, ULONG *);
typedef LONG (WINAPI *pfn_NtWriteFile)(
    HANDLE, HANDLE, PVOID, PVOID, IO_STATUS_BLOCK_T *, const void *, ULONG, LARGE_INTEGER *, ULONG *);

/* Emit a tiny valid 3-arg WINAPI stub: lock inc dword ptr [counter]; ret (x64) / ret 12 (i386) */
static void *alloc_apc_stub(volatile LONG *counter)
{
    unsigned char *code = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!code) return NULL;
    size_t i = 0;
#ifdef __x86_64__
    uintptr_t addr = (uintptr_t)counter;
    code[i++] = 0x48; code[i++] = 0xB8; /* mov rax, imm64 */
    memcpy(code + i, &addr, 8); i += 8;
    code[i++] = 0xF0; code[i++] = 0xFF; code[i++] = 0x00; /* lock inc dword ptr [rax] */
    code[i++] = 0xC3; /* ret */
#else
    uint32_t addr = (uint32_t)(uintptr_t)counter;
    code[i++] = 0xB8; /* mov eax, imm32 */
    memcpy(code + i, &addr, 4); i += 4;
    code[i++] = 0xF0; code[i++] = 0xFF; code[i++] = 0x00; /* lock inc dword ptr [eax] */
    code[i++] = 0xC2; code[i++] = 0x0C; code[i++] = 0x00; /* ret 12 */
#endif
    FlushInstructionCache(GetCurrentProcess(), code, i);
    return code;
}

static void test_apc_nx_delivery_guards(void)
{
    volatile LONG hits = 0;
    void *stub = alloc_apc_stub(&hits);
    CHECK(stub != NULL, "alloc_apc_stub");
    if (!stub) return;

    WCHAR dir[MAX_PATH] = { 0 }, path[MAX_PATH] = { 0 };
    CHECK(GetTempPathW(MAX_PATH, dir) > 0, "GetTempPathW");
    CHECK(GetTempFileNameW(dir, L"h46", 0, path) != 0, "GetTempFileNameW");

    HANDLE hf = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW sync");

    const char payload[] = "Hunt46ApcGuardTest!";
    char rbuf[64] = { 0 };
    OVERLAPPED ov;
    DWORD oldp = 0;

    if (hf != INVALID_HANDLE_VALUE) {
        /* 1a. Control: executable stub runs cleanly via WriteFileEx + ReadFileEx */
        hits = 0;
        memset(&ov, 0, sizeof ov);
        CHECK(WriteFileEx(hf, payload, (DWORD)(sizeof(payload) - 1), &ov, (LPOVERLAPPED_COMPLETION_ROUTINE)stub),
              "WriteFileEx control");
        DWORD wr = SleepEx(0, TRUE);
        CHECK(wr == WAIT_IO_COMPLETION && hits == 1, "WriteFileEx control APC wr=%lu hits=%ld",
              (unsigned long)wr, (long)hits);

        hits = 0;
        memset(&ov, 0, sizeof ov);
        CHECK(ReadFileEx(hf, rbuf, (DWORD)(sizeof(payload) - 1), &ov, (LPOVERLAPPED_COMPLETION_ROUTINE)stub),
              "ReadFileEx control");
        wr = SleepEx(0, TRUE);
        CHECK(wr == WAIT_IO_COMPLETION && hits == 1 && memcmp(rbuf, payload, sizeof(payload) - 1) == 0,
              "ReadFileEx control APC wr=%lu hits=%ld", (unsigned long)wr, (long)hits);

        /* 1b. WriteFileEx: flip queued routine to PAGE_READWRITE before SleepEx(0, TRUE) */
        hits = 0;
        memset(&ov, 0, sizeof ov);
        CHECK(WriteFileEx(hf, payload, (DWORD)(sizeof(payload) - 1), &ov, (LPOVERLAPPED_COMPLETION_ROUTINE)stub),
              "WriteFileEx queue before NX flip");
        CHECK(VirtualProtect(stub, 4096, PAGE_READWRITE, &oldp), "VirtualProtect RW WriteFileEx");
        (void)SleepEx(0, TRUE);
        CHECK(hits == 0, "WriteFileEx NX-flipped cb skipped (hits=%ld)", (long)hits);
        CHECK(VirtualProtect(stub, 4096, PAGE_EXECUTE_READWRITE, &oldp), "restore RWX");

        /* 1c. ReadFileEx: flip queued routine to PAGE_READWRITE before SleepEx(0, TRUE) */
        hits = 0;
        memset(&ov, 0, sizeof ov);
        CHECK(ReadFileEx(hf, rbuf, (DWORD)(sizeof(payload) - 1), &ov, (LPOVERLAPPED_COMPLETION_ROUTINE)stub),
              "ReadFileEx queue before NX flip");
        CHECK(VirtualProtect(stub, 4096, PAGE_READWRITE, &oldp), "VirtualProtect RW ReadFileEx");
        (void)SleepEx(0, TRUE);
        CHECK(hits == 0, "ReadFileEx NX-flipped cb skipped (hits=%ld)", (long)hits);
        CHECK(VirtualProtect(stub, 4096, PAGE_EXECUTE_READWRITE, &oldp), "restore RWX");

        /* 1d. NtReadFile on overlapped file handle: control + PAGE_READWRITE flip + VirtualFree before SleepEx(0, TRUE) */
        HMODULE nt = GetModuleHandleA("ntdll.dll");
        pfn_NtReadFile pNtReadFile = (pfn_NtReadFile)(void *)GetProcAddress(nt, "NtReadFile");
        pfn_NtWriteFile pNtWriteFile = (pfn_NtWriteFile)(void *)GetProcAddress(nt, "NtWriteFile");
        CHECK(pNtReadFile != NULL && pNtWriteFile != NULL, "NtReadFile/NtWriteFile exports");
        HANDLE hf_ov = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                   NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED, NULL);
        CHECK(hf_ov != INVALID_HANDLE_VALUE, "CreateFileW overlapped");
        if (pNtReadFile && pNtWriteFile && hf_ov != INVALID_HANDLE_VALUE) {
            IO_STATUS_BLOCK_T iosb;
            LARGE_INTEGER off;
            off.QuadPart = 0;

            /* Sync NtWriteFile uses tt_nt_queue_apc -> nt_apc_thunk */
            hits = 0;
            memset(&iosb, 0, sizeof iosb);
            LONG st = pNtWriteFile(hf, NULL, stub, (PVOID)0x1111, &iosb, payload, (ULONG)(sizeof(payload) - 1), &off, NULL);
            CHECK(st == 0, "NtWriteFile control st=0x%08lx", (unsigned long)st);
            wr = SleepEx(0, TRUE);
            CHECK(wr == WAIT_IO_COMPLETION && hits == 1, "NtWriteFile control APC wr=%lu hits=%ld",
                  (unsigned long)wr, (long)hits);

            hits = 0;
            memset(&iosb, 0, sizeof iosb);
            st = pNtWriteFile(hf, NULL, stub, (PVOID)0x1111, &iosb, payload, (ULONG)(sizeof(payload) - 1), &off, NULL);
            CHECK(st == 0, "NtWriteFile before NX flip st=0x%08lx", (unsigned long)st);
            CHECK(VirtualProtect(stub, 4096, PAGE_READWRITE, &oldp), "VirtualProtect RW NtWriteFile");
            (void)SleepEx(0, TRUE);
            CHECK(hits == 0, "NtWriteFile NX-flipped APC skipped (hits=%ld)", (long)hits);
            CHECK(VirtualProtect(stub, 4096, PAGE_EXECUTE_READWRITE, &oldp), "restore RWX");

            /* Async overlapped NtReadFile uses tt_nt_req_complete -> nt_apc_thunk */
            hits = 0;
            memset(&iosb, 0, sizeof iosb);
            st = pNtReadFile(hf_ov, NULL, stub, (PVOID)0x1234, &iosb, rbuf, (ULONG)(sizeof(payload) - 1), &off, NULL);
            CHECK(st == 0 || st == 0x103 /* STATUS_PENDING */, "NtReadFile control st=0x%08lx", (unsigned long)st);
            wr = SleepEx(2000, TRUE);
            CHECK(wr == WAIT_IO_COMPLETION && hits == 1, "NtReadFile control APC wr=%lu hits=%ld",
                  (unsigned long)wr, (long)hits);

            hits = 0;
            memset(&iosb, 0, sizeof iosb);
            st = pNtReadFile(hf_ov, NULL, stub, (PVOID)0x1234, &iosb, rbuf, (ULONG)(sizeof(payload) - 1), &off, NULL);
            CHECK(st == 0 || st == 0x103, "NtReadFile before NX flip st=0x%08lx", (unsigned long)st);
            CHECK(VirtualProtect(stub, 4096, PAGE_READWRITE, &oldp), "VirtualProtect RW NtReadFile");
            (void)SleepEx(50, TRUE);
            CHECK(hits == 0, "NtReadFile NX-flipped APC skipped (hits=%ld)", (long)hits);
            CHECK(VirtualProtect(stub, 4096, PAGE_EXECUTE_READWRITE, &oldp), "restore RWX");

            void *free_stub = alloc_apc_stub(&hits);
            CHECK(free_stub != NULL, "alloc_apc_stub for VirtualFree NtReadFile");
            if (free_stub) {
                hits = 0;
                memset(&iosb, 0, sizeof iosb);
                st = pNtReadFile(hf_ov, NULL, free_stub, (PVOID)0x5678, &iosb, rbuf, (ULONG)(sizeof(payload) - 1), &off, NULL);
                CHECK(st == 0 || st == 0x103, "NtReadFile before VirtualFree st=0x%08lx", (unsigned long)st);
                CHECK(VirtualFree(free_stub, 0, MEM_RELEASE), "VirtualFree NtReadFile stub");
                (void)SleepEx(50, TRUE);
                CHECK(hits == 0, "NtReadFile freed APC skipped (hits=%ld)", (long)hits);
            }
        }
        if (hf_ov != INVALID_HANDLE_VALUE) CloseHandle(hf_ov);
        CloseHandle(hf);
    }
    DeleteFileW(path);

    /* 1e. Named-pipe ReadFileEx (pipe_ex_apc_thunk): control + PAGE_READWRITE flip + VirtualFree */
    WCHAR pname[128];
    wsprintfW(pname, L"\\\\.\\pipe\\titania_h46_apc_%lu", GetCurrentProcessId());
    HANDLE srv = CreateNamedPipeW(
        pname,
        PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
        2, 4096, 4096, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipeW apc");
    if (srv != INVALID_HANDLE_VALUE) {
        HANDLE cli = CreateFileW(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
        CHECK(cli != INVALID_HANDLE_VALUE, "CreateFileW pipe client apc");
        if (cli != INVALID_HANDLE_VALUE) {
            DWORD wn = 0;
            OVERLAPPED wov;

            /* Control: valid executable stub */
            hits = 0;
            memset(&ov, 0, sizeof ov);
            memset(rbuf, 0, sizeof rbuf);
            CHECK(ReadFileEx(cli, rbuf, 8, &ov, (LPOVERLAPPED_COMPLETION_ROUTINE)stub), "pipe ReadFileEx control");
            memset(&wov, 0, sizeof wov);
            CHECK(WriteFile(srv, "PIPEOK01", 8, &wn, &wov) || GetLastError() == ERROR_IO_PENDING, "pipe WriteFile control");
            DWORD wr = SleepEx(2000, TRUE);
            CHECK(wr == WAIT_IO_COMPLETION && hits == 1 && memcmp(rbuf, "PIPEOK01", 8) == 0,
                  "pipe ReadFileEx control wr=%lu hits=%ld", (unsigned long)wr, (long)hits);

            /* Flip to PAGE_READWRITE after completion is queued, before SleepEx(0, TRUE) */
            hits = 0;
            memset(&ov, 0, sizeof ov);
            memset(rbuf, 0, sizeof rbuf);
            CHECK(ReadFileEx(cli, rbuf, 8, &ov, (LPOVERLAPPED_COMPLETION_ROUTINE)stub), "pipe ReadFileEx NX");
            memset(&wov, 0, sizeof wov);
            CHECK(WriteFile(srv, "PIPENX02", 8, &wn, &wov) || GetLastError() == ERROR_IO_PENDING, "pipe WriteFile NX");
            CHECK(VirtualProtect(stub, 4096, PAGE_READWRITE, &oldp), "VirtualProtect RW pipe ReadFileEx");
            (void)SleepEx(50, TRUE);
            CHECK(hits == 0, "pipe ReadFileEx NX-flipped cb skipped (hits=%ld)", (long)hits);
            CHECK(VirtualProtect(stub, 4096, PAGE_EXECUTE_READWRITE, &oldp), "restore RWX pipe");

            /* VirtualFree stub before SleepEx */
            void *free_stub = alloc_apc_stub(&hits);
            CHECK(free_stub != NULL, "alloc_apc_stub for pipe VirtualFree");
            if (free_stub) {
                hits = 0;
                memset(&ov, 0, sizeof ov);
                memset(rbuf, 0, sizeof rbuf);
                CHECK(ReadFileEx(cli, rbuf, 8, &ov, (LPOVERLAPPED_COMPLETION_ROUTINE)free_stub), "pipe ReadFileEx free");
                memset(&wov, 0, sizeof wov);
                CHECK(WriteFile(srv, "PIPEFR03", 8, &wn, &wov) || GetLastError() == ERROR_IO_PENDING, "pipe WriteFile free");
                CHECK(VirtualFree(free_stub, 0, MEM_RELEASE), "VirtualFree pipe stub");
                (void)SleepEx(50, TRUE);
                CHECK(hits == 0, "pipe ReadFileEx freed cb skipped (hits=%ld)", (long)hits);
            }

            /* Async NtReadFile on overlapped pipe (hits tt_nt_req_complete -> nt_apc_thunk) */
            HMODULE nt = GetModuleHandleA("ntdll.dll");
            pfn_NtReadFile pNtReadFile = (pfn_NtReadFile)(void *)GetProcAddress(nt, "NtReadFile");
            if (pNtReadFile) {
                IO_STATUS_BLOCK_T iosb;
                hits = 0;
                memset(&iosb, 0, sizeof iosb);
                memset(rbuf, 0, sizeof rbuf);
                LONG st = pNtReadFile(cli, NULL, stub, (PVOID)0x9ABC, &iosb, rbuf, 8, NULL, NULL);
                CHECK(st == 0 || st == 0x103 /* STATUS_PENDING */, "pipe NtReadFile st=0x%08lx", (unsigned long)st);
                memset(&wov, 0, sizeof wov);
                CHECK(WriteFile(srv, "NTPIPE04", 8, &wn, &wov) || GetLastError() == ERROR_IO_PENDING, "pipe WriteFile NtReadFile");
                CHECK(VirtualProtect(stub, 4096, PAGE_READWRITE, &oldp), "VirtualProtect RW pipe NtReadFile");
                (void)SleepEx(50, TRUE);
                CHECK(hits == 0, "pipe NtReadFile NX-flipped APC skipped (hits=%ld)", (long)hits);
                CHECK(VirtualProtect(stub, 4096, PAGE_EXECUTE_READWRITE, &oldp), "restore RWX pipe NtReadFile");
            }

            CloseHandle(cli);
        }
        CloseHandle(srv);
    }

    VirtualFree(stub, 0, MEM_RELEASE);
}

/* ---- 2. H46-AV-03 + H46-RMW-12: pipe_pw_append_bytes tt_peek_copy & concurrent fd_inflight ---- */

typedef struct {
    HANDLE pipe;
    int iters;
    LONG ok;
} PipeChurnArg;

static DWORD WINAPI pipe_writer_churn(LPVOID p)
{
    PipeChurnArg *a = (PipeChurnArg *)p;
    char buf[256];
    for (int i = 0; i < a->iters; i++) {
        memset(buf, (char)('A' + (i % 26)), sizeof buf);
        DWORD wn = 0;
        if (WriteFile(a->pipe, buf, sizeof buf, &wn, NULL) && wn == sizeof buf)
            InterlockedIncrement(&a->ok);
    }
    return 0;
}

static void test_pipe_peek_copy_and_inflight(void)
{
    WCHAR pname[128];
    wsprintfW(pname, L"\\\\.\\pipe\\titania_h46_pw_%lu", GetCurrentProcessId());
    HANDLE srv = CreateNamedPipeW(
        pname,
        PIPE_ACCESS_DUPLEX,
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
        2, 65536, 65536, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipeW pw");
    if (srv == INVALID_HANDLE_VALUE) return;

    HANDLE cli = CreateFileW(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(cli != INVALID_HANDLE_VALUE, "CreateFileW pw");
    if (cli == INVALID_HANDLE_VALUE) { CloseHandle(srv); return; }

    /* Push many small chunks within quota so byte-mode pipe_pw_append_bytes coalesces and reallocs */
    const int chunks = 32;
    const DWORD csz = 512;
    unsigned char wbuf[512];
    for (int c = 0; c < chunks; c++) {
        memset(wbuf, (unsigned char)(0x20 + c), csz);
        DWORD wn = 0;
        CHECK(WriteFile(cli, wbuf, csz, &wn, NULL) && wn == csz, "WriteFile chunk %d", c);
    }
    unsigned char *rbuf = (unsigned char *)malloc((size_t)chunks * csz);
    CHECK(rbuf != NULL, "malloc rbuf");
    if (rbuf) {
        size_t got_tot = 0;
        while (got_tot < (size_t)chunks * csz) {
            DWORD rn = 0;
            CHECK(ReadFile(srv, rbuf + got_tot, (DWORD)((size_t)chunks * csz - got_tot), &rn, NULL) && rn > 0,
                  "ReadFile coalesced");
            if (!rn) break;
            got_tot += rn;
        }
        CHECK(got_tot == (size_t)chunks * csz, "coalesced total bytes %lu", (unsigned long)got_tot);
        int mismatch = 0;
        for (int c = 0; c < chunks && !mismatch; c++) {
            for (DWORD j = 0; j < csz; j++) {
                if (rbuf[(size_t)c * csz + j] != (unsigned char)(0x20 + c)) { mismatch = 1; break; }
            }
        }
        CHECK(!mismatch, "coalesced payload integrity");
        free(rbuf);
    }

    /* Concurrent writer + reader + PeekNamedPipe exercising fd_inflight / fd_lock */
    PipeChurnArg wa = { cli, 40, 0 };
    HANDLE th = CreateThread(NULL, 0, pipe_writer_churn, &wa, 0, NULL);
    CHECK(th != NULL, "CreateThread pipe_writer_churn");
    size_t read_tot = 0;
    const size_t want_tot = 40u * 256u;
    char tmp[256];
    while (read_tot < want_tot) {
        DWORD avail = 0;
        (void)PeekNamedPipe(srv, NULL, 0, NULL, &avail, NULL);
        DWORD rn = 0;
        if (!ReadFile(srv, tmp, sizeof tmp, &rn, NULL) || rn == 0) break;
        read_tot += rn;
    }
    if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
    CHECK(wa.ok == 40 && read_tot == want_tot, "concurrent pipe churn ok=%ld read=%lu",
          (long)wa.ok, (unsigned long)read_tot);

    CloseHandle(cli);
    CloseHandle(srv);
}

/* ---- 3. H45-SIB-13: mfwriter Writer::Flush chained SEH unwind ---- */

#define EXC_MFW_FLUSH_1 0xE0460001u
#define EXC_MFW_FLUSH_2 0xE0460002u

typedef struct {
    IMFSampleGrabberSinkCallback iface;
    LONG ref;
    LONG seen;
    HANDLE ev_busy;
    HANDLE ev_go;
} FlushGrabber;

static HRESULT WINAPI fg_qi(IMFSampleGrabberSinkCallback *i, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IMFClockStateSink) ||
        IsEqualGUID(iid, &IID_IMFSampleGrabberSinkCallback)) {
        *out = i; IMFSampleGrabberSinkCallback_AddRef(i); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI fg_addref(IMFSampleGrabberSinkCallback *i) { return InterlockedIncrement(&((FlushGrabber *)i)->ref); }
static ULONG WINAPI fg_release(IMFSampleGrabberSinkCallback *i) { return InterlockedDecrement(&((FlushGrabber *)i)->ref); }
static HRESULT WINAPI fg_start(IMFSampleGrabberSinkCallback *i, MFTIME s, LONGLONG o) { (void)i; (void)s; (void)o; return S_OK; }
static HRESULT WINAPI fg_stop(IMFSampleGrabberSinkCallback *i, MFTIME s) { (void)i; (void)s; return S_OK; }
static HRESULT WINAPI fg_pause(IMFSampleGrabberSinkCallback *i, MFTIME s) { (void)i; (void)s; return S_OK; }
static HRESULT WINAPI fg_restart(IMFSampleGrabberSinkCallback *i, MFTIME s) { (void)i; (void)s; return S_OK; }
static HRESULT WINAPI fg_rate(IMFSampleGrabberSinkCallback *i, MFTIME s, float r) { (void)i; (void)s; (void)r; return S_OK; }
static HRESULT WINAPI fg_setclock(IMFSampleGrabberSinkCallback *i, IMFPresentationClock *c) { (void)i; (void)c; return S_OK; }
static HRESULT WINAPI fg_sample(IMFSampleGrabberSinkCallback *i, REFGUID m, DWORD f, LONGLONG t, LONGLONG d, const BYTE *b, DWORD sz)
{
    (void)m; (void)f; (void)t; (void)d; (void)b; (void)sz;
    FlushGrabber *g = (FlushGrabber *)i;
    LONG n = InterlockedIncrement(&g->seen);
    if (n == 1) {
        SetEvent(g->ev_busy);
        WaitForSingleObject(g->ev_go, 5000);
    }
    return S_OK;
}
static HRESULT WINAPI fg_shutdown(IMFSampleGrabberSinkCallback *i) { (void)i; return S_OK; }
static IMFSampleGrabberSinkCallbackVtbl fg_vtbl = {
    fg_qi, fg_addref, fg_release, fg_start, fg_stop, fg_pause, fg_restart, fg_rate, fg_setclock, fg_sample, fg_shutdown
};

typedef struct {
    IMFSample iface;
    IMFSample *inner;
    LONG ref;
    LONG *live_counter;
    LONG *release_counter;
    DWORD raise_code;
} FlushSample;

static HRESULT WINAPI fs_qi(IMFSample *i, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IMFAttributes) || IsEqualGUID(iid, &IID_IMFSample)) {
        *out = i; IMFSample_AddRef(i); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI fs_addref(IMFSample *i) { return InterlockedIncrement(&((FlushSample *)i)->ref); }
static ULONG WINAPI fs_release(IMFSample *i)
{
    FlushSample *t = (FlushSample *)i;
    LONG r = InterlockedDecrement(&t->ref);
    if (r == 0) {
        DWORD code = t->raise_code;
        if (t->inner) IMFSample_Release(t->inner);
        InterlockedDecrement(t->live_counter);
        InterlockedIncrement(t->release_counter);
        free(t);
        if (code) RaiseException(code, 0, 0, NULL);
    }
    return (ULONG)r;
}
static HRESULT WINAPI fs_GetItem(IMFSample *i, REFGUID k, PROPVARIANT *v) { return IMFSample_GetItem(((FlushSample *)i)->inner, k, v); }
static HRESULT WINAPI fs_GetItemType(IMFSample *i, REFGUID k, MF_ATTRIBUTE_TYPE *t) { return IMFSample_GetItemType(((FlushSample *)i)->inner, k, t); }
static HRESULT WINAPI fs_CompareItem(IMFSample *i, REFGUID k, REFPROPVARIANT v, BOOL *r) { return IMFSample_CompareItem(((FlushSample *)i)->inner, k, v, r); }
static HRESULT WINAPI fs_Compare(IMFSample *i, IMFAttributes *o, MF_ATTRIBUTES_MATCH_TYPE m, BOOL *r) { return IMFSample_Compare(((FlushSample *)i)->inner, o, m, r); }
static HRESULT WINAPI fs_GetUINT32(IMFSample *i, REFGUID k, UINT32 *v) { return IMFSample_GetUINT32(((FlushSample *)i)->inner, k, v); }
static HRESULT WINAPI fs_GetUINT64(IMFSample *i, REFGUID k, UINT64 *v) { return IMFSample_GetUINT64(((FlushSample *)i)->inner, k, v); }
static HRESULT WINAPI fs_GetDouble(IMFSample *i, REFGUID k, double *v) { return IMFSample_GetDouble(((FlushSample *)i)->inner, k, v); }
static HRESULT WINAPI fs_GetGUID(IMFSample *i, REFGUID k, GUID *v) { return IMFSample_GetGUID(((FlushSample *)i)->inner, k, v); }
static HRESULT WINAPI fs_GetStringLength(IMFSample *i, REFGUID k, UINT32 *v) { return IMFSample_GetStringLength(((FlushSample *)i)->inner, k, v); }
static HRESULT WINAPI fs_GetString(IMFSample *i, REFGUID k, LPWSTR b, UINT32 c, UINT32 *v) { return IMFSample_GetString(((FlushSample *)i)->inner, k, b, c, v); }
static HRESULT WINAPI fs_GetAllocatedString(IMFSample *i, REFGUID k, LPWSTR *b, UINT32 *v) { return IMFSample_GetAllocatedString(((FlushSample *)i)->inner, k, b, v); }
static HRESULT WINAPI fs_GetBlobSize(IMFSample *i, REFGUID k, UINT32 *v) { return IMFSample_GetBlobSize(((FlushSample *)i)->inner, k, v); }
static HRESULT WINAPI fs_GetBlob(IMFSample *i, REFGUID k, UINT8 *b, UINT32 c, UINT32 *v) { return IMFSample_GetBlob(((FlushSample *)i)->inner, k, b, c, v); }
static HRESULT WINAPI fs_GetAllocatedBlob(IMFSample *i, REFGUID k, UINT8 **b, UINT32 *v) { return IMFSample_GetAllocatedBlob(((FlushSample *)i)->inner, k, b, v); }
static HRESULT WINAPI fs_GetUnknown(IMFSample *i, REFGUID k, REFIID riid, LPVOID *v) { return IMFSample_GetUnknown(((FlushSample *)i)->inner, k, riid, v); }
static HRESULT WINAPI fs_SetItem(IMFSample *i, REFGUID k, REFPROPVARIANT v) { return IMFSample_SetItem(((FlushSample *)i)->inner, k, v); }
static HRESULT WINAPI fs_DeleteItem(IMFSample *i, REFGUID k) { return IMFSample_DeleteItem(((FlushSample *)i)->inner, k); }
static HRESULT WINAPI fs_DeleteAllItems(IMFSample *i) { return IMFSample_DeleteAllItems(((FlushSample *)i)->inner); }
static HRESULT WINAPI fs_SetUINT32(IMFSample *i, REFGUID k, UINT32 v) { return IMFSample_SetUINT32(((FlushSample *)i)->inner, k, v); }
static HRESULT WINAPI fs_SetUINT64(IMFSample *i, REFGUID k, UINT64 v) { return IMFSample_SetUINT64(((FlushSample *)i)->inner, k, v); }
static HRESULT WINAPI fs_SetDouble(IMFSample *i, REFGUID k, double v) { return IMFSample_SetDouble(((FlushSample *)i)->inner, k, v); }
static HRESULT WINAPI fs_SetGUID(IMFSample *i, REFGUID k, REFGUID v) { return IMFSample_SetGUID(((FlushSample *)i)->inner, k, v); }
static HRESULT WINAPI fs_SetString(IMFSample *i, REFGUID k, LPCWSTR v) { return IMFSample_SetString(((FlushSample *)i)->inner, k, v); }
static HRESULT WINAPI fs_SetBlob(IMFSample *i, REFGUID k, const UINT8 *b, UINT32 c) { return IMFSample_SetBlob(((FlushSample *)i)->inner, k, b, c); }
static HRESULT WINAPI fs_SetUnknown(IMFSample *i, REFGUID k, IUnknown *v) { return IMFSample_SetUnknown(((FlushSample *)i)->inner, k, v); }
static HRESULT WINAPI fs_LockStore(IMFSample *i) { return IMFSample_LockStore(((FlushSample *)i)->inner); }
static HRESULT WINAPI fs_UnlockStore(IMFSample *i) { return IMFSample_UnlockStore(((FlushSample *)i)->inner); }
static HRESULT WINAPI fs_GetCount(IMFSample *i, UINT32 *c) { return IMFSample_GetCount(((FlushSample *)i)->inner, c); }
static HRESULT WINAPI fs_GetItemByIndex(IMFSample *i, UINT32 idx, GUID *k, PROPVARIANT *v) { return IMFSample_GetItemByIndex(((FlushSample *)i)->inner, idx, k, v); }
static HRESULT WINAPI fs_CopyAllItems(IMFSample *i, IMFAttributes *d) { return IMFSample_CopyAllItems(((FlushSample *)i)->inner, d); }
static HRESULT WINAPI fs_GetSampleFlags(IMFSample *i, DWORD *f) { return IMFSample_GetSampleFlags(((FlushSample *)i)->inner, f); }
static HRESULT WINAPI fs_SetSampleFlags(IMFSample *i, DWORD f) { return IMFSample_SetSampleFlags(((FlushSample *)i)->inner, f); }
static HRESULT WINAPI fs_GetSampleTime(IMFSample *i, LONGLONG *t) { return IMFSample_GetSampleTime(((FlushSample *)i)->inner, t); }
static HRESULT WINAPI fs_SetSampleTime(IMFSample *i, LONGLONG t) { return IMFSample_SetSampleTime(((FlushSample *)i)->inner, t); }
static HRESULT WINAPI fs_GetSampleDuration(IMFSample *i, LONGLONG *d) { return IMFSample_GetSampleDuration(((FlushSample *)i)->inner, d); }
static HRESULT WINAPI fs_SetSampleDuration(IMFSample *i, LONGLONG d) { return IMFSample_SetSampleDuration(((FlushSample *)i)->inner, d); }
static HRESULT WINAPI fs_GetBufferCount(IMFSample *i, DWORD *c) { return IMFSample_GetBufferCount(((FlushSample *)i)->inner, c); }
static HRESULT WINAPI fs_GetBufferByIndex(IMFSample *i, DWORD idx, IMFMediaBuffer **b) { return IMFSample_GetBufferByIndex(((FlushSample *)i)->inner, idx, b); }
static HRESULT WINAPI fs_ConvertToContiguousBuffer(IMFSample *i, IMFMediaBuffer **b) { return IMFSample_ConvertToContiguousBuffer(((FlushSample *)i)->inner, b); }
static HRESULT WINAPI fs_AddBuffer(IMFSample *i, IMFMediaBuffer *b) { return IMFSample_AddBuffer(((FlushSample *)i)->inner, b); }
static HRESULT WINAPI fs_RemoveBufferByIndex(IMFSample *i, DWORD idx) { return IMFSample_RemoveBufferByIndex(((FlushSample *)i)->inner, idx); }
static HRESULT WINAPI fs_RemoveAllBuffers(IMFSample *i) { return IMFSample_RemoveAllBuffers(((FlushSample *)i)->inner); }
static HRESULT WINAPI fs_GetTotalLength(IMFSample *i, DWORD *l) { return IMFSample_GetTotalLength(((FlushSample *)i)->inner, l); }
static HRESULT WINAPI fs_CopyToBuffer(IMFSample *i, IMFMediaBuffer *b) { return IMFSample_CopyToBuffer(((FlushSample *)i)->inner, b); }

static IMFSampleVtbl fs_vtbl = {
    fs_qi, fs_addref, fs_release,
    fs_GetItem, fs_GetItemType, fs_CompareItem, fs_Compare,
    fs_GetUINT32, fs_GetUINT64, fs_GetDouble, fs_GetGUID,
    fs_GetStringLength, fs_GetString, fs_GetAllocatedString,
    fs_GetBlobSize, fs_GetBlob, fs_GetAllocatedBlob, fs_GetUnknown,
    fs_SetItem, fs_DeleteItem, fs_DeleteAllItems,
    fs_SetUINT32, fs_SetUINT64, fs_SetDouble, fs_SetGUID,
    fs_SetString, fs_SetBlob, fs_SetUnknown,
    fs_LockStore, fs_UnlockStore, fs_GetCount, fs_GetItemByIndex, fs_CopyAllItems,
    fs_GetSampleFlags, fs_SetSampleFlags, fs_GetSampleTime, fs_SetSampleTime,
    fs_GetSampleDuration, fs_SetSampleDuration, fs_GetBufferCount, fs_GetBufferByIndex,
    fs_ConvertToContiguousBuffer, fs_AddBuffer, fs_RemoveBufferByIndex, fs_RemoveAllBuffers,
    fs_GetTotalLength, fs_CopyToBuffer
};

static IMFSample *make_flush_sample(LONGLONG ts, LONG *live_counter, LONG *rel_counter, DWORD raise_code)
{
    IMFSample *inner = NULL;
    IMFMediaBuffer *buf = NULL;
    if (MFCreateSample(&inner) != S_OK) return NULL;
    if (MFCreateMemoryBuffer(1764, &buf) != S_OK) { IMFSample_Release(inner); return NULL; }
    BYTE *p = NULL;
    if (IMFMediaBuffer_Lock(buf, &p, NULL, NULL) == S_OK) {
        memset(p, 0x5A, 1764);
        IMFMediaBuffer_Unlock(buf);
    }
    IMFMediaBuffer_SetCurrentLength(buf, 1764);
    IMFSample_AddBuffer(inner, buf);
    IMFSample_SetSampleTime(inner, ts);
    IMFSample_SetSampleDuration(inner, 100000);
    IMFMediaBuffer_Release(buf);

    FlushSample *t = (FlushSample *)calloc(1, sizeof(*t));
    if (!t) { IMFSample_Release(inner); return NULL; }
    t->iface.lpVtbl = &fs_vtbl;
    t->inner = inner;
    t->ref = 1;
    t->live_counter = live_counter;
    t->release_counter = rel_counter;
    t->raise_code = raise_code;
    InterlockedIncrement(live_counter);
    return &t->iface;
}

static void call_flush_cb(void *arg)
{
    IMFSinkWriter *w = (IMFSinkWriter *)arg;
    (void)IMFSinkWriter_Flush(w, 0);
}

static void test_mfwriter_flush_chained_seh(void)
{
    CHECK(CoInitializeEx(NULL, COINIT_MULTITHREADED) == S_OK, "CoInitializeEx");
    CHECK(MFStartup(MF_VERSION, MFSTARTUP_NOSOCKET) == S_OK, "MFStartup");

    FlushGrabber g = { { &fg_vtbl }, 1, 0, CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL) };
    IMFMediaType *pcm = NULL;
    CHECK(MFCreateMediaType(&pcm) == S_OK && pcm, "MFCreateMediaType");
    if (pcm) {
        IMFMediaType_SetGUID(pcm, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
        IMFMediaType_SetGUID(pcm, &MF_MT_SUBTYPE, &MFAudioFormat_PCM);
        IMFMediaType_SetUINT32(pcm, &MF_MT_AUDIO_SAMPLES_PER_SECOND, 44100);
        IMFMediaType_SetUINT32(pcm, &MF_MT_AUDIO_NUM_CHANNELS, 2);
        IMFMediaType_SetUINT32(pcm, &MF_MT_AUDIO_BITS_PER_SAMPLE, 16);
        IMFMediaType_SetUINT32(pcm, &MF_MT_AUDIO_BLOCK_ALIGNMENT, 4);
        IMFMediaType_SetUINT32(pcm, &MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 176400);

        IMFActivate *act = NULL;
        IMFMediaSink *sink = NULL;
        IMFSinkWriter *w = NULL;
        IMFAttributes *attrs = NULL;
        CHECK(MFCreateAttributes(&attrs, 2) == S_OK && attrs, "MFCreateAttributes");
        if (attrs) IMFAttributes_SetUINT32(attrs, &MF_SINK_WRITER_DISABLE_THROTTLING, TRUE);
        CHECK(MFCreateSampleGrabberSinkActivate(pcm, &g.iface, &act) == S_OK && act, "MFCreateSampleGrabberSinkActivate");
        if (act) {
            IMFActivate_SetUINT32(act, &MF_SAMPLEGRABBERSINK_IGNORE_CLOCK, TRUE);
            CHECK(IMFActivate_ActivateObject(act, &IID_IMFMediaSink, (void **)&sink) == S_OK && sink, "ActivateObject");
            if (sink) {
                CHECK(MFCreateSinkWriterFromMediaSink(sink, attrs, &w) == S_OK && w, "MFCreateSinkWriterFromMediaSink");
                if (w) {
                    CHECK(IMFSinkWriter_SetInputMediaType(w, 0, pcm, NULL) == S_OK, "SetInputMediaType");
                    CHECK(IMFSinkWriter_BeginWriting(w) == S_OK, "BeginWriting");

                    LONG live = 0, released = 0;
                    /* Sample 0 + SendStreamTick forces deliver(s, true) so worker blocks inside fg_sample until ev_go */
                    IMFSample *s0 = make_flush_sample(0, &live, &released, 0);
                    CHECK(s0 != NULL, "s0");
                    if (s0) {
                        CHECK(IMFSinkWriter_WriteSample(w, 0, s0) == S_OK, "WriteSample s0");
                        IMFSample_Release(s0);
                    }
                    CHECK(IMFSinkWriter_SendStreamTick(w, 0, 100000) == S_OK, "SendStreamTick");
                    CHECK(WaitForSingleObject(g.ev_busy, 5000) == WAIT_OBJECT_0, "worker entered sample 0");

                    /* Queue 5 more samples in ops_; samples 2 and 4 raise chained SEH on Release() */
                    for (int k = 1; k <= 5; k++) {
                        DWORD code = (k == 4) ? EXC_MFW_FLUSH_1 : (k == 2) ? EXC_MFW_FLUSH_2 : 0;
                        IMFSample *sk = make_flush_sample((LONGLONG)k * 100000, &live, &released, code);
                        CHECK(sk != NULL, "sample %d", k);
                        if (sk) {
                            CHECK(IMFSinkWriter_WriteSample(w, 0, sk) == S_OK, "WriteSample %d", k);
                            IMFSample_Release(sk);
                        }
                    }

                    struct seh_node n = { 0, 0 };
                    int caught = seh_call(call_flush_cb, w, &n);
                    CHECK(caught == 1, "Flush SEH caught");
                    CHECK(n.asked == 2, "chained SEH fired twice (asked=%ld code=0x%08lx)",
                          (long)n.asked, (unsigned long)n.code);
                    /* All 5 flushed samples (1..5) must be released; only s0 is still held by worker */
                    CHECK(released == 5 && live == 1, "Flush drained all 5 queued samples (released=%ld live=%ld)",
                          (long)released, (long)live);

                    SetEvent(g.ev_go);
                    CHECK(IMFSinkWriter_Finalize(w) == S_OK, "Finalize after Flush SEH");
                    IMFSinkWriter_Release(w);
                    CHECK(live == 0 && released == 6, "all 6 samples released after Finalize (live=%ld released=%ld)",
                          (long)live, (long)released);
                }
                IMFMediaSink_Shutdown(sink);
                IMFMediaSink_Release(sink);
            }
            IMFActivate_Release(act);
        }
        if (attrs) IMFAttributes_Release(attrs);
        IMFMediaType_Release(pcm);
    }
    CloseHandle(g.ev_busy);
    CloseHandle(g.ev_go);
    MFShutdown();
    CoUninitialize();
}

/* ---- 4. H46-UNI-01 + H45-SIB-13: registry load/watch/unload paths ---- */

static void enable_priv(const WCHAR *priv_name)
{
    HANDLE tok = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) return;
    TOKEN_PRIVILEGES tp;
    memset(&tp, 0, sizeof tp);
    if (LookupPrivilegeValueW(NULL, priv_name, &tp.Privileges[0].Luid)) {
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        AdjustTokenPrivileges(tok, FALSE, &tp, 0, NULL, NULL);
    }
    CloseHandle(tok);
}

static void test_registry_load_watch_paths(void)
{
    enable_priv(L"SeBackupPrivilege");
    enable_priv(L"SeRestorePrivilege");

    WCHAR base[128], mount_sub[128];
    wsprintfW(base, L"Software\\TitaniaH46Reg1440_%lu", GetCurrentProcessId());
    wsprintfW(mount_sub, L"TitaniaH46Mount_%lu", GetCurrentProcessId());

    HKEY hSrc = NULL;
    CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, base, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hSrc, NULL) == ERROR_SUCCESS,
          "RegCreateKeyExW src");
    if (!hSrc) return;

    DWORD val = 0x46461440u;
    CHECK(RegSetValueExW(hSrc, L"Seed", 0, REG_DWORD, (const BYTE *)&val, sizeof val) == ERROR_SUCCESS, "RegSetValueExW seed");

    WCHAR tmp_dir[MAX_PATH] = { 0 }, hive_file[MAX_PATH] = { 0 }, app_file[MAX_PATH] = { 0 };
    GetTempPathW(MAX_PATH, tmp_dir);
    wsprintfW(hive_file, L"%s\\titania_h46_reg_%lu.hiv", tmp_dir, GetCurrentProcessId());
    wsprintfW(app_file, L"%s\\titania_h46_app_%lu.hiv", tmp_dir, GetCurrentProcessId());
    DeleteFileW(hive_file);
    DeleteFileW(app_file);

    LONG sr = RegSaveKeyW(hSrc, hive_file, NULL);
    CHECK(sr == ERROR_SUCCESS, "RegSaveKeyW (%ld)", sr);
    if (sr == ERROR_SUCCESS) {
        /* RegLoadKeyW exercises load_key_impl -> mounts.push_back */
        LONG lr = RegLoadKeyW(HKEY_USERS, mount_sub, hive_file);
        CHECK(lr == ERROR_SUCCESS, "RegLoadKeyW (%ld)", lr);
        if (lr == ERROR_SUCCESS) {
            /* Open mounted key (mount_handle_acquire -> mount_hrefs.push_back + LOCK_SH) */
            HKEY hMnt = NULL;
            CHECK(RegOpenKeyExW(HKEY_USERS, mount_sub, 0, KEY_ALL_ACCESS, &hMnt) == ERROR_SUCCESS && hMnt,
                  "RegOpenKeyExW mounted");
            if (hMnt) {
                DWORD got = 0, sz = sizeof got, ty = 0;
                CHECK(RegQueryValueExW(hMnt, L"Seed", NULL, &ty, (BYTE *)&got, &sz) == ERROR_SUCCESS && got == val,
                      "mounted Seed round-trip");

                HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
                CHECK(RegNotifyChangeKeyValue(hMnt, TRUE, REG_NOTIFY_CHANGE_LAST_SET, ev, TRUE) == ERROR_SUCCESS,
                      "RegNotifyChangeKeyValue mounted");

                DWORD v2 = 0x13572468u;
                CHECK(RegSetValueExW(hMnt, L"Updated", 0, REG_DWORD, (const BYTE *)&v2, sizeof v2) == ERROR_SUCCESS,
                      "RegSetValueExW mounted");
                CHECK(WaitForSingleObject(ev, 5000) == WAIT_OBJECT_0, "mounted watch signaled");
                CloseHandle(ev);

                /* RegCloseKey releases mount_hrefs LOCK_UN (H46-UNI-01) */
                CHECK(RegCloseKey(hMnt) == ERROR_SUCCESS, "RegCloseKey mounted");
            }
            CHECK(RegUnLoadKeyW(HKEY_USERS, mount_sub) == ERROR_SUCCESS, "RegUnLoadKeyW");
        }
    }

    /* RegLoadAppKeyW + write + close */
    HKEY hApp = NULL;
    LONG ar = RegLoadAppKeyW(app_file, &hApp, KEY_ALL_ACCESS, 0, 0);
    CHECK(ar == ERROR_SUCCESS && hApp != NULL, "RegLoadAppKeyW (%ld)", ar);
    if (ar == ERROR_SUCCESS && hApp) {
        DWORD v3 = 0xCAFEBABEu;
        CHECK(RegSetValueExW(hApp, L"AppKeyVal", 0, REG_DWORD, (const BYTE *)&v3, sizeof v3) == ERROR_SUCCESS,
              "RegSetValueExW app");
        CHECK(RegCloseKey(hApp) == ERROR_SUCCESS, "RegCloseKey app");
    }

    RegCloseKey(hSrc);
    RegDeleteTreeW(HKEY_CURRENT_USER, base);
    DeleteFileW(hive_file);
    DeleteFileW(app_file);
}

int main(void)
{
    test_apc_nx_delivery_guards();
    test_pipe_peek_copy_and_inflight();
    test_mfwriter_flush_chained_seh();
    test_registry_load_watch_paths();
    if (g_fails) {
        printf("TEST_H46_P1_UNI01_REG_APC_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H46_P1_UNI01_REG_APC_1440 OK\n");
    return 0;
}
