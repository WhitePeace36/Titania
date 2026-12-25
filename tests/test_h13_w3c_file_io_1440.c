/*
 * Hunt-13 Wave 3C regression test (H13C-4, H13C-6, H13C-11, H13C-16, H13C-18):
 *  - H13C-4:  ReadDirectoryChangesW off-dw_lock fault-safe ov->hEvent/ov->Internal + event reset
 *  - H13C-6:  CreatePipe SD+DACL check before handle alloc, atomic flags/access, write *r/*w last
 *  - H13C-11: ReadFileScatter / WriteFileGather zero-heap (<=64 pages) + non-throwing (>64 pages)
 *  - H13C-16: dirwatch dw_ino + pipe tt_pipe nothrow paths (multi-watch, client open, pipe inherit)
 *  - H13C-18: per-thread trace budgets in iocp, nt_io, seh/seh32 (late threads & errors never blinded)
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt " (gle=%lu)\n", __LINE__, ##__VA_ARGS__, GetLastError()); \
        g_fails++; \
    } \
} while (0)

typedef LONG NTSTATUS;
typedef struct {
    union { NTSTATUS Status; PVOID Pointer; };
    ULONG_PTR Information;
} MY_IOSB;

typedef NTSTATUS (NTAPI *fn_NtReadFile)(
    HANDLE, HANDLE, PVOID, PVOID, MY_IOSB *, PVOID, ULONG, PLARGE_INTEGER, PULONG);
typedef NTSTATUS (NTAPI *fn_NtContinue)(PCONTEXT, BOOLEAN);

static fn_NtReadFile pNtReadFile;
static fn_NtContinue pNtContinue;

static void make_temp_dir(WCHAR *out, DWORD cap, const WCHAR *tag)
{
    WCHAR tmp[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(out, cap, L"%ls\\h13_w3c_%ls_%lu_%lu", tmp, tag, GetCurrentProcessId(), GetTickCount());
    CreateDirectoryW(out, NULL);
}

/* ================================================================ H13C-6 */

struct pipe_race_ctx {
    volatile HANDLE r_slot;
    volatile HANDLE w_slot;
    volatile LONG stop;
    volatile LONG bad_write_ok;
    volatile LONG bad_read_ok;
};

static DWORD WINAPI pipe_race_thread(LPVOID p)
{
    struct pipe_race_ctx *c = (struct pipe_race_ctx *)p;
    BYTE b = 0x5A;
    DWORD n = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        HANDLE r = c->r_slot;
        HANDLE w = c->w_slot;
        if (r && r != INVALID_HANDLE_VALUE) {
            if (WriteFile(r, &b, 1, &n, NULL)) InterlockedIncrement(&c->bad_write_ok);
        }
        if (w && w != INVALID_HANDLE_VALUE) {
            if (ReadFile(w, &b, 1, &n, NULL)) InterlockedIncrement(&c->bad_read_ok);
        }
    }
    return 0;
}

static void test_create_pipe_h13c6(void)
{
    /* 1. Empty DACL must fail with ERROR_ACCESS_DENIED, leave *r/*w untouched, leak 0 handles */
    SECURITY_DESCRIPTOR sd;
    ACL empty_acl;
    CHECK(InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION), "init sd");
    CHECK(InitializeAcl(&empty_acl, sizeof empty_acl, ACL_REVISION), "init acl");
    CHECK(SetSecurityDescriptorDacl(&sd, TRUE, &empty_acl, FALSE), "set empty dacl");
    SECURITY_ATTRIBUTES sa = { sizeof sa, &sd, TRUE };

    DWORD hc_before = 0, hc_after = 0;
    GetProcessHandleCount(GetCurrentProcess(), &hc_before);
    HANDLE sentinel = (HANDLE)(uintptr_t)0x12345;
    HANDLE r = sentinel, w = sentinel;
    SetLastError(0);
    BOOL ok = CreatePipe(&r, &w, &sa, 0);
    DWORD gle = GetLastError();
    GetProcessHandleCount(GetCurrentProcess(), &hc_after);
    CHECK(!ok && gle == ERROR_ACCESS_DENIED, "empty DACL CreatePipe ok=%d gle=%lu", (int)ok, gle);
    CHECK(r == sentinel && w == sentinel, "empty DACL touched out ptrs r=%p w=%p", r, w);
    CHECK(hc_after == hc_before, "empty DACL leaked handles %lu -> %lu", hc_before, hc_after);

    /* 2. Read-only output pointer fails with ERROR_NOACCESS and leaks 0 handles */
    HANDLE *ro_page = (HANDLE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro_page != NULL, "VirtualAlloc ro_page");
    if (ro_page) {
        DWORD oldp = 0;
        VirtualProtect(ro_page, 4096, PAGE_READONLY, &oldp);
        GetProcessHandleCount(GetCurrentProcess(), &hc_before);
        SetLastError(0);
        ok = CreatePipe(ro_page, &w, NULL, 0);
        gle = GetLastError();
        GetProcessHandleCount(GetCurrentProcess(), &hc_after);
        CHECK(!ok && gle == ERROR_NOACCESS, "ro *r ok=%d gle=%lu", (int)ok, gle);
        CHECK(hc_after == hc_before, "ro *r leaked handles %lu -> %lu", hc_before, hc_after);
        VirtualFree(ro_page, 0, MEM_RELEASE);
    }

    /* 3. Inheritable pipe: exact inherit flag and read-only / write-only access rights */
    SECURITY_ATTRIBUTES sa_inh = { sizeof sa_inh, NULL, TRUE };
    r = w = NULL;
    CHECK(CreatePipe(&r, &w, &sa_inh, 8192), "CreatePipe inh");
    if (r && w) {
        DWORD rf = 0, wf = 0;
        CHECK(GetHandleInformation(r, &rf) && (rf & HANDLE_FLAG_INHERIT), "r inherit flags=0x%lx", rf);
        CHECK(GetHandleInformation(w, &wf) && (wf & HANDLE_FLAG_INHERIT), "w inherit flags=0x%lx", wf);
        DWORD n = 0;
        BYTE ch = 'A';
        SetLastError(0);
        CHECK(!WriteFile(r, &ch, 1, &n, NULL) && GetLastError() == ERROR_ACCESS_DENIED, "WriteFile(r) must deny");
        SetLastError(0);
        CHECK(!ReadFile(w, &ch, 1, &n, NULL) && GetLastError() == ERROR_ACCESS_DENIED, "ReadFile(w) must deny");
        CHECK(WriteFile(w, "OK", 2, &n, NULL) && n == 2, "WriteFile(w)");
        char buf[4] = {0};
        CHECK(ReadFile(r, buf, 2, &n, NULL) && n == 2 && memcmp(buf, "OK", 2) == 0, "ReadFile(r)");
        CloseHandle(r);
        CloseHandle(w);
    }

    /* 4. Concurrent reader must never observe unrestricted access on newly published *r/*w */
    struct pipe_race_ctx rc;
    memset(&rc, 0, sizeof rc);
    HANDLE th = CreateThread(NULL, 0, pipe_race_thread, &rc, 0, NULL);
    CHECK(th != NULL, "CreateThread pipe_race");
    if (th) {
        for (int i = 0; i < 400; i++) {
            HANDLE pr = NULL, pw = NULL;
            if (CreatePipe((HANDLE *)&rc.r_slot, (HANDLE *)&rc.w_slot, NULL, 0)) {
                pr = rc.r_slot;
                pw = rc.w_slot;
                rc.r_slot = NULL;
                rc.w_slot = NULL;
                CloseHandle(pr);
                CloseHandle(pw);
            }
        }
        InterlockedExchange(&rc.stop, 1);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
        CHECK(rc.bad_write_ok == 0, "racer wrote to read-end %ld times", rc.bad_write_ok);
        CHECK(rc.bad_read_ok == 0, "racer read from write-end %ld times", rc.bad_read_ok);
    }
}

/* ================================================================ H13C-4 & H13C-16 (dirwatch) */

struct dw_prot_ctx {
    void *page;
    volatile LONG stop;
    volatile LONG flips;
};

static DWORD WINAPI dw_prot_thread(LPVOID p)
{
    struct dw_prot_ctx *c = (struct dw_prot_ctx *)p;
    DWORD oldp = 0;
    int i = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        DWORD prot = (i % 3 == 0) ? PAGE_NOACCESS : ((i % 3 == 1) ? PAGE_READONLY : PAGE_READWRITE);
        VirtualProtect(c->page, 4096, prot, &oldp);
        InterlockedIncrement(&c->flips);
        i++;
    }
    VirtualProtect(c->page, 4096, PAGE_READWRITE, &oldp);
    return 0;
}

static void test_dirwatch_h13c4_h13c16(void)
{
    WCHAR dir[MAX_PATH];
    make_temp_dir(dir, MAX_PATH, L"dw");
    HANDLE hDir = CreateFileW(dir, FILE_LIST_DIRECTORY,
                              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                              NULL, OPEN_EXISTING,
                              FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
    CHECK(hDir != INVALID_HANDLE_VALUE, "open dir");
    if (hDir == INVALID_HANDLE_VALUE) { RemoveDirectoryW(dir); return; }

    /* 1. Pre-signaled manual-reset event must be reset off-lock and then signaled on file creation */
    HANDLE ev = CreateEventW(NULL, TRUE, TRUE, NULL);
    BYTE buf[1024];
    OVERLAPPED ov;
    memset(&ov, 0, sizeof ov);
    ov.hEvent = ev;
    CHECK(ReadDirectoryChangesW(hDir, buf, sizeof buf, FALSE, FILE_NOTIFY_CHANGE_FILE_NAME, NULL, &ov, NULL),
          "RDCW with pre-signaled event");
    CHECK(WaitForSingleObject(ev, 0) == WAIT_TIMEOUT, "ov.hEvent must have been reset");

    WCHAR fpath[MAX_PATH];
    swprintf(fpath, MAX_PATH, L"%ls\\a.txt", dir);
    HANDLE hf = CreateFileW(fpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
    CHECK(WaitForSingleObject(ev, 3000) == WAIT_OBJECT_0, "RDCW event wait");
    DWORD got = 0;
    CHECK(GetOverlappedResult(hDir, &ov, &got, FALSE) && got > 0, "RDCW GOR got=%lu", got);

    /* 2. Concurrent VirtualProtect race on OVERLAPPED page must NOT crash or deadlock dw_lock */
    OVERLAPPED *pov = (OVERLAPPED *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pov != NULL, "VirtualAlloc pov");
    if (pov) {
        struct dw_prot_ctx pc = { pov, 0, 0 };
        HANDLE th = CreateThread(NULL, 0, dw_prot_thread, &pc, 0, NULL);
        CHECK(th != NULL, "CreateThread dw_prot");
        if (th) {
            DWORD t0 = GetTickCount();
            int iters = 0;
            while (GetTickCount() - t0 < 120 && iters < 400) {
                if (ReadDirectoryChangesW(hDir, buf, sizeof buf, FALSE, FILE_NOTIFY_CHANGE_FILE_NAME, NULL, pov, NULL)) {
                    CancelIoEx(hDir, pov);
                }
                iters++;
            }
            InterlockedExchange(&pc.stop, 1);
            WaitForSingleObject(th, 5000);
            CloseHandle(th);
        }
        /* Verify dw_lock is NOT deadlocked: a fresh RDCW still delivers a real file event */
        DWORD oldp = 0;
        VirtualProtect(pov, 4096, PAGE_READWRITE, &oldp);
        memset(pov, 0, sizeof *pov);
        ResetEvent(ev);
        pov->hEvent = ev;
        CHECK(ReadDirectoryChangesW(hDir, buf, sizeof buf, FALSE, FILE_NOTIFY_CHANGE_FILE_NAME, NULL, pov, NULL),
              "post-race RDCW");
        WCHAR fpath2[MAX_PATH];
        swprintf(fpath2, MAX_PATH, L"%ls\\b.txt", dir);
        HANDLE hf2 = CreateFileW(fpath2, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf2 != INVALID_HANDLE_VALUE) CloseHandle(hf2);
        CHECK(WaitForSingleObject(ev, 3000) == WAIT_OBJECT_0, "post-race RDCW event (dw_lock alive)");
        DeleteFileW(fpath2);
        VirtualFree(pov, 0, MEM_RELEASE);
    }

    /* 3. Multiple concurrent watches (H13C-16 instance_join_locked path) */
    HANDLE dirs[6];
    OVERLAPPED ovs[6];
    BYTE bufs[6][256];
    for (int i = 0; i < 6; i++) {
        dirs[i] = CreateFileW(dir, FILE_LIST_DIRECTORY,
                              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                              NULL, OPEN_EXISTING,
                              FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
        memset(&ovs[i], 0, sizeof ovs[i]);
        ovs[i].hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        CHECK(dirs[i] != INVALID_HANDLE_VALUE, "multi-dir %d", i);
        if (dirs[i] != INVALID_HANDLE_VALUE) {
            CHECK(ReadDirectoryChangesW(dirs[i], bufs[i], sizeof bufs[i], FALSE,
                                        FILE_NOTIFY_CHANGE_FILE_NAME, NULL, &ovs[i], NULL),
                  "multi-RDCW %d", i);
        }
    }
    WCHAR fpath3[MAX_PATH];
    swprintf(fpath3, MAX_PATH, L"%ls\\c.txt", dir);
    HANDLE hf3 = CreateFileW(fpath3, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf3 != INVALID_HANDLE_VALUE) CloseHandle(hf3);
    for (int i = 0; i < 6; i++) {
        if (dirs[i] != INVALID_HANDLE_VALUE) {
            CHECK(WaitForSingleObject(ovs[i].hEvent, 3000) == WAIT_OBJECT_0, "multi-RDCW wait %d", i);
            CloseHandle(dirs[i]);
        }
        CloseHandle(ovs[i].hEvent);
    }

    DeleteFileW(fpath);
    DeleteFileW(fpath3);
    CloseHandle(ev);
    CloseHandle(hDir);
    RemoveDirectoryW(dir);
}

/* ================================================================ H13C-11 (scatter_gather) */

static void run_sg_case(HANDLE hf, size_t pages)
{
    const size_t pg = 4096;
    const DWORD total = (DWORD)(pages * pg);
    BYTE *wmem = (BYTE *)VirtualAlloc(NULL, total, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    BYTE *rmem = (BYTE *)VirtualAlloc(NULL, total, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    FILE_SEGMENT_ELEMENT *wseg = (FILE_SEGMENT_ELEMENT *)calloc(pages + 1, sizeof *wseg);
    FILE_SEGMENT_ELEMENT *rseg = (FILE_SEGMENT_ELEMENT *)calloc(pages + 1, sizeof *rseg);
    CHECK(wmem && rmem && wseg && rseg, "sg alloc pages=%zu", pages);
    if (!wmem || !rmem || !wseg || !rseg) goto out;

    for (size_t i = 0; i < pages; i++) {
        memset(wmem + i * pg, (int)((i * 37 + 11) & 0xFF), pg);
        wseg[i].Buffer = (PVOID)(wmem + i * pg);
        /* Shuffle read pages in reverse order */
        rseg[i].Buffer = (PVOID)(rmem + (pages - 1 - i) * pg);
    }

    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    OVERLAPPED ov;
    memset(&ov, 0, sizeof ov);
    ov.hEvent = ev;
    BOOL ok = WriteFileGather(hf, wseg, total, NULL, &ov);
    CHECK(ok || GetLastError() == ERROR_IO_PENDING, "WriteFileGather pages=%zu", pages);
    DWORD got = 0;
    CHECK(GetOverlappedResult(hf, &ov, &got, TRUE) && got == total, "WFG GOR got=%lu exp=%lu", got, total);

    memset(&ov, 0, sizeof ov);
    ResetEvent(ev);
    ov.hEvent = ev;
    ok = ReadFileScatter(hf, rseg, total, NULL, &ov);
    CHECK(ok || GetLastError() == ERROR_IO_PENDING, "ReadFileScatter pages=%zu", pages);
    got = 0;
    CHECK(GetOverlappedResult(hf, &ov, &got, TRUE) && got == total, "RFS GOR got=%lu exp=%lu", got, total);

    int mismatch = 0;
    for (size_t i = 0; i < pages; i++) {
        if (memcmp(wmem + i * pg, rmem + (pages - 1 - i) * pg, pg) != 0) { mismatch = 1; break; }
    }
    CHECK(!mismatch, "sg data mismatch pages=%zu", pages);
    CloseHandle(ev);
out:
    free(wseg);
    free(rseg);
    if (wmem) VirtualFree(wmem, 0, MEM_RELEASE);
    if (rmem) VirtualFree(rmem, 0, MEM_RELEASE);
}

static void test_scatter_gather_h13c11(void)
{
    WCHAR tmp[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(path, MAX_PATH, L"%ls\\h13_w3c_sg_%lu.bin", tmp, GetCurrentProcessId());
    HANDLE hf = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                            FILE_FLAG_NO_BUFFERING | FILE_FLAG_OVERLAPPED, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "open sg file");
    if (hf == INVALID_HANDLE_VALUE) return;

    run_sg_case(hf, 4);    /* <= 64 pages: zero-heap stack path */
    run_sg_case(hf, 80);   /* > 64 pages: fallible malloc path */

    /* Huge n (16384 pages = 64 MiB) with zeroed sparse segment array -> clean ERROR_INVALID_PARAMETER */
    const size_t huge_pages = 16384;
    FILE_SEGMENT_ELEMENT *zseg = (FILE_SEGMENT_ELEMENT *)VirtualAlloc(
        NULL, huge_pages * sizeof(FILE_SEGMENT_ELEMENT), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(zseg != NULL, "VirtualAlloc zseg");
    if (zseg) {
        OVERLAPPED ov;
        memset(&ov, 0, sizeof ov);
        SetLastError(0);
        BOOL ok = ReadFileScatter(hf, zseg, (DWORD)(huge_pages * 4096), NULL, &ov);
        CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER, "huge zero zseg ok=%d gle=%lu", (int)ok, GetLastError());
        VirtualFree(zseg, 0, MEM_RELEASE);
    }

    CloseHandle(hf);
    DeleteFileW(path);
}

/* ================================================================ H13C-16 (pipe open + inherit) */

static void test_pipe_inherit_h13c16(const WCHAR *exe)
{
    WCHAR pname[128];
    swprintf(pname, 128, L"\\\\.\\pipe\\h13_w3c_pipe_%lu_%lu", GetCurrentProcessId(), GetTickCount());
    HANDLE srv = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX,
                                  PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                  2, 4096, 4096, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipeW");
    if (srv == INVALID_HANDLE_VALUE) return;

    SECURITY_ATTRIBUTES sa_inh = { sizeof sa_inh, NULL, TRUE };
    HANDLE cli = CreateFileW(pname, GENERIC_READ | GENERIC_WRITE, 0, &sa_inh, OPEN_EXISTING, 0, NULL);
    CHECK(cli != INVALID_HANDLE_VALUE, "CreateFileW pipe client");
    if (cli == INVALID_HANDLE_VALUE) { CloseHandle(srv); return; }

    /* Spawn child inheriting named pipe client handle (exercises tt_pipe_inherited) */
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    memset(&pi, 0, sizeof pi);
    si.cb = sizeof si;
    WCHAR cmd[MAX_PATH + 64];
    swprintf(cmd, MAX_PATH + 64, L"\"%ls\" --pipe-child %llu", exe, (unsigned long long)(uintptr_t)cli);
    BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcessW --pipe-child");
    if (ok) {
        char buf[16] = {0};
        DWORD got = 0;
        CHECK(ReadFile(srv, buf, 7, &got, NULL) && got == 7 && memcmp(buf, "PIPEINH", 7) == 0,
              "read inherited pipe got=%lu '%s'", got, buf);
        CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0, "pipe child wait");
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    CloseHandle(cli);
    CloseHandle(srv);
}

static int run_pipe_child(const WCHAR *hstr)
{
    unsigned long long hv = _wcstoui64(hstr, NULL, 10);
    HANDLE h = (HANDLE)(uintptr_t)hv;
    DWORD n = 0;
    return (WriteFile(h, "PIPEINH", 7, &n, NULL) && n == 7) ? 0 : 2;
}

/* ================================================================ H13C-18 (trace budgets) */

static LONG CALLBACK veh_ntcont_cb(PEXCEPTION_POINTERS ep)
{
    if (ep->ExceptionRecord->ExceptionCode == 0xE0001440u) {
        pNtContinue(ep->ContextRecord, FALSE);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static __attribute__((noinline)) void do_veh_ntcontinue_once(void)
{
    RaiseException(0xE0001440u, 0, 0, NULL);
}

struct trace_worker_args {
    HANDLE hFile;
    HANDLE hIocp;
    int ov_iters;
    int nt_iters;
    int veh_iters;
    ULONG_PTR nt_ctx_tag;
    int do_errors;
};

static DWORD WINAPI trace_worker(LPVOID p)
{
    struct trace_worker_args *a = (struct trace_worker_args *)p;
    BYTE buf[16];
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);

    /* 1. ov_result_diag: completed overlapped ReadFile + GetOverlappedResult(..., TRUE) */
    for (int i = 0; i < a->ov_iters; i++) {
        OVERLAPPED ov;
        memset(&ov, 0, sizeof ov);
        ResetEvent(ev);
        ov.hEvent = (HANDLE)((uintptr_t)ev | 1u); /* suppress IOCP packet on ov_res test */
        DWORD got = 0;
        ReadFile(a->hFile, buf, 4, NULL, &ov);
        GetOverlappedResult(a->hFile, &ov, &got, TRUE);
    }
    if (a->do_errors) {
        /* Poll cap check + EOF error AFTER exhausting normal 256 cap */
        OVERLAPPED ov;
        memset(&ov, 0, sizeof ov);
        ResetEvent(ev);
        ov.Offset = 4096; /* past EOF on 16-byte file */
        ov.hEvent = (HANDLE)((uintptr_t)ev | 1u);
        DWORD got = 0;
        ReadFile(a->hFile, buf, 4, NULL, &ov);
        GetOverlappedResult(a->hFile, &ov, &got, TRUE); /* fails with ERROR_HANDLE_EOF (38) */
    }

    /* 2. trace_nt_io_done: NtReadFile on IOCP-associated overlapped file */
    for (int i = 0; i < a->nt_iters; i++) {
        MY_IOSB iosb = { { 0 }, 0 };
        LARGE_INTEGER off;
        off.QuadPart = 0;
        NTSTATUS st = pNtReadFile(a->hFile, NULL, NULL, (PVOID)a->nt_ctx_tag, &iosb, buf, 4, &off, NULL);
        if (st == 0 || st == 0x103) {
            DWORD bytes = 0;
            ULONG_PTR key = 0;
            LPOVERLAPPED ovp = NULL;
            GetQueuedCompletionStatus(a->hIocp, &bytes, &key, &ovp, 2000);
        }
    }
    if (a->do_errors) {
        /* EOF NtReadFile AFTER exhausting normal 256 cap: st = STATUS_END_OF_FILE (0xC0000011) */
        MY_IOSB iosb = { { 0 }, 0 };
        LARGE_INTEGER off;
        off.QuadPart = 4096;
        NTSTATUS st = pNtReadFile(a->hFile, NULL, NULL, (PVOID)(uintptr_t)0x33330u, &iosb, buf, 4, &off, NULL);
        if (st == 0x103) {
            DWORD bytes = 0;
            ULONG_PTR key = 0;
            LPOVERLAPPED ovp = NULL;
            GetQueuedCompletionStatus(a->hIocp, &bytes, &key, &ovp, 2000);
        }
    }

    /* 3. VEH -> NtContinue trace */
    for (int i = 0; i < a->veh_iters; i++) {
        do_veh_ntcontinue_once();
    }

    CloseHandle(ev);
    return 0;
}

static int run_trace_child(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    pNtReadFile = (fn_NtReadFile)(void *)GetProcAddress(nt, "NtReadFile");
    pNtContinue = (fn_NtContinue)(void *)GetProcAddress(nt, "NtContinue");
    if (!pNtReadFile || !pNtContinue) return 10;

    WCHAR tmp[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(path, MAX_PATH, L"%ls\\h13_w3c_tr_%lu.bin", tmp, GetCurrentProcessId());
    HANDLE hw = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hw == INVALID_HANDLE_VALUE) return 11;
    DWORD wn = 0;
    WriteFile(hw, "0123456789abcdef", 16, &wn, NULL);
    CloseHandle(hw);

    HANDLE hf = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                            FILE_FLAG_OVERLAPPED, NULL);
    if (hf == INVALID_HANDLE_VALUE) { DeleteFileW(path); return 12; }
    HANDLE iocp = CreateIoCompletionPort(hf, NULL, 0x42, 1);
    if (!iocp) { CloseHandle(hf); DeleteFileW(path); return 13; }

    PVOID vh = AddVectoredExceptionHandler(1, veh_ntcont_cb);

    /* Thread 1 exhausts old global caps (256 ov_res, 256 nt_io_done, 16 VEH-NtContinue) + triggers errors */
    struct trace_worker_args a1 = { hf, iocp, 265, 265, 20, (ULONG_PTR)0x11110u, 1 };
    HANDLE t1 = CreateThread(NULL, 0, trace_worker, &a1, 0, NULL);
    if (t1) { WaitForSingleObject(t1, 10000); CloseHandle(t1); }

    /* Thread 2 (late thread) must still get its own per-thread budgets! */
    struct trace_worker_args a2 = { hf, iocp, 4, 3, 4, (ULONG_PTR)0x22220u, 0 };
    HANDLE t2 = CreateThread(NULL, 0, trace_worker, &a2, 0, NULL);
    if (t2) { WaitForSingleObject(t2, 10000); CloseHandle(t2); }

    if (vh) RemoveVectoredExceptionHandler(vh);
    CloseHandle(iocp);
    CloseHandle(hf);
    DeleteFileW(path);
    return 0;
}

static int count_substr(const char *hay, const char *needle)
{
    int n = 0;
    size_t nl = strlen(needle);
    const char *p = hay;
    while ((p = strstr(p, needle)) != NULL) { n++; p += nl; }
    return n;
}

static void test_trace_budgets_h13c18(const WCHAR *log_path)
{
    if (!log_path || !log_path[0]) {
        CHECK(0, "H13C-18 missing trace log path arg");
        return;
    }
    HANDLE hf = CreateFileW(log_path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "open trace log");
    if (hf == INVALID_HANDLE_VALUE) return;
    DWORD fsz = GetFileSize(hf, NULL);
    CHECK(fsz > 0 && fsz < 32 * 1024 * 1024, "trace log size=%lu", fsz);
    char *logbuf = (char *)malloc((size_t)fsz + 1);
    CHECK(logbuf != NULL, "malloc logbuf");
    if (logbuf) {
        DWORD got = 0;
        CHECK(ReadFile(hf, logbuf, fsz, &got, NULL) && got == fsz, "read trace log got=%lu exp=%lu", got, fsz);
        logbuf[got] = 0;
        int ov_n = count_substr(logbuf, "ov_res:");
        int ov_eof = (strstr(logbuf, "ov_res:") != NULL && strstr(logbuf, "gle=38") != NULL);
        int nt_t2 = (strstr(logbuf, "ctx=0x22220") != NULL);
        int nt_eof = (strstr(logbuf, "ctx=0x33330") != NULL);
        int veh_n = count_substr(logbuf, "VEH-NtContinue");
        CHECK(ov_n >= 260, "H13C-18 ov_res count=%d (expected >=260: per-thread + error)", ov_n);
        CHECK(ov_eof, "H13C-18 ov_res missed post-cap EOF error (gle=38)");
        CHECK(nt_t2, "H13C-18 nt_io_done blinded late thread (ctx=0x22220 missing)");
        CHECK(nt_eof, "H13C-18 nt_io_done missed post-cap EOF error (ctx=0x33330 missing)");
        CHECK(veh_n >= 20, "H13C-18 VEH-NtContinue count=%d (expected >=20: 16 from T1 + 4 from T2)", veh_n);
        free(logbuf);
    }
    CloseHandle(hf);
}

int main(void)
{
    int argc = 0;
    LPWSTR *argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    const WCHAR *log_arg = NULL;
    if (argv && argc >= 2) {
        if (wcscmp(argv[1], L"--trace-child") == 0) {
            int rc = run_trace_child();
            LocalFree(argv);
            return rc;
        }
        if (wcscmp(argv[1], L"--pipe-child") == 0 && argc >= 3) {
            int rc = run_pipe_child(argv[2]);
            LocalFree(argv);
            return rc;
        }
        log_arg = argv[1];
    }
    WCHAR exe[MAX_PATH];
    GetModuleFileNameW(NULL, exe, MAX_PATH);

    test_create_pipe_h13c6();
    test_dirwatch_h13c4_h13c16();
    test_scatter_gather_h13c11();
    test_pipe_inherit_h13c16(exe);
    test_trace_budgets_h13c18(log_arg);
    if (argv) LocalFree(argv);

    if (g_fails) {
        printf("TEST_H13_W3C_FILE_IO_1440 FAIL (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_H13_W3C_FILE_IO_1440 OK\n");
    return 0;
}
