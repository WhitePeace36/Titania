/* Pre-Hunt-9 P2 Batch 5 regression test (E-F remainder + E-G remainder):
 *   ef_real  <dir>       Real RLIMIT_FSIZE (4 GiB) + /dev/full + FIFO EFAULT (no LD_PRELOAD):
 *                        NtWriteFileGather (total==0 & total>0), NtWriteFile, overlapped WriteFile, FIFO EFAULT
 *   ef_iocp  <fifo>      With ef_eg_faults.so: iocp.cpp errno_status(ENOSPC/EDQUOT/EFBIG) immediate & pended,
 *                        NtWriteFileGather EDQUOT (total==0 & total>0) and EIO
 *   eg_real  <dir>       Real CreateProcessW & NtCreateUserProcess errors (no LD_PRELOAD):
 *                        E2BIG (140 KiB PROTON_EAC_RUNTIME), EACCES (cwd/dir/file), ENAMETOOLONG, BAD_EXE_FORMAT, EMFILE
 *   eg_fault             With ef_eg_faults.so: posix_spawn ENOMEM/EAGAIN/EMFILE/ENOEXEC/E2BIG/EACCES/ENOENT
 *                        through both CreateProcessW and NtCreateUserProcess */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fflush(stdout); \
        g_fails++; \
    } \
} while (0)

#define NT(name) ((void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), name))
#define X64 (sizeof(void *) == 8)

typedef union { ULONGLONG Buffer; ULONGLONG Alignment; } FILE_SEG_ELEM;
typedef NTSTATUS (WINAPI *pNtWriteFile_t)(HANDLE, HANDLE, PVOID, PVOID, PIO_STATUS_BLOCK, const void *, ULONG, PLARGE_INTEGER, PULONG);
typedef NTSTATUS (WINAPI *pNtWriteFileGather_t)(HANDLE, HANDLE, PVOID, PVOID, PIO_STATUS_BLOCK, FILE_SEG_ELEM *, ULONG, PLARGE_INTEGER, PULONG);
typedef NTSTATUS (WINAPI *pRtlCreateProcessParametersEx_t)(void **, UNICODE_STRING *, UNICODE_STRING *, UNICODE_STRING *, UNICODE_STRING *, void *, UNICODE_STRING *, UNICODE_STRING *, UNICODE_STRING *, UNICODE_STRING *, ULONG);
typedef NTSTATUS (WINAPI *pRtlDestroyProcessParameters_t)(void *);
typedef NTSTATUS (WINAPI *pNtCreateUserProcess_t)(HANDLE *, HANDLE *, ULONG, ULONG, void *, void *, ULONG, ULONG, void *, void *, void *);

typedef struct { ULONG_PTR attribute; SIZE_T size; const void *value; SIZE_T *ret; } ps_attr_t;

static NTSTATUS nt_spawn_with_env(const WCHAR *win_exe, void *env_block)
{
    pRtlCreateProcessParametersEx_t pParams = (pRtlCreateProcessParametersEx_t)NT("RtlCreateProcessParametersEx");
    pRtlDestroyProcessParameters_t pDestroy = (pRtlDestroyProcessParameters_t)NT("RtlDestroyProcessParameters");
    pNtCreateUserProcess_t pStart = (pNtCreateUserProcess_t)NT("NtCreateUserProcess");
    WCHAR nt_path[MAX_PATH + 8], cmd[MAX_PATH + 16];
    UNICODE_STRING img, dos, cmd_us;
    void *pp = NULL;
    swprintf(nt_path, MAX_PATH + 8, L"\\??\\%ls", win_exe);
    swprintf(cmd, MAX_PATH + 16, L"\"%ls\" child", win_exe);
    img.Buffer = nt_path; img.Length = (USHORT)(2 * wcslen(nt_path)); img.MaximumLength = img.Length + 2;
    dos.Buffer = nt_path + 4; dos.Length = img.Length - 8; dos.MaximumLength = img.Length - 6;
    cmd_us.Buffer = cmd; cmd_us.Length = (USHORT)(2 * wcslen(cmd)); cmd_us.MaximumLength = cmd_us.Length + 2;
    NTSTATUS st = pParams(&pp, &dos, NULL, NULL, &cmd_us, env_block, NULL, NULL, NULL, NULL, 1);
    if (st != 0) return st;
    struct { SIZE_T total; ps_attr_t a[1]; } al = {
        sizeof(SIZE_T) + sizeof(ps_attr_t),
        { { 0x20005u /* PS_ATTRIBUTE_IMAGE_NAME */, img.Length, img.Buffer, NULL } }
    };
    ULONGLONG info[12] = { X64 ? 0x58 : 0x48 };
    HANDLE hp = NULL, ht = NULL;
    st = pStart(&hp, &ht, MAXIMUM_ALLOWED, MAXIMUM_ALLOWED, NULL, NULL, 0, 0, pp, info, &al);
    pDestroy(pp);
    if (st == 0) {
        TerminateProcess(hp, 0);
        WaitForSingleObject(hp, 5000);
        CloseHandle(ht);
        CloseHandle(hp);
    }
    return st;
}

static WCHAR *make_env_var(const WCHAR *name, const WCHAR *val)
{
    size_t nlen = wcslen(name), vlen = wcslen(val);
    WCHAR *b = (WCHAR *)malloc((nlen + 1 + vlen + 2) * sizeof(WCHAR));
    if (!b) return NULL;
    memcpy(b, name, nlen * sizeof(WCHAR));
    b[nlen] = L'=';
    memcpy(b + nlen + 1, val, vlen * sizeof(WCHAR));
    b[nlen + 1 + vlen] = 0;
    b[nlen + 1 + vlen + 1] = 0;
    return b;
}

/* ---- ef_real: real RLIMIT_FSIZE=4GiB + /dev/full + FIFO EFAULT ---- */
struct fifo_writer_arg { char path[MAX_PATH]; HANDLE ready; };
static DWORD WINAPI fifo_writer_thread(void *p)
{
    struct fifo_writer_arg *a = (struct fifo_writer_arg *)p;
    HANDLE w = CreateFileA(a->path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (w != INVALID_HANDLE_VALUE) {
        WaitForSingleObject(a->ready, 5000);
        DWORD wr = 0;
        WriteFile(w, "ABCD", 4, &wr, NULL);
        CloseHandle(w);
    }
    return 0;
}

static void test_ef_real(const char *dir, const char *fifo_path)
{
    pNtWriteFile_t pNtWriteFile = (pNtWriteFile_t)NT("NtWriteFile");
    pNtWriteFileGather_t pNtWriteFileGather = (pNtWriteFileGather_t)NT("NtWriteFileGather");
    const ULONGLONG LIM = 4ULL * 1024ULL * 1024ULL * 1024ULL; /* 4 GiB prlimit --fsize */

    char fpath[MAX_PATH];
    snprintf(fpath, sizeof fpath, "%s\\fsize.bin", dir);

    /* 1. NtWriteFileGather: EFBIG at total==0 (offset == 4 GiB) -> STATUS_DISK_FULL (0xC000007F) */
    HANDLE h = CreateFileA(fpath, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, CREATE_ALWAYS, FILE_FLAG_OVERLAPPED | FILE_FLAG_NO_BUFFERING | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "open fsize.bin err=%lu", GetLastError());
    if (h != INVALID_HANDLE_VALUE) {
        BYTE *pg = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(pg != NULL, "VirtualAlloc");
        if (pg) {
            memset(pg, 0x5A, 8192);
            FILE_SEG_ELEM segs[3] = { { (ULONGLONG)(uintptr_t)pg }, { (ULONGLONG)(uintptr_t)(pg + 4096) }, { 0 } };
            IO_STATUS_BLOCK iosb;
            LARGE_INTEGER off;

            memset(&iosb, 0, sizeof iosb);
            off.QuadPart = (LONGLONG)LIM;
            NTSTATUS st = pNtWriteFileGather(h, NULL, NULL, NULL, &iosb, segs, 4096, &off, NULL);
            CHECK((ULONG)st == 0xC000007Fu, "NtWriteFileGather EFBIG(total==0): got 0x%08lx want 0xC000007F", (unsigned long)st);

            /* 2. NtWriteFileGather: EFBIG at total>0 (straddling 4 GiB: first page succeeds, second hits EFBIG) */
            memset(&iosb, 0, sizeof iosb);
            off.QuadPart = (LONGLONG)(LIM - 4096);
            st = pNtWriteFileGather(h, NULL, NULL, NULL, &iosb, segs, 8192, &off, NULL);
            CHECK((ULONG)st == 0xC000007Fu, "NtWriteFileGather EFBIG(total>0): got 0x%08lx want 0xC000007F", (unsigned long)st);

            /* 3. NtWriteFile at 4 GiB (EFBIG) -> STATUS_DISK_FULL */
            HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
            memset(&iosb, 0, sizeof iosb);
            off.QuadPart = (LONGLONG)LIM;
            st = pNtWriteFile(h, ev, NULL, NULL, &iosb, pg, 4096, &off, NULL);
            if (st == STATUS_PENDING) {
                WaitForSingleObject(ev, 5000);
                st = iosb.Status;
            }
            CHECK((ULONG)st == 0xC000007Fu, "NtWriteFile EFBIG: got 0x%08lx want 0xC000007F", (unsigned long)st);
            CloseHandle(ev);

            /* 4. Overlapped WriteFile at 4 GiB (EFBIG) -> ERROR_DISK_FULL (112) & STATUS_DISK_FULL */
            OVERLAPPED ov;
            memset(&ov, 0, sizeof ov);
            ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
            ov.Offset = (DWORD)(LIM & 0xFFFFFFFFu);
            ov.OffsetHigh = (DWORD)(LIM >> 32);
            DWORD wr = 0;
            BOOL ok = WriteFile(h, pg, 4096, &wr, &ov);
            DWORD err = ok ? 0 : GetLastError();
            if (!ok && err == ERROR_IO_PENDING) {
                ok = GetOverlappedResult(h, &ov, &wr, TRUE);
                err = ok ? 0 : GetLastError();
                CHECK((ULONG)ov.Internal == 0xC000007Fu, "WriteFile EFBIG ov.Internal=0x%08lx want 0xC000007F", (unsigned long)ov.Internal);
            }
            CHECK(!ok && err == ERROR_DISK_FULL, "WriteFile EFBIG: ok=%d err=%lu want 112", ok, err);
            CloseHandle(ov.hEvent);
            VirtualFree(pg, 0, MEM_RELEASE);
        }
        CloseHandle(h);
    }

    /* 5. NtWriteFile on /dev/full (ENOSPC) -> STATUS_DISK_FULL */
    HANDLE df = CreateFileA("Z:\\dev\\full", GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(df != INVALID_HANDLE_VALUE, "open Z:\\dev\\full err=%lu", GetLastError());
    if (df != INVALID_HANDLE_VALUE) {
        HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        IO_STATUS_BLOCK iosb;
        memset(&iosb, 0, sizeof iosb);
        LARGE_INTEGER off;
        off.QuadPart = 0;
        NTSTATUS st = pNtWriteFile(df, ev, NULL, NULL, &iosb, "x", 1, &off, NULL);
        if (st == STATUS_PENDING) {
            WaitForSingleObject(ev, 5000);
            st = iosb.Status;
        }
        CHECK((ULONG)st == 0xC000007Fu, "NtWriteFile /dev/full: got 0x%08lx want 0xC000007F", (unsigned long)st);
        CloseHandle(ev);
        CloseHandle(df);
    }

    /* 6. Real FIFO overlapped ReadFile + VirtualProtect(PAGE_READONLY) -> iocp.cpp errno_status(EFAULT) -> 998 / 0xC0000005 */
    struct fifo_writer_arg wa;
    snprintf(wa.path, sizeof wa.path, "%s", fifo_path);
    wa.ready = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE wt = CreateThread(NULL, 0, fifo_writer_thread, &wa, 0, NULL);
    HANDLE rd = CreateFileA(fifo_path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(rd != INVALID_HANDLE_VALUE, "open FIFO read err=%lu", GetLastError());
    if (rd != INVALID_HANDLE_VALUE) {
        BYTE *ro = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(ro != NULL, "VirtualAlloc ro");
        if (ro) {
            OVERLAPPED ov;
            memset(&ov, 0, sizeof ov);
            ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
            DWORD got = 0;
            BOOL ok = ReadFile(rd, ro, 4, &got, &ov);
            DWORD err = ok ? 0 : GetLastError();
            CHECK(!ok && err == ERROR_IO_PENDING, "FIFO ReadFile should pend: ok=%d err=%lu", ok, err);
            if (!ok && err == ERROR_IO_PENDING) {
                DWORD oldp = 0;
                CHECK(VirtualProtect(ro, 4096, PAGE_READONLY, &oldp), "VirtualProtect RO");
                SetEvent(wa.ready);
                ok = GetOverlappedResult(rd, &ov, &got, TRUE);
                err = ok ? 0 : GetLastError();
                CHECK(!ok && err == ERROR_NOACCESS, "FIFO EFAULT err=%lu want 998", err);
                CHECK((ULONG)ov.Internal == 0xC0000005u, "FIFO EFAULT ov.Internal=0x%08lx want 0xC0000005", (unsigned long)ov.Internal);
            } else {
                SetEvent(wa.ready);
            }
            CloseHandle(ov.hEvent);
            VirtualFree(ro, 0, MEM_RELEASE);
        }
        CloseHandle(rd);
    } else {
        SetEvent(wa.ready);
    }
    if (wt) { WaitForSingleObject(wt, 5000); CloseHandle(wt); }
    CloseHandle(wa.ready);
}

/* ---- ef_iocp: with ef_eg_faults.so, hit iocp.cpp:1802 errno_status(ENOSPC/EDQUOT/EFBIG) & NtWriteFileGather EDQUOT/EIO ---- */
struct fifo_drain_arg { HANDLE rd; HANDLE go; DWORD target; };
static DWORD WINAPI fifo_drain_thread(void *p)
{
    struct fifo_drain_arg *a = (struct fifo_drain_arg *)p;
    WaitForSingleObject(a->go, 5000);
    BYTE tmp[4096];
    DWORD total = 0, got = 0;
    while (total < a->target && ReadFile(a->rd, tmp, sizeof tmp, &got, NULL) && got > 0)
        total += got;
    return 0;
}

static void test_ef_iocp(const char *dir, const char *fifo_path)
{
    pNtWriteFileGather_t pNtWriteFileGather = (pNtWriteFileGather_t)NT("NtWriteFileGather");
    static const char *const disk_tags[3] = { "TT_EFEG_ENOSPC__", "TT_EFEG_EDQUOT__", "TT_EFEG_EFBIG___" };

    /* Open FIFO with GENERIC_READ|GENERIC_WRITE first so O_RDWR never blocks waiting for a peer,
     * then open an overlapped write handle on the same FIFO (non-seekable -> tt_async_io -> iocp.cpp:1802). */
    HANDLE rd = CreateFileA(fifo_path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, OPEN_EXISTING, 0, NULL);
    HANDLE wr = CreateFileA(fifo_path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(rd != INVALID_HANDLE_VALUE && wr != INVALID_HANDLE_VALUE, "open FIFO r=%p w=%p err=%lu", rd, wr, GetLastError());
    if (rd != INVALID_HANDLE_VALUE && wr != INVALID_HANDLE_VALUE) {
        /* 1. Immediate nb_transfer error path in iocp.cpp for ENOSPC, EDQUOT, EFBIG */
        for (int i = 0; i < 3; i++) {
            OVERLAPPED ov;
            memset(&ov, 0, sizeof ov);
            ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
            DWORD n = 0;
            BOOL ok = WriteFile(wr, disk_tags[i], 16, &n, &ov);
            DWORD err = ok ? 0 : GetLastError();
            if (!ok && err == ERROR_IO_PENDING) {
                ok = GetOverlappedResult(wr, &ov, &n, TRUE);
                err = ok ? 0 : GetLastError();
                CHECK((ULONG)ov.Internal == 0xC000007Fu, "iocp imm %s ov.Internal=0x%08lx want 0xC000007F", disk_tags[i], (unsigned long)ov.Internal);
            }
            CHECK(!ok && err == ERROR_DISK_FULL, "iocp imm %s: ok=%d err=%lu want 112", disk_tags[i], ok, err);
            CloseHandle(ov.hEvent);
        }

        /* 2. Pended worker/uring_ready error path in iocp.cpp: fill pipe buffer in 4 KiB (PIPE_BUF) chunks so write pends */
        BYTE fill[4096];
        memset(fill, 0x33, sizeof fill);
        OVERLAPPED fill_ov;
        memset(&fill_ov, 0, sizeof fill_ov);
        fill_ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        DWORD filled_bytes = 0;
        int filled = 0;
        for (int k = 0; k < 64; k++) {
            DWORD n = 0;
            BOOL ok = WriteFile(wr, fill, sizeof fill, &n, &fill_ov);
            if (!ok && GetLastError() == ERROR_IO_PENDING) { filled = 1; break; }
            if (!ok) break;
            filled_bytes += n;
        }
        CHECK(filled == 1, "FIFO did not fill/pend");
        if (filled) {
            OVERLAPPED ov;
            memset(&ov, 0, sizeof ov);
            ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
            DWORD n = 0;
            BOOL ok = WriteFile(wr, disk_tags[1], 16, &n, &ov);
            DWORD err = ok ? 0 : GetLastError();
            CHECK(!ok && err == ERROR_IO_PENDING, "iocp pend write should pend: ok=%d err=%lu", ok, err);
            struct fifo_drain_arg da = { rd, CreateEventA(NULL, TRUE, FALSE, NULL), filled_bytes + sizeof fill };
            HANDLE dt = CreateThread(NULL, 0, fifo_drain_thread, &da, 0, NULL);
            SetEvent(da.go);
            DWORD got_fill = 0;
            GetOverlappedResult(wr, &fill_ov, &got_fill, TRUE);
            ok = GetOverlappedResult(wr, &ov, &n, TRUE);
            err = ok ? 0 : GetLastError();
            CHECK(!ok && err == ERROR_DISK_FULL, "iocp pend EDQUOT: ok=%d err=%lu want 112", ok, err);
            CHECK((ULONG)ov.Internal == 0xC000007Fu, "iocp pend EDQUOT ov.Internal=0x%08lx want 0xC000007F", (unsigned long)ov.Internal);
            if (dt) { WaitForSingleObject(dt, 5000); CloseHandle(dt); }
            CloseHandle(da.go);
            CloseHandle(ov.hEvent);
        }
        CloseHandle(fill_ov.hEvent);
    }
    if (wr != INVALID_HANDLE_VALUE) CloseHandle(wr);
    if (rd != INVALID_HANDLE_VALUE) CloseHandle(rd);

    /* 3. NtWriteFileGather: EDQUOT (total==0 & total>0 across 65 pages) and EIO -> STATUS_IO_DEVICE_ERROR */
    char fpath[MAX_PATH];
    snprintf(fpath, sizeof fpath, "%s\\gather_edquot.bin", dir);
    HANDLE f = CreateFileA(fpath, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, CREATE_ALWAYS, FILE_FLAG_OVERLAPPED | FILE_FLAG_NO_BUFFERING | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "open gather_edquot.bin err=%lu", GetLastError());
    if (f != INVALID_HANDLE_VALUE) {
        BYTE *pg = (BYTE *)VirtualAlloc(NULL, 4096 * 2, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(pg != NULL, "VirtualAlloc");
        if (pg) {
            BYTE *zero_pg = pg;
            BYTE *tag_pg = pg + 4096;
            IO_STATUS_BLOCK iosb;
            LARGE_INTEGER off;

            /* total == 0, EDQUOT */
            memcpy(tag_pg, "TT_EFEG_EDQUOT__", 16);
            FILE_SEG_ELEM s1[2] = { { (ULONGLONG)(uintptr_t)tag_pg }, { 0 } };
            off.QuadPart = 0;
            NTSTATUS st = pNtWriteFileGather(f, NULL, NULL, NULL, &iosb, s1, 4096, &off, NULL);
            CHECK((ULONG)st == 0xC000007Fu, "NtWriteFileGather EDQUOT(total==0): got 0x%08lx want 0xC000007F", (unsigned long)st);

            /* total > 0 (64 normal pages + 65th tagged EDQUOT page) */
            FILE_SEG_ELEM s65[66];
            for (int i = 0; i < 64; i++) s65[i].Buffer = (ULONGLONG)(uintptr_t)zero_pg;
            s65[64].Buffer = (ULONGLONG)(uintptr_t)tag_pg;
            s65[65].Buffer = 0;
            off.QuadPart = 0;
            st = pNtWriteFileGather(f, NULL, NULL, NULL, &iosb, s65, 65 * 4096, &off, NULL);
            CHECK((ULONG)st == 0xC000007Fu, "NtWriteFileGather EDQUOT(total>0): got 0x%08lx want 0xC000007F", (unsigned long)st);

            /* total == 0, EIO -> STATUS_IO_DEVICE_ERROR (0xC0000185) */
            memcpy(tag_pg, "TT_EFEG_EIO_____", 16);
            off.QuadPart = 0;
            st = pNtWriteFileGather(f, NULL, NULL, NULL, &iosb, s1, 4096, &off, NULL);
            CHECK((ULONG)st == 0xC0000185u, "NtWriteFileGather EIO: got 0x%08lx want 0xC0000185", (unsigned long)st);

            VirtualFree(pg, 0, MEM_RELEASE);
        }
        CloseHandle(f);
    }
}

/* ---- eg_real: real CreateProcessW & NtCreateUserProcess errors (no LD_PRELOAD) ---- */
static void test_eg_real(const WCHAR *dir)
{
    WCHAR self[MAX_PATH];
    GetModuleFileNameW(NULL, self, MAX_PATH);
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;

    /* 1. Real E2BIG from posix_spawn: 140 KiB PROTON_EAC_RUNTIME (> Linux MAX_ARG_STRLEN 128 KiB) */
    WCHAR *big_val = (WCHAR *)malloc(140001 * sizeof(WCHAR));
    CHECK(big_val != NULL, "malloc big_val");
    if (big_val) {
        for (int i = 0; i < 140000; i++) big_val[i] = L'A';
        big_val[140000] = 0;
        WCHAR *env = make_env_var(L"PROTON_EAC_RUNTIME", big_val);
        CHECK(env != NULL, "make_env_var big");
        if (env) {
            memset(&si, 0, sizeof si); si.cb = sizeof si;
            memset(&pi, 0, sizeof pi);
            WCHAR cmd[MAX_PATH + 16];
            swprintf(cmd, MAX_PATH + 16, L"\"%ls\" child", self);
            SetLastError(0);
            BOOL ok = CreateProcessW(self, cmd, NULL, NULL, FALSE, CREATE_UNICODE_ENVIRONMENT, env, NULL, &si, &pi);
            DWORD err = ok ? 0 : GetLastError();
            if (ok) { TerminateProcess(pi.hProcess, 0); CloseHandle(pi.hThread); CloseHandle(pi.hProcess); }
            CHECK(!ok && err == ERROR_FILENAME_EXCED_RANGE, "CreateProcessW E2BIG: ok=%d err=%lu want 206", ok, err);

            NTSTATUS st = nt_spawn_with_env(self, env);
            CHECK((ULONG)st == 0xC0000106u, "NtCreateUserProcess E2BIG: got 0x%08lx want 0xC0000106", (unsigned long)st);
            free(env);
        }
        free(big_val);
    }

    /* 2. Real EACCES from posix_spawn chdir: lpCurrentDirectory is chmod 0444 (stat ok, chdir EACCES) */
    {
        WCHAR ro_dir[MAX_PATH], cmd[MAX_PATH + 16];
        swprintf(ro_dir, MAX_PATH, L"%ls\\nox_dir", dir);
        swprintf(cmd, MAX_PATH + 16, L"\"%ls\" child", self);
        memset(&si, 0, sizeof si); si.cb = sizeof si;
        memset(&pi, 0, sizeof pi);
        SetLastError(0);
        BOOL ok = CreateProcessW(self, cmd, NULL, NULL, FALSE, 0, NULL, ro_dir, &si, &pi);
        DWORD err = ok ? 0 : GetLastError();
        if (ok) { TerminateProcess(pi.hProcess, 0); CloseHandle(pi.hThread); CloseHandle(pi.hProcess); }
        CHECK(!ok && err == ERROR_ACCESS_DENIED, "CreateProcessW chdir EACCES: ok=%d err=%lu want 5", ok, err);
    }

    /* 3. Real EACCES from exists_file: exe inside chmod 000 dir */
    {
        WCHAR denied_exe[MAX_PATH];
        swprintf(denied_exe, MAX_PATH, L"%ls\\noaccess_dir\\prog.exe", dir);
        memset(&si, 0, sizeof si); si.cb = sizeof si;
        memset(&pi, 0, sizeof pi);
        SetLastError(0);
        BOOL ok = CreateProcessW(denied_exe, NULL, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
        DWORD err = ok ? 0 : GetLastError();
        if (ok) { TerminateProcess(pi.hProcess, 0); CloseHandle(pi.hThread); CloseHandle(pi.hProcess); }
        CHECK(!ok && err == ERROR_ACCESS_DENIED, "CreateProcessW noaccess_dir EACCES: ok=%d err=%lu want 5", ok, err);
    }

    /* 4. Real ENAMETOOLONG from exists_file: 300-char filename component (app, unquoted first token)
     *    and unquoted cmdline with missing exe + 300-char args must still return ERROR_FILE_NOT_FOUND */
    {
        WCHAR long_exe[MAX_PATH + 360];
        int n = swprintf(long_exe, MAX_PATH + 360, L"%ls\\", dir);
        for (int i = 0; i < 300; i++) long_exe[n + i] = L'x';
        wcscpy(long_exe + n + 300, L".exe");
        memset(&si, 0, sizeof si); si.cb = sizeof si;
        memset(&pi, 0, sizeof pi);
        SetLastError(0);
        BOOL ok = CreateProcessW(long_exe, NULL, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
        DWORD err = ok ? 0 : GetLastError();
        if (ok) { TerminateProcess(pi.hProcess, 0); CloseHandle(pi.hThread); CloseHandle(pi.hProcess); }
        CHECK(!ok && err == ERROR_FILENAME_EXCED_RANGE, "CreateProcessW ENAMETOOLONG: ok=%d err=%lu want 206", ok, err);

        /* Unquoted cmdline first token >255B -> 206 */
        wcscat(long_exe, L" arg");
        memset(&si, 0, sizeof si); si.cb = sizeof si;
        memset(&pi, 0, sizeof pi);
        SetLastError(0);
        ok = CreateProcessW(NULL, long_exe, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
        err = ok ? 0 : GetLastError();
        if (ok) { TerminateProcess(pi.hProcess, 0); CloseHandle(pi.hThread); CloseHandle(pi.hProcess); }
        CHECK(!ok && err == ERROR_FILENAME_EXCED_RANGE, "CreateProcessW cmdline first-tok ENAMETOOLONG: ok=%d err=%lu want 206", ok, err);

        /* Unquoted cmdline missing exe + 300-char args -> ERROR_FILE_NOT_FOUND (2), not 206 */
        n = swprintf(long_exe, MAX_PATH + 360, L"%ls\\missing_exe_1440.exe ", dir);
        for (int i = 0; i < 300; i++) long_exe[n + i] = L'a';
        long_exe[n + 300] = 0;
        memset(&si, 0, sizeof si); si.cb = sizeof si;
        memset(&pi, 0, sizeof pi);
        SetLastError(0);
        ok = CreateProcessW(NULL, long_exe, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
        err = ok ? 0 : GetLastError();
        if (ok) { TerminateProcess(pi.hProcess, 0); CloseHandle(pi.hThread); CloseHandle(pi.hProcess); }
        CHECK(!ok && err == ERROR_FILE_NOT_FOUND, "CreateProcessW missing + long args: ok=%d err=%lu want 2", ok, err);
    }

    /* 5. Real EACCES on chmod 000 exe & ERROR_BAD_EXE_FORMAT on non-PE .bin */
    {
        WCHAR p[MAX_PATH];
        swprintf(p, MAX_PATH, L"%ls\\unreadable.exe", dir);
        memset(&si, 0, sizeof si); si.cb = sizeof si;
        memset(&pi, 0, sizeof pi);
        BOOL ok = CreateProcessW(p, NULL, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
        DWORD err = ok ? 0 : GetLastError();
        if (ok) { TerminateProcess(pi.hProcess, 0); CloseHandle(pi.hThread); CloseHandle(pi.hProcess); }
        CHECK(!ok && err == ERROR_ACCESS_DENIED, "CreateProcessW chmod 000 exe: ok=%d err=%lu want 5", ok, err);

        swprintf(p, MAX_PATH, L"%ls\\bad.bin", dir);
        memset(&si, 0, sizeof si); si.cb = sizeof si;
        memset(&pi, 0, sizeof pi);
        ok = CreateProcessW(p, NULL, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
        err = ok ? 0 : GetLastError();
        if (ok) { TerminateProcess(pi.hProcess, 0); CloseHandle(pi.hThread); CloseHandle(pi.hProcess); }
        CHECK(!ok && err == ERROR_BAD_EXE_FORMAT, "CreateProcessW bad.bin: ok=%d err=%lu want 193", ok, err);
    }

    /* 6. Real EMFILE under tight RLIMIT_NOFILE: exhaust FDs, test CreateProcessW & NtCreateUserProcess */
    {
        HANDLE fds[512];
        int nfd = 0;
        WCHAR tf[MAX_PATH];
        swprintf(tf, MAX_PATH, L"%ls\\bad.bin", dir);
        while (nfd < 512) {
            HANDLE fh = CreateFileW(tf, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
            if (fh == INVALID_HANDLE_VALUE) break;
            fds[nfd++] = fh;
        }
        CHECK(nfd < 512 && GetLastError() == ERROR_TOO_MANY_OPEN_FILES, "exhaust FDs: nfd=%d err=%lu", nfd, GetLastError());
        if (nfd < 512) {
            memset(&si, 0, sizeof si); si.cb = sizeof si;
            memset(&pi, 0, sizeof pi);
            WCHAR cmd[MAX_PATH + 16];
            swprintf(cmd, MAX_PATH + 16, L"\"%ls\" child", self);
            BOOL ok = CreateProcessW(self, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
            DWORD err = ok ? 0 : GetLastError();
            if (ok) { TerminateProcess(pi.hProcess, 0); CloseHandle(pi.hThread); CloseHandle(pi.hProcess); }
            CHECK(!ok && err == ERROR_TOO_MANY_OPEN_FILES, "CreateProcessW EMFILE: ok=%d err=%lu want 4", ok, err);

            NTSTATUS st = nt_spawn_with_env(self, NULL);
            CHECK((ULONG)st == 0xC000011Fu, "NtCreateUserProcess EMFILE: got 0x%08lx want 0xC000011F", (unsigned long)st);
        }
        for (int i = 0; i < nfd; i++) CloseHandle(fds[i]);
    }
}

/* ---- eg_fault: with ef_eg_faults.so, test all posix_spawn errnos through CreateProcessW & NtCreateUserProcess ---- */
static void test_eg_fault(void)
{
    WCHAR self[MAX_PATH];
    GetModuleFileNameW(NULL, self, MAX_PATH);
    static const struct {
        const WCHAR *tag;
        DWORD want_win;
        ULONG want_nt;
    } cases[] = {
        { L"TT_SPAWN_ERR=ENOMEM",  ERROR_NOT_ENOUGH_MEMORY,    0xC0000017u },
        { L"TT_SPAWN_ERR=EAGAIN",  ERROR_NO_SYSTEM_RESOURCES,  0xC000009Au },
        { L"TT_SPAWN_ERR=EMFILE",  ERROR_TOO_MANY_OPEN_FILES,  0xC000011Fu },
        { L"TT_SPAWN_ERR=ENOEXEC", ERROR_BAD_EXE_FORMAT,       0xC000007Bu },
        { L"TT_SPAWN_ERR=E2BIG",   ERROR_FILENAME_EXCED_RANGE, 0xC0000106u },
        { L"TT_SPAWN_ERR=EACCES",  ERROR_ACCESS_DENIED,        0xC0000022u },
        { L"TT_SPAWN_ERR=ENOENT",  ERROR_FILE_NOT_FOUND,       0xC0000034u },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        WCHAR *env = make_env_var(L"PROTON_EAC_RUNTIME", cases[i].tag);
        CHECK(env != NULL, "make_env_var %ls", cases[i].tag);
        if (!env) continue;
        STARTUPINFOW si;
        PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof si); si.cb = sizeof si;
        memset(&pi, 0, sizeof pi);
        WCHAR cmd[MAX_PATH + 16];
        swprintf(cmd, MAX_PATH + 16, L"\"%ls\" child", self);
        SetLastError(0);
        BOOL ok = CreateProcessW(self, cmd, NULL, NULL, FALSE, CREATE_UNICODE_ENVIRONMENT, env, NULL, &si, &pi);
        DWORD err = ok ? 0 : GetLastError();
        if (ok) { TerminateProcess(pi.hProcess, 0); CloseHandle(pi.hThread); CloseHandle(pi.hProcess); }
        CHECK(!ok && err == cases[i].want_win, "CreateProcessW %ls: ok=%d err=%lu want %lu",
              cases[i].tag, ok, err, cases[i].want_win);

        NTSTATUS st = nt_spawn_with_env(self, env);
        CHECK((ULONG)st == cases[i].want_nt, "NtCreateUserProcess %ls: got 0x%08lx want 0x%08lx",
              cases[i].tag, (unsigned long)st, cases[i].want_nt);
        free(env);
    }
}

int main(int argc, char **argv)
{
    if (argc < 2) { printf("usage: %s ef_real|ef_iocp|eg_real|eg_fault|child ...\n", argv[0]); return 2; }
    if (!strcmp(argv[1], "child")) return 42;
    if (!strcmp(argv[1], "ef_real") && argc >= 4) test_ef_real(argv[2], argv[3]);
    else if (!strcmp(argv[1], "ef_iocp") && argc >= 4) test_ef_iocp(argv[2], argv[3]);
    else if (!strcmp(argv[1], "eg_real") && argc >= 3) {
        WCHAR wdir[MAX_PATH];
        MultiByteToWideChar(CP_UTF8, 0, argv[2], -1, wdir, MAX_PATH);
        test_eg_real(wdir);
    } else if (!strcmp(argv[1], "eg_fault")) test_eg_fault();
    else { printf("bad args\n"); return 2; }

    if (!g_fails) printf("TEST_P2_EF_EG_ERRORS_1440 %s OK\n", argv[1]);
    return g_fails != 0;
}
