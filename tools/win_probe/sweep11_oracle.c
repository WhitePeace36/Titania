/*
 * sweep11_oracle.c - Stateful File / Pipe / IOCP / Process / Registry / Socket I/O Oracle
 *
 * Covers 6 stateful Win32 matrices:
 *   1. Overlapped ReadFile/WriteFile, GetOverlappedResult, CancelIoEx, IOCP, LockFileEx
 *   2. Named pipes: byte vs message mode, peek/transact/state/disconnect/broken
 *   3. FindFirstFileExW matrix, CopyFileExW, MoveFileExW, SetFilePointerEx, SetEndOfFile
 *   4. Registry lifecycle under HKCU\Software\TitaniaSweep11Tmp
 *   5. CreateProcessW error matrix, proc-thread attribute lists, handle inheritance flags
 *   6. Winsock loopback (127.0.0.1, port 0) bind/listen/accept/connect/shutdown/select/WSAPoll
 *
 * Compiles with MSVC (cl /nologo /O2 /std:c11, x64 & x86) and MinGW GCC
 * (x86_64/i686-w64-mingw32-gcc -O2 -std=c11 -Wall -Wextra -Werror) with zero extra
 * link libraries: advapi32/ws2_32 are resolved via GetProcAddress.
 *
 * 100% deterministic 4-column TSV (<key>\tret=<v>\t<gle|aux>\tmutated=<0|1>), SEH/VEH-guarded,
 * CI-safe (dangerous privileges disabled), all state confined to %TEMP%\tt_sweep11_<pid>,
 * \\.\pipe\tt_sweep11_<pid>_* and HKCU\Software\TitaniaSweep11Tmp, removed before exit.
 */
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <winreg.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#ifndef _MSC_VER
#include <setjmp.h>
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic ignored "-Wclobbered"
#endif
#endif

#define RL           0xDEADBEEFu
#define GLE_SENTINEL 0xCAFEBABEu
#define FILL         0xA5u
#define NV(x)        ((x) == RL ? -1L : (long)(x))
#define BADH         ((HANDLE)(uintptr_t)0xdeadbeefu)
#define BADS         ((SOCKET)0xdead0u)
#define CNT(a)       (sizeof(a) / sizeof((a)[0]))
#define ROOT         L"Software\\TitaniaSweep11Tmp"

static char  K[256], AUXB[512];
static WCHAR g_dir[MAX_PATH];
static DWORD g_pid;

static void key(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(K, sizeof(K), fmt, ap);
    va_end(ap);
}

static const char *A(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(AUXB, sizeof(AUXB), fmt, ap);
    va_end(ap);
    return AUXB;
}

static void out(long long r, DWORD g, const char *aux, int mut)
{
    char gs[16];
    if (g == GLE_SENTINEL) snprintf(gs, sizeof(gs), "UNCHANGED");
    else snprintf(gs, sizeof(gs), "%lu", (unsigned long)g);
    printf("%s\tret=%lld\tgle=%s%s%s\tmutated=%d\n", K, r, gs, aux ? ";" : "", aux ? aux : "", mut);
}

static void out_r(long r, const char *aux, int mut)
{
    printf("%s\tret=%ld\t%s\tmutated=%d\n", K, r, aux ? aux : "aux=-", mut);
}

static void exc_row(DWORD code)
{
    printf("%s\tstatus=EXC:0x%08lx\taux=-\tmutated=0\n", K, (unsigned long)code);
}

#ifndef _MSC_VER
static volatile int   g_armed;
static volatile DWORD g_code;
static jmp_buf        g_jmp;

static LONG CALLBACK veh(EXCEPTION_POINTERS *ep)
{
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (g_armed && c != 0x40010006u && c != 0x4001000Au && c != 0x406D1388u &&
        c != EXCEPTION_STACK_OVERFLOW) {
        g_armed = 0;
        g_code = c;
        longjmp(g_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
#define T(...) do { if (setjmp(g_jmp) == 0) { g_armed = 1; __VA_ARGS__ g_armed = 0; } else exc_row(g_code); } while (0)
#else
#define T(...) do { __try { __VA_ARGS__ } __except (EXCEPTION_EXECUTE_HANDLER) { exc_row(GetExceptionCode()); } } while (0)
#endif

/* Win32 call row: ret, GetLastError (sentinel-primed), aux evaluated after the call. */
#define P(expr, aux, mut) T(long long r_; DWORD g_; SetLastError(GLE_SENTINEL); r_ = (long long)(expr); \
                            g_ = GetLastError(); out(r_, g_, aux, mut);)
/* Winsock call row: gle from WSAGetLastError. */
#define PS(expr, aux, mut) T(long long r_; DWORD g_; SetLastError(GLE_SENTINEL); r_ = (long long)(expr); \
                             g_ = (DWORD)pWSAGetLastError(); out(r_, g_, aux, mut);)
/* Registry call row: return code only. */
#define PR(expr, aux, mut) T(long r_ = (long)(expr); out_r(r_, aux, mut);)

static void *gpa(const char *dll, const char *fn)
{
    HMODULE m = GetModuleHandleA(dll);
    if (!m) m = LoadLibraryA(dll);
    return m ? (void *)(uintptr_t)GetProcAddress(m, fn) : NULL;
}

static int mutated(const BYTE *b, size_t n)
{
    for (size_t i = 0; i < n; i++)
        if (b[i] != FILL) return 1;
    return 0;
}

static const WCHAR *wp(const WCHAR *name)
{
    static WCHAR b[6][MAX_PATH + 64];
    static unsigned i;
    WCHAR *p = b[i++ % 6];
    swprintf(p, MAX_PATH + 64, L"%ls\\%ls", g_dir, name);
    return p;
}

static const WCHAR *pn(const WCHAR *tag)
{
    static WCHAR b[2][128];
    static unsigned i;
    WCHAR *p = b[i++ % 2];
    swprintf(p, 128, L"\\\\.\\pipe\\tt_sweep11_%lu_%ls", (unsigned long)g_pid, tag);
    return p;
}

static void put_file(const WCHAR *path, const void *data, DWORD len)
{
    DWORD n;
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return;
    WriteFile(h, data, len, &n, NULL);
    CloseHandle(h);
}

static long long fsize(const WCHAR *path)
{
    WIN32_FILE_ATTRIBUTE_DATA d;
    if (!GetFileAttributesExW(path, GetFileExInfoStandard, &d)) return -1;
    return ((long long)d.nFileSizeHigh << 32) | d.nFileSizeLow;
}

static int exists(const WCHAR *p) { return GetFileAttributesW(p) != INVALID_FILE_ATTRIBUTES; }

static DWORD fpos(HANDLE h) { return SetFilePointer(h, 0, NULL, FILE_CURRENT); }

static void close_h(HANDLE *h)
{
    if (*h && *h != INVALID_HANDLE_VALUE) CloseHandle(*h);
    *h = NULL;
}

static void rm_tree(const WCHAR *dir)
{
    WCHAR pat[MAX_PATH + 8], sub[MAX_PATH + 8];
    WIN32_FIND_DATAW fd;
    swprintf(pat, MAX_PATH + 8, L"%ls\\*", dir);
    HANDLE h = FindFirstFileW(pat, &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
            swprintf(sub, MAX_PATH + 8, L"%ls\\%ls", dir, fd.cFileName);
            SetFileAttributesW(sub, FILE_ATTRIBUTE_NORMAL);
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) rm_tree(sub);
            else DeleteFileW(sub);
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    RemoveDirectoryW(dir);
}

static OVERLAPPED *ovat(OVERLAPPED *ov, DWORD off, HANDLE ev)
{
    memset(ov, 0, sizeof(*ov));
    ov->Offset = off;
    ov->hEvent = ev;
    return ov;
}

static void __cdecl noop_iph(const wchar_t *e, const wchar_t *f, const wchar_t *fi, unsigned int l, uintptr_t r)
{
    (void)e; (void)f; (void)fi; (void)l; (void)r;
}

static void install_noop_iph(void)
{
    typedef void (__cdecl *fn_iph_t)(const wchar_t *, const wchar_t *, const wchar_t *, unsigned int, uintptr_t);
    typedef fn_iph_t (__cdecl *fn_set_iph_t)(fn_iph_t);
    typedef unsigned int (__cdecl *fn_set_abort_t)(unsigned int, unsigned int);
    fn_set_iph_t p_uiph = (fn_set_iph_t)gpa("ucrtbase.dll", "_set_invalid_parameter_handler");
    fn_set_iph_t p_miph = (fn_set_iph_t)gpa("msvcrt.dll", "_set_invalid_parameter_handler");
    fn_set_abort_t p_uab = (fn_set_abort_t)gpa("ucrtbase.dll", "_set_abort_behavior");
    fn_set_abort_t p_mab = (fn_set_abort_t)gpa("msvcrt.dll", "_set_abort_behavior");
    if (p_uiph) p_uiph(noop_iph);
    if (p_miph) p_miph(noop_iph);
    if (p_uab) p_uab(0, 3u);
    if (p_mab) p_mab(0, 3u);
#ifdef _MSC_VER
    _set_invalid_parameter_handler(noop_iph);
    _set_abort_behavior(0, 3u);
#endif
}

static BOOL gor_wait(HANDLE h, OVERLAPPED *ov, DWORD *n)
{
    typedef BOOL (WINAPI *fn_GOREx)(HANDLE, LPOVERLAPPED, LPDWORD, DWORD, BOOL);
    static int init;
    static fn_GOREx pGOREx;
    if (!init) {
        HMODULE k32 = GetModuleHandleA("kernel32.dll");
        if (k32) pGOREx = (fn_GOREx)(uintptr_t)GetProcAddress(k32, "GetOverlappedResultEx");
        init = 1;
    }
    if (pGOREx) return pGOREx(h, ov, n, 2000, FALSE);
    if (GetOverlappedResult(h, ov, n, FALSE)) return TRUE;
    if (GetLastError() != ERROR_IO_INCOMPLETE) return FALSE;
    if (WaitForSingleObject(ov->hEvent ? ov->hEvent : h, 2000) == WAIT_TIMEOUT) {
        SetLastError(WAIT_TIMEOUT);
        return FALSE;
    }
    return GetOverlappedResult(h, ov, n, FALSE);
}

/* Normalize inline-vs-pending completion via bounded gor_wait; success reports gle=0. */
static BOOL ovwait(HANDLE h, OVERLAPPED *ov, BOOL r, DWORD *n)
{
    if (r || GetLastError() == ERROR_IO_PENDING) r = gor_wait(h, ov, n);
    if (r) SetLastError(0);
    return r;
}

/* Disable dangerous privileges on elevated CI runners so probes stay non-destructive. */
static void disable_dangerous_privileges(void)
{
    typedef BOOL (WINAPI *fn_OPT)(HANDLE, DWORD, PHANDLE);
    typedef BOOL (WINAPI *fn_LPV)(LPCWSTR, LPCWSTR, PLUID);
    typedef BOOL (WINAPI *fn_ATP)(HANDLE, BOOL, PTOKEN_PRIVILEGES, DWORD, PTOKEN_PRIVILEGES, PDWORD);
    static const WCHAR *const privs[] = {
        L"SeDebugPrivilege", L"SeSystemEnvironmentPrivilege", L"SeSystemtimePrivilege",
        L"SeLoadDriverPrivilege", L"SeShutdownPrivilege", L"SeTcbPrivilege",
        L"SeIncreaseBasePriorityPrivilege", L"SeProfileSingleProcessPrivilege",
        L"SeIncreaseQuotaPrivilege", L"SeSystemProfilePrivilege", L"SeSecurityPrivilege",
        L"SeTakeOwnershipPrivilege", L"SeManageVolumePrivilege", L"SeBackupPrivilege",
        L"SeRestorePrivilege", L"SeTimeZonePrivilege", L"SeRemoteShutdownPrivilege",
        L"SeAuditPrivilege", L"SeImpersonatePrivilege", L"SeAssignPrimaryTokenPrivilege",
        L"SeCreateTokenPrivilege", L"SeIncreaseWorkingSetPrivilege", L"SeLockMemoryPrivilege"
    };
    fn_OPT pOPT = (fn_OPT)gpa("advapi32.dll", "OpenProcessToken");
    fn_LPV pLPV = (fn_LPV)gpa("advapi32.dll", "LookupPrivilegeValueW");
    fn_ATP pATP = (fn_ATP)gpa("advapi32.dll", "AdjustTokenPrivileges");
    HANDLE tok = NULL;
    if (!pOPT || !pLPV || !pATP) return;
    if (!pOPT(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) return;
    for (size_t i = 0; i < CNT(privs); i++) {
        TOKEN_PRIVILEGES tp;
        memset(&tp, 0, sizeof(tp));
        if (pLPV(NULL, privs[i], &tp.Privileges[0].Luid)) {
            tp.PrivilegeCount = 1;
            pATP(tok, FALSE, &tp, sizeof(tp), NULL, NULL);
        }
    }
    CloseHandle(tok);
}

/* =========================================================================
 * Section 1: Overlapped file I/O, cancellation, IOCP, byte-range locks
 * ========================================================================= */
static void probe_file_io(void)
{
    BYTE d[100], buf[128];
    DWORD n, i;
    OVERLAPPED ov, ov2;
    WCHAR f[MAX_PATH + 64];
    for (i = 0; i < 100; i++) d[i] = (BYTE)i;
    wcscpy(f, wp(L"data.bin"));
    put_file(f, d, 100);
    const DWORD sh = FILE_SHARE_READ | FILE_SHARE_WRITE;
    HANDLE hs = CreateFileW(f, GENERIC_READ | GENERIC_WRITE, sh, NULL, OPEN_EXISTING, 0, NULL);
    HANDLE ha = CreateFileW(f, GENERIC_READ | GENERIC_WRITE, sh, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    HANDLE hr = CreateFileW(f, GENERIC_READ, sh, NULL, OPEN_EXISTING, 0, NULL);
    HANDLE hw = CreateFileW(f, GENERIC_WRITE, sh, NULL, OPEN_EXISTING, 0, NULL);
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);

    /* 1a. Synchronous handle. */
    key("ovl.sync.read10"); n = RL; memset(buf, FILL, sizeof(buf));
    P(ReadFile(hs, buf, 10, &n, NULL), A("n=%ld;b9=%u;pos=%lu", NV(n), buf[9], fpos(hs)), mutated(buf, sizeof(buf)));
    key("ovl.sync.read0"); n = RL; memset(buf, FILL, sizeof(buf));
    P(ReadFile(hs, buf, 0, &n, NULL), A("n=%ld;pos=%lu", NV(n), fpos(hs)), mutated(buf, sizeof(buf)));
    key("ovl.sync.write0"); n = RL;
    P(WriteFile(hs, buf, 0, &n, NULL), A("n=%ld;pos=%lu;size=%lld", NV(n), fpos(hs), fsize(f)), 0);
    SetFilePointer(hs, 0, NULL, FILE_END);
    key("ovl.sync.read_eof"); n = RL; memset(buf, FILL, sizeof(buf));
    P(ReadFile(hs, buf, 10, &n, NULL), A("n=%ld", NV(n)), mutated(buf, sizeof(buf)));
    SetFilePointer(hs, 0, NULL, FILE_BEGIN);
    key("ovl.sync.read_nullcount"); memset(buf, FILL, sizeof(buf));
    P(ReadFile(hs, buf, 10, NULL, NULL), A("pos=%lu;b9=%u", fpos(hs), buf[9]), mutated(buf, sizeof(buf)));
    key("ovl.sync.read_ov50"); n = RL; memset(buf, FILL, sizeof(buf));
    P(ReadFile(hs, buf, 10, &n, ovat(&ov, 50, NULL)),
      A("n=%ld;b0=%u;st=0x%08lx;info=%lu;pos=%lu", NV(n), buf[0], (unsigned long)ov.Internal,
        (unsigned long)ov.InternalHigh, fpos(hs)), mutated(buf, sizeof(buf)));
    key("ovl.sync.read_ov_eof"); n = RL;
    P(ReadFile(hs, buf, 10, &n, ovat(&ov, 200, NULL)),
      A("n=%ld;st=0x%08lx;info=%lu", NV(n), (unsigned long)ov.Internal, (unsigned long)ov.InternalHigh), 0);
    key("ovl.sync.read_ov_nullcount"); memset(buf, FILL, sizeof(buf));
    P(ReadFile(hs, buf, 10, NULL, ovat(&ov, 0, NULL)), A("info=%lu", (unsigned long)ov.InternalHigh),
      mutated(buf, sizeof(buf)));
    key("ovl.sync.write_ov100"); n = RL;
    P(WriteFile(hs, "WXYZ", 4, &n, ovat(&ov, 100, NULL)), A("n=%ld;size=%lld", NV(n), fsize(f)), 0);
    key("ovl.bad.read"); n = RL;
    P(ReadFile(BADH, buf, 1, &n, NULL), A("n=%ld", NV(n)), 0);
    key("ovl.bad.write"); n = RL;
    P(WriteFile(BADH, buf, 1, &n, NULL), A("n=%ld", NV(n)), 0);
    key("ovl.null.read"); n = RL;
    P(ReadFile(NULL, buf, 1, &n, NULL), A("n=%ld", NV(n)), 0);
    key("ovl.readonly.write"); n = RL;
    P(WriteFile(hr, buf, 1, &n, NULL), A("n=%ld", NV(n)), 0);
    key("ovl.writeonly.read"); n = RL;
    P(ReadFile(hw, buf, 1, &n, NULL), A("n=%ld", NV(n)), 0);

    /* 1b. FILE_FLAG_OVERLAPPED handle (pending vs. inline completion normalized). */
    key("ovl.async.read10"); n = RL; memset(buf, FILL, sizeof(buf));
    P(ovwait(ha, &ov, ReadFile(ha, buf, 10, &n, ovat(&ov, 20, ev)), &n), A("n=%ld;b0=%u", NV(n), buf[0]),
      mutated(buf, sizeof(buf)));
    key("ovl.async.gor_done_nowait"); n = RL;
    P(GetOverlappedResult(ha, &ov, &n, FALSE), A("n=%ld", NV(n)), 0);
    key("ovl.async.read_eof"); n = RL;
    P(ovwait(ha, &ov, ReadFile(ha, buf, 10, &n, ovat(&ov, 500, ev)), &n), A("n=%ld", NV(n)), 0);
    key("ovl.async.read_nullcount"); n = RL;
    P(ovwait(ha, &ov, ReadFile(ha, buf, 10, NULL, ovat(&ov, 0, ev)), &n), A("n=%ld", NV(n)), 0);
    key("ovl.async.read_noov"); n = RL;
    P(ReadFile(ha, buf, 10, &n, NULL), A("n=%ld", NV(n)), 0);
    key("ovl.async.write_noov"); n = RL;
    P(WriteFile(ha, d, 2, &n, NULL), A("n=%ld", NV(n)), 0);
    key("ovl.async.write2"); n = RL;
    P(ovwait(ha, &ov, WriteFile(ha, d, 2, &n, ovat(&ov, 0, ev)), &n), A("n=%ld;size=%lld", NV(n), fsize(f)), 0);
    key("ovl.async.read0"); n = RL;
    P(ovwait(ha, &ov, ReadFile(ha, buf, 0, &n, ovat(&ov, 0, ev)), &n), A("n=%ld", NV(n)), 0);

    /* 1c. Pending pipe reads: GetOverlappedResult / CancelIoEx. */
    HANDLE sp = CreateNamedPipeW(pn(L"ovl"), PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                 PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
    HANDLE cp = CreateFileW(pn(L"ovl"), GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING,
                            FILE_FLAG_OVERLAPPED, NULL);
    key("cancel.setup"); P(sp != INVALID_HANDLE_VALUE && cp != INVALID_HANDLE_VALUE, NULL, 0);
    key("cancel.connect_after_client");
    P(ConnectNamedPipe(sp, ovat(&ov, 0, ev)), NULL, 0);
    key("cancel.read_pending"); n = RL;
    P(ReadFile(sp, buf, 10, &n, ovat(&ov, 0, ev)), A("n=%ld;st=0x%08lx", NV(n), (unsigned long)ov.Internal), 0);
    key("cancel.gor_nowait_pending"); n = RL;
    P(GetOverlappedResult(sp, &ov, &n, FALSE), A("n=%ld", NV(n)), 0);
    key("cancel.cancelioex_wrong_ov");
    P(CancelIoEx(sp, ovat(&ov2, 0, NULL)), NULL, 0);
    key("cancel.cancelioex_pending");
    P(CancelIoEx(sp, &ov), NULL, 0);
    key("cancel.gor_wait_aborted"); n = RL;
    P(gor_wait(sp, &ov, &n), A("n=%ld;st=0x%08lx", NV(n), (unsigned long)ov.Internal), 0);
    key("cancel.cancelioex_none");
    P(CancelIoEx(sp, &ov), NULL, 0);
    key("cancel.cancelioex_null_none");
    P(CancelIoEx(sp, NULL), NULL, 0);
    key("cancel.cancelioex_bad");
    P(CancelIoEx(BADH, NULL), NULL, 0);
    key("cancel.cancelio_none");
    P(CancelIo(sp), NULL, 0);
    ReadFile(sp, buf, 10, &n, ovat(&ov, 0, ev));
    key("cancel.cancelioex_all");
    P(CancelIoEx(sp, NULL), NULL, 0);
    key("cancel.gor_after_all"); n = RL;
    P(gor_wait(sp, &ov, &n), A("n=%ld", NV(n)), 0);
    key("cancel.write_client"); n = RL;
    P(ovwait(cp, &ov2, WriteFile(cp, "abcde", 5, &n, ovat(&ov2, 0, NULL)), &n), A("n=%ld", NV(n)), 0);
    key("cancel.read_ready"); n = RL; memset(buf, FILL, sizeof(buf));
    P(ReadFile(sp, buf, 10, &n, ovat(&ov, 0, ev)), A("n=%ld;b0=%c", NV(n), buf[0]), mutated(buf, sizeof(buf)));
    key("cancel.gor_ready"); n = RL;
    P(gor_wait(sp, &ov, &n), A("n=%ld", NV(n)), 0);
    close_h(&cp);
    close_h(&sp);

    /* 1d. I/O completion ports. */
    {
        HANDLE port = NULL, port2 = NULL, h2 = NULL;
        DWORD_PTR ck;
        LPOVERLAPPED pov;
        OVERLAPPED_ENTRY ent[4];
        ULONG rem;
        key("iocp.create"); P((port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0)) != NULL, NULL, 0);
        key("iocp.create_badfile"); P(CreateIoCompletionPort(BADH, NULL, 0, 0) != NULL, NULL, 0);
        key("iocp.create_inv_existing"); P(CreateIoCompletionPort(INVALID_HANDLE_VALUE, port, 0, 0) == port, NULL, 0);
        key("iocp.post"); P(PostQueuedCompletionStatus(port, 5, 7, &ov2), NULL, 0);
        key("iocp.get"); n = RL; ck = RL; pov = NULL;
        P(GetQueuedCompletionStatus(port, &n, &ck, &pov, 0),
          A("n=%ld;key=%ld;ov=%d", NV(n), NV(ck), pov == &ov2), 0);
        key("iocp.get_empty_0ms"); n = RL; ck = RL; pov = &ov2;
        P(GetQueuedCompletionStatus(port, &n, &ck, &pov, 0),
          A("n=%ld;key=%ld;ov_null=%d", NV(n), NV(ck), pov == NULL), 0);
        key("iocp.post_nullov"); P(PostQueuedCompletionStatus(port, 0, 9, NULL), NULL, 0);
        key("iocp.get_nullov"); n = RL; ck = RL; pov = &ov2;
        P(GetQueuedCompletionStatus(port, &n, &ck, &pov, 0),
          A("n=%ld;key=%ld;ov_null=%d", NV(n), NV(ck), pov == NULL), 0);
        key("iocp.post_bad"); P(PostQueuedCompletionStatus(BADH, 0, 0, NULL), NULL, 0);
        key("iocp.getex_count0"); rem = RL;
        P(GetQueuedCompletionStatusEx(port, ent, 0, &rem, 0, FALSE), A("rem=%ld", NV(rem)), 0);
        key("iocp.getex_empty"); rem = RL;
        P(GetQueuedCompletionStatusEx(port, ent, 4, &rem, 0, FALSE), A("rem=%ld", NV(rem)), 0);
        key("iocp.getex_alertable_empty"); rem = RL;
        P(GetQueuedCompletionStatusEx(port, ent, 4, &rem, 0, TRUE), A("rem=%ld", NV(rem)), 0);
        PostQueuedCompletionStatus(port, 11, 1, NULL);
        PostQueuedCompletionStatus(port, 22, 2, &ov2);
        key("iocp.getex_two"); rem = RL;
        P(GetQueuedCompletionStatusEx(port, ent, 4, &rem, 0, FALSE),
          A("rem=%ld;k0=%lu;n0=%lu;k1=%lu;n1=%lu;ov1=%d", NV(rem), (unsigned long)ent[0].lpCompletionKey,
            (unsigned long)ent[0].dwNumberOfBytesTransferred, (unsigned long)ent[1].lpCompletionKey,
            (unsigned long)ent[1].dwNumberOfBytesTransferred, ent[1].lpOverlapped == &ov2), 0);
        for (i = 0; i < 3; i++) PostQueuedCompletionStatus(port, i, 100 + i, NULL);
        key("iocp.getex_partial"); rem = RL;
        P(GetQueuedCompletionStatusEx(port, ent, 2, &rem, 0, FALSE),
          A("rem=%ld;k0=%lu;k1=%lu", NV(rem), (unsigned long)ent[0].lpCompletionKey,
            (unsigned long)ent[1].lpCompletionKey), 0);
        key("iocp.getex_rest"); rem = RL;
        P(GetQueuedCompletionStatusEx(port, ent, 4, &rem, 0, FALSE),
          A("rem=%ld;k0=%lu", NV(rem), (unsigned long)ent[0].lpCompletionKey), 0);
        h2 = CreateFileW(f, GENERIC_READ, sh, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
        key("iocp.assoc_file"); P(CreateIoCompletionPort(h2, port, 0x55, 0) == port, NULL, 0);
        key("iocp.assoc_twice"); P(CreateIoCompletionPort(h2, port, 0x56, 0) == port, NULL, 0);
        key("iocp.assoc_read"); n = RL;
        T(BOOL ok_; DWORD e_; int op_; SetLastError(GLE_SENTINEL);
          ok_ = ReadFile(h2, buf, 10, &n, ovat(&ov, 0, NULL));
          e_ = ok_ ? 0 : GetLastError();
          op_ = (ok_ || e_ == ERROR_IO_PENDING) ? 1 : 0;
          out(op_, op_ ? 0 : e_, A("ok_or_pending=%d", op_), 0););
        key("iocp.assoc_get"); n = RL; ck = RL; pov = NULL;
        P(GetQueuedCompletionStatus(port, &n, &ck, &pov, 2000),
          A("n=%ld;key=%ld;ov=%d", NV(n), NV(ck), pov == &ov), 0);
        key("iocp.assoc_read_eof"); n = RL;
        T(BOOL ok_; DWORD e_; int op_; SetLastError(GLE_SENTINEL);
          ok_ = ReadFile(h2, buf, 10, &n, ovat(&ov, 900, NULL));
          e_ = ok_ ? 0 : GetLastError();
          op_ = (ok_ || e_ == ERROR_IO_PENDING) ? 1 : 0;
          out(op_, op_ ? 0 : e_, A("ok_or_pending=%d", op_), 0););
        key("iocp.assoc_get_eof"); n = RL; ck = RL; pov = NULL;
        P(GetQueuedCompletionStatus(port, &n, &ck, &pov, 2000),
          A("n=%ld;key=%ld;ov=%d", NV(n), NV(ck), pov == &ov), 0);
        close_h(&h2);
        port2 = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
        CloseHandle(port2);
        key("iocp.closed_get"); n = RL;
        P(GetQueuedCompletionStatus(port2, &n, &ck, &pov, 0), A("n=%ld", NV(n)), 0);
        key("iocp.closed_post"); P(PostQueuedCompletionStatus(port2, 0, 0, NULL), NULL, 0);
        close_h(&port);
    }

    /* 1e. LockFileEx / UnlockFileEx between two handles on the same file. */
    {
        struct lk_e { const char *name; int h2; int op; DWORD flags; DWORD off, len; };
        enum { LK, UL, IO };
        static const struct lk_e lks[] = {
            { "lock.h1.excl_0_10",           0, LK, LOCKFILE_EXCLUSIVE_LOCK,   0, 10 },
            { "lock.h2.excl_5_10",           1, LK, LOCKFILE_EXCLUSIVE_LOCK,   5, 10 },
            { "lock.h2.shared_5_10",         1, LK, 0,                         5, 10 },
            { "lock.h1.excl_0_10_again",     0, LK, LOCKFILE_EXCLUSIVE_LOCK,   0, 10 },
            { "lock.h1.shared_0_10_self",    0, LK, 0,                         0, 10 },
            { "io.h2.read_locked",           1, IO, 0,                         0, 5 },
            { "io.h1.read_own",              0, IO, 0,                         0, 5 },
            { "lock.h2.excl_20_10",          1, LK, LOCKFILE_EXCLUSIVE_LOCK,  20, 10 },
            { "lock.h1.excl_15_10",          0, LK, LOCKFILE_EXCLUSIVE_LOCK,  15, 10 },
            { "lock.h1.shared_40_10",        0, LK, 0,                        40, 10 },
            { "lock.h2.shared_40_10",        1, LK, 0,                        40, 10 },
            { "lock.h2.excl_45_1",           1, LK, LOCKFILE_EXCLUSIVE_LOCK,  45, 1 },
            { "io.h2.read_shared",           1, IO, 0,                        40, 5 },
            { "lock.h1.excl_100_0",          0, LK, LOCKFILE_EXCLUSIVE_LOCK, 100, 0 },
            { "lock.h2.excl_100_0",          1, LK, LOCKFILE_EXCLUSIVE_LOCK, 100, 0 },
            { "lock.h2.excl_95_10",          1, LK, LOCKFILE_EXCLUSIVE_LOCK,  95, 10 },
            { "lock.h1.excl_beyond_eof",     0, LK, LOCKFILE_EXCLUSIVE_LOCK, 1000, 10 },
            { "unlock.h2.0_10_foreign",      1, UL, 0,                         0, 10 },
            { "unlock.h1.0_10",              0, UL, 0,                         0, 10 },
            { "unlock.h1.0_10_again",        0, UL, 0,                         0, 10 },
            { "unlock.h2.20_5_partial",      1, UL, 0,                        20, 5 },
            { "unlock.h2.20_10",             1, UL, 0,                        20, 10 },
            { "unlock.h1.40_10",             0, UL, 0,                        40, 10 },
            { "unlock.h2.40_10",             1, UL, 0,                        40, 10 },
            { "unlock.h2.40_10_again",       1, UL, 0,                        40, 10 },
            { "unlock.h1.100_0",             0, UL, 0,                       100, 0 },
            { "unlock.h1.beyond_eof",        0, UL, 0,                      1000, 10 },
            { "io.h2.read_after_unlock",     1, IO, 0,                         0, 5 },
        };
        WCHAR lf[MAX_PATH + 64];
        wcscpy(lf, wp(L"lock.bin"));
        put_file(lf, d, 100);
        HANDLE hl[2];
        hl[0] = CreateFileW(lf, GENERIC_READ | GENERIC_WRITE, sh, NULL, OPEN_EXISTING, 0, NULL);
        hl[1] = CreateFileW(lf, GENERIC_READ | GENERIC_WRITE, sh, NULL, OPEN_EXISTING, 0, NULL);
        for (i = 0; i < CNT(lks); i++) {
            const struct lk_e *e = &lks[i];
            HANDLE h = hl[e->h2];
            key("%s", e->name);
            if (e->op == LK) {
                P(LockFileEx(h, e->flags | LOCKFILE_FAIL_IMMEDIATELY, 0, e->len, 0, ovat(&ov, e->off, NULL)), NULL, 0);
            } else if (e->op == UL) {
                P(UnlockFileEx(h, 0, e->len, 0, ovat(&ov, e->off, NULL)), NULL, 0);
            } else {
                n = RL;
                SetFilePointer(h, (LONG)e->off, NULL, FILE_BEGIN);
                P(ReadFile(h, buf, e->len, &n, NULL), A("n=%ld", NV(n)), 0);
            }
        }
        key("lock.reserved_nonzero");
        P(LockFileEx(hl[0], LOCKFILE_FAIL_IMMEDIATELY, 1, 10, 0, ovat(&ov, 300, NULL)), NULL, 0);
        key("unlock.reserved_nonzero"); P(UnlockFileEx(hl[0], 1, 10, 0, ovat(&ov, 300, NULL)), NULL, 0);
        key("lock.bad_handle");
        P(LockFileEx(BADH, LOCKFILE_FAIL_IMMEDIATELY, 0, 10, 0, ovat(&ov, 0, NULL)), NULL, 0);
        key("unlock.bad_handle"); P(UnlockFileEx(BADH, 0, 10, 0, ovat(&ov, 0, NULL)), NULL, 0);
        key("lockfile.h1.200_10"); P(LockFile(hl[0], 200, 0, 10, 0), NULL, 0);
        key("lockfile.h2.205_10"); P(LockFile(hl[1], 205, 0, 10, 0), NULL, 0);
        key("unlockfile.h1.200_10"); P(UnlockFile(hl[0], 200, 0, 10, 0), NULL, 0);
        key("unlockfile.h1.200_10_again"); P(UnlockFile(hl[0], 200, 0, 10, 0), NULL, 0);
        close_h(&hl[0]);
        close_h(&hl[1]);
    }

    close_h(&hs);
    close_h(&ha);
    close_h(&hr);
    close_h(&hw);
    close_h(&ev);
}

/* =========================================================================
 * Section 2: Named pipes (byte vs message mode)
 * ========================================================================= */
static DWORD WINAPI transact_server(PVOID arg)
{
    HANDLE h = (HANDLE)arg;
    BYTE b[64];
    DWORD n;
    for (int i = 0; i < 2; i++) {
        if (!ReadFile(h, b, sizeof(b), &n, NULL) && GetLastError() != ERROR_MORE_DATA) break;
        WriteFile(h, "pong-reply", 10, &n, NULL);
    }
    return 0;
}

static void probe_pipes(void)
{
    BYTE buf[64];
    DWORD n, rd, av, left, st, inst, fl, osz, isz, mx, mode;
    HANDLE h;

    /* 2a. CreateNamedPipeW parameter matrix. */
    {
        struct cp_e { const char *name; const WCHAR *tag; DWORD om, pm, inst, bufsz; };
        static const struct cp_e cps[] = {
            { "byte_readmsg",  L"c1", PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_READMODE_MESSAGE, 1, 4096 },
            { "openmode0",     L"c2", 0,                  PIPE_TYPE_BYTE, 1, 4096 },
            { "openmode_bit4", L"c3", PIPE_ACCESS_DUPLEX | 4, PIPE_TYPE_BYTE, 1, 4096 },
            { "pipemode_100",  L"c4", PIPE_ACCESS_DUPLEX, 0x100, 1, 4096 },
            { "pipemode_nowait_reject", L"c5", PIPE_ACCESS_DUPLEX,
              PIPE_TYPE_MESSAGE | PIPE_NOWAIT | PIPE_REJECT_REMOTE_CLIENTS, 1, 4096 },
            { "inst0",         L"c6", PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE, 0, 4096 },
            { "inst256",       L"c7", PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE, 256, 4096 },
            { "inst255",       L"c8", PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, 4096 },
            { "bufs0",         L"c9", PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE, 1, 0 },
            { "inbound_only",  L"ca", PIPE_ACCESS_INBOUND, PIPE_TYPE_BYTE, 1, 4096 },
        };
        for (size_t i = 0; i < CNT(cps); i++) {
            h = INVALID_HANDLE_VALUE;
            key("pipe.create.%s", cps[i].name);
            P((h = CreateNamedPipeW(pn(cps[i].tag), cps[i].om, cps[i].pm, cps[i].inst, cps[i].bufsz,
                                    cps[i].bufsz, 0, NULL)) != INVALID_HANDLE_VALUE, NULL, 0);
            close_h(&h);
        }
        h = INVALID_HANDLE_VALUE;
        key("pipe.create.notpipe_ns");
        P((h = CreateNamedPipeW(L"\\\\.\\tt_sweep11_notpipe", PIPE_ACCESS_DUPLEX, 0, 1, 0, 0, 0, NULL))
          != INVALID_HANDLE_VALUE, NULL, 0);
        close_h(&h);
        h = INVALID_HANDLE_VALUE;
        key("pipe.create.empty_name");
        P((h = CreateNamedPipeW(L"", PIPE_ACCESS_DUPLEX, 0, 1, 0, 0, 0, NULL)) != INVALID_HANDLE_VALUE, NULL, 0);
        close_h(&h);
    }

    HANDLE pb = CreateNamedPipeW(pn(L"byte"), PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                 1, 4096, 4096, 0, NULL);
    HANDLE pm = CreateNamedPipeW(pn(L"msg"), PIPE_ACCESS_DUPLEX,
                                 PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
    HANDLE cb = INVALID_HANDLE_VALUE, cm = INVALID_HANDLE_VALUE;
    key("pipe.setup"); P(pb != INVALID_HANDLE_VALUE && pm != INVALID_HANDLE_VALUE, NULL, 0);
    if (pb == INVALID_HANDLE_VALUE || pm == INVALID_HANDLE_VALUE) { close_h(&pb); close_h(&pm); return; }

    h = INVALID_HANDLE_VALUE;
    key("pipe.create.second_inst_busy");
    P((h = CreateNamedPipeW(pn(L"byte"), PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE, 1, 4096, 4096, 0, NULL))
      != INVALID_HANDLE_VALUE, NULL, 0);
    close_h(&h);
    h = INVALID_HANDLE_VALUE;
    key("pipe.create.first_instance_exists");
    P((h = CreateNamedPipeW(pn(L"byte"), PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_TYPE_BYTE,
                            PIPE_UNLIMITED_INSTANCES, 4096, 4096, 0, NULL)) != INVALID_HANDLE_VALUE, NULL, 0);
    close_h(&h);

    /* 2b. Client opens / connect state. */
    h = INVALID_HANDLE_VALUE;
    key("pipe.open.missing");
    P((h = CreateFileW(pn(L"missing"), GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL)) != INVALID_HANDLE_VALUE, NULL, 0);
    close_h(&h);
    key("pipe.connect.nowait_listening");
    mode = PIPE_READMODE_BYTE | PIPE_NOWAIT;
    P(SetNamedPipeHandleState(pb, &mode, NULL, NULL) && !ConnectNamedPipe(pb, NULL) ? (long long)GetLastError() : -1,
      NULL, 0);
    mode = PIPE_READMODE_BYTE | PIPE_WAIT;
    SetNamedPipeHandleState(pb, &mode, NULL, NULL);
    key("pipe.open.byte");
    P((cb = CreateFileW(pn(L"byte"), GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL))
      != INVALID_HANDLE_VALUE, NULL, 0);
    h = INVALID_HANDLE_VALUE;
    key("pipe.open.busy");
    P((h = CreateFileW(pn(L"byte"), GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL)) != INVALID_HANDLE_VALUE, NULL, 0);
    close_h(&h);
    key("pipe.waitnamed.busy"); P(WaitNamedPipeW(pn(L"byte"), 1), NULL, 0);
    key("pipe.waitnamed.missing"); P(WaitNamedPipeW(pn(L"missing"), 1), NULL, 0);
    key("pipe.connect.after_client"); P(ConnectNamedPipe(pb, NULL), NULL, 0);

    /* 2c. Byte-mode I/O. */
    key("pipe.byte.write_hello"); n = RL; P(WriteFile(pb, "hello", 5, &n, NULL), A("n=%ld", NV(n)), 0);
    key("pipe.byte.write_world"); n = RL; P(WriteFile(pb, "world", 5, &n, NULL), A("n=%ld", NV(n)), 0);
    key("pipe.byte.peek3"); rd = av = left = RL; memset(buf, FILL, sizeof(buf));
    P(PeekNamedPipe(cb, buf, 3, &rd, &av, &left), A("rd=%ld;avail=%ld;left=%ld;d=%.3s", NV(rd), NV(av), NV(left),
      (const char *)buf), mutated(buf, sizeof(buf)));
    key("pipe.byte.peek_nulls"); P(PeekNamedPipe(cb, NULL, 0, NULL, NULL, NULL), NULL, 0);
    key("pipe.byte.peek_server_side"); av = RL; P(PeekNamedPipe(pb, NULL, 0, NULL, &av, NULL), A("avail=%ld", NV(av)), 0);
    key("pipe.byte.read3"); n = RL; P(ReadFile(cb, buf, 3, &n, NULL), A("n=%ld", NV(n)), 0);
    key("pipe.byte.read_rest"); n = RL; memset(buf, FILL, sizeof(buf));
    P(ReadFile(cb, buf, 64, &n, NULL), A("n=%ld;d=%.7s", NV(n), (const char *)buf), 0);
    key("pipe.byte.peek_empty"); av = RL; P(PeekNamedPipe(cb, NULL, 0, NULL, &av, NULL), A("avail=%ld", NV(av)), 0);
    key("pipe.byte.state_client"); st = inst = RL;
    P(GetNamedPipeHandleStateW(cb, &st, &inst, NULL, NULL, NULL, 0), A("state=%ld;inst=%ld", NV(st), NV(inst)), 0);
    key("pipe.byte.info_server"); fl = osz = isz = mx = RL;
    P(GetNamedPipeInfo(pb, &fl, &osz, &isz, &mx),
      A("flags=%ld;out=%ld;in=%ld;max=%ld", NV(fl), NV(osz), NV(isz), NV(mx)), 0);
    key("pipe.byte.info_client"); fl = RL;
    P(GetNamedPipeInfo(cb, &fl, NULL, NULL, NULL), A("flags=%ld", NV(fl)), 0);
    key("pipe.byte.set_readmsg"); mode = PIPE_READMODE_MESSAGE;
    P(SetNamedPipeHandleState(cb, &mode, NULL, NULL), NULL, 0);
    key("pipe.byte.set_badmode"); mode = 0x100;
    P(SetNamedPipeHandleState(cb, &mode, NULL, NULL), NULL, 0);
    key("pipe.byte.set_null"); P(SetNamedPipeHandleState(cb, NULL, NULL, NULL), NULL, 0);
    key("pipe.byte.set_collect_local"); mx = 8;
    P(SetNamedPipeHandleState(cb, NULL, &mx, NULL), NULL, 0);
    key("pipe.byte.set_nowait"); mode = PIPE_READMODE_BYTE | PIPE_NOWAIT;
    P(SetNamedPipeHandleState(cb, &mode, NULL, NULL), NULL, 0);
    key("pipe.byte.read_nowait_empty"); n = RL; P(ReadFile(cb, buf, 4, &n, NULL), A("n=%ld", NV(n)), 0);
    mode = PIPE_READMODE_BYTE | PIPE_WAIT;
    SetNamedPipeHandleState(cb, &mode, NULL, NULL);
    key("pipe.byte.transact"); n = RL;
    P(TransactNamedPipe(cb, "q", 1, buf, sizeof(buf), &n, NULL), A("n=%ld", NV(n)), 0);
    key("pipe.byte.peek_bad"); P(PeekNamedPipe(BADH, NULL, 0, NULL, NULL, NULL), NULL, 0);

    /* 2d. Message-mode I/O. */
    key("pipe.msg.open");
    P((cm = CreateFileW(pn(L"msg"), GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL))
      != INVALID_HANDLE_VALUE, NULL, 0);
    key("pipe.msg.state_default"); st = RL;
    P(GetNamedPipeHandleStateW(cm, &st, NULL, NULL, NULL, NULL, 0), A("state=%ld", NV(st)), 0);
    key("pipe.msg.set_readmsg"); mode = PIPE_READMODE_MESSAGE;
    P(SetNamedPipeHandleState(cm, &mode, NULL, NULL), NULL, 0);
    key("pipe.msg.state_after"); st = RL;
    P(GetNamedPipeHandleStateW(cm, &st, NULL, NULL, NULL, NULL, 0), A("state=%ld", NV(st)), 0);
    key("pipe.msg.info_server"); fl = RL; P(GetNamedPipeInfo(pm, &fl, NULL, NULL, NULL), A("flags=%ld", NV(fl)), 0);
    key("pipe.msg.write_hello"); n = RL; P(WriteFile(pm, "hello", 5, &n, NULL), A("n=%ld", NV(n)), 0);
    key("pipe.msg.write_world"); n = RL; P(WriteFile(pm, "world!", 6, &n, NULL), A("n=%ld", NV(n)), 0);
    key("pipe.msg.peek3"); rd = av = left = RL; memset(buf, FILL, sizeof(buf));
    P(PeekNamedPipe(cm, buf, 3, &rd, &av, &left), A("rd=%ld;avail=%ld;left=%ld", NV(rd), NV(av), NV(left)),
      mutated(buf, sizeof(buf)));
    key("pipe.msg.peek_full"); rd = av = left = RL;
    P(PeekNamedPipe(cm, buf, 64, &rd, &av, &left), A("rd=%ld;avail=%ld;left=%ld", NV(rd), NV(av), NV(left)), 0);
    key("pipe.msg.read3"); n = RL; P(ReadFile(cm, buf, 3, &n, NULL), A("n=%ld", NV(n)), 0);
    key("pipe.msg.peek_partial"); rd = av = left = RL;
    P(PeekNamedPipe(cm, NULL, 0, &rd, &av, &left), A("rd=%ld;avail=%ld;left=%ld", NV(rd), NV(av), NV(left)), 0);
    key("pipe.msg.read_rest"); n = RL; P(ReadFile(cm, buf, 64, &n, NULL), A("n=%ld", NV(n)), 0);
    key("pipe.msg.read_next"); n = RL; memset(buf, FILL, sizeof(buf));
    P(ReadFile(cm, buf, 64, &n, NULL), A("n=%ld;d=%.6s", NV(n), (const char *)buf), 0);
    key("pipe.msg.write0"); n = RL; P(WriteFile(pm, "", 0, &n, NULL), A("n=%ld", NV(n)), 0);
    WriteFile(pm, "z", 1, &n, NULL);
    key("pipe.msg.read_after_write0"); n = RL; P(ReadFile(cm, buf, 64, &n, NULL), A("n=%ld", NV(n)), 0);
    if (n == 0) ReadFile(cm, buf, 64, &n, NULL);
    key("pipe.msg.set_readbyte"); mode = PIPE_READMODE_BYTE;
    P(SetNamedPipeHandleState(cm, &mode, NULL, NULL), NULL, 0);
    WriteFile(pm, "ab", 2, &n, NULL);
    WriteFile(pm, "cd", 2, &n, NULL);
    key("pipe.msg.byteread_2msgs"); n = RL; P(ReadFile(cm, buf, 64, &n, NULL), A("n=%ld", NV(n)), 0);
    av = 0;
    if (PeekNamedPipe(cm, NULL, 0, NULL, &av, NULL) && av) ReadFile(cm, buf, av, &n, NULL);
    mode = PIPE_READMODE_MESSAGE;
    SetNamedPipeHandleState(cm, &mode, NULL, NULL);
    WriteFile(pm, "x", 1, &n, NULL);
    key("pipe.msg.transact_unread_data"); n = RL;
    P(TransactNamedPipe(cm, "ping", 4, buf, sizeof(buf), &n, NULL), A("n=%ld", NV(n)), 0);
    av = 0;
    if (PeekNamedPipe(cm, NULL, 0, NULL, &av, NULL) && av) ReadFile(cm, buf, av, &n, NULL);
    av = 0;
    if (PeekNamedPipe(pm, NULL, 0, NULL, &av, NULL) && av) ReadFile(pm, buf, av, &n, NULL);
    {
        HANDLE th = CreateThread(NULL, 0, transact_server, pm, 0, NULL);
        if (th) {
            key("pipe.msg.transact_ok"); n = RL; memset(buf, FILL, sizeof(buf));
            P(TransactNamedPipe(cm, "ping", 4, buf, sizeof(buf), &n, NULL), A("n=%ld;d=%.10s", NV(n),
              (const char *)buf), mutated(buf, sizeof(buf)));
            key("pipe.msg.transact_short"); n = RL;
            P(TransactNamedPipe(cm, "ping", 4, buf, 4, &n, NULL), A("n=%ld", NV(n)), 0);
            key("pipe.msg.transact_short_rest"); n = RL; P(ReadFile(cm, buf, 64, &n, NULL), A("n=%ld", NV(n)), 0);
            WaitForSingleObject(th, 5000);
            CloseHandle(th);
        }
    }
    key("pipe.msg.transact_bad"); n = RL;
    P(TransactNamedPipe(BADH, "ping", 4, buf, sizeof(buf), &n, NULL), A("n=%ld", NV(n)), 0);

    /* 2e. Disconnect / broken pipe. */
    key("pipe.disc.server"); P(DisconnectNamedPipe(pb), NULL, 0);
    key("pipe.disc.client_read"); n = RL; P(ReadFile(cb, buf, 1, &n, NULL), A("n=%ld", NV(n)), 0);
    key("pipe.disc.client_write"); n = RL; P(WriteFile(cb, "a", 1, &n, NULL), A("n=%ld", NV(n)), 0);
    key("pipe.disc.client_peek"); P(PeekNamedPipe(cb, NULL, 0, NULL, NULL, NULL), NULL, 0);
    key("pipe.disc.server_write"); n = RL; P(WriteFile(pb, "a", 1, &n, NULL), A("n=%ld", NV(n)), 0);
    key("pipe.disc.again"); P(DisconnectNamedPipe(pb), NULL, 0);
    key("pipe.disc.client_handle"); P(DisconnectNamedPipe(cb), NULL, 0);
    key("pipe.disc.connect_nowait"); mode = PIPE_READMODE_BYTE | PIPE_NOWAIT;
    SetNamedPipeHandleState(pb, &mode, NULL, NULL);
    P(ConnectNamedPipe(pb, NULL), NULL, 0);
    WriteFile(pm, "q", 1, &n, NULL);
    close_h(&pm);
    key("pipe.broken.read_pending_data"); n = RL; P(ReadFile(cm, buf, 64, &n, NULL), A("n=%ld", NV(n)), 0);
    key("pipe.broken.read"); n = RL; P(ReadFile(cm, buf, 64, &n, NULL), A("n=%ld", NV(n)), 0);
    key("pipe.broken.write"); n = RL; P(WriteFile(cm, "a", 1, &n, NULL), A("n=%ld", NV(n)), 0);
    key("pipe.broken.peek"); P(PeekNamedPipe(cm, NULL, 0, NULL, NULL, NULL), NULL, 0);
    close_h(&cm);
    close_h(&cb);
    close_h(&pb);

    /* 2f. Anonymous pipe. */
    {
        HANDLE r = NULL, w = NULL;
        key("anon.create"); P(CreatePipe(&r, &w, NULL, 0), NULL, 0);
        key("anon.write"); n = RL; P(WriteFile(w, "abc", 3, &n, NULL), A("n=%ld", NV(n)), 0);
        key("anon.write_readend"); n = RL; P(WriteFile(r, "abc", 3, &n, NULL), A("n=%ld", NV(n)), 0);
        key("anon.peek"); av = RL; P(PeekNamedPipe(r, NULL, 0, NULL, &av, NULL), A("avail=%ld", NV(av)), 0);
        key("anon.info"); fl = RL; P(GetNamedPipeInfo(r, &fl, NULL, NULL, NULL), A("flags=%ld", NV(fl)), 0);
        close_h(&w);
        key("anon.read_after_close"); n = RL; P(ReadFile(r, buf, 10, &n, NULL), A("n=%ld", NV(n)), 0);
        key("anon.read_broken"); n = RL; P(ReadFile(r, buf, 10, &n, NULL), A("n=%ld", NV(n)), 0);
        close_h(&r);
    }
}

/* =========================================================================
 * Section 3: Directory enumeration & file operations
 * ========================================================================= */
static int wcmp(const void *a, const void *b) { return wcscmp((const WCHAR *)a, (const WCHAR *)b); }

static void find_row(const WCHAR *path, int info, int op, DWORD flags, void *filter)
{
    WIN32_FIND_DATAW fd;
    WCHAR names[16][32];
    char list[256];
    T(HANDLE h; DWORD g; int cnt = 0; size_t o = 0;
      SetLastError(GLE_SENTINEL);
      h = FindFirstFileExW(path, (FINDEX_INFO_LEVELS)info, &fd, (FINDEX_SEARCH_OPS)op, filter, flags);
      g = GetLastError();
      list[0] = 0;
      if (h != INVALID_HANDLE_VALUE) {
          do {
              if (cnt < 16) { wcsncpy(names[cnt], fd.cFileName, 31); names[cnt][31] = 0; }
              cnt++;
          } while (FindNextFileW(h, &fd));
          g = GetLastError();
          FindClose(h);
          qsort(names, cnt < 16 ? (size_t)cnt : 16u, sizeof(names[0]), wcmp);
          for (int i = 0; i < cnt && i < 16; i++)
              for (int j = 0; names[i][j] && o + 2 < sizeof(list); j++) {
                  if (j == 0 && i) list[o++] = '|';
                  list[o++] = (char)names[i][j];
              }
          list[o] = 0;
      }
      out(h != INVALID_HANDLE_VALUE, g, A("n=%d;names=%s", cnt, list[0] ? list : "-"), 0););
}

static void probe_dir_ops(void)
{
    WCHAR ed[MAX_PATH + 64], p[MAX_PATH + 96];
    static const WCHAR *const files[] = { L"abc.txt", L"aXc.txt", L"b.dat", L"readme" };
    wcscpy(ed, wp(L"enum"));
    CreateDirectoryW(ed, NULL);
    for (size_t i = 0; i < CNT(files); i++) {
        swprintf(p, MAX_PATH + 96, L"%ls\\%ls", ed, files[i]);
        put_file(p, "x", 1);
    }
    swprintf(p, MAX_PATH + 96, L"%ls\\sub", ed);
    CreateDirectoryW(p, NULL);

    /* 3a. FindFirstFileExW info-level x search-op x pattern matrix. */
    {
        struct pat_e { const char *name; const WCHAR *pat; };
        static const struct pat_e pats[] = {
            { "star", L"*" }, { "starstar", L"*.*" }, { "startxt", L"*.txt" }, { "aqc", L"a?c.txt" },
            { "fooquote", L"foo\"" }, { "lt", L"<" }, { "gt", L">" }, { "stardot", L"*." },
            { "lt_txt", L"<.txt" }, { "sub", L"sub" }, { "missing", L"missing\\*" }, { "trail_bs", L"" },
        };
        static const int infos[] = { FindExInfoStandard, FindExInfoBasic, 99 };
        static const int ops[] = { FindExSearchNameMatch, FindExSearchLimitToDirectories, 99 };
        static const char *const iname[] = { "std", "basic", "i99" };
        static const char *const oname[] = { "name", "dirs", "o99" };
        for (size_t a = 0; a < CNT(infos); a++)
            for (size_t b = 0; b < CNT(ops); b++)
                for (size_t c = 0; c < CNT(pats); c++) {
                    swprintf(p, MAX_PATH + 96, L"%ls\\%ls", ed, pats[c].pat);
                    key("find.%s.%s.%s", iname[a], oname[b], pats[c].name);
                    find_row(p, infos[a], ops[b], 0, NULL);
                }
        key("find.empty_string"); find_row(L"", FindExInfoStandard, FindExSearchNameMatch, 0, NULL);
        swprintf(p, MAX_PATH + 96, L"%ls\\*.TXT", ed);
        key("find.flags.upper_txt"); find_row(p, FindExInfoStandard, FindExSearchNameMatch, 0, NULL);
        key("find.flags.case_sensitive");
        find_row(p, FindExInfoStandard, FindExSearchNameMatch, FIND_FIRST_EX_CASE_SENSITIVE, NULL);
        swprintf(p, MAX_PATH + 96, L"%ls\\*", ed);
        key("find.flags.large_fetch");
        find_row(p, FindExInfoBasic, FindExSearchNameMatch, FIND_FIRST_EX_LARGE_FETCH, NULL);
        key("find.flags.bad100"); find_row(p, FindExInfoStandard, FindExSearchNameMatch, 0x100, NULL);
        {
            DWORD dummy = 0;
            key("find.filter_nonnull"); find_row(p, FindExInfoStandard, FindExSearchNameMatch, 0, &dummy);
        }
        key("find.op_devices"); find_row(p, FindExInfoStandard, FindExSearchLimitToDevices, 0, NULL);
        swprintf(p, MAX_PATH + 96, L"%ls\\abc.txt", ed);
        {
            WIN32_FIND_DATAW fd;
            HANDLE h = FindFirstFileW(p, &fd);
            key("find.next_after_end"); P(FindNextFileW(h, &fd), NULL, 0);
            key("find.next_after_end2"); P(FindNextFileW(h, &fd), NULL, 0);
            if (h != INVALID_HANDLE_VALUE) FindClose(h);
            key("find.close_bad"); P(FindClose(BADH), NULL, 0);
            key("find.close_invalid"); P(FindClose(INVALID_HANDLE_VALUE), NULL, 0);
        }
    }

    /* 3b. CopyFileExW. */
    {
        WCHAR src[MAX_PATH + 64], dst[MAX_PATH + 64], dir[MAX_PATH + 64];
        BOOL cancel = TRUE;
        wcscpy(src, wp(L"src.txt"));
        wcscpy(dst, wp(L"dst.txt"));
        wcscpy(dir, wp(L"d"));
        put_file(src, "0123456789abcdef", 16);
        CreateDirectoryW(dir, NULL);
        key("copy.new_failifexists");
        P(CopyFileExW(src, dst, NULL, NULL, NULL, COPY_FILE_FAIL_IF_EXISTS), A("size=%lld", fsize(dst)), 0);
        key("copy.exist_failifexists"); P(CopyFileExW(src, dst, NULL, NULL, NULL, COPY_FILE_FAIL_IF_EXISTS), NULL, 0);
        key("copy.exist_overwrite"); P(CopyFileExW(src, dst, NULL, NULL, NULL, 0), A("size=%lld", fsize(dst)), 0);
        key("copy.missing_src"); P(CopyFileExW(wp(L"nope.txt"), wp(L"dst3.txt"), NULL, NULL, NULL, 0), NULL, 0);
        key("copy.dir_src"); P(CopyFileExW(dir, wp(L"dst4"), NULL, NULL, NULL, 0), A("exists=%d", exists(wp(L"dst4"))), 0);
        key("copy.dst_is_dir"); P(CopyFileExW(src, dir, NULL, NULL, NULL, 0), NULL, 0);
        key("copy.same"); P(CopyFileExW(src, src, NULL, NULL, NULL, 0), A("size=%lld", fsize(src)), 0);
        key("copy.missing_dstdir"); P(CopyFileExW(src, wp(L"nodir\\x.txt"), NULL, NULL, NULL, 0), NULL, 0);
        key("copy.cancel_preset");
        P(CopyFileExW(src, wp(L"dst2.txt"), NULL, NULL, &cancel, 0), A("exists=%d", exists(wp(L"dst2.txt"))), 0);
        SetFileAttributesW(dst, FILE_ATTRIBUTE_READONLY);
        key("copy.readonly_dst"); P(CopyFileExW(src, dst, NULL, NULL, NULL, 0), NULL, 0);
        SetFileAttributesW(dst, FILE_ATTRIBUTE_NORMAL);
        key("copy.badflags"); P(CopyFileExW(src, dst, NULL, NULL, NULL, 0x80000000u), NULL, 0);
    }

    /* 3c. MoveFileExW. */
    {
        WCHAR m1[MAX_PATH + 64], m2[MAX_PATH + 64], dir[MAX_PATH + 64], dir2[MAX_PATH + 64];
        wcscpy(m1, wp(L"m1.txt"));
        wcscpy(m2, wp(L"m2.txt"));
        wcscpy(dir, wp(L"d"));
        wcscpy(dir2, wp(L"d2"));
        put_file(m1, "m1", 2);
        key("move.new"); P(MoveFileExW(m1, m2, 0), A("src=%d;dst=%d", exists(m1), exists(m2)), 0);
        put_file(m1, "m1x", 3);
        key("move.onto_exist"); P(MoveFileExW(m1, m2, 0), A("src=%d;size=%lld", exists(m1), fsize(m2)), 0);
        key("move.onto_exist_replace");
        P(MoveFileExW(m1, m2, MOVEFILE_REPLACE_EXISTING), A("src=%d;size=%lld", exists(m1), fsize(m2)), 0);
        key("move.missing_src"); P(MoveFileExW(m1, wp(L"m9.txt"), 0), NULL, 0);
        key("move.same"); P(MoveFileExW(m2, m2, 0), A("exists=%d", exists(m2)), 0);
        key("move.copy_allowed"); P(MoveFileExW(m2, m1, MOVEFILE_COPY_ALLOWED), A("src=%d;dst=%d", exists(m2), exists(m1)), 0);
        key("move.write_through"); P(MoveFileExW(m1, m2, MOVEFILE_WRITE_THROUGH), A("src=%d;dst=%d", exists(m1), exists(m2)), 0);
        key("move.badflags100"); P(MoveFileExW(m2, m1, 0x100), A("src=%d;dst=%d", exists(m2), exists(m1)), 0);
        if (!exists(m2)) MoveFileExW(m1, m2, 0);
        key("move.null_dst"); P(MoveFileExW(m2, NULL, 0), A("exists=%d", exists(m2)), 0);
        key("move.dir"); P(MoveFileExW(dir, dir2, 0), A("src=%d;dst=%d", exists(dir), exists(dir2)), 0);
        MoveFileExW(dir2, dir, 0);
        /* Fresh objects per row so earlier divergences cannot cascade. */
        put_file(m2, "m2", 2);
        key("move.dir_onto_file_replace");
        P(MoveFileExW(dir, m2, MOVEFILE_REPLACE_EXISTING), A("dir=%d;size=%lld", exists(dir), fsize(m2)), 0);
        put_file(wp(L"m3.txt"), "m3", 2);
        CreateDirectoryW(wp(L"d3"), NULL);
        key("move.file_onto_dir_replace");
        P(MoveFileExW(wp(L"m3.txt"), wp(L"d3"), MOVEFILE_REPLACE_EXISTING), A("file=%d", exists(wp(L"m3.txt"))), 0);
        key("move.missing_dstdir"); P(MoveFileExW(wp(L"m3.txt"), wp(L"nodir\\m.txt"), 0), NULL, 0);
    }

    /* 3d. SetFilePointerEx / SetEndOfFile. */
    {
        struct sk_e { const char *name; LONGLONG off; DWORD method; };
        static const struct sk_e sks[] = {
            { "begin_10", 10, FILE_BEGIN }, { "cur_5", 5, FILE_CURRENT }, { "end_0", 0, FILE_END },
            { "end_m10", -10, FILE_END }, { "begin_m1", -1, FILE_BEGIN }, { "cur_m1000", -1000, FILE_CURRENT },
            { "method3", 0, 3 }, { "begin_1000", 1000, FILE_BEGIN }, { "begin_4g", 0x100000000LL, FILE_BEGIN },
            { "cur_0", 0, FILE_CURRENT },
        };
        BYTE z[100];
        WCHAR sf[MAX_PATH + 64];
        LARGE_INTEGER li, np;
        memset(z, 0, sizeof(z));
        wcscpy(sf, wp(L"seek.bin"));
        put_file(sf, z, 100);
        HANDLE h = CreateFileW(sf, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        HANDLE hro = CreateFileW(sf, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        for (size_t i = 0; i < CNT(sks); i++) {
            key("seek.%s", sks[i].name);
            li.QuadPart = sks[i].off;
            np.QuadPart = -7;
            P(SetFilePointerEx(h, li, &np, sks[i].method), A("new=%lld", (long long)np.QuadPart), 0);
        }
        li.QuadPart = 3;
        key("seek.null_newptr"); P(SetFilePointerEx(h, li, NULL, FILE_BEGIN), A("pos=%lu", fpos(h)), 0);
        key("seek.bad_handle"); np.QuadPart = -7;
        P(SetFilePointerEx(BADH, li, &np, FILE_BEGIN), A("new=%lld", (long long)np.QuadPart), 0);
        key("seek.legacy_negative"); P((long long)SetFilePointer(h, -50, NULL, FILE_BEGIN), A("pos=%lu", fpos(h)), 0);
        static const LONGLONG eofs[] = { 200, 50, 0 };
        for (size_t i = 0; i < CNT(eofs); i++) {
            li.QuadPart = eofs[i];
            SetFilePointerEx(h, li, NULL, FILE_BEGIN);
            key("eof.at_%lld", (long long)eofs[i]); P(SetEndOfFile(h), A("size=%lld", fsize(sf)), 0);
        }
        li.QuadPart = 0x7FFFFFFFFFFFFFFFLL;
        SetFilePointerEx(h, li, NULL, FILE_BEGIN);
        key("eof.at_huge"); P(SetEndOfFile(h), A("size=%lld", fsize(sf)), 0);
        key("eof.readonly"); P(SetEndOfFile(hro), A("size=%lld", fsize(sf)), 0);
        key("eof.bad_handle"); P(SetEndOfFile(BADH), NULL, 0);
        close_h(&h);
        close_h(&hro);
    }
}

/* =========================================================================
 * Section 4: Registry lifecycle (HKCU\Software\TitaniaSweep11Tmp only)
 * ========================================================================= */
typedef LONG (WINAPI *fn_RegCreateKeyExW)(HKEY, LPCWSTR, DWORD, LPWSTR, DWORD, REGSAM, LPSECURITY_ATTRIBUTES,
                                          PHKEY, LPDWORD);
typedef LONG (WINAPI *fn_RegOpenKeyExW)(HKEY, LPCWSTR, DWORD, REGSAM, PHKEY);
typedef LONG (WINAPI *fn_RegCloseKey)(HKEY);
typedef LONG (WINAPI *fn_RegSetValueExW)(HKEY, LPCWSTR, DWORD, DWORD, const BYTE *, DWORD);
typedef LONG (WINAPI *fn_RegQueryValueExW)(HKEY, LPCWSTR, LPDWORD, LPDWORD, LPBYTE, LPDWORD);
typedef LONG (WINAPI *fn_RegEnumKeyExW)(HKEY, DWORD, LPWSTR, LPDWORD, LPDWORD, LPWSTR, LPDWORD, PFILETIME);
typedef LONG (WINAPI *fn_RegEnumValueW)(HKEY, DWORD, LPWSTR, LPDWORD, LPDWORD, LPDWORD, LPBYTE, LPDWORD);
typedef LONG (WINAPI *fn_RegQueryInfoKeyW)(HKEY, LPWSTR, LPDWORD, LPDWORD, LPDWORD, LPDWORD, LPDWORD, LPDWORD,
                                           LPDWORD, LPDWORD, LPDWORD, PFILETIME);
typedef LONG (WINAPI *fn_RegDeleteValueW)(HKEY, LPCWSTR);
typedef LONG (WINAPI *fn_RegDeleteKeyExW)(HKEY, LPCWSTR, REGSAM, DWORD);
typedef LONG (WINAPI *fn_RegDeleteTreeW)(HKEY, LPCWSTR);

/* ASCII-narrow a short wide name (registry names here are ASCII). */
static const char *nar(const WCHAR *w)
{
    static char b[40];
    size_t i = 0;
    for (; w[i] && i + 1 < sizeof(b); i++) b[i] = (char)w[i];
    b[i] = 0;
    return b;
}

static fn_RegOpenKeyExW  pROK;
static fn_RegCloseKey    pRCK;
static fn_RegDeleteTreeW pRDT;

static void rclose(HKEY *k)
{
    if (*k) pRCK(*k);
    *k = NULL;
}

static void probe_reg(void)
{
    fn_RegCreateKeyExW  pCK = (fn_RegCreateKeyExW)gpa("advapi32.dll", "RegCreateKeyExW");
    fn_RegSetValueExW   pSV = (fn_RegSetValueExW)gpa("advapi32.dll", "RegSetValueExW");
    fn_RegQueryValueExW pQV = (fn_RegQueryValueExW)gpa("advapi32.dll", "RegQueryValueExW");
    fn_RegEnumKeyExW    pEK = (fn_RegEnumKeyExW)gpa("advapi32.dll", "RegEnumKeyExW");
    fn_RegEnumValueW    pEV = (fn_RegEnumValueW)gpa("advapi32.dll", "RegEnumValueW");
    fn_RegQueryInfoKeyW pQI = (fn_RegQueryInfoKeyW)gpa("advapi32.dll", "RegQueryInfoKeyW");
    fn_RegDeleteValueW  pDV = (fn_RegDeleteValueW)gpa("advapi32.dll", "RegDeleteValueW");
    fn_RegDeleteKeyExW  pDK = (fn_RegDeleteKeyExW)gpa("advapi32.dll", "RegDeleteKeyExW");
    if (!pCK || !pROK || !pRCK || !pSV || !pQV || !pEK || !pEV || !pQI || !pDV || !pDK || !pRDT) return;

    HKEY hr = NULL, hk = NULL, hv = NULL, hx = NULL, he = NULL;
    DWORD disp, type, cb, c1, c2, c3, c4, c5, c6;
    _Alignas(8) BYTE buf[64];
    WCHAR name[32];
    const REGSAM all = KEY_ALL_ACCESS;
    HKEY hcu = HKEY_CURRENT_USER;

    /* 4a. RegCreateKeyExW. */
    key("reg.create.root_new"); disp = RL;
    PR(pCK(hcu, ROOT, 0, NULL, REG_OPTION_NON_VOLATILE, all, NULL, &hr, &disp), A("disp=%ld", NV(disp)), hr != NULL);
    if (!hr) return;
    key("reg.create.root_exist"); disp = RL;
    PR(pCK(hcu, ROOT, 0, NULL, REG_OPTION_NON_VOLATILE, all, NULL, &hk, &disp), A("disp=%ld", NV(disp)), hk != NULL);
    rclose(&hk);
    key("reg.create.volatile"); disp = RL;
    PR(pCK(hr, L"vol", 0, NULL, REG_OPTION_VOLATILE, all, NULL, &hv, &disp), A("disp=%ld", NV(disp)), hv != NULL);
    key("reg.create.nonvol_under_vol"); disp = RL;
    PR(pCK(hv, L"c", 0, NULL, REG_OPTION_NON_VOLATILE, all, NULL, &hk, &disp), A("disp=%ld", NV(disp)), hk != NULL);
    rclose(&hk);
    key("reg.create.vol_under_vol"); disp = RL;
    PR(pCK(hv, L"c", 0, NULL, REG_OPTION_VOLATILE, all, NULL, &hk, &disp), A("disp=%ld", NV(disp)), hk != NULL);
    rclose(&hk);
    key("reg.create.vol_reopen_nonvol"); disp = RL;
    PR(pCK(hr, L"vol", 0, NULL, REG_OPTION_NON_VOLATILE, all, NULL, &hk, &disp), A("disp=%ld", NV(disp)), hk != NULL);
    rclose(&hk);
    key("reg.create.bad_opts10"); disp = RL;
    PR(pCK(hr, L"badopt", 0, NULL, 0x10, all, NULL, &hk, &disp), A("disp=%ld", NV(disp)), hk != NULL);
    rclose(&hk);
    key("reg.create.null_disp");
    PR(pCK(hr, L"nd", 0, NULL, 0, all, NULL, &hk, NULL), NULL, hk != NULL);
    rclose(&hk);
    key("reg.create.leading_bs"); disp = RL;
    PR(pCK(hr, L"\\lead", 0, NULL, 0, all, NULL, &hk, &disp), A("disp=%ld", NV(disp)), hk != NULL);
    rclose(&hk);
    key("reg.create.empty_subkey"); disp = RL;
    PR(pCK(hr, L"", 0, NULL, 0, all, NULL, &hk, &disp), A("disp=%ld", NV(disp)), hk != NULL);
    rclose(&hk);
    key("reg.create.nested"); disp = RL;
    PR(pCK(hr, L"a\\b\\c", 0, NULL, 0, all, NULL, &hk, &disp), A("disp=%ld", NV(disp)), hk != NULL);
    rclose(&hk);
    key("reg.create.class"); disp = RL;
    PR(pCK(hr, L"cls", 0, (LPWSTR)L"MyClass", 0, all, NULL, &hk, &disp), A("disp=%ld", NV(disp)), hk != NULL);
    rclose(&hk);
    key("reg.create.bad_hkey"); disp = RL;
    PR(pCK((HKEY)BADH, L"x", 0, NULL, 0, all, NULL, &hk, &disp), A("disp=%ld", NV(disp)), hk != NULL);
    rclose(&hk);

    /* 4b. RegOpenKeyExW. */
    {
        struct op_e { const char *name; const WCHAR *sub; DWORD opts; REGSAM sam; };
        static const struct op_e ops[] = {
            { "empty",       L"",       0, KEY_READ },
            { "null",        NULL,      0, KEY_READ },
            { "missing",     L"nope",   0, KEY_READ },
            { "leading_bs",  L"\\vol",  0, KEY_READ },
            { "trailing_bs", L"vol\\",  0, KEY_READ },
            { "nested",      L"a\\b",   0, KEY_READ },
            { "case",        L"VOL",    0, KEY_READ },
            { "sam0",        L"vol",    0, 0 },
            { "sam_maxallowed", L"vol", 0, MAXIMUM_ALLOWED },
            { "sam_syssec",  L"vol",    0, ACCESS_SYSTEM_SECURITY },
            { "opts1",       L"vol",    1, KEY_READ },
            { "opts_openlink", L"vol",  REG_OPTION_OPEN_LINK, KEY_READ },
            { "wow_both",    L"vol",    0, KEY_READ | KEY_WOW64_32KEY | KEY_WOW64_64KEY },
        };
        for (size_t i = 0; i < CNT(ops); i++) {
            key("reg.open.%s", ops[i].name);
            PR(pROK(hr, ops[i].sub, ops[i].opts, ops[i].sam, &hk), NULL, hk != NULL);
            rclose(&hk);
        }
        key("reg.open.bad_hkey"); PR(pROK((HKEY)BADH, L"x", 0, KEY_READ, &hk), NULL, hk != NULL);
        rclose(&hk);
    }

    /* 4c. RegSetValueExW / RegQueryValueExW type matrix. */
    {
        static const BYTE  v_none[2] = { 9, 8 };
        static const WCHAR v_sz[] = L"abc";
        static const WCHAR v_esz[] = L"%TMP%x";
        static const BYTE  v_bin[3] = { 1, 2, 3 };
        static const DWORD v_dw = 0x11223344u;
        static const BYTE  v_dwbe[4] = { 0x11, 0x22, 0x33, 0x44 };
        static const WCHAR v_msz[] = L"a\0bc\0";
        static const ULONGLONG v_qw = 0x0102030405060708ULL;
        struct val_e { const char *name; const WCHAR *wname; DWORD type; const void *data; DWORD cb; };
        static const struct val_e vals[] = {
            { "none",   L"none",   REG_NONE,             v_none, sizeof(v_none) },
            { "sz",     L"sz",     REG_SZ,               v_sz,   sizeof(v_sz) },
            { "esz",    L"esz",    REG_EXPAND_SZ,        v_esz,  sizeof(v_esz) },
            { "bin",    L"bin",    REG_BINARY,           v_bin,  sizeof(v_bin) },
            { "dw",     L"dw",     REG_DWORD,            &v_dw,  sizeof(v_dw) },
            { "dwbe",   L"dwbe",   REG_DWORD_BIG_ENDIAN, v_dwbe, sizeof(v_dwbe) },
            { "msz",    L"msz",    REG_MULTI_SZ,         v_msz,  sizeof(v_msz) },
            { "qw",     L"qw",     REG_QWORD,            &v_qw,  sizeof(v_qw) },
            { "type99", L"type99", 99,                   v_bin,  2 },
        };
        key("reg.val.create_key"); disp = RL;
        PR(pCK(hr, L"vals", 0, NULL, 0, all, NULL, &hx, &disp), A("disp=%ld", NV(disp)), hx != NULL);
        if (hx) {
            for (size_t i = 0; i < CNT(vals); i++) {
                const struct val_e *v = &vals[i];
                key("reg.val.%s.set", v->name);
                PR(pSV(hx, v->wname, 0, v->type, (const BYTE *)v->data, v->cb), NULL, 0);
                key("reg.val.%s.query", v->name); type = cb = RL; cb = sizeof(buf); memset(buf, FILL, sizeof(buf));
                PR(pQV(hx, v->wname, NULL, &type, buf, &cb),
                   A("type=%ld;cb=%ld;match=%d", NV(type), NV(cb), cb == v->cb && !memcmp(buf, v->data, v->cb)),
                   mutated(buf, sizeof(buf)));
                key("reg.val.%s.size_only", v->name); type = cb = RL;
                PR(pQV(hx, v->wname, NULL, &type, NULL, &cb), A("type=%ld;cb=%ld", NV(type), NV(cb)), 0);
                key("reg.val.%s.short1", v->name); type = RL; cb = 1; memset(buf, FILL, sizeof(buf));
                PR(pQV(hx, v->wname, NULL, &type, buf, &cb), A("type=%ld;cb=%ld", NV(type), NV(cb)),
                   mutated(buf, sizeof(buf)));
                key("reg.val.%s.cb0", v->name); type = RL; cb = 0; memset(buf, FILL, sizeof(buf));
                PR(pQV(hx, v->wname, NULL, &type, buf, &cb), A("type=%ld;cb=%ld", NV(type), NV(cb)),
                   mutated(buf, sizeof(buf)));
            }
            struct sv_e { const char *name; const WCHAR *wname; DWORD type; const void *data; DWORD cb; };
            const struct sv_e svs[] = {
                { "null_data_cb0", L"nd0",  REG_BINARY, NULL, 0 },
                { "null_data_cb4", L"nd4",  REG_BINARY, NULL, 4 },
                { "sz_no_nul",     L"snn",  REG_SZ,     v_sz, 6 },
                { "sz_odd_cb",     L"sodd", REG_SZ,     v_sz, 5 },
                { "sz_empty_cb0",  L"se0",  REG_SZ,     v_sz, 0 },
                { "dword_cb3",     L"dw3",  REG_DWORD,  &v_dw, 3 },
                { "dword_cb8",     L"dw8",  REG_DWORD,  &v_qw, 8 },
                { "qword_cb4",     L"qw4",  REG_QWORD,  &v_dw, 4 },
                { "default",       NULL,    REG_SZ,     v_sz, sizeof(v_sz) },
            };
            for (size_t i = 0; i < CNT(svs); i++) {
                key("reg.val.%s.set", svs[i].name);
                PR(pSV(hx, svs[i].wname, 0, svs[i].type, (const BYTE *)svs[i].data, svs[i].cb), NULL, 0);
                key("reg.val.%s.query", svs[i].name); type = RL; cb = sizeof(buf);
                PR(pQV(hx, svs[i].wname ? svs[i].wname : L"", NULL, &type, buf, &cb),
                   A("type=%ld;cb=%ld", NV(type), NV(cb)), 0);
            }
            key("reg.val.set_reserved1"); PR(pSV(hx, L"res", 1, REG_DWORD, (const BYTE *)&v_dw, 4), NULL, 0);
            key("reg.val.missing"); type = cb = RL; cb = sizeof(buf);
            PR(pQV(hx, L"nope", NULL, &type, buf, &cb), A("type=%ld;cb=%ld", NV(type), NV(cb)), 0);
            key("reg.val.reserved_nonnull"); c1 = 0; cb = sizeof(buf);
            PR(pQV(hx, L"dw", &c1, &type, buf, &cb), NULL, 0);
            key("reg.val.query_null_all"); PR(pQV(hx, L"dw", NULL, NULL, NULL, NULL), NULL, 0);
            key("reg.val.query_data_nullcb"); PR(pQV(hx, L"dw", NULL, &type, buf, NULL), NULL, 0);
            key("reg.val.bad_hkey"); cb = sizeof(buf); PR(pQV((HKEY)BADH, L"dw", NULL, &type, buf, &cb), NULL, 0);
            key("reg.val.set_readonly_key");
            PR(pROK(hr, L"vals", 0, KEY_READ, &hk) ? -1L : pSV(hk, L"ro", 0, REG_DWORD, (const BYTE *)&v_dw, 4),
               NULL, 0);
            rclose(&hk);
            key("reg.delval.dw"); PR(pDV(hx, L"dw"), NULL, 0);
            key("reg.delval.dw_again"); PR(pDV(hx, L"dw"), NULL, 0);
            key("reg.delval.default"); PR(pDV(hx, NULL), NULL, 0);
            key("reg.delval.default_again"); PR(pDV(hx, L""), NULL, 0);
            key("reg.delval.bad_hkey"); PR(pDV((HKEY)BADH, L"dw"), NULL, 0);
            rclose(&hx);
        }
    }

    /* 4d. RegEnumKeyExW / RegEnumValueW / RegQueryInfoKeyW on a known key. */
    {
        static const DWORD dv = 7;
        static const WCHAR xy[] = L"xy";
        static const DWORD idx[] = { 0, 1, 2, 99 };
        pCK(hr, L"enum", 0, NULL, 0, all, NULL, &he, NULL);
        if (he) {
            pCK(he, L"k2", 0, NULL, 0, all, NULL, &hk, NULL); rclose(&hk);
            pCK(he, L"k1", 0, NULL, 0, all, NULL, &hk, NULL); rclose(&hk);
            pSV(he, L"v1", 0, REG_DWORD, (const BYTE *)&dv, 4);
            pSV(he, L"v2", 0, REG_SZ, (const BYTE *)xy, sizeof(xy));
            for (size_t i = 0; i < CNT(idx); i++) {
                key("reg.enumkey.idx%lu", (unsigned long)idx[i]); c1 = 32; name[0] = 0;
                PR(pEK(he, idx[i], name, &c1, NULL, NULL, NULL, NULL),
                   A("cch=%ld;name=%s", NV(c1), nar(name)), 0);
                key("reg.enumval.idx%lu", (unsigned long)idx[i]); c1 = 32; type = RL; cb = sizeof(buf); name[0] = 0;
                PR(pEV(he, idx[i], name, &c1, NULL, &type, buf, &cb),
                   A("cch=%ld;name=%s;type=%ld;cb=%ld", NV(c1), nar(name),
                     NV(type), NV(cb)), 0);
            }
            static const DWORD cchs[] = { 0, 1, 2, 3 };
            for (size_t i = 0; i < CNT(cchs); i++) {
                key("reg.enumkey.cch%lu", (unsigned long)cchs[i]); c1 = cchs[i]; memset(name, FILL, sizeof(name));
                PR(pEK(he, 0, name, &c1, NULL, NULL, NULL, NULL), A("cch=%ld", NV(c1)),
                   mutated((const BYTE *)name, sizeof(name)));
                key("reg.enumval.cch%lu", (unsigned long)cchs[i]); c1 = cchs[i]; cb = sizeof(buf);
                memset(name, FILL, sizeof(name));
                PR(pEV(he, 0, name, &c1, NULL, NULL, buf, &cb), A("cch=%ld;cb=%ld", NV(c1), NV(cb)),
                   mutated((const BYTE *)name, sizeof(name)));
            }
            key("reg.enumval.short_data"); c1 = 32; cb = 1; type = RL;
            PR(pEV(he, 0, name, &c1, NULL, &type, buf, &cb), A("cch=%ld;type=%ld;cb=%ld", NV(c1), NV(type), NV(cb)), 0);
            key("reg.enumval.nodata"); c1 = 32;
            PR(pEV(he, 1, name, &c1, NULL, NULL, NULL, NULL), A("cch=%ld", NV(c1)), 0);
            key("reg.enumkey.reserved_nonnull"); c1 = 32; c2 = 0;
            PR(pEK(he, 0, name, &c1, &c2, NULL, NULL, NULL), NULL, 0);
            key("reg.enumkey.bad_hkey"); c1 = 32; PR(pEK((HKEY)BADH, 0, name, &c1, NULL, NULL, NULL, NULL), NULL, 0);
            key("reg.queryinfo.enum"); c1 = c2 = c3 = c4 = c5 = c6 = RL;
            PR(pQI(he, NULL, NULL, NULL, &c1, &c2, &c3, &c4, &c5, &c6, NULL, NULL),
               A("subkeys=%ld;maxsub=%ld;maxcls=%ld;values=%ld;maxvname=%ld;maxval=%ld",
                 NV(c1), NV(c2), NV(c3), NV(c4), NV(c5), NV(c6)), 0);
            key("reg.queryinfo.root"); c1 = c4 = RL;
            PR(pQI(hr, NULL, NULL, NULL, &c1, NULL, NULL, &c4, NULL, NULL, NULL, NULL),
               A("subkeys=%ld;values=%ld", NV(c1), NV(c4)), 0);
            key("reg.queryinfo.allnull");
            PR(pQI(he, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL), NULL, 0);
            if (!pROK(hr, L"cls", 0, KEY_READ, &hk)) {
                key("reg.queryinfo.class_cch0"); c1 = 0;
                PR(pQI(hk, name, &c1, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL), A("cch=%ld", NV(c1)), 0);
                key("reg.queryinfo.class_ok"); c1 = 32; name[0] = 0;
                PR(pQI(hk, name, &c1, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL),
                   A("cch=%ld;cls_ok=%d", NV(c1), !wcscmp(name, L"MyClass")), 0);
                rclose(&hk);
            }
            key("reg.queryinfo.bad_hkey"); c1 = RL;
            PR(pQI((HKEY)BADH, NULL, NULL, NULL, &c1, NULL, NULL, NULL, NULL, NULL, NULL, NULL), NULL, 0);

            /* 4e. RegDeleteKeyExW. */
            key("reg.delkey.nonempty"); PR(pDK(hr, L"enum", 0, 0), NULL, 0);
            key("reg.delkey.k1"); PR(pDK(he, L"k1", 0, 0), NULL, 0);
            key("reg.delkey.k1_again"); PR(pDK(he, L"k1", 0, 0), NULL, 0);
            key("reg.delkey.wow64_64"); PR(pDK(he, L"k2", KEY_WOW64_64KEY, 0), NULL, 0);
            pCK(he, L"k3", 0, NULL, 0, all, NULL, &hk, NULL); rclose(&hk);
            key("reg.delkey.sam1"); PR(pDK(he, L"k3", 1, 0), NULL, 0);
            pCK(he, L"k4", 0, NULL, 0, all, NULL, &hk, NULL); rclose(&hk);
            key("reg.delkey.reserved1"); PR(pDK(he, L"k4", 0, 1), NULL, 0);
            key("reg.delkey.bad_hkey"); PR(pDK((HKEY)BADH, L"k4", 0, 0), NULL, 0);
            pCK(he, L"k5", 0, NULL, 0, all, NULL, &hk, NULL);
            key("reg.delkey.open_handle"); PR(pDK(he, L"k5", 0, 0), NULL, 0);
            key("reg.delkey.set_on_deleted"); PR(pSV(hk, L"x", 0, REG_DWORD, (const BYTE *)&dv, 4), NULL, 0);
            key("reg.delkey.create_under_deleted");
            { HKEY h2 = NULL; PR(pCK(hk, L"y", 0, NULL, 0, all, NULL, &h2, NULL), NULL, h2 != NULL); rclose(&h2); }
            rclose(&hk);
            key("reg.queryinfo.enum_after"); c1 = c4 = RL;
            PR(pQI(he, NULL, NULL, NULL, &c1, NULL, NULL, &c4, NULL, NULL, NULL, NULL),
               A("subkeys=%ld;values=%ld", NV(c1), NV(c4)), 0);
            rclose(&he);
            key("reg.delkey.now_empty_enum_k4"); PR(pDK(hr, L"enum\\k4", 0, 0), NULL, 0);
            pDK(hr, L"enum\\k3", 0, 0);
            key("reg.delkey.now_empty_enum"); PR(pDK(hr, L"enum", 0, 0), NULL, 0);
        }
    }
    rclose(&hv);
    rclose(&hr);
    pRDT(hcu, ROOT);
}

/* =========================================================================
 * Section 5: CreateProcessW errors, attribute lists, handle inheritance flags
 * ========================================================================= */
static void cp_row(const char *k, const WCHAR *app, const WCHAR *cmdl, DWORD flags, void *si, BOOL inherit,
                   const WCHAR *cwd)
{
    WCHAR cmd[MAX_PATH + 64];
    PROCESS_INFORMATION pi;
    DWORD code = RL;
    memset(&pi, 0, sizeof(pi));
    if (cmdl) wcscpy(cmd, cmdl);
    key("%s", k);
    /* Every success path is CREATE_SUSPENDED + terminated immediately: no leaked children. */
    T(BOOL r; DWORD g;
      SetLastError(GLE_SENTINEL);
      r = CreateProcessW(app, cmdl ? cmd : NULL, NULL, NULL, inherit, flags | CREATE_SUSPENDED, NULL, cwd,
                         (STARTUPINFOW *)si, &pi);
      g = r ? 0 : GetLastError(); /* Win11 CreateProcessInternalW leaves transient AppCompat/SxS GLE on success. */
      if (r) {
          TerminateProcess(pi.hProcess, 0x77);
          WaitForSingleObject(pi.hProcess, 10000);
          GetExitCodeProcess(pi.hProcess, &code);
          CloseHandle(pi.hThread);
          CloseHandle(pi.hProcess);
      }
      out(r, g, A("exit=%ld", NV(code)), 0););
}

static void probe_proc(void)
{
    WCHAR self[MAX_PATH], cmd[MAX_PATH + 32];
    STARTUPINFOW si;
    STARTUPINFOEXW sx;
    SIZE_T sz = 0;
    DWORD fl;
    GetModuleFileNameW(NULL, self, MAX_PATH);
    swprintf(cmd, MAX_PATH + 32, L"\"%ls\" --child", self);
    put_file(wp(L"text.exe"), "hello world", 11);
    put_file(wp(L"empty.exe"), "", 0);
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);

    cp_row("proc.null_both", NULL, NULL, 0, &si, FALSE, NULL);
    cp_row("proc.missing_app", wp(L"nope.exe"), NULL, 0, &si, FALSE, NULL);
    cp_row("proc.missing_cmd", NULL, L"tt_sweep11_nope_zz.exe", 0, &si, FALSE, NULL);
    cp_row("proc.dir_app", g_dir, NULL, 0, &si, FALSE, NULL);
    cp_row("proc.text_exe", wp(L"text.exe"), NULL, 0, &si, FALSE, NULL);
    cp_row("proc.empty_exe", wp(L"empty.exe"), NULL, 0, &si, FALSE, NULL);
    cp_row("proc.ok_suspended", self, cmd, 0, &si, FALSE, NULL);
    cp_row("proc.ok_cmd_only", NULL, cmd, 0, &si, FALSE, NULL);
    cp_row("proc.newconsole_detached", self, cmd, CREATE_NEW_CONSOLE | DETACHED_PROCESS, &si, FALSE, NULL);
    cp_row("proc.ext_flag_plain_si", self, cmd, EXTENDED_STARTUPINFO_PRESENT, &si, FALSE, NULL);
    cp_row("proc.missing_cwd", self, cmd, 0, &si, FALSE, wp(L"nodir"));
    cp_row("proc.cwd_is_file", self, cmd, 0, &si, FALSE, wp(L"text.exe"));
    si.cb = 0;
    cp_row("proc.si_cb0", self, cmd, 0, &si, FALSE, NULL);
    memset(&sx, 0, sizeof(sx));
    sx.StartupInfo.cb = sizeof(sx);
    cp_row("proc.si_cb_ex_noflag", self, cmd, 0, &sx, FALSE, NULL);
    cp_row("proc.ext_si_null_list", self, cmd, EXTENDED_STARTUPINFO_PRESENT, &sx, FALSE, NULL);

    /* Proc-thread attribute list + PROC_THREAD_ATTRIBUTE_HANDLE_LIST inheritance rules. */
    key("proc.attr.init_query");
    P(InitializeProcThreadAttributeList(NULL, 1, 0, &sz), A("size_nz=%d", sz != 0), 0);
    {
        SIZE_T sz2 = 0;
        key("proc.attr.init_query_flags1");
        P(InitializeProcThreadAttributeList(NULL, 1, 1, &sz2), A("size_nz=%d", sz2 != 0), 0);
    }
    LPPROC_THREAD_ATTRIBUTE_LIST al = sz ? (LPPROC_THREAD_ATTRIBUTE_LIST)HeapAlloc(GetProcessHeap(), 0, sz) : NULL;
    if (al) {
        SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
        HANDLE ev_ni = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE ev_in = CreateEventW(&sa, TRUE, FALSE, NULL);
        HANDLE hl;
        SIZE_T sz3 = sz;
        key("proc.attr.init"); P(InitializeProcThreadAttributeList(al, 1, 0, &sz3), NULL, 0);
        key("proc.attr.update_badattr"); hl = ev_in;
        P(UpdateProcThreadAttribute(al, 0, 0xFFFF, &hl, sizeof(hl), NULL, NULL), NULL, 0);
        key("proc.attr.update_badsize");
        P(UpdateProcThreadAttribute(al, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, &hl, 3, NULL, NULL), NULL, 0);
        key("proc.attr.update_flags1");
        P(UpdateProcThreadAttribute(al, 1, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, &hl, sizeof(hl), NULL, NULL), NULL, 0);
        hl = ev_ni;
        key("proc.attr.update_handle_list");
        P(UpdateProcThreadAttribute(al, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, &hl, sizeof(hl), NULL, NULL), NULL, 0);
        key("proc.attr.update_overflow");
        P(UpdateProcThreadAttribute(al, 0, PROC_THREAD_ATTRIBUTE_PARENT_PROCESS, &hl, sizeof(hl), NULL, NULL), NULL, 0);
        sx.lpAttributeList = al;
        cp_row("proc.handle_list.noninheritable", self, cmd, EXTENDED_STARTUPINFO_PRESENT, &sx, TRUE, NULL);
        hl = ev_in;
        cp_row("proc.handle_list.inheritable", self, cmd, EXTENDED_STARTUPINFO_PRESENT, &sx, TRUE, NULL);
        cp_row("proc.handle_list.inherit_false", self, cmd, EXTENDED_STARTUPINFO_PRESENT, &sx, FALSE, NULL);
        sx.StartupInfo.cb = sizeof(STARTUPINFOW);
        cp_row("proc.handle_list.short_cb", self, cmd, EXTENDED_STARTUPINFO_PRESENT, &sx, TRUE, NULL);
        DeleteProcThreadAttributeList(al);
        HeapFree(GetProcessHeap(), 0, al);

        /* Handle inheritance flags. */
        key("hinfo.get_noninherit"); fl = RL; P(GetHandleInformation(ev_ni, &fl), A("flags=%ld", NV(fl)), 0);
        key("hinfo.get_inherit"); fl = RL; P(GetHandleInformation(ev_in, &fl), A("flags=%ld", NV(fl)), 0);
        key("hinfo.set_inherit"); P(SetHandleInformation(ev_ni, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT), NULL, 0);
        key("hinfo.get_after_set"); fl = RL; P(GetHandleInformation(ev_ni, &fl), A("flags=%ld", NV(fl)), 0);
        key("hinfo.clear_inherit"); P(SetHandleInformation(ev_ni, HANDLE_FLAG_INHERIT, 0), NULL, 0);
        key("hinfo.set_mask0"); P(SetHandleInformation(ev_ni, 0, HANDLE_FLAG_INHERIT), NULL, 0);
        key("hinfo.get_after_mask0"); fl = RL; P(GetHandleInformation(ev_ni, &fl), A("flags=%ld", NV(fl)), 0);
        key("hinfo.set_badmask"); P(SetHandleInformation(ev_ni, 0x100, 0x100), NULL, 0);
        key("hinfo.get_bad"); fl = RL; P(GetHandleInformation(BADH, &fl), A("flags=%ld", NV(fl)), 0);
        key("hinfo.set_bad"); P(SetHandleInformation(BADH, HANDLE_FLAG_INHERIT, 0), NULL, 0);
        key("hinfo.get_pseudo_proc"); fl = RL;
        P(GetHandleInformation(GetCurrentProcess(), &fl), A("flags=%ld", NV(fl)), 0);
        {
            HANDLE dup = NULL;
            key("hinfo.dup_inherit");
            P(DuplicateHandle(GetCurrentProcess(), ev_ni, GetCurrentProcess(), &dup, 0, TRUE, DUPLICATE_SAME_ACCESS),
              (fl = RL, GetHandleInformation(dup, &fl), A("flags=%ld", NV(fl))), 0);
            close_h(&dup);
            key("hinfo.dup_noinherit");
            P(DuplicateHandle(GetCurrentProcess(), ev_in, GetCurrentProcess(), &dup, 0, FALSE, DUPLICATE_SAME_ACCESS),
              (fl = RL, GetHandleInformation(dup, &fl), A("flags=%ld", NV(fl))), 0);
            close_h(&dup);
        }
        close_h(&ev_ni);
        close_h(&ev_in);
    }
}

/* =========================================================================
 * Section 6: Winsock loopback state transitions
 * ========================================================================= */
typedef int    (WINAPI *fn_WSAStartup)(WORD, LPWSADATA);
typedef int    (WINAPI *fn_WSACleanup)(void);
typedef int    (WINAPI *fn_WSAGetLastError)(void);
typedef SOCKET (WINAPI *fn_socket)(int, int, int);
typedef int    (WINAPI *fn_closesocket)(SOCKET);
typedef int    (WINAPI *fn_bind)(SOCKET, const struct sockaddr *, int);
typedef int    (WINAPI *fn_listen)(SOCKET, int);
typedef SOCKET (WINAPI *fn_accept)(SOCKET, struct sockaddr *, int *);
typedef int    (WINAPI *fn_connect)(SOCKET, const struct sockaddr *, int);
typedef int    (WINAPI *fn_getname)(SOCKET, struct sockaddr *, int *);
typedef int    (WINAPI *fn_shutdown)(SOCKET, int);
typedef int    (WINAPI *fn_select)(int, fd_set *, fd_set *, fd_set *, const struct timeval *);
typedef int    (WINAPI *fn_WSAPoll)(WSAPOLLFD *, ULONG, INT);
typedef int    (WINAPI *fn_ioctlsocket)(SOCKET, long, u_long *);
typedef int    (WINAPI *fn_send)(SOCKET, const char *, int, int);
typedef int    (WINAPI *fn_recv)(SOCKET, char *, int, int);
typedef int    (WINAPI *fn_setsockopt)(SOCKET, int, int, const char *, int);

static fn_WSAGetLastError pWSAGetLastError;

static struct sockaddr_in lo(USHORT port_net)
{
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    ((BYTE *)&a.sin_addr)[0] = 127;
    ((BYTE *)&a.sin_addr)[3] = 1;
    a.sin_port = port_net;
    return a;
}

static int is_lo(const struct sockaddr_in *a)
{
    const BYTE *b = (const BYTE *)&a->sin_addr;
    return a->sin_family == AF_INET && b[0] == 127 && b[1] == 0 && b[2] == 0 && b[3] == 1;
}

/* FD_ISSET without __WSAFDIsSet (keeps ws2_32 import-free). */
static int fd_has(const fd_set *s, SOCKET x)
{
    for (u_int i = 0; i < s->fd_count; i++)
        if (s->fd_array[i] == x) return 1;
    return 0;
}

static void probe_sock(void)
{
#define WS(T_, n_) T_ p##n_ = (T_)gpa("ws2_32.dll", #n_)
    WS(fn_WSAStartup, WSAStartup); WS(fn_WSACleanup, WSACleanup); WS(fn_socket, socket);
    WS(fn_closesocket, closesocket); WS(fn_bind, bind); WS(fn_listen, listen); WS(fn_accept, accept);
    WS(fn_connect, connect); WS(fn_getname, getsockname); WS(fn_getname, getpeername);
    WS(fn_shutdown, shutdown); WS(fn_select, select); WS(fn_WSAPoll, WSAPoll); WS(fn_ioctlsocket, ioctlsocket);
    WS(fn_send, send); WS(fn_recv, recv); WS(fn_setsockopt, setsockopt);
#undef WS
    pWSAGetLastError = (fn_WSAGetLastError)gpa("ws2_32.dll", "WSAGetLastError");
    if (!pWSAStartup || !pWSACleanup || !psocket || !pclosesocket || !pbind || !plisten || !paccept ||
        !pconnect || !pgetsockname || !pgetpeername || !pshutdown || !pselect || !pWSAPoll || !pioctlsocket ||
        !psend || !precv || !psetsockopt || !pWSAGetLastError)
        return;

    WSADATA wd;
    struct sockaddr_in a, la, b2;
    int len;
    u_long nb;
    char rb[16];
    fd_set rs, ws;
    struct timeval tv0 = { 0, 0 }, tv2 = { 2, 0 };
    WSAPOLLFD pf;
    SOCKET t = INVALID_SOCKET, u = INVALID_SOCKET, c = INVALID_SOCKET, s = INVALID_SOCKET, x = INVALID_SOCKET;
#define SADDR(p) ((struct sockaddr *)(p))
#define NAME_AUX(p, l) A("fam=%d;lo=%d;port_nz=%d;len=%d", (p)->sin_family, is_lo(p), (p)->sin_port != 0, l)

    key("sock.startup"); PR(pWSAStartup(MAKEWORD(2, 2), &wd), NULL, 0);
    /* Warm up WSPStartup (mswsock/wshtcpip lazy init) so first probed socket() has clean LastError. */
    x = psocket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (x != INVALID_SOCKET) { pclosesocket(x); x = INVALID_SOCKET; }
    key("sock.socket.tcp"); PS((t = psocket(AF_INET, SOCK_STREAM, IPPROTO_TCP)) != INVALID_SOCKET, NULL, 0);
    if (t == INVALID_SOCKET) { pWSACleanup(); return; }
    key("sock.getsockname.unbound"); len = sizeof(a); memset(&a, 0, sizeof(a));
    PS(pgetsockname(t, SADDR(&a), &len), A("len=%d", len), 0);
    key("sock.getpeername.unbound"); len = sizeof(a); PS(pgetpeername(t, SADDR(&a), &len), A("len=%d", len), 0);
    key("sock.listen.unbound"); PS(plisten(t, 1), NULL, 0);
    key("sock.accept.unbound"); PS((x = paccept(t, NULL, NULL)) == INVALID_SOCKET ? -1 : 1, NULL, 0);
    if (x != INVALID_SOCKET) { pclosesocket(x); x = INVALID_SOCKET; }
    key("sock.shutdown.unconnected"); PS(pshutdown(t, SD_BOTH), NULL, 0);
    la = lo(0);
    key("sock.bind.null"); PS(pbind(t, NULL, sizeof(la)), NULL, 0);
    key("sock.bind.short_len"); PS(pbind(t, SADDR(&la), 4), NULL, 0);
    key("sock.bind.ok"); PS(pbind(t, SADDR(&la), sizeof(la)), NULL, 0);
    key("sock.bind.double"); PS(pbind(t, SADDR(&la), sizeof(la)), NULL, 0);
    key("sock.getsockname.bound"); len = sizeof(la); memset(&la, 0, sizeof(la));
    PS(pgetsockname(t, SADDR(&la), &len), NAME_AUX(&la, len), 0);
    key("sock.getsockname.short"); len = 4; PS(pgetsockname(t, SADDR(&a), &len), A("len=%d", len), 0);
    key("sock.getsockname.null_len"); PS(pgetsockname(t, SADDR(&a), NULL), NULL, 0);
    key("sock.getpeername.bound"); len = sizeof(a); PS(pgetpeername(t, SADDR(&a), &len), NULL, 0);
    key("sock.listen.backlog0"); PS(plisten(t, 0), NULL, 0);
    key("sock.listen.again_somaxconn"); PS(plisten(t, SOMAXCONN), NULL, 0);
    key("sock.accept.blocking_check_nb"); nb = 1; PS(pioctlsocket(t, FIONBIO, &nb), NULL, 0);
    key("sock.accept.empty_nb"); PS((x = paccept(t, NULL, NULL)) == INVALID_SOCKET ? -1 : 1, NULL, 0);
    if (x != INVALID_SOCKET) { pclosesocket(x); x = INVALID_SOCKET; }
    nb = 0; pioctlsocket(t, FIONBIO, &nb);

    /* Misc listen/bind on throwaway sockets. */
    x = psocket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    {
        struct { struct sockaddr_in a; BYTE pad[16]; } b2p;
        memset(&b2p, 0, sizeof(b2p));
        b2p.a = lo(0);
        key("sock.bind.long_len"); PS(pbind(x, SADDR(&b2p.a), (int)sizeof(b2p)), NULL, 0);
    }
    key("sock.listen.backlog_neg"); PS(plisten(x, -1), NULL, 0);
    pclosesocket(x);
    x = psocket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    b2 = lo(0);
    b2.sin_family = 23;
    key("sock.bind.af_mismatch"); PS(pbind(x, SADDR(&b2), sizeof(b2)), NULL, 0);
    pclosesocket(x);
    x = INVALID_SOCKET;
    key("sock.socket.udp"); PS((u = psocket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)) != INVALID_SOCKET, NULL, 0);
    key("sock.listen.udp_unbound"); PS(plisten(u, 1), NULL, 0);
    b2 = lo(0);
    key("sock.bind.udp"); PS(pbind(u, SADDR(&b2), sizeof(b2)), NULL, 0);
    key("sock.listen.udp_bound"); PS(plisten(u, 1), NULL, 0);
    key("sock.accept.udp"); PS((x = paccept(u, NULL, NULL)) == INVALID_SOCKET ? -1 : 1, NULL, 0);
    if (x != INVALID_SOCKET) { pclosesocket(x); x = INVALID_SOCKET; }

    /* Connected TCP pair. */
    key("sock.socket.client"); PS((c = psocket(AF_INET, SOCK_STREAM, IPPROTO_TCP)) != INVALID_SOCKET, NULL, 0);
    key("sock.connect.short_len"); PS(pconnect(c, SADDR(&la), 4), NULL, 0);
    key("sock.connect.ok"); PS(pconnect(c, SADDR(&la), sizeof(la)), NULL, 0);
    FD_ZERO(&rs); FD_SET(t, &rs);
    key("sock.accept.pending"); len = sizeof(a); memset(&a, 0, sizeof(a));
    PS((pselect(0, &rs, NULL, NULL, &tv2) == 1 && (s = paccept(t, SADDR(&a), &len)) != INVALID_SOCKET) ? 1 : -1,
       NAME_AUX(&a, len), 0);
    key("sock.connect.again"); PS(pconnect(c, SADDR(&la), sizeof(la)), NULL, 0);
    key("sock.getpeername.connected"); len = sizeof(a); memset(&a, 0, sizeof(a));
    PS(pgetpeername(c, SADDR(&a), &len), A("lo=%d;port_eq=%d;len=%d", is_lo(&a), a.sin_port == la.sin_port, len), 0);
    key("sock.getpeername.short"); len = 4; PS(pgetpeername(c, SADDR(&a), &len), A("len=%d", len), 0);
    key("sock.getsockname.accepted"); len = sizeof(a); memset(&a, 0, sizeof(a));
    PS(pgetsockname(s, SADDR(&a), &len), A("lo=%d;port_eq=%d;len=%d", is_lo(&a), a.sin_port == la.sin_port, len), 0);

    /* select / WSAPoll. */
    key("sock.select.all_null"); PS(pselect(0, NULL, NULL, NULL, &tv0), NULL, 0);
    FD_ZERO(&rs); FD_ZERO(&ws);
    key("sock.select.empty_sets"); PS(pselect(0, &rs, &ws, NULL, &tv0), NULL, 0);
    FD_ZERO(&ws); FD_SET(s, &ws);
    key("sock.select.write_ready"); PS(pselect(0, NULL, &ws, NULL, &tv0), A("set=%d", fd_has(&ws, s)), 0);
    FD_ZERO(&rs); FD_SET(s, &rs);
    key("sock.select.read_idle"); PS(pselect(0, &rs, NULL, NULL, &tv0), A("set=%d", fd_has(&rs, s)), 0);
    FD_ZERO(&rs); FD_SET(t, &rs);
    key("sock.select.listener_idle"); PS(pselect(0, &rs, NULL, NULL, &tv0), A("set=%d", fd_has(&rs, t)), 0);
    FD_ZERO(&rs); FD_SET(BADS, &rs);
    key("sock.select.bad_socket"); PS(pselect(0, &rs, NULL, NULL, &tv0), NULL, 0);
    key("sock.send.client"); PS(psend(c, "ping", 4, 0), NULL, 0);
    FD_ZERO(&rs); FD_SET(s, &rs);
    key("sock.select.read_ready"); PS(pselect(0, &rs, NULL, NULL, &tv2), A("set=%d", fd_has(&rs, s)), 0);
    pf.fd = c; pf.events = POLLOUT; pf.revents = 0;
    key("sock.poll.nfds0"); PS(pWSAPoll(&pf, 0, 0), NULL, 0);
    key("sock.poll.write"); PS(pWSAPoll(&pf, 1, 0), A("revents=0x%x", (unsigned)(USHORT)pf.revents), 0);
    pf.fd = c; pf.events = POLLPRI; pf.revents = 0;
    key("sock.poll.pri_invalid"); PS(pWSAPoll(&pf, 1, 0), A("revents=0x%x", (unsigned)(USHORT)pf.revents), 0);
    pf.fd = BADS; pf.events = POLLIN; pf.revents = 0;
    key("sock.poll.badfd"); PS(pWSAPoll(&pf, 1, 0), A("revents=0x%x", (unsigned)(USHORT)pf.revents), 0);
    pf.fd = s; pf.events = POLLIN; pf.revents = 0;
    key("sock.poll.read_data"); PS(pWSAPoll(&pf, 1, 0), A("revents=0x%x", (unsigned)(USHORT)pf.revents), 0);
    pf.fd = t; pf.events = POLLIN; pf.revents = 0;
    key("sock.poll.listener_idle"); PS(pWSAPoll(&pf, 1, 0), A("revents=0x%x", (unsigned)(USHORT)pf.revents), 0);
    key("sock.recv.data"); memset(rb, 0, sizeof(rb));
    PS(precv(s, rb, sizeof(rb), 0), A("d=%.4s", rb), 0);
    nb = 1; pioctlsocket(s, FIONBIO, &nb);
    key("sock.recv.empty_nb"); PS(precv(s, rb, sizeof(rb), 0), NULL, 0);

    /* shutdown transitions. */
    key("sock.shutdown.bad_how"); PS(pshutdown(c, 99), NULL, 0);
    key("sock.shutdown.send"); PS(pshutdown(c, SD_SEND), NULL, 0);
    key("sock.send.after_shutdown"); PS(psend(c, "x", 1, 0), NULL, 0);
    nb = 0; pioctlsocket(s, FIONBIO, &nb);
    {
        DWORD to = 2000;
        psetsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&to, sizeof(to));
    }
    key("sock.recv.eof"); PS(precv(s, rb, sizeof(rb), 0), NULL, 0);
    pf.fd = s; pf.events = POLLIN; pf.revents = 0;
    key("sock.poll.after_fin"); PS(pWSAPoll(&pf, 1, 0), A("revents=0x%x", (unsigned)(USHORT)pf.revents), 0);
    key("sock.shutdown.recv"); PS(pshutdown(s, SD_RECEIVE), NULL, 0);
    key("sock.recv.after_shutdown"); PS(precv(s, rb, sizeof(rb), 0), NULL, 0);
    key("sock.shutdown.both"); PS(pshutdown(c, SD_BOTH), NULL, 0);

    /* UDP connect / AF_UNSPEC disconnect. */
    key("sock.udp.connect"); PS(pconnect(u, SADDR(&la), sizeof(la)), NULL, 0);
    key("sock.udp.getpeername"); len = sizeof(a); memset(&a, 0, sizeof(a));
    PS(pgetpeername(u, SADDR(&a), &len), A("lo=%d;port_eq=%d", is_lo(&a), a.sin_port == la.sin_port), 0);
    b2 = lo(0);
    b2.sin_family = AF_UNSPEC;
    key("sock.udp.connect_unspec"); PS(pconnect(u, SADDR(&b2), sizeof(b2)), NULL, 0);
    key("sock.udp.getpeername_after"); len = sizeof(a); PS(pgetpeername(u, SADDR(&a), &len), NULL, 0);
    key("sock.udp.shutdown_unconnected"); PS(pshutdown(u, SD_SEND), NULL, 0);

    /* Closed / bogus sockets. */
    key("sock.closesocket.client"); PS(pclosesocket(c), NULL, 0);
    key("sock.closed.send"); PS(psend(c, "x", 1, 0), NULL, 0);
    key("sock.closesocket.again"); PS(pclosesocket(c), NULL, 0);
    key("sock.closesocket.bad"); PS(pclosesocket(BADS), NULL, 0);
    if (s != INVALID_SOCKET) pclosesocket(s);
    pclosesocket(u);
    pclosesocket(t);
    key("sock.cleanup"); PS(pWSACleanup(), NULL, 0);
#undef SADDR
#undef NAME_AUX
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    (void)argv;
    if (argc > 1) return 0; /* CreateProcessW probe child: exit immediately. */
#ifndef _MSC_VER
    AddVectoredExceptionHandler(1, veh);
#endif
    install_noop_iph();
    disable_dangerous_privileges();
    pROK = (fn_RegOpenKeyExW)gpa("advapi32.dll", "RegOpenKeyExW");
    pRCK = (fn_RegCloseKey)gpa("advapi32.dll", "RegCloseKey");
    pRDT = (fn_RegDeleteTreeW)gpa("advapi32.dll", "RegDeleteTreeW");
    if (pRDT) pRDT(HKEY_CURRENT_USER, ROOT); /* stale state from an aborted run */

    WCHAR tmp[MAX_PATH];
    g_pid = GetCurrentProcessId();
    GetTempPathW(MAX_PATH, tmp);
    size_t tl = wcslen(tmp);
    if (tl > 0 && tmp[tl - 1] == L'\\') tmp[tl - 1] = 0;
    swprintf(g_dir, MAX_PATH, L"%ls\\tt_sweep11_%lu", tmp, (unsigned long)g_pid);
    if (!CreateDirectoryW(g_dir, NULL) && GetLastError() != ERROR_ALREADY_EXISTS) {
        swprintf(g_dir, MAX_PATH, L"Z:\\tmp\\tt_sweep11_%lu", (unsigned long)g_pid);
        CreateDirectoryW(g_dir, NULL);
    }

    printf("# sweep11_oracle arch=%s ptr=%u\n", sizeof(void *) == 8 ? "x64" : "x86", (unsigned)sizeof(void *));
    probe_file_io();
    probe_pipes();
    probe_dir_ops();
    probe_reg();
    probe_proc();
    probe_sock();

    rm_tree(g_dir);
    HKEY hk = NULL;
    key("cleanup.dir_gone"); P(!exists(g_dir), NULL, 0);
    key("cleanup.reg_gone"); PR(pROK ? pROK(HKEY_CURRENT_USER, ROOT, 0, KEY_READ, &hk) : -1L, NULL, hk != NULL);
    if (hk) pRCK(hk);
    fflush(stdout);
    return 0;
}
