/*
 * q1440.h - frame of the q1440 oracles (sweep111_oracle.c, sweep112_oracle.c): open questions of wave 1440.
 *
 * Every group of cases runs in a child process with a time limit. The number and key of the case that runs are in
 * shared memory: when a child dies or hangs, the parent writes that case's row (CRASH:<exit code> or TIMEOUT) and
 * starts a new child at the next case, so a crash or hang costs one case, or at most its group.
 *
 * Output: oracle-TSV v2, one row per call: group.case.arguments <TAB> OK | EXC:<code> | CRASH:<code> | TIMEOUT |
 * SKIP:<why> | INFO <TAB> return value <TAB> last error ("kept": still 0xDEADBEEF, "-": not used by this call)
 * <TAB> other outputs. No addresses the system chose, no process ids, no user or machine names.
 *
 *   <exe>                    all groups, 85 s in total (win-probe.yml stops an oracle after 90 s)
 *   <exe> run SECONDS [TXT]  the groups whose name contains TXT, with another total
 */
#pragma once
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef COBJMACROS
#define COBJMACROS
#endif
#include <winsock2.h>
#include <windows.h>
#include <winioctl.h>
#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

typedef LONG NTS;
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } UStr;
typedef struct { ULONG Length; HANDLE RootDirectory; UStr *ObjectName; ULONG Attributes; void *Sd, *Sqos; } OAttr;
typedef struct { union { NTS Status; void *Pointer; }; ULONG_PTR Information; } Iosb;

#define SEED 0xDEADBEEFu
#define SENT ((HANDLE)(ULONG_PTR)0xDEADBEEFu)
#define PF(t, f) t f        /* a function pointer of type t */
#define GET(m, n) ((void *)GetProcAddress((m), (n)))

typedef struct { volatile LONG cur, done, again; char key[240]; } Shared;
typedef struct { const char *name; void (*fn)(int); int arg; int exe; int ms; } Group;   /* exe: 0 this file, 1/2 a copy
                                                                                without/with LARGE_ADDRESS_AWARE */
static Shared *g_sh;
static int g_cur, g_from;
static char g_key[240], g_pre[96];
static volatile LONGLONG g_ret;
static volatile DWORD g_err, g_exc;
static HMODULE g_nt, g_k32;

static volatile DWORD g_xn;             /* the parameters of the last caught exception */
static volatile ULONG_PTR g_xp[3];
static __inline int xnote(const EXCEPTION_RECORD *r)
{
    int i;
    g_xn = r->NumberParameters;
    for (i = 0; i < 3; i++) g_xp[i] = (DWORD)i < r->NumberParameters ? r->ExceptionInformation[i] : 0;
    return EXCEPTION_EXECUTE_HANDLER;
}

/* ---- structured exceptions: __try, and with MinGW a vectored handler that jumps out ---- */
#ifdef _MSC_VER
#define TRY __try {
#define CATCH } __except (xnote(GetExceptionInformation()->ExceptionRecord)) { g_exc = GetExceptionCode(); }
static void seh_init(void) {}
#else
#pragma GCC diagnostic ignored "-Wclobbered"     /* a local may be stale after a caught exception; the real runs use __try */
static jmp_buf g_jb;
static volatile LONG g_armed;
static DWORD g_armed_tid;
static LONG CALLBACK seh_veh(EXCEPTION_POINTERS *ep)
{
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (!g_armed || GetCurrentThreadId() != g_armed_tid || (c >> 30) < 2) return EXCEPTION_CONTINUE_SEARCH;
    g_armed = 0;
    g_exc = c;
    xnote(ep->ExceptionRecord);
    longjmp(g_jb, 1);
}
#define TRY if (!setjmp(g_jb)) { g_armed_tid = GetCurrentThreadId(); g_armed = 1;
#define CATCH g_armed = 0; }
static void seh_init(void) { AddVectoredExceptionHandler(1, seh_veh); }
#endif

/* one call: g_ret, g_err (last error, SEED when untouched), g_exc */
#define CALL(expr) do { g_exc = 0; g_ret = 0; g_err = SEED; \
    TRY SetLastError(SEED); g_ret = (LONGLONG)(expr); g_err = GetLastError(); CATCH } while (0)
/* one call that returns a pointer */
#define PCALL(expr) CALL((ULONG_PTR)(expr))
/* one call whose result is not a row of its own */
#define QUIET(expr) do { LONGLONG r_ = g_ret; DWORD e_ = g_err, x_ = g_exc; CALL(expr); g_ret = r_; g_err = e_; g_exc = x_; } while (0)

static void put(const char *s, int n)
{
    DWORD w;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), s, (DWORD)n, &w, NULL);
}

static void line(const char *key, const char *st, const char *ret, const char *err, const char *detail)
{
    static char b[7000];
    int n = snprintf(b, sizeof b, "%s\t%s\t%s\t%s\t%s\n", key, st, ret, err, detail && *detail ? detail : "-");
    if (n >= (int)sizeof b) { n = (int)sizeof b - 1; b[n - 1] = '\n'; }
    put(b, n);
}

/* starts the case <group>.<fmt>; 0: an earlier child already ran it */
static int CASE(const char *fmt, ...)
{
    va_list ap;
    int n;
    if (++g_cur < g_from) return 0;
    n = snprintf(g_key, sizeof g_key, "%s.", g_pre);
    va_start(ap, fmt);
    vsnprintf(g_key + n, sizeof g_key - (size_t)n, fmt, ap);
    va_end(ap);
    memcpy(g_sh->key, g_key, sizeof g_key);
    InterlockedExchange(&g_sh->cur, g_cur);
    g_exc = 0;
    return 1;
}

static void vrow(int hex, int err, const char *fmt, va_list ap)
{
    static char d[6000];
    char st[24] = "OK", r[24], e[16];
    d[0] = 0;
    if (fmt) vsnprintf(d, sizeof d, fmt, ap);
    if (hex) snprintf(r, sizeof r, "0x%08lX", (unsigned long)g_ret);
    else snprintf(r, sizeof r, "%lld", (long long)g_ret);
    if (!err) strcpy(e, "-");
    else if (g_err == SEED) strcpy(e, "kept");
    else snprintf(e, sizeof e, "%lu", (unsigned long)g_err);
    if (g_exc) {
        snprintf(st, sizeof st, "EXC:%08lX", (unsigned long)g_exc);
        strcpy(r, "-");
        strcpy(e, "-");
    }
    line(g_key, st, r, e, d);
}
#define ROWFN(name, hex, err) static __inline void name(const char *fmt, ...) \
    { va_list ap; va_start(ap, fmt); vrow(hex, err, fmt, ap); va_end(ap); }
ROWFN(ROW, 0, 1)      /* return value decimal, last error */
ROWFN(ROWST, 1, 0)    /* a status: hexadecimal, no last error */
static void SKIPROW(const char *why) { char s[64]; snprintf(s, sizeof s, "SKIP:%s", why); line(g_key, s, "-", "-", "-"); }
static void INFO(const char *key, const char *fmt, ...)
{
    char d[1500], k[240];
    va_list ap;
    if (!CASE("%s", key)) return;
    va_start(ap, fmt);
    vsnprintf(d, sizeof d, fmt, ap);
    va_end(ap);
    snprintf(k, sizeof k, "%s", g_key);
    line(k, "INFO", "-", "-", d);
}

/* a file name in the directory of this run */
static WCHAR g_dir[MAX_PATH];
static WCHAR *path_in(WCHAR *out, const WCHAR *name) { _snwprintf(out, MAX_PATH, L"%ls\\%ls", g_dir, name); out[MAX_PATH - 1] = 0; return out; }

static void rmtree(const WCHAR *dir)
{
    WCHAR p[MAX_PATH];
    WIN32_FIND_DATAW fd;
    HANDLE h;
    _snwprintf(p, MAX_PATH, L"%ls\\*", dir);
    p[MAX_PATH - 1] = 0;
    h = FindFirstFileW(p, &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
            _snwprintf(p, MAX_PATH, L"%ls\\%ls", dir, fd.cFileName);
            p[MAX_PATH - 1] = 0;
            SetFileAttributesW(p, FILE_ATTRIBUTE_NORMAL);
            if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) DeleteFileW(p);
            else if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) RemoveDirectoryW(p);
            else rmtree(p);
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    RemoveDirectoryW(dir);
}

/* a read-write page followed by no-access pages: *na is the first no-access byte, size bytes before it are usable */
static __inline BYTE *guarded(SIZE_T before, SIZE_T after, BYTE **na)
{
    SIZE_T b = (before + 0xFFF) & ~(SIZE_T)0xFFF, a = (after + 0xFFF) & ~(SIZE_T)0xFFF;
    BYTE *p = VirtualAlloc(NULL, b + a, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    DWORD old;
    if (!p) return NULL;
    VirtualProtect(p + b, a, PAGE_NOACCESS, &old);
    *na = p + b;
    return p;
}

static DWORD reg_dword(const WCHAR *sub, const WCHAR *name)
{
    HMODULE a = LoadLibraryW(L"advapi32.dll");
    PF(LONG, (WINAPI *get))(HKEY, const WCHAR *, const WCHAR *, DWORD, DWORD *, void *, DWORD *) = a ? GET(a, "RegGetValueW") : NULL;
    DWORD v = 0, n = sizeof v;
    return get && !get(HKEY_LOCAL_MACHINE, sub, name, 0x10 /* RRF_RT_REG_DWORD */, NULL, &v, &n) ? v : 0;
}
static void reg_string(const WCHAR *sub, const WCHAR *name, WCHAR *out, DWORD n)
{
    HMODULE a = LoadLibraryW(L"advapi32.dll");
    PF(LONG, (WINAPI *get))(HKEY, const WCHAR *, const WCHAR *, DWORD, DWORD *, void *, DWORD *) = a ? GET(a, "RegGetValueW") : NULL;
    n *= sizeof(WCHAR);
    if (!get || get(HKEY_LOCAL_MACHINE, sub, name, 2 /* RRF_RT_REG_SZ */, NULL, out, &n)) wcscpy(out, L"?");
}

/* the machine: rows of kind INFO, which no comparison looks at */
static __inline void grp_env(int arg)
{
    static const WCHAR cv[] = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion";
    OSVERSIONINFOEXW v;
    SYSTEM_INFO si;
    MEMORYSTATUSEX ms;
    WCHAR ed[64], it[64], root[MAX_PATH], fs[32];
    DWORD sess = 99, spc = 0, bps = 0, fc = 0, tc = 0;
    ULARGE_INTEGER avail;
    BOOL wow = FALSE;
    PF(NTS, (WINAPI *gv))(OSVERSIONINFOEXW *) = GET(g_nt, "RtlGetVersion");
    (void)arg;
    memset(&v, 0, sizeof v);
    v.dwOSVersionInfoSize = sizeof v;
    if (gv) gv(&v);
    reg_string(cv, L"EditionID", ed, 64);
    reg_string(cv, L"InstallationType", it, 64);
    ProcessIdToSessionId(GetCurrentProcessId(), &sess);
    IsWow64Process(GetCurrentProcess(), &wow);
    INFO("version", "%lu.%lu.%lu.%lu product_type=%d (1 client, 3 server) suite=0x%x edition=%ls install=%ls", v.dwMajorVersion,
         v.dwMinorVersion, v.dwBuildNumber, reg_dword(cv, L"UBR"), v.wProductType, v.wSuiteMask, ed, it);
    memset(&si, 0, sizeof si);
    GetSystemInfo(&si);
    ms.dwLength = sizeof ms;
    GlobalMemoryStatusEx(&ms);
    INFO("process", "ptr=%d wow64=%d session=%lu min_app=%p max_app=%p granularity=0x%lx virtual_mib=%llu physical_mib=%llu commit_mib=%llu",
         (int)sizeof(void *), wow, sess, si.lpMinimumApplicationAddress, si.lpMaximumApplicationAddress, si.dwAllocationGranularity,
         ms.ullTotalVirtual >> 20, ms.ullTotalPhys >> 20, ms.ullTotalPageFile >> 20);
    wcscpy(fs, L"?");
    wcscpy(root, g_dir);
    root[3] = 0;
    GetVolumeInformationW(root, NULL, 0, NULL, NULL, NULL, fs, 32);
    GetDiskFreeSpaceW(root, &spc, &bps, &fc, &tc);
    avail.QuadPart = 0;
    GetDiskFreeSpaceExW(root, &avail, NULL, NULL);
    INFO("disk", "fs=%ls cluster=%lu free_gib=%llu", fs, spc * bps, avail.QuadPart >> 30);
}

/* ---- the parent ---- */
static WCHAR g_exe[3][MAX_PATH];

/* copies this program with the LARGE_ADDRESS_AWARE bit cleared or set (what link /LARGEADDRESSAWARE does) */
static int make_copy(int idx, int laa)
{
    HANDLE h;
    DWORD off = 0, n = 0;
    WORD ch = 0;
    int ok;
    path_in(g_exe[idx], laa ? L"laa.exe" : L"nolaa.exe");
    if (!CopyFileW(g_exe[0], g_exe[idx], FALSE)) return 0;
    SetFileAttributesW(g_exe[idx], FILE_ATTRIBUTE_NORMAL);
    h = CreateFileW(g_exe[idx], GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    SetFilePointer(h, 0x3C, NULL, FILE_BEGIN);
    ok = ReadFile(h, &off, 4, &n, NULL) && n == 4;
    SetFilePointer(h, (LONG)off + 4 + 18, NULL, FILE_BEGIN);
    ok = ok && ReadFile(h, &ch, 2, &n, NULL) && n == 2;
    ch = (WORD)(laa ? ch | IMAGE_FILE_LARGE_ADDRESS_AWARE : ch & ~IMAGE_FILE_LARGE_ADDRESS_AWARE);
    SetFilePointer(h, (LONG)off + 4 + 18, NULL, FILE_BEGIN);
    ok = ok && WriteFile(h, &ch, 2, &n, NULL) && n == 2;
    CloseHandle(h);
    return ok;
}

static void run_group(const Group *g, int gi, HANDLE map, DWORD end)
{
    int from = 1, starts = 0;
    DWORD t0 = GetTickCount();
    char k[160], st[32];
    snprintf(k, sizeof k, "q1440.%s.end", g->name);
    for (;;) {
        STARTUPINFOW si;
        PROCESS_INFORMATION pi;
        WCHAR cmd[2 * MAX_PATH + 64];
        DWORD code = 0, tc, now;
        LONG last = -1;
        int hung = 0;
        g_sh->cur = 0;
        g_sh->done = 0;
        g_sh->again = 0;
        g_sh->key[0] = 0;
        memset(&si, 0, sizeof si);
        si.cb = sizeof si;
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
        si.hStdOutput = GetStdHandle(STD_OUTPUT_HANDLE);
        si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
        _snwprintf(cmd, sizeof cmd / sizeof *cmd, L"\"%ls\" child %d %d %llu \"%ls\"", g_exe[g->exe], gi, from,
                   (unsigned long long)(ULONG_PTR)map, g_dir);
        if (!CreateProcessW(g_exe[g->exe], cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) {
            snprintf(st, sizeof st, "SKIP:start_error_%lu", GetLastError());
            line(k, st, "-", "-", "-");
            return;
        }
        CloseHandle(pi.hThread);
        starts++;
        tc = GetTickCount();
        while (WaitForSingleObject(pi.hProcess, 20) == WAIT_TIMEOUT) {
            now = GetTickCount();
            if (g_sh->cur != last) { last = g_sh->cur; tc = now; }
            if (now - tc > (g->ms > 45000 ? 25000u : 15000u) || now - t0 > (DWORD)g->ms || (LONG)(now - end) > 0) {
                hung = 1;
                TerminateProcess(pi.hProcess, 0xDEAD);
                WaitForSingleObject(pi.hProcess, 5000);
                break;
            }
        }
        GetExitCodeProcess(pi.hProcess, &code);
        CloseHandle(pi.hProcess);
        if (g_sh->done) {
            snprintf(st, sizeof st, "starts=%d", starts);
            line(k, "INFO", "-", "-", st);
            return;
        }
        if (g_sh->again) { from = g_sh->cur + 1; continue; }        /* NEXT_PROCESS: the row is written, the process is used up */
        if (hung) strcpy(st, "TIMEOUT");
        else snprintf(st, sizeof st, "CRASH:%08lX", code);
        if (g_sh->cur < from) {     /* it died before its first new case */
            line(k, st, "-", "-", "no case started");
            return;
        }
        line(g_sh->key, st, "-", "-", "-");
        from = g_sh->cur + 1;
        now = GetTickCount();
        if (now - t0 > (DWORD)g->ms || (LONG)(now - end) > 0) {
            line(k, "TIMEOUT", "-", "-", "the group's time is over");
            return;
        }
    }
}

#define NEXT_PROCESS() do { g_sh->again = 1; TerminateProcess(GetCurrentProcess(), 0); } while (0)

static int frame_main(int argc, char **argv, const Group *groups, int ngroups, const char *suite)
{
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE map;
    DWORD total = 85000, end;
    const char *only = NULL;
    char b[160];
    int i;
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
    g_nt = GetModuleHandleW(L"ntdll.dll");
    g_k32 = GetModuleHandleW(L"kernel32.dll");
    if (argc == 6 && !strcmp(argv[1], "child")) {
        i = atoi(argv[2]);
        g_from = atoi(argv[3]);
        map = (HANDLE)(ULONG_PTR)strtoull(argv[4], NULL, 10);
        MultiByteToWideChar(CP_ACP, 0, argv[5], -1, g_dir, MAX_PATH);
        g_sh = MapViewOfFile(map, FILE_MAP_ALL_ACCESS, 0, 0, sizeof *g_sh);
        if (!g_sh || i < 0 || i >= ngroups) return 99;
        snprintf(g_pre, sizeof g_pre, "q1440.%s", groups[i].name);
        seh_init();
        groups[i].fn(groups[i].arg);
        g_sh->done = 1;
        ExitProcess(0);
    }
    if (argc > 2 && !strcmp(argv[1], "run")) total = (DWORD)atoi(argv[2]) * 1000;
    if (argc > 3) only = argv[3];
    end = GetTickCount() + total;
    {
        WCHAR tmp[MAX_PATH - 40];
        PF(HRESULT, (WINAPI *wer))(DWORD) = GET(g_k32, "WerSetFlags");
        if (wer) wer(0x20);     /* no error report window: a crash is a result here */
        GetTempPathW(MAX_PATH - 40, tmp);
        _snwprintf(g_dir, MAX_PATH, L"%lsq1440_%lu_%lu", tmp, GetCurrentProcessId(), GetTickCount());
        CreateDirectoryW(g_dir, NULL);
    }
    map = CreateFileMappingW(INVALID_HANDLE_VALUE, &sa, PAGE_READWRITE, 0, sizeof *g_sh, NULL);
    g_sh = map ? MapViewOfFile(map, FILE_MAP_ALL_ACCESS, 0, 0, sizeof *g_sh) : NULL;
    if (!g_sh) return 98;
    GetModuleFileNameW(NULL, g_exe[0], MAX_PATH);
    snprintf(b, sizeof b, "#oracle v2 suite=%s ptr=%d groups=%d\n", suite, (int)sizeof(void *), ngroups);
    put(b, (int)strlen(b));
    make_copy(1, 0);
    make_copy(2, 1);
    for (i = 0; i < ngroups; i++) {
        if (only && !strstr(groups[i].name, only)) continue;
        if ((LONG)(GetTickCount() - end) > 0) {
            snprintf(b, sizeof b, "q1440.%s.end", groups[i].name);
            line(b, "TIMEOUT", "-", "-", "not started: the total time is over");
            continue;
        }
        run_group(&groups[i], i, map, end);
    }
    for (i = 0; i < 20 && GetFileAttributesW(g_dir) != INVALID_FILE_ATTRIBUTES; i++) {
        rmtree(g_dir);
        if (GetFileAttributesW(g_dir) != INVALID_FILE_ATTRIBUTES) Sleep(100);
    }
    return 0;
}
