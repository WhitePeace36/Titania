/*
 * proc_oracle.c - Multi-process / debugger / job / named-pipe choreography oracle (DESIGN #5).
 *
 * One exe, roles chosen by argv: the parent runs the six domains and re-spawns itself as
 * "--role child <role> ..." (a child spawns "--role grand ..."). Children report through
 * deterministic exit codes or through rows written to an inherited stdout pipe; the parent prints
 * those rows at a fixed causal point (after the step that produced them), never by wall time.
 *   1. proc.inherit  bInheritHandles, PROC_THREAD_ATTRIBUTE_HANDLE_LIST / PARENT_PROCESS,
 *                    STARTF_USESTDHANDLES (pipe, NULL, bogus), DETACHED_PROCESS, CREATE_NO_WINDOW,
 *                    SetHandleInformation(INHERIT / PROTECT_FROM_CLOSE)
 *   2. proc.susp     CREATE_SUSPENDED initial context (entry / PEB / RtlUserThreadStart), early-bird
 *                    QueueUserAPC vs TLS callback vs main order, suspend counts
 *   3. proc.dbg      DEBUG_PROCESS / DEBUG_ONLY_THIS_PROCESS event sequences, ProcessDebugPort /
 *                    ObjectHandle / Flags in and out of a debugger, DebugActiveProcess(+Stop)
 *   4. proc.job      kill-on-close, breakaway matrix, ActiveProcessLimit, nested jobs, IOCP messages
 *   5. proc.pipe     byte/message mode, ERROR_MORE_DATA, PeekNamedPipe counts, disconnect matrix,
 *                    PIPE_NOWAIT, PIPE_BUSY, WaitNamedPipeW, overlapped connect + CancelIoEx,
 *                    ImpersonateNamedPipeClient level, cross-process TransactNamedPipe
 *   6. proc.ipc      pagefile sections (inherited + duplicated), DUPLICATE_CLOSE_SOURCE into/from a
 *                    child, exit codes (STILL_ACTIVE, TerminateProcess(42), ExitProcess, AV), id%4
 *
 * Output: oracle-TSV v2. No raw PIDs/TIDs/handles/pointers/times: ids become P<n> or booleans,
 * debug events of loader worker threads (thread create/exit, DLL loads) collapse into flags.
 * Every wait is bounded (<= 10 s) and stray children are terminated at the end.
 * Static imports: kernel32 + CRT only (ntdll/advapi32 via GetProcAddress).
 * Build: cl /nologo /O2 /std:c11 proc_oracle.c   |   x86_64/i686-w64-mingw32-gcc -O2 -std=c11
 */

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#define NOERR 0xFFFFFFFFu /* err column "-" */
#define TMO   0xFFFFFFFEu /* status TIMEOUT */
#define NOAPI 0xFFFFFFFDu /* status SKIP:noapi */
#define INFOE 0xFFFFFFFCu /* status INFO (never diffed) */
#define GLE(ok) ((ok) ? NOERR : GetLastError())
#define TAG 0x40000000u   /* marks an exit code a child role produced on purpose */
#define BOGUS ((HANDLE)(ULONG_PTR)0x0FFFFFF0) /* aligned value no handle table reaches */

typedef void (*VFN)(void);
typedef LONG (NTAPI *NTQIP)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef LONG (NTAPI *RGV)(OSVERSIONINFOEXW *);
typedef BOOL (WINAPI *IMPNP)(HANDLE);
typedef BOOL (WINAPI *OTT)(HANDLE, DWORD, BOOL, PHANDLE);
typedef BOOL (WINAPI *GTI)(HANDLE, int, LPVOID, DWORD, PDWORD);
typedef BOOL (WINAPI *RTS)(void);
typedef struct { LONG ExitStatus; PVOID PebBaseAddress; ULONG_PTR AffinityMask; LONG BasePriority;
                 ULONG_PTR UniqueProcessId, InheritedFromUniqueProcessId; } PBI;
typedef struct { PROCESS_INFORMATION pi; HANDLE in_w, out_r; } kid;

static char g_exe[MAX_PATH], g_key[160];
static int g_child, g_ntrack;
static HANDLE g_track[160];
static unsigned g_ids_bad, g_pseq;
static BYTE g_pbuf[256], g_peek[64];
static volatile LONG g_seq, g_tls_seq, g_apc_seq;
static volatile ULONG_PTR g_apc_param;

/* ---- TLS callback + APC target (proc.susp early-bird ordering) ---- */
static void NTAPI tls_cb(PVOID h, DWORD reason, PVOID r)
{
    (void)h; (void)r;
    if (reason == DLL_PROCESS_ATTACH && !g_tls_seq) g_tls_seq = InterlockedIncrement(&g_seq);
}
#if defined(_MSC_VER)
#pragma section(".CRT$XLB", read)
#ifdef _WIN64
#pragma comment(linker, "/INCLUDE:_tls_used")
#pragma comment(linker, "/INCLUDE:tt_tls_cb_ptr")
#else
#pragma comment(linker, "/INCLUDE:__tls_used")
#pragma comment(linker, "/INCLUDE:_tt_tls_cb_ptr")
#endif
__declspec(allocate(".CRT$XLB")) const PIMAGE_TLS_CALLBACK tt_tls_cb_ptr = tls_cb;
#else
__attribute__((section(".CRT$XLB"), used)) const PIMAGE_TLS_CALLBACK tt_tls_cb_ptr = tls_cb;
#endif

static void NTAPI apc_fn(ULONG_PTR p)
{
    g_apc_param = p;
    g_apc_seq = InterlockedIncrement(&g_seq);
}

/* ---- output ---- */
static void out(const char *key, long ret, DWORD err, const char *fmt, ...)
{
    char d[400] = "-", e[16] = "-", line[640];
    const char *st = err == TMO ? "TIMEOUT" : err == NOAPI ? "SKIP:noapi" : err == INFOE ? "INFO" : "OK";
    int n;
    if (fmt) {
        va_list ap;
        va_start(ap, fmt);
        vsnprintf(d, sizeof d, fmt, ap);
        va_end(ap);
    }
    if (err < INFOE) snprintf(e, sizeof e, "%lu", (unsigned long)err);
    n = snprintf(line, sizeof line, "%s\t%s\t%ld\t%s\t%s\n", key, st, ret, e, d);
    if (n <= 0) return;
    if (n >= (int)sizeof line) n = (int)sizeof line - 1;
    if (g_child) { /* raw bytes: the parent re-prints them through its own CRT stdout */
        DWORD w;
        WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), line, (DWORD)n, &w, NULL);
    } else {
        fputs(line, stdout);
    }
}

static const char *K(const char *pre, const char *suf)
{
    snprintf(g_key, sizeof g_key, "%s.%s", pre, suf);
    return g_key;
}

static VFN sym(const char *dll, const char *name)
{
    HMODULE m = GetModuleHandleA(dll);
    if (!m) m = LoadLibraryA(dll);
    return m ? (VFN)GetProcAddress(m, name) : NULL;
}

static ULONG_PTR hexarg(int argc, char **argv, int i)
{
    return i < argc ? (ULONG_PTR)strtoul(argv[i], NULL, 16) : 0;
}

/* ---- child processes ---- */
/* Starts "<exe> --role child|grand <args>". std: stdin/stdout pipes via STARTF_USESTDHANDLES.
 * six: caller-filled STARTUPINFOEXA (attribute list and/or own std handles). */
static BOOL kid_start(kid *k, const char *args, DWORD flags, BOOL inherit, int std, STARTUPINFOEXA *six)
{
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    STARTUPINFOEXA local, *s = six ? six : &local;
    HANDLE in_r = NULL, out_w = NULL;
    char cmd[MAX_PATH + 512];
    BOOL ok;
    DWORD e;

    memset(k, 0, sizeof *k);
    if (!six) memset(&local, 0, sizeof local);
    /* No console unless a case asks for one: a new console spawns conhost.exe, which would show up
     * in jobs and debug event streams depending on whether the oracle itself has a console. */
    if (!(flags & (CREATE_NO_WINDOW | CREATE_NEW_CONSOLE))) flags |= DETACHED_PROCESS;
    s->StartupInfo.cb = s->lpAttributeList ? sizeof *s : sizeof s->StartupInfo;
    if (s->lpAttributeList) flags |= EXTENDED_STARTUPINFO_PRESENT;
    if (std) {
        if (!CreatePipe(&in_r, &k->in_w, &sa, 0)) return FALSE;
        if (!CreatePipe(&k->out_r, &out_w, &sa, 65536)) {
            e = GetLastError();
            CloseHandle(in_r);
            CloseHandle(k->in_w);
            k->in_w = NULL;
            SetLastError(e);
            return FALSE;
        }
        SetHandleInformation(k->in_w, HANDLE_FLAG_INHERIT, 0);
        SetHandleInformation(k->out_r, HANDLE_FLAG_INHERIT, 0);
        s->StartupInfo.dwFlags |= STARTF_USESTDHANDLES;
        s->StartupInfo.hStdInput = in_r;
        s->StartupInfo.hStdOutput = out_w;
        s->StartupInfo.hStdError = out_w;
    }
    snprintf(cmd, sizeof cmd, "\"%s\" --role %s %s", g_exe, g_child ? "grand" : "child", args);
    ok = CreateProcessA(NULL, cmd, NULL, NULL, inherit, flags, NULL, NULL, &s->StartupInfo, &k->pi);
    e = GetLastError();
    if (in_r) CloseHandle(in_r);
    if (out_w) CloseHandle(out_w);
    if (!ok) {
        if (k->in_w) CloseHandle(k->in_w);
        if (k->out_r) CloseHandle(k->out_r);
        memset(k, 0, sizeof *k);
        SetLastError(e);
        return FALSE;
    }
    if ((k->pi.dwProcessId | k->pi.dwThreadId) & 3) g_ids_bad++;
    if (g_ntrack < (int)(sizeof g_track / sizeof g_track[0]) &&
        DuplicateHandle(GetCurrentProcess(), k->pi.hProcess, GetCurrentProcess(), &g_track[g_ntrack],
                        SYNCHRONIZE | PROCESS_TERMINATE, FALSE, 0))
        g_ntrack++;
    SetLastError(e);
    return TRUE;
}

/* Prints whatever the child left in its stdout pipe (non-blocking: a grandchild may still hold it). */
static void kid_drain(kid *k)
{
    char buf[4096];
    DWORD av, n;
    while (k->out_r && PeekNamedPipe(k->out_r, NULL, 0, NULL, &av, NULL) && av) {
        if (av > sizeof buf - 1) av = sizeof buf - 1;
        if (!ReadFile(k->out_r, buf, av, &n, NULL) || !n) break;
        buf[n] = 0;
        fputs(buf, stdout);
    }
}

/* Waits <= ms (terminating on timeout), prints the child's rows, closes everything. */
static DWORD kid_finish(kid *k, DWORD ms, DWORD *code)
{
    DWORD r = 0;
    *code = 0;
    if (!k->pi.hProcess) return NOERR;
    if (WaitForSingleObject(k->pi.hProcess, ms) != WAIT_OBJECT_0) {
        TerminateProcess(k->pi.hProcess, 0xDEAD);
        WaitForSingleObject(k->pi.hProcess, 2000);
        r = TMO;
    }
    GetExitCodeProcess(k->pi.hProcess, code);
    kid_drain(k);
    if (k->in_w) CloseHandle(k->in_w);
    if (k->out_r) CloseHandle(k->out_r);
    CloseHandle(k->pi.hThread);
    CloseHandle(k->pi.hProcess);
    memset(k, 0, sizeof *k);
    return r;
}

static DWORD kid_end(const char *key, kid *k, DWORD ms)
{
    DWORD code, r = kid_finish(k, ms, &code);
    out(key, r == 0, r == TMO ? TMO : NOERR, "code=0x%lx", (unsigned long)code);
    return r ? 0xFFFFFFFFu : code;
}

/* One '\n'-terminated line from the child's stdout, polling so a silent child cannot hang us. */
static BOOL kid_line(kid *k, char *buf, int n, DWORD ms)
{
    DWORD t0 = GetTickCount(), av, got;
    int i = 0;
    while (k->out_r && i < n - 1) {
        if (!PeekNamedPipe(k->out_r, NULL, 0, NULL, &av, NULL)) break;
        if (!av) {
            if (GetTickCount() - t0 > ms) break;
            Sleep(1);
            continue;
        }
        if (!ReadFile(k->out_r, buf + i, 1, &got, NULL) || !got) break;
        if (buf[i] == '\n') {
            buf[i] = 0;
            return TRUE;
        }
        i++;
    }
    buf[i] = 0;
    return FALSE;
}

static void kid_cmd(kid *k, const char *line)
{
    DWORD w;
    WriteFile(k->in_w, line, (DWORD)strlen(line), &w, NULL);
}

static void kid_kill(kid *k, UINT code)
{
    DWORD c;
    if (!k->pi.hProcess) return;
    TerminateProcess(k->pi.hProcess, code);
    kid_finish(k, 5000, &c);
}

/* ---- child roles ---- */
static BOOL in_line(char *buf, int n)
{
    HANDLE h = GetStdHandle(STD_INPUT_HANDLE);
    DWORD got;
    int i = 0;
    while (i < n - 1 && ReadFile(h, buf + i, 1, &got, NULL) && got) {
        if (buf[i] == '\n') {
            buf[i] = 0;
            return TRUE;
        }
        i++;
    }
    buf[i] = 0;
    return FALSE;
}

static void raw(const char *s)
{
    DWORD w;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), s, (DWORD)strlen(s), &w, NULL);
}

static BYTE pat(DWORD i, DWORD seed)
{
    return (BYTE)(i * seed + (i >> 8) + 1);
}

static void widen(WCHAR *w, const char *suffix)
{
    char b[96];
    int i;
    snprintf(b, sizeof b, "\\\\.\\pipe\\%s", suffix);
    for (i = 0; b[i]; i++) w[i] = (WCHAR)b[i];
    w[i] = 0;
}

/* hprobe <hex>:<count>...: per handle 3 bits (ours, inherit flag, protect flag). A handle is
 * "ours" only if it is the parent's semaphore (ReleaseSemaphore returns the expected count), so a
 * value that happens to be valid for another object in the child does not count. */
static int role_hprobe(int argc, char **argv)
{
    DWORD bits = 0;
    int i;
    for (i = 1; i < argc && i <= 8; i++) {
        char *c;
        HANDLE h = (HANDLE)(ULONG_PTR)strtoul(argv[i], &c, 16);
        LONG want = *c == ':' ? strtol(c + 1, NULL, 10) : -1, prev = -1;
        DWORD f = 0, v = 0;
        if (GetHandleInformation(h, &f) && ReleaseSemaphore(h, 1, &prev) && prev == want)
            v = 1 | (f & HANDLE_FLAG_INHERIT ? 2 : 0) | (f & HANDLE_FLAG_PROTECT_FROM_CLOSE ? 4 : 0);
        bits |= v << (3 * (i - 1));
    }
    return (int)(TAG | bits);
}

/* stdw <key> [hex]: write a row to stdout; exit = ok | eq<<1 | filetype<<2 | gle<<8. */
static int role_stdw(int argc, char **argv)
{
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD ft = GetFileType(h), w = 0, e = 0;
    char line[160];
    BOOL ok, eq = argc > 2 && h == (HANDLE)hexarg(argc, argv, 2);
    snprintf(line, sizeof line, "%s\tOK\t1\t-\tchild\n", argc > 1 ? argv[1] : "proc.stdw");
    ok = WriteFile(h, line, (DWORD)strlen(line), &w, NULL);
    if (!ok) e = GetLastError();
    return (int)(TAG | (ok ? 1u : 0u) | (eq ? 2u : 0u) | ((ft & 3u) << 2) | ((e & 0xFFFFu) << 8));
}

static int role_ppid(int argc, char **argv)
{
    NTQIP q = (NTQIP)sym("ntdll.dll", "NtQueryInformationProcess");
    PBI pbi;
    memset(&pbi, 0, sizeof pbi);
    if (!q || q(GetCurrentProcess(), 0, &pbi, sizeof pbi, NULL) != 0) return (int)(TAG | 3);
    return (int)(TAG | (pbi.InheritedFromUniqueProcessId == hexarg(argc, argv, 1) ? 1 : 2));
}

/* dbgq <tag> <spawn>: debugger-visible state from inside, then an OutputDebugString. */
static int role_dbgq(int argc, char **argv)
{
    NTQIP q = (NTQIP)sym("ntdll.dll", "NtQueryInformationProcess");
    const char *t = argc > 1 ? argv[1] : "x";
    char pre[64];
    BOOL ok, b = FALSE;
    DWORD e;
    snprintf(pre, sizeof pre, "proc.dbg.%s", t);
    out(K(pre, "isdbg"), IsDebuggerPresent(), NOERR, NULL);
    ok = CheckRemoteDebuggerPresent(GetCurrentProcess(), &b);
    e = GLE(ok);
    out(K(pre, "crdp_self"), ok, e, "present=%d", b ? 1 : 0);
    if (q) {
        ULONG_PTR port = 0;
        HANDLE oh = NULL;
        ULONG fl = 0xFF;
        LONG st = q(GetCurrentProcess(), 7, &port, sizeof port, NULL);
        out(K(pre, "ntqip.port"), st == 0, NOERR, "st=0x%08lx v=%s", (unsigned long)st, port ? "nz" : "0");
        st = q(GetCurrentProcess(), 30, &oh, sizeof oh, NULL);
        out(K(pre, "ntqip.objh"), st == 0, NOERR, "st=0x%08lx v=%s", (unsigned long)st, oh ? "nz" : "0");
        if (st == 0 && oh) CloseHandle(oh);
        st = q(GetCurrentProcess(), 31, &fl, sizeof fl, NULL);
        out(K(pre, "ntqip.flags"), st == 0, NOERR, "st=0x%08lx v=%lu", (unsigned long)st, (unsigned long)fl);
    } else {
        out(K(pre, "ntqip"), 0, NOAPI, NULL);
    }
    OutputDebugStringA("tt_proc_oracle_ods");
    if (argc > 2 && atoi(argv[2])) {
        kid g;
        if (kid_start(&g, "exit 7", 0, FALSE, 0, NULL)) {
            DWORD c;
            kid_finish(&g, 8000, &c);
        }
    }
    return 0x2A;
}

/* dbgwait: ready line, then wait for attach and detach (each <= 5 s). */
static int role_dbgwait(void)
{
    DWORD i, att = 0, det = 0;
    BOOL b = FALSE;
    raw("R\n");
    for (i = 0; i < 500 && !(att = IsDebuggerPresent() ? 1 : 0); i++) Sleep(10);
    CheckRemoteDebuggerPresent(GetCurrentProcess(), &b);
    for (i = 0; i < 500 && !(det = IsDebuggerPresent() ? 0 : 1); i++) Sleep(10);
    return (int)(TAG | att | det << 1 | (b ? 4u : 0u));
}

/* brk <create-flags> <job>: spawn a suspended grandchild, report whether it landed in <job>. */
static int role_brk(int argc, char **argv)
{
    kid g;
    BOOL in = FALSE;
    DWORD c;
    if (!kid_start(&g, "exit 0", CREATE_SUSPENDED | (DWORD)hexarg(argc, argv, 1), FALSE, 0, NULL))
        return (int)(TAG | (GetLastError() & 0xFFFFu) << 12);
    IsProcessInJob(g.pi.hProcess, (HANDLE)hexarg(argc, argv, 2), &in);
    TerminateProcess(g.pi.hProcess, 0);
    kid_finish(&g, 5000, &c);
    return (int)(TAG | 0x100 | (in ? 1 : 0));
}

static int role_spawn1(void)
{
    kid g;
    DWORD c = 0;
    if (!kid_start(&g, "exit 7", 0, FALSE, 0, NULL)) return (int)(TAG | (GetLastError() & 0xFFFFu) << 12);
    kid_finish(&g, 8000, &c);
    return (int)(TAG | 0x100 | (c & 0xFF));
}

/* pipecli <suffix>: TransactNamedPipe against the parent's server, misuse last. */
static int role_pipecli(int argc, char **argv)
{
    WCHAR nm[96];
    BYTE b[32];
    DWORD n = 0, m, e;
    BOOL ok;
    HANDLE h;
    widen(nm, argc > 1 ? argv[1] : "x");
    h = CreateFileW(nm, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    e = GLE(h != INVALID_HANDLE_VALUE);
    out("proc.pipe.transact.cli.open", h != INVALID_HANDLE_VALUE, e, NULL);
    m = PIPE_READMODE_MESSAGE;
    ok = SetNamedPipeHandleState(h, &m, NULL, NULL);
    e = GLE(ok);
    out("proc.pipe.transact.cli.mode", ok, e, NULL);
    ok = TransactNamedPipe(h, "PING", 4, b, 16, &n, NULL);
    e = GLE(ok);
    out("proc.pipe.transact.cli.t1", ok, e, "n=%lu d=%.*s", (unsigned long)n, (int)(n < 16 ? n : 16), b);
    n = 0;
    ok = TransactNamedPipe(h, "PING2", 5, b, 2, &n, NULL);
    e = GLE(ok);
    out("proc.pipe.transact.cli.t2", ok, e, "n=%lu d=%.*s", (unsigned long)n, (int)(n < 2 ? n : 2), b);
    n = 0;
    ok = ReadFile(h, b, 16, &n, NULL);
    e = GLE(ok);
    out("proc.pipe.transact.cli.t2rest", ok, e, "n=%lu d=%.*s", (unsigned long)n, (int)(n < 16 ? n : 16), b);
    m = PIPE_READMODE_BYTE;
    ok = SetNamedPipeHandleState(h, &m, NULL, NULL);
    e = GLE(ok);
    out("proc.pipe.transact.cli.bytemode", ok, e, NULL);
    n = 0;
    ok = TransactNamedPipe(h, "PING3", 5, b, 16, &n, NULL);
    e = GLE(ok);
    out("proc.pipe.transact.cli.t3_bytemode", ok, e, "n=%lu", (unsigned long)n);
    CloseHandle(h);
    return 0x33;
}

/* ipc: line commands from the parent, one reply line each. */
static int role_ipc(void)
{
    char ln[256], cmd[16], key[128];
    while (in_line(ln, sizeof ln)) {
        unsigned long h = 0, a = 0;
        BOOL ok;
        DWORD e, f;
        cmd[0] = key[0] = 0;
        if (sscanf(ln, "%15s %127s %lx %lx", cmd, key, &h, &a) < 1) continue;
        if (!strcmp(cmd, "quit")) return 0x51;
        if (!strcmp(cmd, "map")) {
            BYTE *v = (BYTE *)MapViewOfFile((HANDLE)(ULONG_PTR)h, FILE_MAP_ALL_ACCESS, 0, 0, 0x10000);
            DWORD i, same = 1;
            e = GLE(v != NULL);
            if (!v) {
                out(key, 0, e, NULL);
                continue;
            }
            for (i = 0; i < 0x8000; i++) same &= v[i] == pat(i, a);
            for (i = 0x8000; i < 0x10000; i++) v[i] = pat(i, a + 1);
            UnmapViewOfFile(v);
            out(key, 1, NOERR, "in=%lu", (unsigned long)same);
        } else if (!strcmp(cmd, "rel")) {
            LONG prev = -1;
            ok = ReleaseSemaphore((HANDLE)(ULONG_PTR)h, 1, &prev);
            e = GLE(ok);
            out(key, ok, e, "prev=%s", prev == (LONG)a ? "ok" : "bad");
        } else if (!strcmp(cmd, "chk")) {
            ok = GetHandleInformation((HANDLE)(ULONG_PTR)h, &f);
            e = GLE(ok);
            out(key, ok, e, NULL);
        } else if (!strcmp(cmd, "mksem")) {
            char r[32];
            snprintf(r, sizeof r, "=%lx\n", (unsigned long)(ULONG_PTR)CreateSemaphoreW(NULL, 5, 9, NULL));
            raw(r);
        }
    }
    return 0x50;
}

static int child_main(int argc, char **argv)
{
    const char *r = argv[0];
    LONG main_seq = InterlockedIncrement(&g_seq);
    if (!strcmp(r, "exit")) return (int)hexarg(argc, argv, 1);
    if (!strcmp(r, "sleep")) {
        Sleep(8000);
        return 0;
    }
    if (!strcmp(r, "apc"))
        return (int)(TAG | (DWORD)g_tls_seq << 8 | (DWORD)g_apc_seq << 4 | (DWORD)main_seq |
                     (g_apc_param == 0x5A5A ? 0x1000u : 0u));
    if (!strcmp(r, "hprobe")) return role_hprobe(argc, argv);
    if (!strcmp(r, "stdw")) return role_stdw(argc, argv);
    if (!strcmp(r, "con")) return (int)(TAG | (GetConsoleWindow() ? 1u : 0u) | (GetConsoleCP() ? 2u : 0u));
    if (!strcmp(r, "ppid")) return role_ppid(argc, argv);
    if (!strcmp(r, "dbgq")) return role_dbgq(argc, argv);
    if (!strcmp(r, "dbgwait")) return role_dbgwait();
    if (!strcmp(r, "brk")) return role_brk(argc, argv);
    if (!strcmp(r, "spawn1")) return role_spawn1();
    if (!strcmp(r, "pipecli")) return role_pipecli(argc, argv);
    if (!strcmp(r, "ipc")) return role_ipc();
    if (!strcmp(r, "exitp")) ExitProcess(0x12345678);
    if (!strcmp(r, "av")) {
        volatile int *p = (volatile int *)(ULONG_PTR)strtoul("10", NULL, 16); /* opaque null-page address */
        *p = 1;
        return 0x77;
    }
    return 0xBAD;
}

/* ---- 1. proc.inherit ---- */
static HANDLE sem(BOOL inh, LONG init)
{
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, inh };
    return CreateSemaphoreW(&sa, init, 1000, NULL);
}

/* Spawns hprobe for semaphores h[i] (current count init[i]); list != NULL adds a HANDLE_LIST. */
static void hprobe(const char *key, BOOL inherit, HANDLE *list, DWORD nlist, HANDLE *h, const LONG *init, int n)
{
    char args[256], det[64] = "";
    STARTUPINFOEXA six;
    LPPROC_THREAD_ATTRIBUTE_LIST al = NULL;
    SIZE_T sz = 0;
    kid k;
    BOOL ok;
    DWORD e, code, r;
    int i, o = snprintf(args, sizeof args, "hprobe");

    for (i = 0; i < n; i++)
        o += snprintf(args + o, sizeof args - o, " %lx:%ld", (unsigned long)(ULONG_PTR)h[i], (long)init[i]);
    memset(&six, 0, sizeof six);
    if (list) {
        InitializeProcThreadAttributeList(NULL, 1, 0, &sz);
        al = (LPPROC_THREAD_ATTRIBUTE_LIST)HeapAlloc(GetProcessHeap(), 0, sz ? sz : 64);
        ok = al && InitializeProcThreadAttributeList(al, 1, 0, &sz);
        if (ok && !UpdateProcThreadAttribute(al, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, list, nlist * sizeof(HANDLE),
                                             NULL, NULL)) {
            e = GetLastError();
            DeleteProcThreadAttributeList(al);
            ok = FALSE;
            SetLastError(e);
        }
        if (!ok) {
            e = GetLastError();
            HeapFree(GetProcessHeap(), 0, al);
            out(key, 0, e, "attr");
            return;
        }
        six.lpAttributeList = al;
    }
    ok = kid_start(&k, args, 0, inherit, 0, list ? &six : NULL);
    e = GLE(ok);
    if (al) {
        DeleteProcThreadAttributeList(al);
        HeapFree(GetProcessHeap(), 0, al);
    }
    if (!ok) {
        out(key, 0, e, NULL);
        return;
    }
    r = kid_finish(&k, 10000, &code);
    if ((code & 0xFFFF0000u) != TAG) {
        out(key, 1, r == TMO ? TMO : NOERR, "code=0x%lx", (unsigned long)code);
        return;
    }
    for (i = 0; i < n; i++) {
        DWORD v = code >> (3 * i) & 7;
        o = (int)strlen(det);
        snprintf(det + o, sizeof det - o, "%s%c:%c%c%c", i ? " " : "", 'A' + i, v & 1 ? 'o' : '-',
                 v & 2 ? 'i' : '-', v & 4 ? 'p' : '-');
    }
    out(key, 1, r == TMO ? TMO : NOERR, "%s", det);
}

/* pipe: kid_start's own stdout pipe; else STARTF_USESTDHANDLES with hout (expect = its hex). */
static void std_case(const char *key, int pipe, HANDLE hout, const char *expect)
{
    STARTUPINFOEXA six;
    char args[160];
    kid k;
    BOOL ok;
    DWORD e, code;
    snprintf(args, sizeof args, "stdw %s.child %s", key, expect);
    memset(&six, 0, sizeof six);
    six.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    six.StartupInfo.hStdInput = hout;
    six.StartupInfo.hStdOutput = hout;
    six.StartupInfo.hStdError = hout;
    ok = kid_start(&k, args, 0, TRUE, pipe, pipe ? NULL : &six);
    e = GLE(ok);
    if (!ok) {
        out(key, 0, e, NULL);
        return;
    }
    code = kid_end(K(key, "exit"), &k, 10000);
    out(key, (code & 0xFFFF0000u) == TAG, NOERR, "ok=%lu eq=%lu ft=%lu err=%lu", (unsigned long)(code & 1),
        (unsigned long)(code >> 1 & 1), (unsigned long)(code >> 2 & 3), (unsigned long)(code >> 8 & 0xFFFF));
}

static void con_case(const char *key, DWORD flags)
{
    kid k;
    BOOL ok = kid_start(&k, "con", flags, FALSE, 0, NULL);
    DWORD e = GLE(ok), code;
    if (!ok) {
        out(key, 0, e, NULL);
        return;
    }
    code = kid_end(K(key, "exit"), &k, 10000);
    out(key, (code & 0xFFFF0000u) == TAG, NOERR, "window=%lu console=%lu", (unsigned long)(code & 1),
        (unsigned long)(code >> 1 & 1));
}

static void d_inherit(void)
{
    HANDLE h[2], l[2], pp;
    LONG c[2];
    DWORD e, f;
    BOOL ok;
    kid p, k;

    h[0] = sem(TRUE, 11), h[1] = sem(FALSE, 12), c[0] = 11, c[1] = 12;
    hprobe("proc.inherit.all.true", TRUE, NULL, 0, h, c, 2);
    CloseHandle(h[0]), CloseHandle(h[1]);

    h[0] = sem(TRUE, 13), h[1] = sem(FALSE, 14), c[0] = 13, c[1] = 14;
    hprobe("proc.inherit.all.false", FALSE, NULL, 0, h, c, 2);
    CloseHandle(h[0]), CloseHandle(h[1]);

    h[0] = sem(TRUE, 15), h[1] = sem(TRUE, 16), c[0] = 15, c[1] = 16, l[0] = h[0];
    hprobe("proc.inherit.hlist.one", TRUE, l, 1, h, c, 2);
    CloseHandle(h[0]), CloseHandle(h[1]);

    h[0] = sem(TRUE, 17), h[1] = sem(FALSE, 18), c[0] = 17, c[1] = 18, l[0] = h[1];
    hprobe("proc.inherit.hlist.noninheritable", TRUE, l, 1, h, c, 2);
    CloseHandle(h[0]), CloseHandle(h[1]);

    h[0] = sem(TRUE, 19), c[0] = 19, l[0] = h[0];
    hprobe("proc.inherit.hlist.binherit_false", FALSE, l, 1, h, c, 1);
    CloseHandle(h[0]);

    h[0] = sem(TRUE, 20), c[0] = 20, l[0] = l[1] = h[0];
    hprobe("proc.inherit.hlist.duplicate", TRUE, l, 2, h, c, 1);
    CloseHandle(h[0]);

    h[0] = sem(FALSE, 21), c[0] = 21;
    ok = SetHandleInformation(h[0], HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
    e = GLE(ok);
    out("proc.inherit.seth.on.set", ok, e, NULL);
    f = 0xFF;
    ok = GetHandleInformation(h[0], &f);
    e = GLE(ok);
    out("proc.inherit.seth.on.get", ok, e, "flags=%lu", (unsigned long)f);
    hprobe("proc.inherit.seth.on", TRUE, NULL, 0, h, c, 1);
    CloseHandle(h[0]);

    h[0] = sem(TRUE, 22), c[0] = 22;
    ok = SetHandleInformation(h[0], HANDLE_FLAG_INHERIT, 0);
    e = GLE(ok);
    out("proc.inherit.seth.off.set", ok, e, NULL);
    hprobe("proc.inherit.seth.off", TRUE, NULL, 0, h, c, 1);
    CloseHandle(h[0]);

    h[0] = sem(TRUE, 23), c[0] = 23;
    ok = SetHandleInformation(h[0], HANDLE_FLAG_PROTECT_FROM_CLOSE, HANDLE_FLAG_PROTECT_FROM_CLOSE);
    e = GLE(ok);
    out("proc.inherit.protect.set", ok, e, NULL);
    f = 0xFF;
    ok = GetHandleInformation(h[0], &f);
    e = GLE(ok);
    out("proc.inherit.protect.get", ok, e, "flags=%lu", (unsigned long)f);
    hprobe("proc.inherit.protect.child", TRUE, NULL, 0, h, c, 1);
    ok = CloseHandle(h[0]);
    e = GLE(ok);
    out("proc.inherit.protect.close", ok, e, NULL);
    if (!ok) {
        f = 0xFF;
        ok = GetHandleInformation(h[0], &f);
        e = GLE(ok);
        out("proc.inherit.protect.still_open", ok, e, "flags=%lu", (unsigned long)f);
        ok = SetHandleInformation(h[0], HANDLE_FLAG_PROTECT_FROM_CLOSE, 0);
        e = GLE(ok);
        out("proc.inherit.protect.clear", ok, e, NULL);
        ok = CloseHandle(h[0]);
        e = GLE(ok);
        out("proc.inherit.protect.close2", ok, e, NULL);
    }

    h[0] = sem(FALSE, 1);
    ok = SetHandleInformation(h[0], 4, 4);
    e = GLE(ok);
    f = 0xFF;
    GetHandleInformation(h[0], &f);
    out("proc.inherit.seth.badmask", ok, e, "flags=%lu", (unsigned long)f);
    CloseHandle(h[0]);
    ok = GetHandleInformation(BOGUS, &f);
    e = GLE(ok);
    out("proc.inherit.geth.bogus", ok, e, NULL);
    ok = SetHandleInformation(NULL, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
    e = GLE(ok);
    out("proc.inherit.seth.null", ok, e, NULL);
    f = 0xFF;
    ok = GetHandleInformation(GetCurrentProcess(), &f);
    e = GLE(ok);
    out("proc.inherit.geth.pseudo", ok, e, "flags=%lu", ok ? (unsigned long)f : 0ul);

    std_case("proc.inherit.std.pipe", 1, NULL, "");
    std_case("proc.inherit.std.null", 0, NULL, "0");
    std_case("proc.inherit.std.bogus", 0, BOGUS, "ffffff0");
    con_case("proc.inherit.detached", DETACHED_PROCESS);
    con_case("proc.inherit.no_window", CREATE_NO_WINDOW);

    /* PROC_THREAD_ATTRIBUTE_PARENT_PROCESS: the new child reports who it inherited from. */
    ok = kid_start(&p, "sleep", 0, FALSE, 0, NULL);
    if (ok) {
        STARTUPINFOEXA six;
        SIZE_T sz = 0;
        LPPROC_THREAD_ATTRIBUTE_LIST al;
        char args[32];
        memset(&six, 0, sizeof six);
        InitializeProcThreadAttributeList(NULL, 1, 0, &sz);
        al = (LPPROC_THREAD_ATTRIBUTE_LIST)HeapAlloc(GetProcessHeap(), 0, sz ? sz : 64);
        pp = p.pi.hProcess;
        ok = al && InitializeProcThreadAttributeList(al, 1, 0, &sz);
        if (ok) {
            ok = UpdateProcThreadAttribute(al, 0, PROC_THREAD_ATTRIBUTE_PARENT_PROCESS, &pp, sizeof pp, NULL, NULL);
            six.lpAttributeList = al;
            snprintf(args, sizeof args, "ppid %lx", (unsigned long)p.pi.dwProcessId);
            if (ok) ok = kid_start(&k, args, 0, FALSE, 0, &six);
            e = GLE(ok);
            DeleteProcThreadAttributeList(al);
            out("proc.inherit.parent_attr.create", ok, e, NULL);
            if (ok) {
                DWORD code = kid_end("proc.inherit.parent_attr.exit", &k, 10000);
                out("proc.inherit.parent_attr", code == (TAG | 1), NOERR, "r=%lu", (unsigned long)(code & 0xF));
            }
        } else {
            e = GetLastError();
            out("proc.inherit.parent_attr.create", 0, e, "attr");
        }
        HeapFree(GetProcessHeap(), 0, al);
        kid_kill(&p, 1);
    } else {
        e = GetLastError();
        out("proc.inherit.parent_attr.create", 0, e, "parent");
    }
}

/* ---- 2. proc.susp ---- */
static void d_susp(void)
{
    NTQIP q = (NTQIP)sym("ntdll.dll", "NtQueryInformationProcess");
    ULONG_PTR peb, arg, pc, sp, base = 0, me = (ULONG_PTR)GetModuleHandleA(NULL);
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(me + ((IMAGE_DOS_HEADER *)me)->e_lfanew);
    CONTEXT ctx;
    PBI pbi;
    kid k;
    BOOL ok;
    DWORD e, code, c1, c2, c3, c4;

    ok = kid_start(&k, "apc", CREATE_SUSPENDED, FALSE, 0, NULL);
    e = GLE(ok);
    out("proc.susp.create", ok, e, NULL);
    if (!ok) return;
    memset(&ctx, 0, sizeof ctx);
    ctx.ContextFlags = CONTEXT_FULL;
    ok = GetThreadContext(k.pi.hThread, &ctx);
    e = GLE(ok);
    out("proc.susp.ctx.get", ok, e, NULL);
#ifdef _WIN64
    peb = ctx.Rdx, arg = ctx.Rcx, pc = ctx.Rip, sp = ctx.Rsp;
#else
    peb = ctx.Ebx, arg = ctx.Eax, pc = ctx.Eip, sp = ctx.Esp;
#endif
    /* PEB->ImageBaseAddress is the third pointer-sized field on both bitnesses. */
    ok = ok && ReadProcessMemory(k.pi.hProcess, (LPCVOID)(peb + 2 * sizeof(void *)), &base, sizeof base, NULL);
    out("proc.susp.ctx.peb_image", ok && base, NOERR, NULL);
    out("proc.susp.ctx.entry", base && arg == base + nt->OptionalHeader.AddressOfEntryPoint, NOERR, NULL);
    memset(&pbi, 0, sizeof pbi);
    out("proc.susp.ctx.peb", q && !q(k.pi.hProcess, 0, &pbi, sizeof pbi, NULL) && (ULONG_PTR)pbi.PebBaseAddress == peb,
        NOERR, NULL);
    out("proc.susp.ctx.pc", pc && pc == (ULONG_PTR)sym("ntdll.dll", "RtlUserThreadStart"), NOERR, NULL);
    out("proc.susp.ctx.sp", sp != 0, NOERR, "mod16=%lu", (unsigned long)(sp & 15));
    if (base) {
        ok = QueueUserAPC((PAPCFUNC)(base + ((ULONG_PTR)apc_fn - me)), k.pi.hThread, 0x5A5A);
        e = GLE(ok);
        out("proc.susp.apc.queue", ok, e, NULL);
    } else {
        out("proc.susp.apc.queue", 0, NOERR, "nobase");
    }
    c1 = SuspendThread(k.pi.hThread);
    c2 = ResumeThread(k.pi.hThread);
    c3 = ResumeThread(k.pi.hThread);
    c4 = ResumeThread(k.pi.hThread);
    out("proc.susp.counts", 1, NOERR, "suspend=%ld resume=%ld,%ld,%ld", (long)c1, (long)c2, (long)c3, (long)c4);
    code = kid_end("proc.susp.exit", &k, 10000);
    out("proc.susp.order", (code & 0xFFFF0000u) == TAG, NOERR, "tls=%lu apc=%lu main=%lu param=%lu",
        (unsigned long)(code >> 8 & 0xF), (unsigned long)(code >> 4 & 0xF), (unsigned long)(code & 0xF),
        (unsigned long)(code >> 12 & 1));
}

/* ---- 3. proc.dbg ---- */
typedef struct { DWORD pid; int done, nld; char seq[200]; } dbgp;

static void seq_add(dbgp *p, const char *fmt, ...)
{
    size_t o = strlen(p->seq);
    va_list ap;
    if (o + 24 >= sizeof p->seq) return;
    if (o) p->seq[o++] = ',';
    va_start(ap, fmt);
    vsnprintf(p->seq + o, sizeof p->seq - o, fmt, ap);
    va_end(ap);
}

/* Per-process event sequences (CP, EX<code><f|s>, OD<len><m|x>, XP<code>, RIP); thread and DLL
 * events are nondeterministic loader-worker noise and only count. */
static int dbg_loop(dbgp *p, int maxp, DWORD ms, int stop_at_bp)
{
    DEBUG_EVENT ev;
    DWORD t0 = GetTickCount();
    int np = 0, live = 0, i;
    memset(p, 0, sizeof *p * (size_t)maxp);
    while (GetTickCount() - t0 < ms) {
        DWORD cont = DBG_CONTINUE;
        int bp = 0;
        dbgp *q;
        if (!WaitForDebugEvent(&ev, 250)) {
            DWORD e = GetLastError();
            if (e != ERROR_SEM_TIMEOUT && e != WAIT_TIMEOUT) break; /* nothing to debug */
            continue;
        }
        for (i = 0; i < np && p[i].pid != ev.dwProcessId; i++)
            ;
        if (i == np && ev.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT && np < maxp) {
            p[np++].pid = ev.dwProcessId;
            live++;
        }
        q = i < np ? &p[i] : NULL;
        switch (ev.dwDebugEventCode) {
        case CREATE_PROCESS_DEBUG_EVENT:
            if (ev.u.CreateProcessInfo.hFile) CloseHandle(ev.u.CreateProcessInfo.hFile);
            if (q) seq_add(q, "CP");
            break;
        case LOAD_DLL_DEBUG_EVENT:
            if (ev.u.LoadDll.hFile) CloseHandle(ev.u.LoadDll.hFile);
            if (q) q->nld++;
            break;
        case EXCEPTION_DEBUG_EVENT: {
            DWORD c = ev.u.Exception.ExceptionRecord.ExceptionCode;
            if (q) seq_add(q, "EX%08lX%s", (unsigned long)c, ev.u.Exception.dwFirstChance ? "f" : "s");
            if (c == EXCEPTION_BREAKPOINT || c == 0x4000001F) bp = 1; /* STATUS_WX86_BREAKPOINT */
            else cont = DBG_EXCEPTION_NOT_HANDLED;
            break;
        }
        case OUTPUT_DEBUG_STRING_EVENT: {
            char s[64] = "";
            WORD len = ev.u.DebugString.nDebugStringLength;
            HANDLE hp = OpenProcess(PROCESS_VM_READ, FALSE, ev.dwProcessId);
            int m = hp && len == 19 && !ev.u.DebugString.fUnicode &&
                    ReadProcessMemory(hp, ev.u.DebugString.lpDebugStringData, s, 19, NULL) &&
                    !memcmp(s, "tt_proc_oracle_ods", 19);
            if (hp) CloseHandle(hp);
            if (q) seq_add(q, "OD%u%s", (unsigned)len, m ? "m" : "x");
            break;
        }
        case EXIT_PROCESS_DEBUG_EVENT:
            if (q && !q->done) {
                seq_add(q, "XP%lX", (unsigned long)ev.u.ExitProcess.dwExitCode);
                q->done = 1;
                live--;
            }
            break;
        case RIP_EVENT:
            if (q) seq_add(q, "RIP");
            break;
        default:
            break;
        }
        ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, cont);
        if ((stop_at_bp && bp) || (np && !live)) break;
    }
    return np;
}

static void dbg_print(const char *key, dbgp *p, int np)
{
    char d[400] = "";
    int i;
    for (i = 0; i < np; i++) {
        size_t o = strlen(d);
        snprintf(d + o, sizeof d - o, "%sP%d=%s ld=%d", i ? ";" : "", i, p[i].seq, p[i].nld > 0);
    }
    out(key, np, NOERR, "%s", np ? d : "-");
}

static void dbg_remote(const char *key, HANDLE h)
{
    NTQIP q = (NTQIP)sym("ntdll.dll", "NtQueryInformationProcess");
    ULONG_PTR port = 0;
    BOOL b = FALSE, ok = CheckRemoteDebuggerPresent(h, &b);
    DWORD e = GLE(ok);
    LONG st = q ? q(h, 7, &port, sizeof port, NULL) : -1;
    out(key, ok, e, "present=%d port_st=0x%08lx port=%s", b ? 1 : 0, (unsigned long)st, port ? "nz" : "0");
}

static void dbg_case(const char *pre, const char *args, DWORD flags)
{
    dbgp p[4];
    kid k;
    int np = 0, i;
    BOOL ok = kid_start(&k, args, flags, TRUE, 1, NULL);
    DWORD e = GLE(ok);
    out(K(pre, "create"), ok, e, NULL);
    if (!ok) return;
    dbg_remote(K(pre, "remote"), k.pi.hProcess);
    if (flags) {
        np = dbg_loop(p, 4, 10000, 0);
        dbg_print(K(pre, "events"), p, np);
        for (i = 0; i < np; i++)
            if (!p[i].done) DebugActiveProcessStop(p[i].pid);
        if (!np) DebugActiveProcessStop(k.pi.dwProcessId);
    }
    kid_end(K(pre, "exit"), &k, 10000);
}

static void d_dbg(void)
{
    dbgp p[2];
    kid k;
    char ln[16];
    BOOL ok;
    DWORD e, code;
    int np;

    dbg_case("proc.dbg.none", "dbgq none 0", 0);
    dbg_case("proc.dbg.only", "dbgq only 0", DEBUG_ONLY_THIS_PROCESS);
    dbg_case("proc.dbg.tree", "dbgq tree 1", DEBUG_PROCESS);

    ok = kid_start(&k, "dbgwait", 0, TRUE, 1, NULL);
    e = GLE(ok);
    out("proc.dbg.attach.create", ok, e, NULL);
    if (ok) {
        ok = kid_line(&k, ln, sizeof ln, 5000) && !strcmp(ln, "R");
        out("proc.dbg.attach.ready", ok, ok ? NOERR : TMO, NULL);
        dbg_remote("proc.dbg.attach.remote_before", k.pi.hProcess);
        ok = DebugActiveProcess(k.pi.dwProcessId);
        e = GLE(ok);
        out("proc.dbg.attach.attach", ok, e, NULL);
        if (ok) {
            np = dbg_loop(p, 2, 5000, 1);
            dbg_print("proc.dbg.attach.events", p, np);
            dbg_remote("proc.dbg.attach.remote_attached", k.pi.hProcess);
            ok = DebugActiveProcessStop(k.pi.dwProcessId);
            e = GLE(ok);
            out("proc.dbg.attach.stop", ok, e, NULL);
            ok = DebugActiveProcessStop(k.pi.dwProcessId);
            e = GLE(ok);
            out("proc.dbg.attach.stop_again", ok, e, NULL);
        }
        dbg_remote("proc.dbg.attach.remote_after", k.pi.hProcess);
        code = kid_end("proc.dbg.attach.exit", &k, 10000);
        out("proc.dbg.attach.child", (code & 0xFFFF0000u) == TAG, NOERR, "saw_attach=%lu saw_detach=%lu crdp=%lu",
            (unsigned long)(code & 1), (unsigned long)(code >> 1 & 1), (unsigned long)(code >> 2 & 1));
    }

    ok = DebugActiveProcess(0);
    e = GLE(ok);
    out("proc.dbg.attach_pid0", ok, e, NULL);
    ok = DebugActiveProcess(GetCurrentProcessId());
    e = GLE(ok);
    if (ok) DebugActiveProcessStop(GetCurrentProcessId());
    out("proc.dbg.attach_self", ok, e, NULL);
    ok = DebugActiveProcessStop(GetCurrentProcessId());
    e = GLE(ok);
    out("proc.dbg.stop_not_debugging", ok, e, NULL);
}

/* ---- 4. proc.job ---- */
static HANDLE job_new(const char *key, DWORD limit, DWORD active)
{
    HANDLE j = CreateJobObjectW(NULL, NULL);
    DWORD e = GLE(j != NULL);
    out(K(key, "create"), j != NULL, e, NULL);
    if (j && limit) {
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION li;
        BOOL ok;
        memset(&li, 0, sizeof li);
        li.BasicLimitInformation.LimitFlags = limit;
        li.BasicLimitInformation.ActiveProcessLimit = active;
        ok = SetInformationJobObject(j, JobObjectExtendedLimitInformation, &li, sizeof li);
        e = GLE(ok);
        out(K(key, "limit"), ok, e, "flags=0x%lx", (unsigned long)limit);
    }
    return j;
}

static HANDLE job_port(const char *key, HANDLE j)
{
    JOBOBJECT_ASSOCIATE_COMPLETION_PORT acp;
    HANDLE port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
    BOOL ok;
    DWORD e;
    acp.CompletionKey = (PVOID)(ULONG_PTR)0x77;
    acp.CompletionPort = port;
    ok = port && SetInformationJobObject(j, JobObjectAssociateCompletionPortInformation, &acp, sizeof acp);
    e = GLE(ok);
    out(K(key, "port"), ok, e, NULL);
    return port;
}

/* Drains job messages until ACTIVE_PROCESS_ZERO (or 1 s of silence); pids -> P<index>. */
static void job_msgs(const char *key, HANDLE port, const DWORD *pids, int npids)
{
    char d[256] = "";
    DWORD msg;
    ULONG_PTR ck;
    LPOVERLAPPED ov;
    int n = 0, i;
    while (port && n < 16 && GetQueuedCompletionStatus(port, &msg, &ck, &ov, 1000)) {
        DWORD pid = (DWORD)(ULONG_PTR)ov;
        size_t o = strlen(d);
        char who[8] = "-";
        if (pid) {
            for (i = 0; i < npids && pids[i] != pid; i++)
                ;
            if (i < npids) snprintf(who, sizeof who, "P%d", i);
            else snprintf(who, sizeof who, "Px");
        }
        snprintf(d + o, sizeof d - o, "%s%lu:%s%s", n ? "," : "", (unsigned long)msg, who, ck == 0x77 ? "" : "!key");
        n++;
        if (msg == JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO) break;
    }
    out(key, n, NOERR, "%s", n ? d : "-");
    if (port) CloseHandle(port);
}

static BOOL kid_job(const char *key, kid *k, const char *args, HANDLE j)
{
    BOOL ok = kid_start(k, args, CREATE_SUSPENDED, FALSE, 0, NULL);
    DWORD e = GLE(ok);
    if (!ok) {
        out(key, 0, e, "spawn");
        return FALSE;
    }
    ok = AssignProcessToJobObject(j, k->pi.hProcess);
    e = GLE(ok);
    out(key, ok, e, NULL);
    return ok;
}

static void in_job(const char *key, HANDLE p, HANDLE j)
{
    BOOL b = FALSE, ok = IsProcessInJob(p, j, &b);
    DWORD e = GLE(ok);
    out(key, ok, e, "in=%d", b ? 1 : 0);
}

static void exit_code(const char *key, HANDLE p)
{
    DWORD c = 0;
    BOOL ok = GetExitCodeProcess(p, &c);
    DWORD e = GLE(ok);
    out(key, ok, e, "code=0x%lx", (unsigned long)c);
}

static void brk_case(const char *key, DWORD limit, DWORD cflags)
{
    HANDLE j = job_new(key, limit, 0);
    char args[64];
    kid k;
    DWORD code;
    if (!j) return;
    SetHandleInformation(j, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
    snprintf(args, sizeof args, "brk %lx %lx", (unsigned long)cflags, (unsigned long)(ULONG_PTR)j);
    if (kid_start(&k, args, CREATE_SUSPENDED, TRUE, 0, NULL)) {
        BOOL ok = AssignProcessToJobObject(j, k.pi.hProcess);
        DWORD e = GLE(ok);
        out(K(key, "assign"), ok, e, NULL);
        ResumeThread(k.pi.hThread);
        code = kid_end(K(key, "exit"), &k, 10000);
        out(key, (code & 0xFFFF0000u) == TAG, NOERR, "created=%lu in_job=%lu err=%lu", (unsigned long)(code >> 8 & 1),
            (unsigned long)(code & 1), (unsigned long)(code >> 12 & 0xFFFF));
    } else {
        DWORD e = GetLastError();
        out(key, 0, e, "spawn");
    }
    CloseHandle(j);
}

static void d_job(void)
{
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION li;
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION ai;
    HANDLE j, j2, j3, port;
    DWORD e, pids[2], w;
    BOOL ok, b = FALSE;
    kid a, k;

    ok = IsProcessInJob(GetCurrentProcess(), NULL, &b);
    out("proc.job.self_in_job", ok, INFOE, "in=%d", b ? 1 : 0); /* CI runners may wrap us in a job */

    /* kill on close */
    j = job_new("proc.job.koc", JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, 0);
    memset(&li, 0, sizeof li);
    ok = QueryInformationJobObject(j, JobObjectExtendedLimitInformation, &li, sizeof li, NULL);
    e = GLE(ok);
    out("proc.job.koc.query", ok, e, "flags=0x%lx", (unsigned long)li.BasicLimitInformation.LimitFlags);
    if (kid_job("proc.job.koc.assign", &k, "sleep", j)) {
        ResumeThread(k.pi.hThread);
        in_job("proc.job.koc.in_job", k.pi.hProcess, j);
        ok = CloseHandle(j);
        j = NULL;
        w = WaitForSingleObject(k.pi.hProcess, 5000);
        out("proc.job.koc.killed", w == WAIT_OBJECT_0, w == WAIT_OBJECT_0 ? NOERR : TMO, NULL);
        exit_code("proc.job.koc.code", k.pi.hProcess);
    }
    kid_kill(&k, 1);
    if (j) CloseHandle(j);

    /* breakaway matrix: a child inside the job spawns with/without CREATE_BREAKAWAY_FROM_JOB */
    brk_case("proc.job.brk.none_flag", 0, CREATE_BREAKAWAY_FROM_JOB);
    brk_case("proc.job.brk.ok_flag", JOB_OBJECT_LIMIT_BREAKAWAY_OK, CREATE_BREAKAWAY_FROM_JOB);
    brk_case("proc.job.brk.ok_noflag", JOB_OBJECT_LIMIT_BREAKAWAY_OK, 0);
    brk_case("proc.job.brk.silent_noflag", JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK, 0);

    /* active process limit: assigning a 2nd process, then a child spawning inside the job */
    j = job_new("proc.job.limit", JOB_OBJECT_LIMIT_ACTIVE_PROCESS, 1);
    port = job_port("proc.job.limit", j);
    pids[0] = pids[1] = 0;
    if (kid_job("proc.job.limit.assign1", &a, "sleep", j)) pids[0] = a.pi.dwProcessId;
    if (kid_start(&k, "sleep", CREATE_SUSPENDED, FALSE, 0, NULL)) {
        pids[1] = k.pi.dwProcessId;
        ok = AssignProcessToJobObject(j, k.pi.hProcess);
        e = GLE(ok);
        out("proc.job.limit.assign2", ok, e, NULL);
        w = WaitForSingleObject(k.pi.hProcess, 1000);
        out("proc.job.limit.assign2_state", 1, NOERR, "exited=%d", w == WAIT_OBJECT_0);
        if (w == WAIT_OBJECT_0) exit_code("proc.job.limit.assign2_code", k.pi.hProcess);
    }
    kid_kill(&a, 3);
    kid_kill(&k, 4);
    job_msgs("proc.job.limit.msgs", port, pids, 2);
    CloseHandle(j);

    j = job_new("proc.job.limit_spawn", JOB_OBJECT_LIMIT_ACTIVE_PROCESS, 1);
    port = job_port("proc.job.limit_spawn", j);
    pids[0] = 0;
    if (kid_job("proc.job.limit_spawn.assign", &k, "spawn1", j)) {
        DWORD code;
        pids[0] = k.pi.dwProcessId;
        ResumeThread(k.pi.hThread);
        code = kid_end("proc.job.limit_spawn.exit", &k, 10000);
        out("proc.job.limit_spawn", (code & 0xFFFF0000u) == TAG, NOERR, "created=%lu err=%lu",
            (unsigned long)(code >> 8 & 1), (unsigned long)(code >> 12 & 0xFFFF));
    }
    kid_kill(&k, 1);
    job_msgs("proc.job.limit_spawn.msgs", port, pids, 1);
    CloseHandle(j);

    /* nested jobs: a in J1 then J2 (J2 nests under J1); k in J3; a cannot join J3 */
    j = job_new("proc.job.nest.j1", 0, 0);
    j2 = job_new("proc.job.nest.j2", 0, 0);
    j3 = job_new("proc.job.nest.j3", 0, 0);
    if (kid_job("proc.job.nest.a_j1", &a, "sleep", j)) {
        ok = AssignProcessToJobObject(j2, a.pi.hProcess);
        e = GLE(ok);
        out("proc.job.nest.a_j2", ok, e, NULL);
        in_job("proc.job.nest.a_in_j1", a.pi.hProcess, j);
        in_job("proc.job.nest.a_in_j2", a.pi.hProcess, j2);
    }
    if (kid_job("proc.job.nest.k_j3", &k, "sleep", j3) && a.pi.hProcess) {
        ok = AssignProcessToJobObject(j3, a.pi.hProcess);
        e = GLE(ok);
        out("proc.job.nest.a_j3", ok, e, NULL);
    }
    memset(&ai, 0, sizeof ai);
    ok = QueryInformationJobObject(j, JobObjectBasicAccountingInformation, &ai, sizeof ai, NULL);
    e = GLE(ok);
    out("proc.job.nest.j1_acct", ok, e, "active=%lu total=%lu", (unsigned long)ai.ActiveProcesses,
        (unsigned long)ai.TotalProcesses);
    memset(&ai, 0, sizeof ai);
    ok = QueryInformationJobObject(j2, JobObjectBasicAccountingInformation, &ai, sizeof ai, NULL);
    e = GLE(ok);
    out("proc.job.nest.j2_acct", ok, e, "active=%lu total=%lu", (unsigned long)ai.ActiveProcesses,
        (unsigned long)ai.TotalProcesses);
    ok = TerminateJobObject(j, 55);
    e = GLE(ok);
    out("proc.job.nest.term_j1", ok, e, NULL);
    if (a.pi.hProcess) {
        w = WaitForSingleObject(a.pi.hProcess, 5000);
        out("proc.job.nest.a_dead", w == WAIT_OBJECT_0, w == WAIT_OBJECT_0 ? NOERR : TMO, NULL);
        exit_code("proc.job.nest.a_code", a.pi.hProcess);
    }
    if (k.pi.hProcess) {
        out("proc.job.nest.k_alive", WaitForSingleObject(k.pi.hProcess, 0) == WAIT_TIMEOUT, NOERR, NULL);
        ok = TerminateJobObject(j3, 56);
        e = GLE(ok);
        out("proc.job.nest.term_j3", ok, e, NULL);
        WaitForSingleObject(k.pi.hProcess, 5000);
        exit_code("proc.job.nest.k_code", k.pi.hProcess);
    }
    kid_kill(&a, 1);
    kid_kill(&k, 1);
    CloseHandle(j), CloseHandle(j2), CloseHandle(j3);

    /* IOCP message sequences: normal exit, then an NTSTATUS exit code (an unhandled AV inside the
     * job could pull WerFault.exe into it) */
    j = job_new("proc.job.iocp", 0, 0);
    port = job_port("proc.job.iocp", j);
    pids[0] = 0;
    if (kid_job("proc.job.iocp.assign", &k, "exit 7", j)) {
        pids[0] = k.pi.dwProcessId;
        ResumeThread(k.pi.hThread);
        kid_end("proc.job.iocp.exit", &k, 10000);
    }
    kid_kill(&k, 1);
    job_msgs("proc.job.iocp.msgs", port, pids, 1);
    CloseHandle(j);

    j = job_new("proc.job.iocp_status", 0, 0);
    port = job_port("proc.job.iocp_status", j);
    pids[0] = 0;
    if (kid_job("proc.job.iocp_status.assign", &k, "exit c0000005", j)) {
        pids[0] = k.pi.dwProcessId;
        ResumeThread(k.pi.hThread);
        kid_end("proc.job.iocp_status.exit", &k, 10000);
    }
    kid_kill(&k, 1);
    job_msgs("proc.job.iocp_status.msgs", port, pids, 1);
    CloseHandle(j);
}

/* ---- 5. proc.pipe ---- */
enum { OPR, OPW, OPC };

static void pname(WCHAR *w, char *suffix)
{
    snprintf(suffix, 48, "tt_proc_oracle_%08lx_%u", (unsigned long)(GetCurrentProcessId() * 2654435761u), ++g_pseq);
    widen(w, suffix);
}

static HANDLE psrv(const WCHAR *nm, DWORD mode, DWORD max, DWORD open_extra)
{
    return CreateNamedPipeW(nm, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | open_extra, mode, max, 4096, 4096, 0, NULL);
}

static HANDLE pcli(const WCHAR *nm, DWORD extra)
{
    return CreateFileW(nm, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED | extra, NULL);
}

static void hrow(const char *key, HANDLE h)
{
    DWORD e = GLE(h != INVALID_HANDLE_VALUE);
    out(key, h != INVALID_HANDLE_VALUE, e, NULL);
}

static OVERLAPPED *ov_new(void)
{
    OVERLAPPED *o = (OVERLAPPED *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof *o);
    if (o && !(o->hEvent = CreateEventW(NULL, TRUE, FALSE, NULL))) {
        HeapFree(GetProcessHeap(), 0, o);
        o = NULL;
    }
    return o;
}

static void ov_free(OVERLAPPED *o)
{
    CloseHandle(o->hEvent);
    HeapFree(GetProcessHeap(), 0, o);
}

/* Completes a pending op within ms (cancelling it if asked); 0 / error code / TMO. */
static DWORD ov_done(HANDLE h, OVERLAPPED *o, DWORD *n, DWORD ms, int cancel)
{
    DWORD e;
    *n = 0;
    if (WaitForSingleObject(o->hEvent, ms) != WAIT_OBJECT_0) {
        if (!cancel) return TMO;
        CancelIoEx(h, o);
        /* shortcut: an op that ignores cancellation leaks o, so its late completion hits live memory */
        if (WaitForSingleObject(o->hEvent, 2000) != WAIT_OBJECT_0) return TMO;
        GetOverlappedResult(h, o, n, FALSE);
        ov_free(o);
        return TMO;
    }
    e = GetOverlappedResult(h, o, n, FALSE) ? 0 : GetLastError();
    ov_free(o);
    return e;
}

/* Bounded overlapped read/write/connect (all in-process pipe handles are overlapped so a runtime
 * that blocks where Windows fails fast cannot hang the oracle). Buffers must be static. */
static DWORD ovdo(HANDLE h, int op, const void *buf, DWORD len, DWORD *n, DWORD ms)
{
    OVERLAPPED *o = ov_new();
    BOOL ok;
    DWORD e;
    *n = 0;
    if (!o) return ERROR_OUTOFMEMORY;
    ok = op == OPR ? ReadFile(h, (void *)buf, len, NULL, o) : op == OPW ? WriteFile(h, buf, len, NULL, o)
                                                                       : ConnectNamedPipe(h, o);
    e = ok ? 0 : GetLastError();
    if (e == ERROR_IO_PENDING) return ov_done(h, o, n, ms, 1);
    if (ok || e == ERROR_MORE_DATA) e = GetOverlappedResult(h, o, n, FALSE) ? 0 : GetLastError();
    ov_free(o);
    return e;
}

static void po(const char *key, DWORD e, DWORD n, const BYTE *d)
{
    if (d && n) out(key, e == 0, e ? e : NOERR, "n=%lu d=%.*s", (unsigned long)n, (int)(n < 64 ? n : 64), d);
    else out(key, e == 0, e ? e : NOERR, "n=%lu", (unsigned long)n);
}

static void prd(const char *key, HANDLE h, DWORD len)
{
    DWORD n, e = ovdo(h, OPR, g_pbuf, len, &n, 2000);
    po(key, e, n, g_pbuf);
}

static void pwr(const char *key, HANDLE h, const char *s)
{
    DWORD n, e = ovdo(h, OPW, s, (DWORD)strlen(s), &n, 2000);
    po(key, e, n, NULL);
}

static void pconn(const char *key, HANDLE h)
{
    DWORD n, e = ovdo(h, OPC, NULL, 0, &n, 2000);
    po(key, e, n, NULL);
}

static void peek(const char *key, HANDLE h, DWORD bufsz)
{
    DWORD rd = 0, av = 0, left = 0, e;
    BOOL ok = PeekNamedPipe(h, bufsz ? g_peek : NULL, bufsz, bufsz ? &rd : NULL, &av, &left);
    e = GLE(ok);
    if (ok) out(key, 1, NOERR, "rd=%lu av=%lu left=%lu", (unsigned long)rd, (unsigned long)av, (unsigned long)left);
    else out(key, 0, e, NULL);
}

static void pmode(const char *key, HANDLE h, DWORD m)
{
    BOOL ok = SetNamedPipeHandleState(h, &m, NULL, NULL);
    DWORD e = GLE(ok);
    out(key, ok, e, NULL);
}

static void pinfo(const char *key, HANDLE h)
{
    DWORD fl = 0, os = 0, is = 0, mx = 0, e;
    BOOL ok = GetNamedPipeInfo(h, &fl, &os, &is, &mx);
    e = GLE(ok);
    out(key, ok, e, "flags=%lu out=%lu in=%lu max=%lu", (unsigned long)fl, (unsigned long)os, (unsigned long)is,
        (unsigned long)mx);
}

static void pdisc(const char *key, HANDLE h)
{
    BOOL ok = DisconnectNamedPipe(h);
    DWORD e = GLE(ok);
    out(key, ok, e, NULL);
}

typedef struct { WCHAR nm[96]; DWORD ms, e; BOOL ok; } wnp_t;

static DWORD WINAPI wnp_thread(LPVOID p)
{
    wnp_t *w = (wnp_t *)p;
    w->ok = WaitNamedPipeW(w->nm, w->ms);
    w->e = GLE(w->ok);
    return 0;
}

/* WaitNamedPipeW on a helper thread: it cannot be cancelled, so a runtime ignoring the timeout
 * would otherwise hang the oracle. */
static void wnp(const char *key, const WCHAR *nm, DWORD ms)
{
    wnp_t *w = (wnp_t *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof *w);
    HANDLE t;
    if (!w) return;
    wcscpy(w->nm, nm);
    w->ms = ms;
    t = CreateThread(NULL, 0, wnp_thread, w, 0, NULL);
    if (!t) {
        HeapFree(GetProcessHeap(), 0, w);
        return;
    }
    if (WaitForSingleObject(t, ms + 3000) != WAIT_OBJECT_0) {
        out(key, 0, TMO, NULL); /* w stays owned by the stuck thread */
    } else {
        out(key, w->ok, w->e, NULL);
        HeapFree(GetProcessHeap(), 0, w);
    }
    CloseHandle(t);
}

static void imp_case(const char *pre, DWORD sqos)
{
    IMPNP imp = (IMPNP)sym("advapi32.dll", "ImpersonateNamedPipeClient");
    OTT ott = (OTT)sym("advapi32.dll", "OpenThreadToken");
    GTI gti = (GTI)sym("advapi32.dll", "GetTokenInformation");
    RTS rts = (RTS)sym("advapi32.dll", "RevertToSelf");
    WCHAR nm[96];
    char sfx[48];
    HANDLE s, c, t;
    BOOL ok;
    DWORD e, lvl = 0xFF, rl = 0;
    pname(nm, sfx);
    s = psrv(nm, PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE, 1, 0);
    c = pcli(nm, sqos);
    hrow(K(pre, "open"), c);
    if (!imp || !ott || !gti || !rts) {
        out(pre, 0, NOAPI, NULL);
    } else {
        ok = imp(s);
        e = GLE(ok);
        if (ok) rts();
        out(K(pre, "before_read"), ok, e, NULL);
        pwr(K(pre, "write"), c, "id");
        prd(K(pre, "read"), s, 16);
        ok = imp(s);
        e = GLE(ok);
        out(K(pre, "impersonate"), ok, e, NULL);
        if (ok) {
            ok = ott(GetCurrentThread(), TOKEN_QUERY, TRUE, &t);
            if (ok) {
                ok = gti(t, 9 /* TokenImpersonationLevel */, &lvl, sizeof lvl, &rl);
                CloseHandle(t);
            }
            e = GLE(ok);
            rts();
            out(K(pre, "level"), ok, e, "level=%lu", (unsigned long)lvl);
        }
    }
    CloseHandle(c);
    CloseHandle(s);
}

static void d_pipe(void)
{
    WCHAR nm[96], nm2[96];
    char sfx[48], sfx2[48], args[96];
    HANDLE s, c, c2;
    OVERLAPPED *o;
    BOOL ok;
    DWORD e, n;
    kid k;

    /* byte mode: writes merge */
    pname(nm, sfx);
    s = psrv(nm, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE, 1, 0);
    hrow("proc.pipe.byte.create", s);
    c = pcli(nm, 0);
    hrow("proc.pipe.byte.open", c);
    pconn("proc.pipe.byte.connect", s);
    pwr("proc.pipe.byte.w1", c, "abc");
    pwr("proc.pipe.byte.w2", c, "defg");
    peek("proc.pipe.byte.peek", s, 0);
    prd("proc.pipe.byte.r5", s, 5);
    prd("proc.pipe.byte.r5b", s, 5);
    pinfo("proc.pipe.byte.info_srv", s);
    pmode("proc.pipe.byte.cli_msgmode", c, PIPE_READMODE_MESSAGE);
    CloseHandle(c), CloseHandle(s);

    /* message mode: boundaries, ERROR_MORE_DATA, zero-length message, peek counts */
    pname(nm, sfx);
    s = psrv(nm, PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE, 1, 0);
    hrow("proc.pipe.msg.create", s);
    c = pcli(nm, 0);
    hrow("proc.pipe.msg.open", c);
    pmode("proc.pipe.msg.cli_msgmode", c, PIPE_READMODE_MESSAGE);
    pconn("proc.pipe.msg.connect", s);
    pwr("proc.pipe.msg.w1", c, "abc");
    pwr("proc.pipe.msg.w2", c, "defg");
    pwr("proc.pipe.msg.w0", c, "");
    peek("proc.pipe.msg.peek2", s, 2);
    peek("proc.pipe.msg.peek", s, 0);
    prd("proc.pipe.msg.r2", s, 2);
    peek("proc.pipe.msg.peek_partial", s, 0);
    prd("proc.pipe.msg.r_rest", s, 16);
    prd("proc.pipe.msg.r_next", s, 16);
    prd("proc.pipe.msg.r_zero", s, 16);
    peek("proc.pipe.msg.peek_empty", s, 0);
    pwr("proc.pipe.msg.srv_w", s, "xyz");
    prd("proc.pipe.msg.cli_r1", c, 1);
    prd("proc.pipe.msg.cli_r_rest", c, 16);
    pmode("proc.pipe.msg.srv_bytemode", s, PIPE_READMODE_BYTE);
    pwr("proc.pipe.msg.w3", c, "ab");
    pwr("proc.pipe.msg.w4", c, "cd");
    prd("proc.pipe.msg.r_bytes", s, 16);
    pinfo("proc.pipe.msg.info_srv", s);
    pinfo("proc.pipe.msg.info_cli", c);
    CloseHandle(c), CloseHandle(s);

    /* disconnect matrix */
    pname(nm, sfx);
    s = psrv(nm, PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE, 1, 0);
    peek("proc.pipe.disc.listen.peek", s, 0);
    prd("proc.pipe.disc.listen.read", s, 16);
    pwr("proc.pipe.disc.listen.write", s, "x");
    c = pcli(nm, 0);
    pconn("proc.pipe.disc.connect", s);
    pwr("proc.pipe.disc.cli_w", c, "hello");
    CloseHandle(c);
    peek("proc.pipe.disc.cli_closed.peek", s, 0);
    prd("proc.pipe.disc.cli_closed.read", s, 16);
    prd("proc.pipe.disc.cli_closed.read2", s, 16);
    pwr("proc.pipe.disc.cli_closed.write", s, "x");
    peek("proc.pipe.disc.cli_closed.peek2", s, 0);
    pdisc("proc.pipe.disc.disconnect", s);
    pdisc("proc.pipe.disc.disconnect2", s);
    prd("proc.pipe.disc.after.read", s, 16);
    pwr("proc.pipe.disc.after.write", s, "x");
    peek("proc.pipe.disc.after.peek", s, 0);

    /* overlapped connect: cancel, nothing-to-cancel, then completed by a client */
    o = ov_new();
    if (o) {
        ok = ConnectNamedPipe(s, o);
        e = GLE(ok);
        out("proc.pipe.ovc.pending", ok, e, NULL);
        ok = CancelIoEx(s, o);
        e = GLE(ok);
        out("proc.pipe.ovc.cancel", ok, e, NULL);
        e = ov_done(s, o, &n, 2000, 0);
        out("proc.pipe.ovc.result", e == 0, e ? e : NOERR, NULL);
    }
    ok = CancelIoEx(s, NULL);
    e = GLE(ok);
    out("proc.pipe.ovc.cancel_none", ok, e, NULL);
    o = ov_new();
    if (o) {
        ok = ConnectNamedPipe(s, o);
        e = GLE(ok);
        out("proc.pipe.ovc.pending2", ok, e, NULL);
        c = pcli(nm, 0);
        hrow("proc.pipe.ovc.client", c);
        e = ov_done(s, o, &n, 2000, 1);
        out("proc.pipe.ovc.complete", e == 0, e ? e : NOERR, NULL);
    } else {
        c = INVALID_HANDLE_VALUE;
    }
    pwr("proc.pipe.disc.srv_w_unread", s, "zz");
    pdisc("proc.pipe.disc.srv_disconnect", s);
    prd("proc.pipe.disc.cli_after.read", c, 16);
    pwr("proc.pipe.disc.cli_after.write", c, "x");
    peek("proc.pipe.disc.cli_after.peek", c, 0);
    pdisc("proc.pipe.disc.cli_handle", c);
    CloseHandle(c), CloseHandle(s);

    /* PIPE_NOWAIT: ConnectNamedPipe state matrix, empty read */
    pname(nm, sfx);
    s = psrv(nm, PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_NOWAIT, 1, 0);
    pconn("proc.pipe.nowait.connect_listening", s);
    c = pcli(nm, 0);
    pconn("proc.pipe.nowait.connect_connected", s);
    prd("proc.pipe.nowait.read_empty", s, 16);
    CloseHandle(c);
    pconn("proc.pipe.nowait.connect_closing", s);
    prd("proc.pipe.nowait.read_closed", s, 16);
    pdisc("proc.pipe.nowait.disconnect", s);
    pconn("proc.pipe.nowait.connect_after_disc", s);
    pconn("proc.pipe.nowait.connect_again", s);
    CloseHandle(s);

    /* instance limit, PIPE_BUSY, WaitNamedPipeW */
    pname(nm, sfx);
    s = psrv(nm, PIPE_TYPE_BYTE, 1, 0);
    wnp("proc.pipe.wait.listening", nm, 500);
    c = pcli(nm, 0);
    pconn("proc.pipe.busy.connect", s);
    c2 = pcli(nm, 0);
    hrow("proc.pipe.busy.open2", c2);
    if (c2 != INVALID_HANDLE_VALUE) CloseHandle(c2);
    c2 = psrv(nm, PIPE_TYPE_BYTE, 1, 0);
    hrow("proc.pipe.busy.instance2", c2);
    if (c2 != INVALID_HANDLE_VALUE) CloseHandle(c2);
    wnp("proc.pipe.wait.busy_timeout", nm, 300);
    pname(nm2, sfx2);
    wnp("proc.pipe.wait.noent", nm2, 300);
    c2 = pcli(nm2, 0);
    hrow("proc.pipe.open_noent", c2);
    if (c2 != INVALID_HANDLE_VALUE) CloseHandle(c2);
    CloseHandle(c), CloseHandle(s);
    s = psrv(nm2, PIPE_TYPE_BYTE, 2, 0);
    hrow("proc.pipe.inst.first", s);
    c2 = psrv(nm2, PIPE_TYPE_BYTE, 2, FILE_FLAG_FIRST_PIPE_INSTANCE);
    hrow("proc.pipe.inst.first_flag_exists", c2);
    if (c2 != INVALID_HANDLE_VALUE) CloseHandle(c2);
    c2 = psrv(nm2, PIPE_TYPE_BYTE, 3, 0);
    hrow("proc.pipe.inst.max_mismatch", c2);
    if (c2 != INVALID_HANDLE_VALUE) CloseHandle(c2);
    c2 = psrv(nm2, PIPE_TYPE_BYTE, 2, 0);
    hrow("proc.pipe.inst.second", c2);
    if (c2 != INVALID_HANDLE_VALUE) CloseHandle(c2);
    CloseHandle(s);

    imp_case("proc.pipe.imp.default", 0);
    imp_case("proc.pipe.imp.ident", SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION);

    /* cross-process TransactNamedPipe: parent serves two requests, the child's rows follow */
    pname(nm, sfx);
    s = psrv(nm, PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE, 1, 0);
    snprintf(args, sizeof args, "pipecli %s", sfx);
    ok = kid_start(&k, args, 0, TRUE, 1, NULL);
    e = GLE(ok);
    out("proc.pipe.transact.spawn", ok, e, NULL);
    if (ok) {
        e = ovdo(s, OPC, NULL, 0, &n, 5000);
        out("proc.pipe.transact.srv_connect", e == 0 || e == ERROR_PIPE_CONNECTED, e == TMO ? TMO : NOERR, NULL);
        e = ovdo(s, OPR, g_pbuf, 64, &n, 5000);
        po("proc.pipe.transact.srv_req1", e, n, g_pbuf);
        pwr("proc.pipe.transact.srv_rep1", s, "PONG");
        e = ovdo(s, OPR, g_pbuf, 64, &n, 5000);
        po("proc.pipe.transact.srv_req2", e, n, g_pbuf);
        pwr("proc.pipe.transact.srv_rep2", s, "LONGREPLY");
        kid_end("proc.pipe.transact.exit", &k, 10000);
    }
    CloseHandle(s);
}

/* ---- 6. proc.ipc ---- */
static void ipc_reply(kid *k, const char *cmd)
{
    char ln[512];
    kid_cmd(k, cmd);
    if (kid_line(k, ln, sizeof ln, 5000)) printf("%s\n", ln);
    else out("proc.ipc.reply", 0, TMO, "%.24s", cmd);
}

static BYTE *map_fill(HANDLE m, DWORD seed)
{
    BYTE *v = m ? (BYTE *)MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 0, 0x10000) : NULL;
    DWORD i;
    if (v)
        for (i = 0; i < 0x8000; i++) v[i] = pat(i, seed);
    return v;
}

static void map_back(const char *key, BYTE *v, DWORD seed)
{
    DWORD i, same = v != NULL;
    for (i = 0x8000; v && i < 0x10000; i++) same &= v[i] == pat(i, seed + 1);
    out(key, (long)same, NOERR, NULL);
    if (v) UnmapViewOfFile(v);
}

static void exit_case(const char *key, const char *args)
{
    kid k;
    BOOL ok = kid_start(&k, args, 0, FALSE, 0, NULL);
    DWORD e = GLE(ok);
    if (!ok) out(key, 0, e, NULL);
    else kid_end(key, &k, 10000);
}

static void d_ipc(void)
{
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE m1, m2, sm, r, l;
    BYTE *v1, *v2;
    char cmd[160], ln[64];
    DWORD e, c, w;
    LONG prev;
    BOOL ok;
    kid k;

    m1 = CreateFileMappingW(INVALID_HANDLE_VALUE, &sa, PAGE_READWRITE, 0, 0x10000, NULL);
    e = GLE(m1 != NULL);
    out("proc.ipc.sec.create", m1 != NULL, e, NULL);
    m2 = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0x10000, NULL);
    v1 = map_fill(m1, 7);
    v2 = map_fill(m2, 13);
    ok = kid_start(&k, "ipc", 0, TRUE, 1, NULL);
    e = GLE(ok);
    out("proc.ipc.spawn", ok, e, NULL);
    if (m1) CloseHandle(m1); /* the child's inherited copy keeps the section alive */
    if (ok) {
        snprintf(cmd, sizeof cmd, "map proc.ipc.sec.inherit %lx 7\n", (unsigned long)(ULONG_PTR)m1);
        ipc_reply(&k, cmd);
        map_back("proc.ipc.sec.inherit.back", v1, 7);
        v1 = NULL;

        ok = DuplicateHandle(GetCurrentProcess(), m2, k.pi.hProcess, &r, 0, FALSE, DUPLICATE_SAME_ACCESS);
        e = GLE(ok);
        out("proc.ipc.sec.dup", ok, e, NULL);
        snprintf(cmd, sizeof cmd, "map proc.ipc.sec.dup.child %lx d\n", ok ? (unsigned long)(ULONG_PTR)r : 0ul);
        ipc_reply(&k, cmd);
        map_back("proc.ipc.sec.dup.back", v2, 13);
        v2 = NULL;

        /* DUPLICATE_CLOSE_SOURCE into the child */
        sm = CreateSemaphoreW(NULL, 3, 9, NULL);
        ok = DuplicateHandle(GetCurrentProcess(), sm, k.pi.hProcess, &r, 0, FALSE,
                             DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE);
        e = GLE(ok);
        out("proc.ipc.dup_into", ok, e, NULL);
        ok = GetHandleInformation(sm, &c);
        e = GLE(ok);
        out("proc.ipc.dup_into.src_closed", ok, e, NULL);
        snprintf(cmd, sizeof cmd, "rel proc.ipc.dup_into.child %lx 3\n", (unsigned long)(ULONG_PTR)r);
        ipc_reply(&k, cmd);

        /* DUPLICATE_CLOSE_SOURCE from the child */
        kid_cmd(&k, "mksem\n");
        ok = kid_line(&k, ln, sizeof ln, 5000) && ln[0] == '=';
        out("proc.ipc.dup_from.mksem", ok, ok ? NOERR : TMO, NULL);
        if (ok) {
            HANDLE src = (HANDLE)(ULONG_PTR)strtoul(ln + 1, NULL, 16);
            ok = DuplicateHandle(k.pi.hProcess, src, GetCurrentProcess(), &l, 0, FALSE,
                                 DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE);
            e = GLE(ok);
            out("proc.ipc.dup_from", ok, e, NULL);
            prev = -1;
            if (ok) {
                ok = ReleaseSemaphore(l, 1, &prev);
                CloseHandle(l);
            }
            e = GLE(ok);
            out("proc.ipc.dup_from.release", ok, e, "prev=%ld", (long)prev);
            snprintf(cmd, sizeof cmd, "chk proc.ipc.dup_from.child_src %lx\n", (unsigned long)(ULONG_PTR)src);
            ipc_reply(&k, cmd);
        }
        kid_cmd(&k, "quit\n");
        kid_end("proc.ipc.child.exit", &k, 10000);
    }
    if (v1) UnmapViewOfFile(v1);
    if (v2) UnmapViewOfFile(v2);
    if (m2) CloseHandle(m2);

    /* exit codes */
    ok = kid_start(&k, "sleep", 0, FALSE, 0, NULL);
    e = GLE(ok);
    out("proc.ipc.exit.spawn", ok, e, NULL);
    if (ok) {
        out("proc.ipc.exit.ids", GetProcessId(k.pi.hProcess) == k.pi.dwProcessId &&
                                     GetThreadId(k.pi.hThread) == k.pi.dwThreadId, NOERR, NULL);
        exit_code("proc.ipc.exit.running", k.pi.hProcess);
        ok = TerminateProcess(k.pi.hProcess, 42);
        e = GLE(ok);
        out("proc.ipc.exit.terminate", ok, e, NULL);
        w = WaitForSingleObject(k.pi.hProcess, 5000);
        out("proc.ipc.exit.wait", w == WAIT_OBJECT_0, w == WAIT_OBJECT_0 ? NOERR : TMO, NULL);
        exit_code("proc.ipc.exit.code", k.pi.hProcess);
        c = 0;
        ok = GetExitCodeThread(k.pi.hThread, &c);
        e = GLE(ok);
        out("proc.ipc.exit.thread_code", ok, e, "code=0x%lx", (unsigned long)c);
        ok = TerminateProcess(k.pi.hProcess, 43);
        e = GLE(ok);
        out("proc.ipc.exit.terminate_dead", ok, e, NULL);
        exit_code("proc.ipc.exit.code_after", k.pi.hProcess);
        kid_finish(&k, 1000, &c);
    }
    exit_case("proc.ipc.exit.exitprocess", "exitp");
    exit_case("proc.ipc.exit.av", "av");
    exit_case("proc.ipc.exit.exit7", "exit 7");

    out("proc.ipc.ids_mod4", !g_ids_bad && !((GetCurrentProcessId() | GetCurrentThreadId()) & 3), NOERR, "bad=%u",
        g_ids_bad);
}

int main(int argc, char **argv)
{
    RGV rgv = (RGV)sym("ntdll.dll", "RtlGetVersion");
    OSVERSIONINFOEXW vi;
    BOOL wow = FALSE;
    int i, stray = 0;

    setvbuf(stdout, NULL, _IONBF, 0);
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX); /* inherited: crashing children stay silent */
    {
        HRESULT (WINAPI *wsf)(DWORD) = (HRESULT (WINAPI *)(DWORD))sym("kernel32.dll", "WerSetFlags");
        if (wsf) wsf(0x20u); /* WER_FAULT_REPORTING_NO_UI: avoid WER wait on intentional AV child */
    }
    if (!GetModuleFileNameA(NULL, g_exe, sizeof g_exe)) return 2;
    if (argc >= 4 && !strcmp(argv[1], "--role")) {
        g_child = 1;
        return child_main(argc - 3, argv + 3);
    }

    memset(&vi, 0, sizeof vi);
    vi.dwOSVersionInfoSize = sizeof vi;
    if (rgv) rgv(&vi);
    IsWow64Process(GetCurrentProcess(), &wow);
    printf("#oracle v2 suite=proc arch=%s flavor=%s os=%lu.%lu.%lu product=%u wow64=%d seed=0\n",
           sizeof(void *) == 8 ? "x64" : "x86",
#if defined(__MINGW32__)
           "mingw",
#elif defined(_DLL)
           "md",
#else
           "mt",
#endif
           (unsigned long)vi.dwMajorVersion, (unsigned long)vi.dwMinorVersion, (unsigned long)vi.dwBuildNumber,
           (unsigned)vi.wProductType, wow != 0);
    /* Our own std handles must not leak into children (a child holding a CI pipe delays its EOF). */
    SetHandleInformation(GetStdHandle(STD_INPUT_HANDLE), HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(GetStdHandle(STD_OUTPUT_HANDLE), HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(GetStdHandle(STD_ERROR_HANDLE), HANDLE_FLAG_INHERIT, 0);

    d_inherit();
    d_susp();
    d_dbg();
    d_job();
    d_pipe();
    d_ipc();

    for (i = 0; i < g_ntrack; i++) {
        if (WaitForSingleObject(g_track[i], 0) == WAIT_TIMEOUT) {
            stray++;
            TerminateProcess(g_track[i], 0xDEAD);
            WaitForSingleObject(g_track[i], 2000);
        }
        CloseHandle(g_track[i]);
    }
    out("proc.cleanup.stray", stray == 0, NOERR, "n=%d", stray);
    return 0;
}
