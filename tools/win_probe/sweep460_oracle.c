/*
 * sweep460_oracle.c - suite "q1440four29": I/O rate of a job for a volume and JOB_TIME with PRESERVE_JOB_TIME (JOA-6), a creator ended inside CreateProcess at a place that is certain (JOA-1),
 * SetThreadContext on a thread that waits by its own syscall instruction (PTR3-3), ReadFile of 0 bytes at the end of a pipe (PCR3-7), what stands on the screen after ShellExecuteEx of a file that is no program (PRV-2).
 */
#include "run29/member.h"
#include <tlhelp32.h>
#include <shellapi.h>
#ifdef _MSC_VER
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "ole32.lib")
#endif
typedef struct { LONGLONG iops, bw, resv; const WCHAR *vol; ULONG base, flags; } IOR;
static const char *er(DWORD e) { static char t[4][20]; static int i; i = (i + 1) & 3; if (e == SEED) return "kept"; snprintf(t[i], 20, "%lu", e); return t[i]; }
static void grp_iorate(int arg)
{
    static WCHAR guid[80], dev[80]; const WCHAR *v[8] = { NULL, L"C:", L"\\\\?\\C:", L"\\\\.\\C:", L"C:\\", guid, dev, L"Q:" }; static const char *const vn[] = { "NULL", "C:", "\\\\?\\C:", "\\\\.\\C:", "C:\\", "\\\\?\\Volume{}", "\\Device\\", "missing_Q:" };
    HMODULE k = GetModuleHandleA("kernel32.dll"); DWORD (WINAPI *set)(HANDLE, IOR *) = (void *)GET(k, "SetIoRateControlInformationJobObject"); DWORD (WINAPI *qry)(HANDLE, const WCHAR *, IOR **, ULONG *) = (void *)GET(k, "QueryIoRateControlInformationJobObject"); int i, z; (void)arg;
    if (!set) { k = LoadLibraryA("api-ms-win-core-job-l2-1-1.dll"); if (k) { set = (void *)GET(k, "SetIoRateControlInformationJobObject"); qry = (void *)GET(k, "QueryIoRateControlInformationJobObject"); } } if (!set || !qry) { INFO("setup", "not there"); return; }
    GetVolumeNameForVolumeMountPointW(L"C:\\", guid, 80); if (*guid) guid[wcslen(guid) - 1] = 0; QueryDosDeviceW(L"C:", dev, 80);
    for (i = 0; i < 8; i++) if (CASE("set_then_query.%s", vn[i])) { HANDLE j = CreateJobObjectW(NULL, NULL); IOR r, *q; ULONG n; DWORD s; BEGIN(); memset(&r, 0, sizeof r); r.iops = 100; r.flags = 1; r.vol = v[i]; SetLastError(SEED); s = set(j, &r); SAY("set=%lu/%s", s, er(GetLastError()));
        for (z = 0; z < 8; z++) { q = (IOR *)1; n = 77; SetLastError(SEED); s = qry(j, v[z], &q, &n); SAY(" | %s=%lu/%s n=%lu block=%s", vn[z], s, er(GetLastError()), n, q == (IOR *)1 ? "untouched" : q ? "one" : "NULL"); if (s && q && q != (IOR *)1) SAY(" iops=%ld flags=%lX", (long)q->iops, q->flags); } CloseHandle(j); put_row(); }
    for (z = 0; z < 3; z++) if (CASE("job_NULL.query.%s", vn[z])) { IOR *q = (IOR *)1; ULONG n = 77; DWORD s; BEGIN(); SetLastError(SEED); s = qry(NULL, v[z], &q, &n); SAY("%lu/%s n=%lu block=%s", s, er(GetLastError()), n, q == (IOR *)1 ? "untouched" : q ? "one" : "NULL"); put_row(); }
}
static void grp_jobtime(int arg)
{
    static const LONGLONG t[] = { 0, 200000000, -1, 1 }; static const DWORD first[] = { 0, 4, 0x44 }; int i, k; (void)arg;
    for (k = 0; k < 3; k++) for (i = 0; i < 4; i++) if (CASE("after_%lX.time_%ld", first[k], (long)t[i])) { HANDLE j = CreateJobObjectW(NULL, NULL); JOBOBJECT_BASIC_LIMIT_INFORMATION b; int z; BEGIN(); memset(&b, 0, sizeof b); b.LimitFlags = first[k]; b.PerJobUserTimeLimit.QuadPart = 700000000; if (k) { SetLastError(SEED); z = SetInformationJobObject(j, (JOBOBJECTINFOCLASS)2, &b, sizeof b); SAY("first=%d/%s ", z, er(GetLastError())); }
        memset(&b, 0, sizeof b); b.LimitFlags = 0x44; b.PerJobUserTimeLimit.QuadPart = t[i]; SetLastError(SEED); z = SetInformationJobObject(j, (JOBOBJECTINFOCLASS)2, &b, sizeof b); SAY("44h=%d/%s", z, er(GetLastError())); memset(&b, 0x55, sizeof b); z = QueryInformationJobObject(j, (JOBOBJECTINFOCLASS)2, &b, sizeof b, NULL); SAY(" query=%d flags=%lX job_time=%ld", z, b.LimitFlags, (long)b.PerJobUserTimeLimit.QuadPart);
        memset(&b, 0, sizeof b); b.LimitFlags = 0x40; SetLastError(SEED); z = SetInformationJobObject(j, (JOBOBJECTINFOCLASS)2, &b, sizeof b); SAY(" | 40h=%d/%s", z, er(GetLastError())); z = QueryInformationJobObject(j, (JOBOBJECTINFOCLASS)2, &b, sizeof b, NULL); SAY(" flags=%lX job_time=%ld", b.LimitFlags, (long)b.PerJobUserTimeLimit.QuadPart); put_row(); CloseHandle(j); }
}
/* the creator stands still for good where CreateProcess resumes the first thread of the new process: that function of its own ntdll begins with a jump to here */
static LONG WINAPI stands(HANDLE t, ULONG *c) { (void)t; (void)c; SetEvent(evt("at", GetCurrentProcessId())); for (;;) Sleep(1000); return 0; }
static void patch(const char *fn, void *to) { BYTE *p = (BYTE *)(void *)GET(GetModuleHandleW(L"ntdll.dll"), fn); DWORD o; if (!p || !VirtualProtect(p, 16, PAGE_EXECUTE_READWRITE, &o)) return; if (sizeof(void *) == 8) { p[0] = 0x48; p[1] = 0xB8; memcpy(p + 2, &to, 8); p[10] = 0xFF; p[11] = 0xE0; } else { DWORD d = (DWORD)((BYTE *)to - p - 5); p[0] = 0xE9; memcpy(p + 1, &d, 4); } FlushInstructionCache(GetCurrentProcess(), p, 16); }
static int creator(const char *what) /* c0: at NtResumeThread; c1: the same with CREATE_SUSPENDED, it stands after CreateProcess; c2: CREATE_BREAKAWAY_FROM_JOB */
{
    STARTUPINFOW si; PROCESS_INFORMATION pi; WCHAR c[MAX_PATH + 20]; GetModuleFileNameW(NULL, me_, MAX_PATH); _snwprintf(c, MAX_PATH + 20, L"\"%ls\" m kid", me_); memset(&si, 0, sizeof si); si.cb = sizeof si; WaitForSingleObject(evt("go", GetCurrentProcessId()), 4000); if (what[1] != '1') patch("NtResumeThread", (void *)stands);
    if (CreateProcessW(me_, c, NULL, NULL, FALSE, (what[1] == '1' ? CREATE_SUSPENDED : 0) | (what[1] == '2' ? CREATE_BREAKAWAY_FROM_JOB : 0), NULL, NULL, &si, &pi)) SetEvent(evt("back", GetCurrentProcessId())); Sleep(20000); return 0;
}
static DWORD kid_of(DWORD parent) { HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0); PROCESSENTRY32W e; DWORD r = 0; e.dwSize = sizeof e; if (Process32FirstW(s, &e)) do if (e.th32ParentProcessID == parent && _wcsicmp(e.szExeFile, L"conhost.exe")) r = e.th32ProcessID; while (Process32NextW(s, &e)); CloseHandle(s); return r; }
static void grp_creator(int arg)
{
    static const char *const n[] = { "at_NtResumeThread.in_a_job", "at_NtResumeThread.no_job", "after_a_suspended_start.in_a_job", "at_NtResumeThread.breakaway", "at_NtResumeThread.kill_on_close" }, *const a[] = { "c0", "c0", "c1", "c2", "c0" }; int i; (void)arg;
    for (i = 0; i < 5; i++) if (CASE("%s", n[i])) { HANDLE j = NULL, h, at[2], k; DWORD pid = 0, kid, w, c = 0; BOOL in = 9; JOBOBJECT_EXTENDED_LIMIT_INFORMATION x; HANDLE ran; BEGIN(); if (i != 1) { j = CreateJobObjectW(NULL, NULL); memset(&x, 0, sizeof x); x.BasicLimitInformation.LimitFlags = i == 3 ? JOB_OBJECT_LIMIT_BREAKAWAY_OK : i == 4 ? JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE : 0; SetInformationJobObject(j, JobObjectExtendedLimitInformation, &x, sizeof x); }
        h = member(a[i], j, NULL, NULL, 0, &pid, NULL); if (!h) { put_row(); continue; } at[0] = evt("at", pid); at[1] = evt("back", pid); SetEvent(evt("go", pid)); w = WaitForMultipleObjects(2, at, FALSE, 5000); SAY("%s", w == 0 ? "stands inside" : w == 1 ? "CreateProcess came back" : "neither"); kid = kid_of(pid); k = kid ? OpenProcess(PROCESS_ALL_ACCESS, FALSE, kid) : NULL; SAY(" child=%d", k != NULL);
        ran = evt("ran", kid); TerminateProcess(h, 0xDEAD); WaitForSingleObject(h, 3000); if (k) { SAY(" | creator ended: child ran within 1 s=%d", WaitForSingleObject(ran, 1000) == 0); GetExitCodeProcess(k, &c); SAY(" child=%s code=%lX", WaitForSingleObject(k, 0) ? "lives" : "ended", c); if (j && IsProcessInJob(k, j, &in)) SAY(" in the job=%d", in);
            if (j) { JOBOBJECT_BASIC_ACCOUNTING_INFORMATION ac; QueryInformationJobObject(j, JobObjectBasicAccountingInformation, &ac, sizeof ac, NULL); SAY(" active=%lu total=%lu", ac.ActiveProcesses, ac.TotalProcesses); if (i == 4) { CloseHandle(j); j = NULL; } else TerminateJobObject(j, 5); SAY(" | the job is ended: child=%s", WaitForSingleObject(k, 1000) ? "lives" : "ended"); } TerminateProcess(k, 1); CloseHandle(k); } put_row(); CloseHandle(h); if (j) CloseHandle(j); }
}
/* ==== SetThreadContext and a wait ==== */
static volatile LONG there; static HANDLE obj_; static int kind_; static volatile LONG_PTR ret_;
static void __cdecl arrived(void) { InterlockedExchange(&there, 1); ExitThread(29); }
typedef LONG (NTAPI *W5)(void *, void *, void *, void *, void *);
static BYTE *raw(const char *fn) { static BYTE *p; BYTE *s = (BYTE *)(void *)GET(GetModuleHandleW(L"ntdll.dll"), fn); if (sizeof(void *) == 4) return s; if (!p) p = VirtualAlloc(NULL, 4096, MEM_COMMIT, PAGE_EXECUTE_READWRITE); p[0] = 0x4C; p[1] = 0x8B; p[2] = 0xD1; p[3] = 0xB8; memcpy(p + 4, s + 4, 4); p[8] = 0x0F; p[9] = 0x05; p[10] = 0xC3; return p; }
static DWORD WINAPI waiter_(void *f) { static void *k, *a, *io[2]; if (kind_ == 0) ret_ = ((LONG (NTAPI *)(HANDLE, BOOLEAN, LARGE_INTEGER *))f)(obj_, FALSE, NULL); else ret_ = ((W5)f)(obj_, &k, &a, io, NULL); return 7; }
static void grp_context(int arg)
{
    static const char *const fn[] = { "NtWaitForSingleObject", "NtRemoveIoCompletion" }; int i, r, how; (void)arg;
    for (r = 0; r < 2; r++) for (i = 0; i < 2; i++) for (how = 0; how < 2; how++) if ((sizeof(void *) == 8 || !r) && CASE("%s.%s.%s", fn[i], r ? "own_syscall_instruction" : "function_of_ntdll", how ? "set_twice" : "set_once")) {
        CONTEXT c; HANDLE t; void *f = r ? (void *)raw(fn[i]) : (void *)GET(GetModuleHandleW(L"ntdll.dll"), fn[i]); int z; BEGIN(); there = 0; kind_ = i; obj_ = i ? CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1) : CreateEventA(NULL, FALSE, FALSE, NULL); t = CreateThread(NULL, 0, waiter_, f, 0, NULL); Sleep(200);
        for (z = 0; z <= how; z++) { SuspendThread(t); memset(&c, 0, sizeof c); c.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER; SAY("get=%d ", GetThreadContext(t, &c)); if (z) Sleep(20);
#ifdef _WIN64
            if (!z) { SAY("waits in %s ", r ? (BYTE *)c.Rip == (BYTE *)f + 10 ? "its own page" : "another place" : "ntdll"); c.Rsp = ((c.Rsp - 4096) & ~(ULONG_PTR)15) - 8; } else SAY("rip is the new one=%d ", c.Rip == (ULONG_PTR)arrived); c.Rip = (ULONG_PTR)arrived;
#else
            if (z) SAY("eip is the new one=%d ", c.Eip == (ULONG_PTR)arrived); else c.Esp = ((c.Esp - 4096) & ~15u) - 4; c.Eip = (ULONG_PTR)arrived;
#endif
            SAY("set=%d ", SetThreadContext(t, &c)); ResumeThread(t); Sleep(200); SAY("| after 0.2 s at the new place=%ld ", there); }
        if (i) PostQueuedCompletionStatus(obj_, 1, 2, NULL); else SetEvent(obj_); Sleep(300); SAY("| the wait is over: at the new place=%ld ended=%d", there, !WaitForSingleObject(t, 0)); if (i) { DWORD n; ULONG_PTR k; OVERLAPPED *o; SAY(" the packet is still there=%d", GetQueuedCompletionStatus(obj_, &n, &k, &o, 0)); } else SAY(" the event is still set=%d", !WaitForSingleObject(obj_, 0)); put_row(); if (WaitForSingleObject(t, 0)) { NEXT_PROCESS(); } CloseHandle(t); CloseHandle(obj_); }
}
static void grp_pipe(int arg)
{
    static const char *const n[] = { "anonymous", "named_byte", "named_message", "anonymous.data_left", "named_byte.data_left" }; int i, z; (void)arg;
    for (i = 0; i < 5; i++) for (z = 0; z < 2; z++) if (CASE("%s.read_%d", n[i], z)) { HANDLE r = NULL, w = NULL; char b[4], nm[60]; DWORD g; BOOL k; int t; BEGIN(); if (i == 0 || i == 3) CreatePipe(&r, &w, NULL, 0); else { snprintf(nm, 60, "\\\\.\\pipe\\q29_%lu_%d%d", GetCurrentProcessId(), i, z); r = CreateNamedPipeA(nm, PIPE_ACCESS_INBOUND, i == 2 ? PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE : 0, 1, 0, 0, 0, NULL); w = CreateFileA(nm, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL); }
        if (i > 2) WriteFile(w, "x", 1, &g, NULL); CloseHandle(w); for (t = 0; t < 3; t++) { g = 77; SetLastError(SEED); k = ReadFile(r, b, (DWORD)z, &g, NULL); SAY("%s%d/%s bytes=%lu", t ? " | " : "", k, er(GetLastError()), g); } CloseHandle(r); put_row(); }
}
static HWND old_[400]; static int nold, shown; static BOOL CALLBACK allw(HWND w, LPARAM l) { int i; if (!IsWindowVisible(w)) return TRUE; if (!l) { if (nold < 400) old_[nold++] = w; return TRUE; } for (i = 0; i < nold; i++) if (old_[i] == w) return TRUE; { DWORD p; char c[60], t[100]; WCHAR e[MAX_PATH] = L"?"; DWORD z = MAX_PATH; HANDLE h; GetWindowThreadProcessId(w, &p); GetClassNameA(w, c, 60); GetWindowTextA(w, t, 100); h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, p); if (h) { QueryFullProcessImageNameW(h, 0, e, &z); CloseHandle(h); } if (l == 1) SAY(" [%ls class=%s title=%s]", p == GetCurrentProcessId() ? L"own process" : wcsrchr(e, '\\') ? wcsrchr(e, '\\') + 1 : e, c, t); shown++; if (l == 2) PostMessageA(w, WM_CLOSE, 0, 0); } return TRUE; }
static WCHAR prog_[MAX_PATH]; static BOOL rs; static DWORD es, hs_; static DWORD WINAPI shx(void *x) { SHELLEXECUTEINFOW s; (void)x; CoInitializeEx(NULL, 2); memset(&s, 0, sizeof s); s.cbSize = sizeof s; s.fMask = SEE_MASK_NOCLOSEPROCESS; s.lpFile = prog_; s.nShow = SW_SHOWNORMAL; SetLastError(SEED); rs = ShellExecuteExW(&s); es = GetLastError(); hs_ = (DWORD)(ULONG_PTR)s.hInstApp; return 0; }
static void grp_screen(int arg)
{
    int i; (void)arg; for (i = 0; i < 2; i++) if (CASE("ShellExecuteExW.%s", i ? "empty_file" : "text_file")) { HANDLE h, t; DWORD n; BEGIN(); path_in(prog_, i ? L"e29.exe" : L"t29.exe"); h = CreateFileW(prog_, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); if (!i) WriteFile(h, "hello, this is a text\r\n", 23, &n, NULL); CloseHandle(h); nold = 0; EnumWindows(allw, 0); t = CreateThread(NULL, 0, shx, NULL, 0, NULL); WaitForSingleObject(t, 4000); SAY("%s after 4 s:", WaitForSingleObject(t, 0) ? "waits" : "is back"); shown = 0; EnumWindows(allw, 1); if (!shown) SAY(" no new window"); EnumWindows(allw, 2); if (WaitForSingleObject(t, 3000)) { SAY(" | still waits after WM_CLOSE"); put_row(); NEXT_PROCESS(); } SAY(" | %d error=%s hInstApp=%lu", rs, er(es), hs_); put_row(); }
}
/* _o__open took the program down in sweep450 with two arguments: which third one does it want? */
static void grp_oopen(int arg)
{
    static const char *const n[] = { "third_0x180", "third_is_a_list_of_arguments", "O_CREAT.third_0x180", "O_CREAT.third_is_a_list_of_arguments" }; HMODULE d = LoadLibraryW(L"ucrtbase.dll"); int i, w; (void)arg;
    for (w = 0; w < 2; w++) for (i = 0; i < 4; i++) if (CASE("%s.%s", w ? "_o__wopen" : "_o__open", n[i])) { static int list[4] = { 0x180, 0, 0, 0 }; WCHAR f[MAX_PATH]; char a[MAX_PATH]; void *t = i & 1 ? (void *)list : (void *)(INT_PTR)0x180; int r, fl = i > 1 ? 0x102 : 0; void *p = (void *)GET(d, w ? "_o__wopen" : "_o__open"); BEGIN(); path_in(f, L"oo.txt"); DeleteFileW(f); snprintf(a, MAX_PATH, "%ls", f); r = w ? ((int (__cdecl *)(const WCHAR *, int, void *))p)(f, fl, t) : ((int (__cdecl *)(const char *, int, void *))p)(a, fl, t); SAY("%s attributes=%lX", r == -1 ? "-1" : "a descriptor", GetFileAttributesW(f)); put_row(); if (r != -1) ((int (__cdecl *)(int))GET(d, "_close"))(r); SetFileAttributesW(f, 0x80); DeleteFileW(f); }
}
static const Group groups[] = { { "iorate", grp_iorate, 0, 0, 5000 }, { "jobtime", grp_jobtime, 0, 0, 5000 }, { "creator", grp_creator, 0, 0, 30000 }, { "context", grp_context, 0, 0, 15000 }, { "pipe", grp_pipe, 0, 0, 5000 }, { "screen", grp_screen, 0, 0, 25000 }, { "oopen", grp_oopen, 0, 0, 5000 } };
int main(int argc, char **argv)
{
    (void)grp_env; (void)sv_run; (void)sv_rows; (void)drop; (void)run_lines; (void)restart_rows; (void)start; (void)over;
    if (argc > 2 && !strcmp(argv[1], "m")) { if (*argv[2] == 'c') return creator(argv[2]); SetEvent(evt("ran", GetCurrentProcessId())); Sleep(15000); return 0; }
    return frame_main(argc, argv, groups, 7, "q1440four29");
}
