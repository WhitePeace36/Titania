/*
 * sweep418_oracle.c - suite "q1440dbg27": one process works on another that starts, waits or ends (DEBUGGED W1 to W6). Programs: run27/dbg27.c.
 *   inject  a thread put into a process that was started suspended      third  a third process does it      wait  DllMain waits for ever      events  DEBUG_PROCESS | CREATE_SUSPENDED, DebugActiveProcessStop      dump  MiniDumpWriteDump across 32 and 64 bit
 */
#include "q20.h"
#include "run27/one.h"
#include <tlhelp32.h>
#include <dbghelp.h>
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#endif
static void sv_work(int m) { (void)m; }
typedef struct { PROCESS_INFORMATION p; HANDLE out; DWORD id[6]; const char *nm[6]; int n; } Tgt;
static int nout;
static void who(Tgt *t, DWORD id, const char *nm) { if (t->n < 6) { t->id[t->n] = id; t->nm[t->n++] = nm; } }
static BOOL begin(Tgt *t, const WCHAR *f, const WCHAR *args, DWORD fl)
{
    WCHAR c[600], o[MAX_PATH]; STARTUPINFOW si; memset(t, 0, sizeof *t); memset(&si, 0, sizeof si); si.cb = sizeof si; si.dwFlags = STARTF_USESTDHANDLES; t->out = outfile(o, 100 + g_cur * 10 + nout++ % 10); si.hStdOutput = t->out; _snwprintf(c, 600, L"\"%ls\"%ls", f, args);
    SetLastError(SEED); if (!CreateProcessW(f, c, NULL, NULL, TRUE, fl, NULL, NULL, &si, &t->p)) { SAY(" start=no/%lu", GetLastError()); return FALSE; } who(t, t->p.dwThreadId, "main"); return TRUE;
}
/* the output with names in place of thread numbers, the exit code */
static void finish(Tgt *t, DWORD ms)
{
    DWORD late = WaitForSingleObject(t->p.hProcess, ms), c = 0; char *b, *q, *e; int i, k = 0; DWORD oth[20]; if (late) TerminateProcess(t->p.hProcess, 0xDEAD); WaitForSingleObject(t->p.hProcess, 1000); GetExitCodeProcess(t->p.hProcess, &c); SAY(" | exit=%lX%s:", c, late ? " BY FORCE" : ""); b = slurp(t->out);
    for (q = b; *q; q = e) { DWORD id; e = strchr(q, '<'); if (!e) { SAY("%.300s", q); break; } SAY("%.*s", (int)(e - q), q); id = strtoul(e + 1, &e, 10); if (*e) e++; for (i = 0; i < t->n && t->id[i] != id; i++) { } if (i < t->n) SAY("(%s)", t->nm[i]); else { for (i = 0; i < k && oth[i] != id; i++) { } if (i == k && k < 20) oth[k++] = id; SAY("(thread_%d)", i + 1); } }
    free(b); CloseHandle(t->p.hProcess); CloseHandle(t->p.hThread);
}
static void *far_path(HANDLE p, const WCHAR *f) { WCHAR w[MAX_PATH]; SIZE_T n; void *a = VirtualAllocEx(p, NULL, 4096, MEM_COMMIT, PAGE_READWRITE); beside(w, f); if (a) WriteProcessMemory(p, a, w, 2 * wcslen(w) + 2, &n); return a; }
static HANDLE remote(Tgt *t, HANDLE p, int kind, DWORD flags)
{
    HANDLE h = NULL; DWORD id = 0; void *fn = kind ? GET(g_k32, "GetCurrentProcessId") : GET(g_k32, "LoadLibraryW"), *a = kind ? NULL : far_path(p, L"b27.dll"); SetLastError(SEED);
    if (flags) { LONG s = NT(LONG, "NtCreateThreadEx", HANDLE *, DWORD, void *, HANDLE, void *, void *, ULONG, SIZE_T, SIZE_T, SIZE_T, void *)(&h, 0x1FFFFF, NULL, p, fn, a, flags, 0, 0, 0, NULL); SAY(" NtCreateThreadEx(%lX)=%lX", flags, (unsigned long)s); if (h) id = GetThreadId(h); }
    else { h = CreateRemoteThread(p, NULL, 0, (LPTHREAD_START_ROUTINE)fn, a, 0, &id); SAY(" CreateRemoteThread=%s", h ? "yes" : "no"); if (!h) SAY("/%lu", GetLastError()); }
    who(t, id, "remote"); return h;
}
static void ended(HANDLE h, DWORD ms, const char *when) { DWORD w, c = 0; if (!h) return; w = WaitForSingleObject(h, ms); GetExitCodeThread(h, &c); SAY(" %s:%s%s", when, w ? "still_runs" : "has_ended", w ? "" : c ? " with_a_result" : " with_0"); }
static void grp_inject(int arg)
{
    static const char *const n[] = { "nothing", "LoadLibrary", "a_function", "LoadLibrary.resume_at_once", "LoadLibrary.SKIP_THREAD_ATTACH", "a_function.SKIP_THREAD_ATTACH", "LoadLibrary.SKIP_LOADER_INIT", "a_function.SKIP_LOADER_INIT", "QueueUserAPC_LoadLibrary", "two_threads", "LoadLibrary.while_DllMain_runs", "a_function.while_DllMain_runs" }; int i, s; WCHAR f[MAX_PATH]; (void)arg;
    for (s = 0; s < 2; s++) for (i = 0; i < 12; i++) if (CASE("%s.%s", s ? "program_without_the_DLL" : "program_with_the_DLL", n[i])) {
        Tgt t; HANDLE h = NULL, h2 = NULL; int run = i >= 10; o_[0] = 0; beside(f, s ? L"plain27.exe" : L"dbg27.exe"); SetEnvironmentVariableW(L"Q27_a27", run ? L"attach_500" : NULL); if (s && run) { SAY(" not asked"); put_row(); continue; }
        if (!begin(&t, f, L" 150", run ? 0 : CREATE_SUSPENDED)) { put_row(); continue; } if (run) Sleep(200);
        if (i == 8) SAY(" QueueUserAPC=%lu", QueueUserAPC((PAPCFUNC)(void *)GET(g_k32, "LoadLibraryW"), t.p.hThread, (ULONG_PTR)far_path(t.p.hProcess, L"b27.dll")));
        else if (i) h = remote(&t, t.p.hProcess, i == 2 || i == 5 || i == 7 || i == 11, i == 4 || i == 5 ? 2 : i == 6 || i == 7 ? 0x20 : 0); if (i == 9) h2 = remote(&t, t.p.hProcess, 1, 0);
        if (!run) { if (i != 3) { ended(h, 1500, "before_ResumeThread"); ended(h2, 500, "second"); } ResumeThread(t.p.hThread); } ended(h, 2000, "afterwards"); finish(&t, 3000); put_row();
    }
}
/* ==== events ==== */
static void ev(const DEBUG_EVENT *e, char *last) { static const char *const n[] = { "?", "EXCEPTION", "CREATE_THREAD", "CREATE_PROCESS", "EXIT_THREAD", "EXIT_PROCESS", "LOAD_DLL", "UNLOAD_DLL", "STRING", "RIP" }; char b[60]; if (e->dwDebugEventCode == 1) snprintf(b, 60, "EXCEPTION(%lX)", (unsigned long)e->u.Exception.ExceptionRecord.ExceptionCode); else snprintf(b, 60, "%s", n[e->dwDebugEventCode]); if (strcmp(b, last)) SAY(" %s", b); else if (o_[strlen(o_) - 1] != '+') SAY("+"); strcpy(last, b); }
/* events until none comes for ms, or the process ended; returns 1 at the end of the process. stop: leave EXIT_PROCESS without ContinueDebugEvent */
static int events(DWORD ms, DWORD total, int stop) { DEBUG_EVENT e; char last[60] = ""; DWORD t0 = GetTickCount(); while (GetTickCount() - t0 < total) { DWORD how = DBG_CONTINUE; if (!WaitForDebugEvent(&e, ms)) { DWORD x = GetLastError(); SAY(" none/%lu", x); return 0; } ev(&e, last); if (e.dwDebugEventCode == 5 && stop) return 1; if (e.dwDebugEventCode == 1 && e.u.Exception.ExceptionRecord.ExceptionCode != 0x80000003 && e.u.Exception.ExceptionRecord.ExceptionCode != 0x4000001F) how = DBG_EXCEPTION_NOT_HANDLED; if (e.dwDebugEventCode == 3 && e.u.CreateProcessInfo.hFile) CloseHandle(e.u.CreateProcessInfo.hFile); if (e.dwDebugEventCode == 6 && e.u.LoadDll.hFile) CloseHandle(e.u.LoadDll.hFile); ContinueDebugEvent(e.dwProcessId, e.dwThreadId, how); if (e.dwDebugEventCode == 5) return 1; } SAY(" and_on"); return 0; }
static void grp_events(int arg)
{
    int i; WCHAR f[MAX_PATH]; Tgt t; (void)arg; SetEnvironmentVariableW(L"Q27_a27", NULL); beside(f, L"dbg27.exe");
    for (i = 0; i < 3; i++) if (CASE("CREATE_SUSPENDED.%s", i == 0 ? "DEBUG_PROCESS" : i == 1 ? "DEBUG_ONLY_THIS_PROCESS" : "DebugActiveProcess")) { o_[0] = 0; if (begin(&t, f, L" 50", CREATE_SUSPENDED | (i < 2 ? 1 + i : 0))) { if (i == 2) YES("DebugActiveProcess", DebugActiveProcess(t.p.dwProcessId)); SAY(" before_ResumeThread:"); events(600, 3000, 0); SAY(" ResumeThread=%lu:", ResumeThread(t.p.hThread)); events(1500, 6000, 0); finish(&t, 2000); } put_row(); }
    for (i = 0; i < 6; i++) if (CASE("DebugActiveProcessStop.%s", i == 0 ? "terminated_event_not_fetched" : i == 1 ? "EXIT_PROCESS_fetched_not_continued" : i == 2 ? "EXIT_PROCESS_continued" : i == 3 ? "ended_by_itself_event_not_fetched" : i == 4 ? "runs" : "started_with_DEBUG_PROCESS_terminated")) {
        o_[0] = 0; if (begin(&t, f, i == 3 ? L" 700" : L" 5000", i == 5 ? DEBUG_ONLY_THIS_PROCESS : 0)) { if (i != 5) { Sleep(200); YES("attach", DebugActiveProcess(t.p.dwProcessId)); } events(200, 3000, 0); if (i == 3) Sleep(1200); else if (i != 4) { YES("terminate", TerminateProcess(t.p.hProcess, 0x99)); Sleep(200); SAY(" wait=%lX", WaitForSingleObject(t.p.hProcess, 0)); }
            if (i == 1 || i == 2) events(1000, 3000, i == 1); YES("STOP", DebugActiveProcessStop(t.p.dwProcessId)); YES("again", DebugActiveProcessStop(t.p.dwProcessId)); SAY(" wait_500=%lX", WaitForSingleObject(t.p.hProcess, 500)); { DEBUG_EVENT e; YES("WaitForDebugEvent", WaitForDebugEvent(&e, 100)); } finish(&t, 100); } put_row(); }
}
static void grp_wait(int arg)
{
    int i; WCHAR f[MAX_PATH]; Tgt t; (void)arg; beside(f, L"dbg27.exe");
    for (i = 0; i < 4; i++) if (CASE("%s", i == 0 ? "DebugActiveProcess" : i == 1 ? "CreateRemoteThread_a_function" : i == 2 ? "CreateRemoteThread_LoadLibrary" : "DebugActiveProcess_then_DebugBreakProcess")) {
        DWORD t0; HANDLE h; o_[0] = 0; SetEnvironmentVariableW(L"Q27_a27", L"attach_wait"); if (begin(&t, f, L" 50", 0)) { Sleep(500); t0 = GetTickCount();
            if (i == 1 || i == 2) { h = remote(&t, t.p.hProcess, i == 1, 0); ended(h, 1500, "after_1500_ms"); } else { YES("attach", DebugActiveProcess(t.p.dwProcessId)); t0 = GetTickCount() - t0; SAY(" it_took_%s:", t0 < 300 ? "less_than_300_ms" : t0 < 2000 ? "300_to_2000_ms" : "more_than_2_s"); events(1500, 4000, 0); if (i == 3) { YES("DebugBreakProcess", DebugBreakProcess(t.p.hProcess)); events(1500, 4000, 0); } YES("stop", DebugActiveProcessStop(t.p.dwProcessId)); } finish(&t, 100); } put_row(); }
}
/* ==== third ==== the maker is this program again: "make FILE suspended|not GO" starts FILE, writes "pid tid", resumes it after the event */
static int maker(char **v) { Tgt t; WCHAR f[MAX_PATH]; char b[60]; DWORD w; HANDLE go = OpenEventA(SYNCHRONIZE, FALSE, v[4]); PROCESS_INFORMATION p; STARTUPINFOW si; (void)t; MultiByteToWideChar(CP_ACP, 0, v[2], -1, f, MAX_PATH); memset(&si, 0, sizeof si); si.cb = sizeof si; si.dwFlags = STARTF_USESTDHANDLES; si.hStdOutput = GetStdHandle(STD_OUTPUT_HANDLE);
    { WCHAR c[MAX_PATH + 20]; _snwprintf(c, MAX_PATH + 20, L"\"%ls\" 300", f); if (!CreateProcessW(f, c, NULL, NULL, TRUE, *v[3] == 's' ? CREATE_SUSPENDED : 0, NULL, NULL, &si, &p)) return 1; } if (*v[3] == 's') { WaitForSingleObject(go, 5000); ResumeThread(p.hThread); } WaitForSingleObject(p.hProcess, 6000); (void)b; (void)w; return 0; }
static DWORD find(const WCHAR *exe, DWORD ms) { DWORD t0 = GetTickCount(); while (GetTickCount() - t0 < ms) { HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0); PROCESSENTRY32W e; BOOL b; e.dwSize = sizeof e; for (b = Process32FirstW(s, &e); b; b = Process32NextW(s, &e)) if (!_wcsicmp(e.szExeFile, exe)) { CloseHandle(s); return e.th32ProcessID; } CloseHandle(s); } return 0; }
static DWORD first_thread(DWORD pid) { HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0); THREADENTRY32 e; BOOL b; DWORD r = 0; e.dwSize = sizeof e; for (b = Thread32First(s, &e); b && !r; b = Thread32Next(s, &e)) if (e.th32OwnerProcessID == pid) r = e.th32ThreadID; CloseHandle(s); return r; }
static void grp_third(int arg)
{
    int i, k; WCHAR src[MAX_PATH], dll[MAX_PATH], a27[MAX_PATH], leaf[40], exe[MAX_PATH], me[MAX_PATH], c[3 * MAX_PATH]; (void)arg; SetEnvironmentVariableW(L"Q27_a27", NULL); beside(src, L"dbg27.exe"); beside(a27, L"a27.dll"); path_in(dll, L"a27.dll"); CopyFileW(a27, dll, TRUE); GetModuleFileNameW(NULL, me, MAX_PATH);
    for (i = 0; i < 4; i++) for (k = 0; k < (i < 2 ? 1 : 6); k++) if (CASE("%s.%s.%d", i < 2 ? "maker_started_it_suspended" : "as_early_as_possible", i & 1 ? "DebugActiveProcess" : "CreateRemoteThread_LoadLibrary", k)) {
        STARTUPINFOW si; PROCESS_INFORMATION mk; Tgt t; char evn[40]; HANDLE go, h; DWORD pid; o_[0] = 0; memset(&t, 0, sizeof t); memset(&si, 0, sizeof si); si.cb = sizeof si; si.dwFlags = STARTF_USESTDHANDLES; _snwprintf(leaf, 40, L"early27_%d_%d.exe", i, k); path_in(exe, leaf); CopyFileW(src, exe, FALSE); { WCHAR o[MAX_PATH]; t.out = outfile(o, 5000 + i * 10 + k); } si.hStdOutput = t.out;
        snprintf(evn, 40, "Q27third%lu_%d_%d", GetCurrentProcessId(), i, k); go = CreateEventA(NULL, TRUE, FALSE, evn); _snwprintf(c, 3 * MAX_PATH, L"\"%ls\" make \"%ls\" %ls %hs", me, exe, i < 2 ? L"suspended" : L"not", evn); if (!CreateProcessW(NULL, c, NULL, NULL, TRUE, 0, NULL, NULL, &si, &mk)) { SAY("maker %lu", GetLastError()); put_row(); continue; }
        pid = find(leaf, 5000); if (!pid) { SAY(" not found"); put_row(); continue; } t.p.hProcess = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid); SAY(" OpenProcess=%s", t.p.hProcess ? "yes" : "no"); who(&t, first_thread(pid), "main"); if (i & 1) { YES("DebugActiveProcess", DebugActiveProcess(pid)); if (i < 2) { SAY(" suspended:"); events(500, 3000, 0); SetEvent(go); SAY(" resumed:"); } events(1200, 5000, 0); finish(&t, 1500); }
        else { h = remote(&t, t.p.hProcess, 0, 0); if (i < 2) { ended(h, 1500, "before_ResumeThread"); SetEvent(go); } ended(h, 2000, "afterwards"); finish(&t, 2500); } SetEvent(go); WaitForSingleObject(mk.hProcess, 1500); TerminateProcess(mk.hProcess, 0); CloseHandle(mk.hProcess); CloseHandle(mk.hThread); put_row(); }
}
/* ==== dump ==== */
static void grp_dump(int arg)
{
    int i; (void)arg;
    for (i = 0; i < 4; i++) if (CASE("%s", i == 0 ? "the_other_architecture" : i == 1 ? "the_own_architecture" : i == 2 ? "the_other_architecture.started_suspended" : "the_other_architecture.WithModuleHeaders_ThreadInfo")) {
        WCHAR w[MAX_PATH], sys[MAX_PATH], o[MAX_PATH]; PROCESS_INFORMATION p; STARTUPINFOW si; HMODULE dh = LoadLibraryA("dbghelp.dll"); HANDLE f, m, in, in2; BOOL old; BYTE *b; SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE }; PF(BOOL, (WINAPI *wr))(HANDLE, DWORD, HANDLE, int, void *, void *, void *) = GET(dh, "MiniDumpWriteDump"); PF(BOOL, (WINAPI *rd))(void *, ULONG, MINIDUMP_DIRECTORY **, void **, ULONG *) = GET(dh, "MiniDumpReadDumpStream"); PF(BOOL, (WINAPI *dis))(PVOID *) = GET(g_k32, "Wow64DisableWow64FsRedirection"); void *ov = NULL;
        o_[0] = 0; GetWindowsDirectoryW(w, MAX_PATH); _snwprintf(sys, MAX_PATH, L"%ls\\%ls\\cmd.exe", w, i == 1 ? L"System32" : sizeof(void *) == 8 ? L"SysWOW64" : L"Sysnative"); (void)dis; (void)ov; (void)old; CreatePipe(&in, &in2, &sa, 0); memset(&si, 0, sizeof si); si.cb = sizeof si; si.dwFlags = STARTF_USESTDHANDLES; si.hStdInput = in; path_in(o, L"o.txt"); si.hStdOutput = CreateFileW(o, GENERIC_WRITE, 3, &sa, CREATE_ALWAYS, 0, NULL);
        if (!CreateProcessW(sys, NULL, NULL, NULL, TRUE, CREATE_NO_WINDOW | (i == 2 ? CREATE_SUSPENDED : 0), NULL, NULL, &si, &p)) { SAY(" start %lu", GetLastError()); put_row(); continue; } Sleep(500); { WCHAR n[30]; _snwprintf(n, 30, L"d%d.dmp", i); path_in(o, n); } f = CreateFileW(o, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); YES("MiniDumpWriteDump", wr(p.hProcess, p.dwProcessId, f, i == 3 ? 0x1080 : 0, NULL, NULL, NULL)); SAY(" size=%s", GetFileSize(f, NULL) ? "not_0" : "0");
        if (GetFileSize(f, NULL)) { void *st; ULONG n; MINIDUMP_DIRECTORY *di; ULONG k; m = CreateFileMappingW(f, NULL, PAGE_READONLY, 0, 0, NULL); b = MapViewOfFile(m, FILE_MAP_READ, 0, 0, 0); { MINIDUMP_HEADER *h = (void *)b; MINIDUMP_DIRECTORY *d = (void *)(b + h->StreamDirectoryRva); SAY(" streams="); for (k = 0; k < h->NumberOfStreams; k++) if (d[k].StreamType) SAY("%lu,", (unsigned long)d[k].StreamType); }
            if (rd(b, SystemInfoStream, &di, &st, &n)) { MINIDUMP_SYSTEM_INFO *s = st; SAY(" architecture=%u build=%lu", s->ProcessorArchitecture, (unsigned long)s->BuildNumber); }
            if (rd(b, ModuleListStream, &di, &st, &n)) { MINIDUMP_MODULE_LIST *l = st; SAY(" modules="); for (k = 0; k < l->NumberOfModules && k < 30; k++) { MINIDUMP_STRING *s = (void *)(b + l->Modules[k].ModuleNameRva); WCHAR *q = s->Buffer, *z = q; while (*q) { if (*q == '\\') z = q + 1; q++; } SAY("%ls%s,", z, l->Modules[k].BaseOfImage >> 32 ? "(high)" : ""); } }
            if (rd(b, ThreadListStream, &di, &st, &n)) { MINIDUMP_THREAD_LIST *l = st; SAY(" threads=%lu context_size=%lu", (unsigned long)l->NumberOfThreads, (unsigned long)l->Threads[0].ThreadContext.DataSize); if (l->Threads[0].ThreadContext.DataSize >= 0x34) SAY(" flags_at_0=%lX flags_at_30=%lX", *(DWORD *)(b + l->Threads[0].ThreadContext.Rva), *(DWORD *)(b + l->Threads[0].ThreadContext.Rva + 0x30)); } UnmapViewOfFile(b); CloseHandle(m); }
        CloseHandle(f); TerminateProcess(p.hProcess, 0); CloseHandle(in); CloseHandle(in2); CloseHandle(si.hStdOutput); put_row(); }
}
static const Group groups[] = { { "inject", grp_inject, 0, 0, 30000 }, { "third", grp_third, 0, 0, 30000 }, { "events", grp_events, 0, 0, 25000 }, { "wait", grp_wait, 0, 0, 46000 }, { "dump", grp_dump, 0, 0, 12000 } };
int main(int argc, char **argv) { (void)grp_env; (void)sv_run; (void)drop; (void)run_lines; (void)one; (void)restart_rows; if (argc == 5 && !strcmp(argv[1], "make")) return maker(argv); return frame_main(argc, argv, groups, 5, "q1440dbg27"); }
