/*
 * sweep282_oracle.c - suite "q1440dr2": the exact sequences of some tests and what a debugger changes at an event (rows WWE-1, 2, 4, 6).
 *   seq      own thread: set, an access violation that the handler continues, get, NtContinue without the bit of this architecture, get
 *   patched  DebugBreak while ntdll's DbgBreakPoint is a ret; the bytes around both
 *   change   trap flag and instruction pointer set by a debugger at an event; a context set before the start
 *   wow      x64 only: the exceptions of a 32-bit program as its 64-bit debugger sees them
 * Frame and output: see q1440.h.
 */
#define grp_own unused_own
#define main unused_main
#include "sweep277_oracle.c"
#undef main
#undef grp_own

/* ==== seq ==== */
static volatile int q_change;
static LONG CALLBACK q_veh(EXCEPTION_POINTERS *ep)
{
    DWORD old; CONTEXT *c = ep->ContextRecord;
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION || ep->ExceptionRecord->NumberParameters < 2) return EXCEPTION_CONTINUE_SEARCH;
    show("access violation", c);
    if (q_change) c->Dr1 = (ULONG_PTR)vc;
    if (q_change == 2) c->Dr7 = 0;
    return VirtualProtect((void *)ep->ExceptionRecord->ExceptionInformation[1], 1, PAGE_READWRITE, &old) ? EXCEPTION_CONTINUE_EXECUTION : EXCEPTION_CONTINUE_SEARCH;
}
static void __cdecl q_landing(void) { SAY(" | went to the new address"); get("get", GetCurrentThread()); put_row(); NEXT_PROCESS(); }
static void grp_seq(int arg)
{
    static const DWORD d7[] = { 5, 1, 0xDD0005, 0xD00005, 0 }; static BYTE room[0x20000]; int i, ch;
    (void)arg; AddVectoredExceptionHandler(1, q_veh);
    for (i = 0; i < 5; i++) for (ch = 0; ch < 3; ch++) if (CASE("Dr7_%lX.%s", (unsigned long)d7[i], ch == 0 ? "handler_changes_nothing" : ch == 1 ? "handler_sets_Dr1_to_C" : "handler_sets_Dr1_to_C_and_Dr7_0")) {
        static ALIGNED(16) CONTEXT c; PF(NTS, (WINAPI *cont))(CONTEXT *, BOOLEAN) = GET(g_nt, "NtContinue"); ULONG_PTR sp = ((ULONG_PTR)room + sizeof room - 0x400) & ~(ULONG_PTR)15; NTS s; BOOL ok;
        o_[0] = 0; memset(&c, 0, sizeof c); c.ContextFlags = DRF; c.Dr0 = (ULONG_PTR)va; c.Dr1 = (ULONG_PTR)vb; c.Dr7 = d7[i]; ok = SetThreadContext(GetCurrentThread(), &c); SAY("set=%d", ok);
        get("get", GetCurrentThread()); q_change = ch; fault_one(); get("get after the exception", GetCurrentThread()); get("again", GetCurrentThread());
        memset(&c, 0, sizeof c); c.ContextFlags = ARCH | 7; GetThreadContext(GetCurrentThread(), &c); c.ContextFlags = OTHER | 0x10; c.PCREG = (ULONG_PTR)q_landing;
#ifdef _WIN64
        c.Rsp = sp - 8;
#else
        c.Esp = (DWORD)sp - 4;
#endif
        c.Dr0 = 0xDEAD; c.Dr1 = 0xBEEF; c.Dr7 = 0; s = cont(&c, FALSE); SAY(" | NtContinue(flags %lX)=%08lX", (unsigned long)(OTHER | 0x10), s); get("get", GetCurrentThread()); put_row(); NEXT_PROCESS();
    }
}

/* ==== patched ==== */
static LONG CALLBACK p_veh(EXCEPTION_POINTERS *ep)
{
    HMODULE m = NULL; char n[MAX_PATH] = "?", *b; const BYTE *a = ep->ExceptionRecord->ExceptionAddress; int i, j; static const char *const mn[] = { "kernel32", "kernelbase", "ntdll" }, *const fn[] = { "DebugBreak", "DbgBreakPoint", "DbgUserBreakPoint", "DbgBreakPointWithStatus" };
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_BREAKPOINT) return EXCEPTION_CONTINUE_SEARCH;
    GetModuleHandleExW(6, (const WCHAR *)a, &m); GetModuleFileNameA(m, n, MAX_PATH); b = strrchr(n, '\\'); SAY(" | breakpoint in %s", b ? b + 1 : n);
    for (i = 0; i < 3; i++) for (j = 0; j < 4; j++) { const BYTE *f = GET(GetModuleHandleA(mn[i]), fn[j]); if (f && a >= f && a < f + 64) SAY(" %s!%s+%d", mn[i], fn[j], (int)(a - f)); }
    SAY(" bytes:"); for (i = 0; i < 8; i++) SAY(" %02X", a[i]); SAY(" pc-address=%d", (int)(ep->ContextRecord->PCREG - (ULONG_PTR)a));
    ep->ContextRecord->PCREG = (ULONG_PTR)a + 1; return EXCEPTION_CONTINUE_EXECUTION;
}
static void grp_patched(int arg)
{
    int i, k; (void)arg; AddVectoredExceptionHandler(1, p_veh);
    for (k = 0; k < 3; k++) for (i = 0; i < 4; i++) if (CASE("%s.%s", i == 0 ? "kernel32.DebugBreak" : i == 1 ? "kernelbase.DebugBreak" : i == 2 ? "ntdll.DbgBreakPoint" : "ntdll.DbgUserBreakPoint", k == 0 ? "nothing_changed" : k == 1 ? "DbgBreakPoint_is_a_ret" : "DbgBreakPoint_and_DbgUserBreakPoint_are_a_ret")) {
        PF(void, (WINAPI *f))(void) = GET(i == 0 ? g_k32 : i == 1 ? GetModuleHandleW(L"kernelbase.dll") : g_nt, i < 2 ? "DebugBreak" : i == 2 ? "DbgBreakPoint" : "DbgUserBreakPoint"); int j; DWORD old;
        o_[0] = 0; for (j = 0; j < k; j++) { BYTE *b = GET(g_nt, j ? "DbgUserBreakPoint" : "DbgBreakPoint"); if (VirtualProtect(b, 1, PAGE_EXECUTE_READWRITE, &old)) { *b = 0xC3; VirtualProtect(b, 1, old, &old); FlushInstructionCache(GetCurrentProcess(), b, 1); } else SAY(" not changed"); }
        f(); SAY(" | goes on"); put_row(); NEXT_PROCESS();
    }
}

/* ==== change ==== */
static void __cdecl x_jump(void) { PF(NTS, (WINAPI *t))(HANDLE, NTS) = GET(GetModuleHandleW(L"ntdll.dll"), "NtTerminateProcess"); t(GetCurrentProcess(), 1555); }
static void grp_change(int arg)
{
    static const char *const wn[] = { "CREATE_PROCESS", "first_LOAD_DLL", "first_breakpoint", "CREATE_THREAD", "OUTPUT_DEBUG_STRING", "first_chance_exception", "EXIT_THREAD" }; int w, k;
    (void)arg;
    for (k = 0; k < 10; k++) for (w = 0; w < 7; w++) {
        STARTUPINFOW si; PROCESS_INFORMATION pi; WCHAR cmd[MAX_PATH + 16]; DEBUG_EVENT e; DWORD code = 0, t0, who = 0; int done = 0, n = 0, steps = 0, nth = 0; CONTEXT c;
        if ((k == 1 && (w == 1 || w == 6)) || ((k == 2 || k == 3) && w != 2) || (k == 4 && w != 5) || (k == 5 && w != 2) || ((k == 6 || k == 7) && w != 1) || (k >= 8 && w != 3)) continue;
        if (!CASE("%s.at_%s", k == 0 ? "trap_flag" : k == 1 ? "instruction_pointer" : k == 2 ? "write_A_watch.started_suspended_and_context_set" : k == 3 ? "write_A_watch.started_suspended" : k == 4 ? "write_A_watch.exception_handled_by_the_debugger" : k == 5 ? "write_A_watch.second_breakpoint_that_is_a_DebugBreak_of_the_program" : k == 6 ? "write_A_watch.second_DLL" : k == 7 ? "write_A_watch.third_DLL" : k == 8 ? "write_A_watch.thread_created_suspended" : "write_A_watch.thread_created_suspended_and_context_set", wn[w])) continue;
        o_[0] = 0; memset(&si, 0, sizeof si); si.cb = sizeof si; _snwprintf(cmd, MAX_PATH + 16, k == 5 ? L"\"%ls\" debugbreak" : k == 8 ? L"\"%ls\" suspended" : k == 9 ? L"\"%ls\" context" : L"\"%ls\" debugged", g_exe[0]);
        if (!CreateProcessW(g_exe[0], cmd, NULL, NULL, FALSE, DEBUG_ONLY_THIS_PROCESS | (k == 2 || k == 3 ? CREATE_SUSPENDED : 0), NULL, NULL, &si, &pi)) { SKIPROW("no_process"); continue; }
        if (k == 2) { BOOL a, b; memset(&c, 0, sizeof c); c.ContextFlags = CONTEXT_FULL; a = GetThreadContext(pi.hThread, &c); b = SetThreadContext(pi.hThread, &c); SAY(" | context read=%d set=%d", a, b); }
        if (k == 2 || k == 3) ResumeThread(pi.hThread);
        t0 = GetTickCount();
        while (n++ < 400 && GetTickCount() - t0 < 6000) {
            DWORD ex = 0, how = DBG_CONTINUE; int here; HANDLE t;
            if (!WaitForDebugEvent(&e, 2500)) { SAY(" | no event for 2.5 s"); break; }
            if (e.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT && e.u.CreateProcessInfo.hFile) CloseHandle(e.u.CreateProcessInfo.hFile);
            if (e.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT && e.u.LoadDll.hFile) CloseHandle(e.u.LoadDll.hFile);
            if (e.dwDebugEventCode == EXCEPTION_DEBUG_EVENT) { ex = e.u.Exception.ExceptionRecord.ExceptionCode; if (ex != EXCEPTION_BREAKPOINT && ex != EXCEPTION_SINGLE_STEP) how = DBG_EXCEPTION_NOT_HANDLED; }
            here = w == 0 ? e.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT : w == 1 ? e.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT : w == 2 ? ex == EXCEPTION_BREAKPOINT : w == 3 ? e.dwDebugEventCode == CREATE_THREAD_DEBUG_EVENT && e.u.CreateThread.lpStartAddress == c_thread
                 : w == 4 ? e.dwDebugEventCode == OUTPUT_DEBUG_STRING_EVENT : w == 5 ? ex == 0xE0001440 : e.dwDebugEventCode == EXIT_THREAD_DEBUG_EVENT;
            if (here && k >= 5 && k < 8 && ++nth < (k == 7 ? 3 : 2)) here = 0;
            if (k == 4 && ex == 0xE0001440) how = DBG_CONTINUE;
            t = OpenThread(THREAD_ALL_ACCESS, FALSE, e.dwThreadId);
            if (done == 1) { SAY(" | next event: %s %lX%s", ev_name(e.dwDebugEventCode), ex, e.dwThreadId == who ? "" : " of another thread"); done = 2; }
            if (ex == EXCEPTION_SINGLE_STEP) steps++;
            if (here && !done && t) {
                BOOL a, b; done = 1; who = e.dwThreadId; memset(&c, 0, sizeof c); c.ContextFlags = k >= 2 ? DRF : CONTEXT_CONTROL; a = GetThreadContext(t, &c);
                if (k == 0) c.EFlags |= 0x100; else if (k == 1) c.PCREG = (ULONG_PTR)x_jump; else { c.Dr0 = (ULONG_PTR)va; c.Dr7 = 0xD0001; }
                b = SetThreadContext(t, &c); SAY(" | read=%d set=%d", a, b);
                if (k == 0) { memset(&c, 0, sizeof c); c.ContextFlags = CONTEXT_CONTROL; GetThreadContext(t, &c); SAY(" TF_reads=%d", !!(c.EFlags & 0x100)); }
            }
            if (t) CloseHandle(t);
            if (e.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) { code = e.u.ExitProcess.dwExitCode; ContinueDebugEvent(e.dwProcessId, e.dwThreadId, DBG_CONTINUE); break; }
            ContinueDebugEvent(e.dwProcessId, e.dwThreadId, how);
        }
        SAY(" | single_steps=%d exit=%lX", steps, code); if (!code) TerminateProcess(pi.hProcess, 1); put_row(); NEXT_PROCESS();
    }
}

/* ==== wow ==== */
static void grp_wow2(int arg)
{
#ifdef _WIN64
    int k; (void)arg;
    for (k = 0; k < 3; k++) if (CASE("%s", k == 0 ? "nothing_set" : k == 1 ? "trap_flag_at_the_32_bit_breakpoint" : "write_watch_at_the_32_bit_breakpoint")) {
        STARTUPINFOW si; PROCESS_INFORMATION pi; WCHAR app[MAX_PATH], cmd[] = L"cmd.exe /c exit 7"; DEBUG_EVENT e; DWORD code = 0, t0 = GetTickCount(); int n = 0, seen = 0, i, nm = 0; static struct { BYTE *b; char n[64]; } m[80];
        o_[0] = 0; GetWindowsDirectoryW(app, MAX_PATH - 30); wcscat(app, L"\\SysWOW64\\cmd.exe"); memset(&si, 0, sizeof si); si.cb = sizeof si;
        if (!CreateProcessW(app, cmd, NULL, NULL, FALSE, DEBUG_ONLY_THIS_PROCESS | CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) { SKIPROW("no_process"); continue; }
        while (n++ < 400 && GetTickCount() - t0 < 6000) {
            DWORD how = DBG_CONTINUE; HANDLE f = NULL;
            if (!WaitForDebugEvent(&e, 2500)) { SAY(" | no event for 2.5 s"); break; }
            if (e.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT) f = e.u.CreateProcessInfo.hFile;
            if (e.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT) f = e.u.LoadDll.hFile;
            if (f) { char p[MAX_PATH * 2] = "?"; if (nm < 80) { char *a, *b; GetFinalPathNameByHandleA(f, p, sizeof p, 0); a = strrchr(p, '\\'); if (a) { *a = 0; b = strrchr(p, '\\'); *a = '\\'; } else b = NULL; m[nm].b = e.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT ? e.u.LoadDll.lpBaseOfDll : e.u.CreateProcessInfo.lpBaseOfImage; snprintf(m[nm].n, 64, "%s", b ? b + 1 : p); nm++; } CloseHandle(f); }
            if (e.dwDebugEventCode == EXCEPTION_DEBUG_EVENT && ++seen <= 8) {
                EXCEPTION_RECORD *r = &e.u.Exception.ExceptionRecord; WOW64_CONTEXT w; int best = -1; HANDLE t = OpenThread(THREAD_ALL_ACCESS, FALSE, e.dwThreadId);
                for (i = 0; i < nm; i++) if (m[i].b <= (BYTE *)r->ExceptionAddress && (BYTE *)r->ExceptionAddress - m[i].b < 0x800000 && (best < 0 || m[i].b > m[best].b)) best = i;
                memset(&w, 0, sizeof w); w.ContextFlags = WOW64_CONTEXT_CONTROL | WOW64_CONTEXT_DEBUG_REGISTERS; Wow64GetThreadContext(t, &w);
                SAY(" | %08lX %s in %s Eip-address=%ld parameters=%lu Dr6=%lX Dr7=%lX", r->ExceptionCode, e.u.Exception.dwFirstChance ? "first" : "second", best < 0 ? "?" : m[best].n, (long)((LONGLONG)w.Eip - (LONGLONG)(ULONG_PTR)r->ExceptionAddress), r->NumberParameters, w.Dr6, w.Dr7);
                if (r->ExceptionCode == 0x4000001F && k) { BOOL ok; if (k == 1) { w.ContextFlags = WOW64_CONTEXT_CONTROL; w.EFlags |= 0x100; } else { w.ContextFlags = WOW64_CONTEXT_DEBUG_REGISTERS; w.Dr0 = (w.Esp - 4) & ~3u; w.Dr6 = 0; w.Dr7 = 0xD0001; } ok = Wow64SetThreadContext(t, &w); SAY(" set=%d", ok); }
                else if (k == 2 && seen >= 4) { w.ContextFlags = WOW64_CONTEXT_DEBUG_REGISTERS; w.Dr7 = 0; Wow64SetThreadContext(t, &w); }
                CloseHandle(t);
            }
            if (e.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) { code = e.u.ExitProcess.dwExitCode; ContinueDebugEvent(e.dwProcessId, e.dwThreadId, how); break; }
            ContinueDebugEvent(e.dwProcessId, e.dwThreadId, how);
        }
        SAY(" | exceptions=%d exit=%lu", seen, code); if (code != 7) TerminateProcess(pi.hProcess, 1); put_row(); NEXT_PROCESS();
    }
#else
    (void)arg; if (CASE("all")) SKIPROW("x64_only");
#endif
}

static int t_main(int set)
{
    HANDLE t = CreateThread(NULL, 0, c_thread, NULL, CREATE_SUSPENDED, NULL); CONTEXT c; BOOL ok = TRUE;
    memset(&c, 0, sizeof c); c.ContextFlags = CONTEXT_FULL; if (set) ok = GetThreadContext(t, &c) && SetThreadContext(t, &c);
    ResumeThread(t); WaitForSingleObject(t, 3000); return ok ? 0x5A0 : 0x5A1;
}
#ifndef Q282_PART
static const Group groups2[] = { { "seq", grp_seq, 0, 0, 12000 }, { "patched", grp_patched, 0, 0, 10000 }, { "change", grp_change, 0, 0, 35000 }, { "wow", grp_wow2, 0, 0, 20000 } };
int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "debugged")) return c_main();
    if (argc == 2 && !strcmp(argv[1], "debugbreak")) { DebugBreak(); return c_main(); }
    if (argc == 2 && !strcmp(argv[1], "suspended")) return t_main(0);
    if (argc == 2 && !strcmp(argv[1], "context")) return t_main(1);
    (void)unused_main;
    GetModuleFileNameW(NULL, g_exe[0], MAX_PATH);
    return frame_main(argc, argv, groups2, sizeof groups2 / sizeof *groups2, "q1440dr2");
}
#endif
