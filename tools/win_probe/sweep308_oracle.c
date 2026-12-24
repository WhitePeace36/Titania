/*
 * sweep308_oracle.c - suite "q1440dbg3": questions 346 and 347 (rows DCR-3, DCR-8, DCX-1, DCX-2, LR-1).
 *   start  a program created suspended under a debugger whose context is set before it runs; a write watch set at an event; what Dr0-7 the program sees
 *   later  trap flag and instruction pointer set at a later event, an exception that the debugger does not handle after a change
 *   wow    a 32-bit program that raises 80000004, 80000003, 4000001E, has an int3 and meets an execute breakpoint: what its debugger sees (64-bit and 32-bit)
 *   reads  a data breakpoint of the program that code of the system's DLLs hits
 * Children and helpers: sweep282_oracle.c, sweep277_oracle.c. Frame and output: q1440.h.
 */
#define Q282_PART
#include "sweep282_oracle.c"
#define NT(ret, name, ...) ((ret (NTAPI *)(__VA_ARGS__))GET(g_nt, name))
#include "q20pe.h"
static __inline HANDLE evt_file(DEBUG_EVENT *e) { return e->dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT ? e->u.CreateProcessInfo.hFile : e->dwDebugEventCode == LOAD_DLL_DEBUG_EVENT ? e->u.LoadDll.hFile : NULL; }
/* ==== start ==== */
static int e_main(void) { CONTEXT c; memset(&c, 0, sizeof c); c.ContextFlags = DRF; GetThreadContext(GetCurrentThread(), &c); va[0] = 5; vb[0] = 5; return (int)(((c.Dr7 & 0xFFFF) << 8) | ((c.Dr6 & 0xF) << 4) | (c.Dr0 ? 1 : 0) | (c.Dr1 ? 2 : 0)); }
static void grp_start2(int arg)
{
    static const char *const cn[] = { "context_not_set", "CONTEXT_FULL_set", "all_with_debug_registers_set_back", "Dr7_300", "Dr7_300_and_CONTEXT_FULL", "Dr6_FFFF4FF0", "Dr0_address_only", "Dr0_armed_before_the_start", "Dr0_armed_and_CONTEXT_FULL" }, *const wn[] = { "nothing_set_later", "watch_set_at_CREATE_PROCESS", "watch_set_at_the_first_LOAD_DLL", "watch_set_at_the_first_breakpoint" }; int k, w; (void)arg;
    for (k = 0; k < 9; k++) for (w = 0; w < 4; w++) if (CASE("%s.%s", cn[k], wn[w])) {
        STARTUPINFOW si; PROCESS_INFORMATION pi; WCHAR cmd[MAX_PATH + 16]; DEBUG_EVENT e; DWORD code = 0, t0; int done = 0, n = 0, steps = 0, first = 0; static ALIGNED(16) CONTEXT c; o_[0] = 0; memset(&si, 0, sizeof si); si.cb = sizeof si; _snwprintf(cmd, MAX_PATH + 16, L"\"%ls\" readsdr", g_exe[0]);
        if (!CreateProcessW(g_exe[0], cmd, NULL, NULL, FALSE, DEBUG_ONLY_THIS_PROCESS | CREATE_SUSPENDED, NULL, NULL, &si, &pi)) { SKIPROW("no_process"); continue; }
        memset(&c, 0, sizeof c); if (k) { BOOL a, b; c.ContextFlags = k == 1 || k == 4 || k == 8 ? CONTEXT_FULL : k == 2 ? CONTEXT_FULL | DRF : DRF; a = GetThreadContext(pi.hThread, &c); if (k == 3 || k == 4) c.Dr7 = 0x300; if (k == 5) c.Dr6 = 0xFFFF4FF0; if (k >= 6) c.Dr0 = (ULONG_PTR)va; if (k == 7 || k == 8) c.Dr7 = 0xD0001; if (k == 4 || k == 8) c.ContextFlags |= DRF; b = SetThreadContext(pi.hThread, &c); SAY("read=%d set=%d;", a, b); }
        memset(&c, 0, sizeof c); c.ContextFlags = DRF; GetThreadContext(pi.hThread, &c); SAY(" before the start Dr7=%lX Dr6=%lX Dr0=%s", (unsigned long)c.Dr7, (unsigned long)c.Dr6, c.Dr0 ? "set" : "0"); ResumeThread(pi.hThread); t0 = GetTickCount();
        while (n++ < 400 && GetTickCount() - t0 < 6000) {
            DWORD ex = 0, how = DBG_CONTINUE; int here; if (!WaitForDebugEvent(&e, 2500)) { SAY(" | no event for 2.5 s"); break; } if (evt_file(&e)) CloseHandle(evt_file(&e)); if (e.dwDebugEventCode == EXCEPTION_DEBUG_EVENT) { ex = e.u.Exception.ExceptionRecord.ExceptionCode; if (ex != EXCEPTION_BREAKPOINT && ex != EXCEPTION_SINGLE_STEP) how = DBG_EXCEPTION_NOT_HANDLED; }
            if (e.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT || (ex == EXCEPTION_BREAKPOINT && !first++)) { memset(&c, 0, sizeof c); c.ContextFlags = DRF; GetThreadContext(pi.hThread, &c); SAY(" | at %s Dr7=%lX Dr6=%lX Dr0=%s", ex ? "the breakpoint" : "CREATE_PROCESS", (unsigned long)c.Dr7, (unsigned long)c.Dr6, c.Dr0 ? "set" : "0"); }
            here = w == 1 ? e.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT : w == 2 ? e.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT : w == 3 ? ex == EXCEPTION_BREAKPOINT : 0; if (ex == EXCEPTION_SINGLE_STEP) steps++;
            if (here && !done) { BOOL b; done = 1; memset(&c, 0, sizeof c); c.ContextFlags = DRF; GetThreadContext(pi.hThread, &c); c.Dr0 = (ULONG_PTR)va; c.Dr7 = 0xD0001; b = SetThreadContext(pi.hThread, &c); SAY(" | watch set=%d", b); }
            if (e.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) { code = e.u.ExitProcess.dwExitCode; ContinueDebugEvent(e.dwProcessId, e.dwThreadId, DBG_CONTINUE); break; } ContinueDebugEvent(e.dwProcessId, e.dwThreadId, how); }
        SAY(" | single steps=%d; the program sees Dr7=%lX Dr6=%lX Dr0=%s", steps, code >> 8, (code >> 4) & 15, code & 1 ? "set" : "0"); if (n >= 400 || !done) TerminateProcess(pi.hProcess, 1); put_row(); NEXT_PROCESS();
    }
}
/* ==== later ==== */
static int f_main(void) { HMODULE m; Sleep(20); m = LoadLibraryW(L"version.dll"); FreeLibrary(m); OutputDebugStringA("q1440"); Sleep(300);
#ifdef _MSC_VER
    __try { RaiseException(0xE0001440, 0, 0, NULL); } __except (EXCEPTION_EXECUTE_HANDLER) { va[0]++; }
#endif
    return 0x77; }
static void grp_later(int arg)
{
    static const char *const wn[] = { "second_LOAD_DLL", "LOAD_DLL_of_LoadLibrary", "UNLOAD_DLL", "breakin_by_DebugBreakProcess", "OUTPUT_DEBUG_STRING.answered_NOT_HANDLED", "first_LOAD_DLL" }, *const kn2[] = { "trap_flag", "instruction_pointer" }; int k, w; (void)arg;
    for (k = 0; k < 2; k++) for (w = 0; w < 6; w++) if (CASE("%s.at_%s", kn2[k], wn[w])) {
        STARTUPINFOW si; PROCESS_INFORMATION pi; WCHAR cmd[MAX_PATH + 16]; DEBUG_EVENT e; DWORD code = 0, t0, who = 0; int done = 0, n = 0, steps = 0, loads = 0, bps = 0, sent = 0; static ALIGNED(16) CONTEXT c; o_[0] = 0; memset(&si, 0, sizeof si); si.cb = sizeof si; _snwprintf(cmd, MAX_PATH + 16, L"\"%ls\" loads", g_exe[0]);
        if (!CreateProcessW(g_exe[0], cmd, NULL, NULL, FALSE, DEBUG_ONLY_THIS_PROCESS, NULL, NULL, &si, &pi)) { SKIPROW("no_process"); continue; } t0 = GetTickCount();
        while (n++ < 400 && GetTickCount() - t0 < 6000) {
            DWORD ex = 0, how = DBG_CONTINUE; int here; HANDLE t; if (!WaitForDebugEvent(&e, 2500)) { SAY(" | no event for 2.5 s"); break; } if (evt_file(&e)) CloseHandle(evt_file(&e)); if (e.dwDebugEventCode == EXCEPTION_DEBUG_EVENT) { ex = e.u.Exception.ExceptionRecord.ExceptionCode; if (ex != EXCEPTION_BREAKPOINT && ex != EXCEPTION_SINGLE_STEP) how = DBG_EXCEPTION_NOT_HANDLED; }
            if (e.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT) loads++; if (ex == EXCEPTION_BREAKPOINT) bps++; if (ex == EXCEPTION_SINGLE_STEP) steps++;
            here = w == 0 ? loads == 2 : w == 1 ? e.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT && bps : w == 2 ? e.dwDebugEventCode == UNLOAD_DLL_DEBUG_EVENT : w == 3 ? bps == 2 && ex == EXCEPTION_BREAKPOINT : w == 4 ? e.dwDebugEventCode == OUTPUT_DEBUG_STRING_EVENT : loads == 1; if (w == 3 && bps == 1 && !sent++) { ContinueDebugEvent(e.dwProcessId, e.dwThreadId, how); SAY("DebugBreakProcess=%d", DebugBreakProcess(pi.hProcess)); continue; }
            if (w == 4 && e.dwDebugEventCode == OUTPUT_DEBUG_STRING_EVENT) how = DBG_EXCEPTION_NOT_HANDLED;
            if (done && done < 4) { SAY(" | next: %s %lX%s", ev_name(e.dwDebugEventCode), ex, e.dwThreadId == who ? "" : " of another thread"); done++; }
            if (here && !done) { BOOL a, b; done = 1; who = e.dwThreadId; t = OpenThread(THREAD_ALL_ACCESS, FALSE, e.dwThreadId); memset(&c, 0, sizeof c); c.ContextFlags = CONTEXT_CONTROL; a = GetThreadContext(t, &c); if (k) c.PCREG = (ULONG_PTR)x_jump; else c.EFlags |= 0x100; b = SetThreadContext(t, &c); SAY(" | read=%d set=%d", a, b); CloseHandle(t); }
            if (e.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) { code = e.u.ExitProcess.dwExitCode; ContinueDebugEvent(e.dwProcessId, e.dwThreadId, DBG_CONTINUE); break; } ContinueDebugEvent(e.dwProcessId, e.dwThreadId, how); }
        SAY(" | single steps=%d exit=%lX", steps, code); if (!code) TerminateProcess(pi.hProcess, 1); put_row(); NEXT_PROCESS();
    }
}
/* ==== wow ==== */
#ifdef _WIN64
typedef WOW64_CONTEXT C32; 
#define GET32 Wow64GetThreadContext
#define SET32 Wow64SetThreadContext
#else
typedef CONTEXT C32;
#define GET32 GetThreadContext
#define SET32 SetThreadContext
#endif
#define BASE32 0x14400000u
static void grp_wow3(int arg)
{
    static const DWORD codes[] = { 0x80000004, 0x80000003, 0x4000001E, 0x4000001F, 0xC0000005 }; static const char *const ans[] = { "DBG_CONTINUE", "NOT_HANDLED" }; BYTE code[300]; int n = 0, i, w; DWORD target, brk, imp = BASE32 + PE_IAT, at[5]; WCHAR f[MAX_PATH]; static const char *const fn[] = { "RaiseException", "ExitProcess", "Sleep" }; (void)arg;
#define B(...) do { static const BYTE b_[] = { __VA_ARGS__ }; memcpy(code + n, b_, sizeof b_); n += (int)sizeof b_; } while (0)
#define D(v) do { DWORD d_ = (v); memcpy(code + n, &d_, 4); n += 4; } while (0)
    for (i = 0; i < 5; i++) { B(0x6A, 0, 0x6A, 0, 0x6A, 0, 0x68); D(codes[i]); B(0xFF, 0x15); D(imp); at[i] = (DWORD)n; }
    brk = (DWORD)n; B(0xCC, 0x90, 0x90); target = (DWORD)n; B(0x90, 0x90, 0x90, 0xCD, 0x03, 0x90, 0x9C, 0x81, 0x0C, 0x24, 0, 1, 0, 0, 0x9D, 0x90, 0x90, 0x6A, 7, 0xFF, 0x15); D(imp + 4);
    for (w = 0; w < 2; w++) if (CASE("32_bit_program.%s", ans[w])) {
        STARTUPINFOW si; PROCESS_INFORMATION pi; WCHAR cmd[] = L"q1440p32"; DEBUG_EVENT e; DWORD exitc = 0, t0 = GetTickCount(); int k = 0, seen = 0, armed = 0; o_[0] = 0; path_in(f, L"p32.exe"); if (!mkpe(f, 0, 0, BASE32, code, (size_t)n, "KERNEL32.dll", fn, 3, NULL, NULL, 0)) { SKIPROW("no_file"); continue; } SAY("offsets: calls return at"); for (i = 0; i < 5; i++) SAY(" %lX", at[i]); SAY(", int3 %lX, execute breakpoint %lX", brk, target);
        memset(&si, 0, sizeof si); si.cb = sizeof si; if (!CreateProcessW(f, cmd, NULL, NULL, FALSE, DEBUG_ONLY_THIS_PROCESS | CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) { SAY(" CreateProcessW=no/%lu", GetLastError()); put_row(); continue; }
        while (k++ < 400 && GetTickCount() - t0 < 6000) {
            DWORD how = DBG_CONTINUE; if (!WaitForDebugEvent(&e, 2500)) { SAY(" | no event for 2.5 s"); break; } if (evt_file(&e)) CloseHandle(evt_file(&e));
            if (e.dwDebugEventCode == EXCEPTION_DEBUG_EVENT && ++seen < 30) { EXCEPTION_RECORD *r = &e.u.Exception.ExceptionRecord; C32 c; ULONG_PTR a = (ULONG_PTR)r->ExceptionAddress; HANDLE t = OpenThread(THREAD_ALL_ACCESS, FALSE, e.dwThreadId); int own = a >= BASE32 && a < BASE32 + 0x3000; memset(&c, 0, sizeof c); c.ContextFlags = 0x10017; GET32(t, &c); SAY(" | %08lX %s", r->ExceptionCode, e.u.Exception.dwFirstChance ? "first" : "second"); if (own) SAY(" at %lX", (unsigned long)(a - BASE32 - 0x1000)); else SAY(" outside"); SAY(" Eip-address=%ld parameters=%lu Dr6=%lX", (long)((LONGLONG)c.Eip - (LONGLONG)a), r->NumberParameters, c.Dr6);
                if (!armed && !own) { armed = 1; if (r->ExceptionCode == 0x80000003 || r->ExceptionCode == 0x4000001F) { memset(&c, 0, sizeof c); c.ContextFlags = 0x10010; c.Dr0 = BASE32 + 0x1000 + target; c.Dr7 = 1; if (sizeof(void *) == 4 || r->ExceptionCode == 0x4000001F) SAY(" set=%d", SET32(t, &c)); else armed = 0; } } else if (own && a - BASE32 - 0x1000 == target) { c.ContextFlags = 0x10010; c.Dr7 = 0; SET32(t, &c); } else if (w && own) how = DBG_EXCEPTION_NOT_HANDLED; CloseHandle(t); if (w && !own && armed && seen > 2) how = DBG_EXCEPTION_NOT_HANDLED; }
            if (e.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) { exitc = e.u.ExitProcess.dwExitCode; ContinueDebugEvent(e.dwProcessId, e.dwThreadId, how); break; } ContinueDebugEvent(e.dwProcessId, e.dwThreadId, how); }
        SAY(" | exit=%lX", exitc); if (!exitc) TerminateProcess(pi.hProcess, 1); put_row(); NEXT_PROCESS();
    }
}
/* ==== reads ==== */
static volatile LONG r_hits; static char r_where[200]; static BYTE *r_at; 
static LONG CALLBACK r_veh(EXCEPTION_POINTERS *ep) { HMODULE m = NULL; char n[MAX_PATH] = "?", *b; if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_SINGLE_STEP) return EXCEPTION_CONTINUE_SEARCH; if (!r_hits++) { GetModuleHandleExW(6, (const WCHAR *)ep->ExceptionRecord->ExceptionAddress, &m); if (m) GetModuleFileNameA(m, n, MAX_PATH); b = strrchr(n, '\\'); sprintf(r_where, " first in %.40s Dr6=%lX", b ? b + 1 : n, (unsigned long)ep->ContextRecord->Dr6); } if (r_hits > 50) ep->ContextRecord->Dr7 = 0; ep->ContextRecord->Dr6 = 0; return EXCEPTION_CONTINUE_EXECUTION; }
static DWORD WINAPI r_thread(void *p) { (void)p; return 0; }
static void grp_reads(int arg)
{
    static const char *const cn[] = { "IsValidSid", "lstrlenA", "RtlCompareMemory", "RtlMoveMemory", "MultiByteToWideChar", "WriteFile_to_NUL", "SetEvent_overlapped_none", "EnterCriticalSection", "HeapFree_of_the_block", "ReadFile_into_it", "GetSystemTimeAsFileTime_into_it", "QueryPerformanceCounter_into_it", "NtQueryInformationProcess_into_it", "SetUnhandled_program_itself" }; int i; (void)arg; AddVectoredExceptionHandler(1, r_veh);
    for (i = 0; i < 14; i++) if (CASE("%s", cn[i])) {
        static ALIGNED(16) CONTEXT c; static ALIGNED(16) BYTE room[256]; BYTE other[64] = { 1, 1 }; WCHAR w[64]; HANDLE f = NULL; DWORD n; BOOL b; ULONG_PTR *hb = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, 64); CRITICAL_SECTION *cs = (void *)(room + 64); WCHAR p[MAX_PATH]; HMODULE adv = LoadLibraryW(L"advapi32.dll"); PF(BOOL, (WINAPI *vs))(void *) = GET(adv, "IsValidSid"); PF(SIZE_T, (NTAPI *cm))(const void *, const void *, SIZE_T) = GET(g_nt, "RtlCompareMemory"); PF(void, (NTAPI *mv))(void *, const void *, SIZE_T) = GET(g_nt, "RtlMoveMemory");
        o_[0] = 0; memset(room, 0, sizeof room); room[0] = 1; room[1] = 1; room[8] = 0; InitializeCriticalSection(cs); r_at = i == 7 ? (BYTE *)&cs->LockCount : i == 8 ? (BYTE *)hb : room; if (i == 5) f = CreateFileW(L"NUL", GENERIC_WRITE, 3, NULL, OPEN_EXISTING, 0, NULL); if (i == 9) { path_in(p, L"rd"); f = CreateFileW(p, GENERIC_READ | GENERIC_WRITE, 3, NULL, CREATE_ALWAYS, 0, NULL); WriteFile(f, "12345678", 8, &n, NULL); SetFilePointer(f, 0, NULL, 0); } if (i == 1 || i == 4) strcpy((char *)room, "abcdefgh"); lstrlenA("x"); cm(other, other, 2);
        r_hits = 0; r_where[0] = 0; memset(&c, 0, sizeof c); c.ContextFlags = DRF; c.Dr0 = (ULONG_PTR)r_at; c.Dr7 = 0xF0001; b = SetThreadContext(GetCurrentThread(), &c);
        switch (i) { case 0: vs(room); break; case 1: lstrlenA((char *)room); break; case 2: cm(room, other, 16); break; case 3: mv(other, room, 16); break; case 4: MultiByteToWideChar(CP_ACP, 0, (char *)room, 8, w, 64); break; case 5: WriteFile(f, room, 8, &n, NULL); break; case 6: SetEvent(NULL); break; case 7: EnterCriticalSection(cs); LeaveCriticalSection(cs); break; case 8: HeapFree(GetProcessHeap(), 0, hb); break; case 9: ReadFile(f, room, 8, &n, NULL); break; case 10: GetSystemTimeAsFileTime((FILETIME *)room); break; case 11: QueryPerformanceCounter((LARGE_INTEGER *)room); break; case 12: NT(LONG, "NtQueryInformationProcess", HANDLE, int, void *, ULONG, ULONG *)((HANDLE)-1, 0, room, sizeof(void *) * 6, NULL); break; default: *(volatile BYTE *)room = 3; }
        n = (DWORD)r_hits; c.ContextFlags = DRF; c.Dr0 = 0; c.Dr7 = 0; SetThreadContext(GetCurrentThread(), &c); SAY("set=%d hits=%s%s", b, !n ? "0" : n == 1 ? "1" : "more", r_where); (void)r_thread; put_row(); NEXT_PROCESS(); }
}
static const Group groups3[] = { { "start", grp_start2, 0, 0, 30000 }, { "later", grp_later, 0, 0, 25000 }, { "wow", grp_wow3, 0, 0, 14000 }, { "reads", grp_reads, 0, 0, 10000 } };
int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "readsdr")) return e_main(); if (argc == 2 && !strcmp(argv[1], "loads")) return f_main();
    (void)unused_main; GetModuleFileNameW(NULL, g_exe[0], MAX_PATH); return frame_main(argc, argv, groups3, sizeof groups3 / sizeof *groups3, "q1440dbg3");
}
