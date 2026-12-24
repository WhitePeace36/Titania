/*
 * sweep346_oracle.c - suite "q1440secview": questions 1 to 14 about what a program sees of the system and of other processes.
 *   other    1, 2: a 32-bit program looks at a 64-bit one and the other way round      back   3: who calls the callbacks
 *   wait     4, 5, 6, 10, 11, 14: waiting threads, an ended process, working set, thread end, TLS bitmaps
 *   rights   7, 8, 9, 12, 13: as administrator and as a normal user                    close  NtClose and CloseHandle under the strict policy, a process for each value
 * Frame and output: q1440.h, q20.h.
 */
#include "q20.h"
#include <psapi.h>
#include <tlhelp32.h>
#include <locale.h>
#ifdef _MSC_VER
#include <intrin.h>
#define BACK _ReturnAddress()
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "psapi.lib")
#else
#define BACK __builtin_return_address(0)
#endif
static void sv_work(int m) { (void)m; }
static const char *place(const void *a)
{
    static char s[4][160]; static int n; char *o = s[n++ & 3]; HMODULE m; WCHAR f[MAX_PATH], *b; MEMORY_BASIC_INFORMATION q; if (!a) return "NULL";
    if (!VirtualQuery(a, &q, sizeof q)) return "nowhere";
    if (GetModuleHandleExW(6, a, &m) && GetModuleFileNameW(m, f, MAX_PATH)) { b = wcsrchr(f, L'\\'); snprintf(o, 160, "%ls (type %lX protect %lX)", _wcsicmp(f, g_exe[0]) && !wcsstr(f, L"sweep") ? (b ? b + 1 : f) : L"this program", q.Type, q.Protect); }
    else snprintf(o, 160, "no module (type %lX state %lX protect %lX)", q.Type, q.State, q.Protect);
    return o;
}
static ULONG_PTR ctx_ip(const CONTEXT *c)
{
#ifdef _WIN64
    return c->Rip;
#else
    return c->Eip;
#endif
}
/* ==== other ==== */
#define PTR64 (sizeof(void *) == 8)
static HANDLE other_ping(PROCESS_INFORMATION *pi, DWORD flags) { WCHAR c[200]; STARTUPINFOW si; memset(&si, 0, sizeof si); si.cb = sizeof si; _snwprintf(c, 200, L"C:\\Windows\\%ls\\cmd.exe /c ping -n 6 127.0.0.1 >nul", PTR64 ? L"SysWOW64" : L"Sysnative"); if (!CreateProcessW(NULL, c, NULL, NULL, FALSE, CREATE_NO_WINDOW | flags, NULL, NULL, &si, pi)) { SAY(" not started %lu", GetLastError()); return NULL; } return pi->hProcess; }
static const char *high(unsigned long long a) { return !a ? "0" : a < 0x80000000ull ? "below 2 GB" : a < 0x100000000ull ? "2 to 4 GB" : "above 4 GB"; }
static void grp_other(int arg)
{
    PROCESS_INFORMATION pi; HANDLE p; MEMORY_BASIC_INFORMATION q; SIZE_T r; ULONG_PTR a; int n; unsigned long long last[3][5]; ULONG len; LONG s; ULONG_PTR b[8]; (void)arg; memset(&pi, 0, sizeof pi); o_[0] = 0; p = other_ping(&pi, 0); if (!p) { if (CASE("start")) put_row(); return; } Sleep(700);
    if (CASE("VirtualQueryEx.walk")) { o_[0] = 0; memset(last, 0, sizeof last); SetLastError(0); for (a = 0, n = 0; n < 20000; n++) { r = VirtualQueryEx(p, (void *)a, &q, sizeof q); if (!r) break; last[n % 3][0] = (ULONG_PTR)q.BaseAddress; last[n % 3][1] = q.RegionSize; last[n % 3][2] = q.State; last[n % 3][3] = q.Protect; last[n % 3][4] = q.Type; if (a + q.RegionSize <= a) { n++; break; } a = (ULONG_PTR)q.BaseAddress + q.RegionSize; }
        SAY("ended with return=%lu error=%lu at %llX regions=%s", (unsigned long)r, r ? 0 : GetLastError(), (unsigned long long)a, n < 5 ? "less than 5" : "many"); for (r = 0; r < 3; r++) { unsigned long long *l = last[(n + r) % 3]; SAY(" | %s size=%s%llX state=%llX protect=%llX type=%llX", r == 2 ? "last:" : "", l[1] > 0x1000000 ? "big " : "", l[1] > 0x1000000 ? 0 : l[1], l[2], l[3], l[4]); if (r == 2) SAY(" base=%llX size=%llX", l[0], l[1]); } put_row(); }
    if (CASE("NtQueryVirtualMemory.addresses")) { static const ULONG_PTR at[] = { 0, 0x10000, 0x7FFE0000, 0x7FFF0000, 0x80000000, 0xFFFE0000, 0xFFFF0000, 0xFFFFF000 }; o_[0] = 0; for (n = 0; n < 8; n++) { memset(&q, 0, sizeof q); s = NT(LONG, "NtQueryVirtualMemory", HANDLE, void *, int, void *, SIZE_T, SIZE_T *)(p, (void *)at[n], 0, &q, sizeof q, NULL); SAY(" %lX: %lX", (unsigned long)at[n], s); if (!s) SAY(" state=%lX", q.State); } put_row(); }
    if (CASE("NtQueryInformationProcess.0")) { o_[0] = 0; memset(b, 0x55, sizeof b); len = 0; s = NT(LONG, "NtQueryInformationProcess", HANDLE, int, void *, ULONG, ULONG *)(p, 0, b, 6 * sizeof *b, &len); SAY("%lX length=%lu PebBaseAddress %s exit status=%lX priority=%lu", s, len, high(b[1]), (unsigned long)b[0], (unsigned long)b[3]); { ULONG_PTR w = 0x5555; s = NT(LONG, "NtQueryInformationProcess", HANDLE, int, void *, ULONG, ULONG *)(p, 26, &w, sizeof w, NULL); SAY(" class 26: %lX %s", s, high(w)); } put_row(); }
    if (CASE("NtQueryInformationThread")) { ULONG_PTR st = 0x5555; o_[0] = 0; s = NT(LONG, "NtQueryInformationThread", HANDLE, int, void *, ULONG, ULONG *)(pi.hThread, 9, &st, sizeof st, NULL); SAY("class 9: %lX %s", s, high(st)); memset(b, 0x55, sizeof b); s = NT(LONG, "NtQueryInformationThread", HANDLE, int, void *, ULONG, ULONG *)(pi.hThread, 0, b, PTR64 ? 48 : 28, NULL); SAY(" class 0: %lX TEB %s", s, high(b[1])); put_row(); }
    if (CASE("ReadProcessMemory")) { BYTE m[4] = { 0 }; SIZE_T g = 0; BOOL ok; o_[0] = 0; ok = ReadProcessMemory(p, (void *)0x7FFE0000, m, 4, &g); SAY("7FFE0000: %d/%lu", ok, ok ? 0 : GetLastError()); put_row(); }
    if (CASE("GetThreadContext")) { CONTEXT c; BOOL ok; o_[0] = 0; SuspendThread(pi.hThread); memset(&c, 0, sizeof c); c.ContextFlags = CONTEXT_FULL; SetLastError(0); ok = GetThreadContext(pi.hThread, &c); SAY("%d/%lu cs=%lX ip %s", ok, ok ? 0 : GetLastError(), (unsigned long)c.SegCs, high(ctx_ip(&c)));
        ResumeThread(pi.hThread); put_row(); }
#ifdef _WIN64
    if (CASE("Wow64GetThreadContext")) { WOW64_CONTEXT c; BOOL ok; WCHAR f[MAX_PATH] = L""; o_[0] = 0; Wow64SuspendThread(pi.hThread); memset(&c, 0, sizeof c); c.ContextFlags = WOW64_CONTEXT_FULL; ok = Wow64GetThreadContext(pi.hThread, &c); GetMappedFileNameW(p, (void *)(ULONG_PTR)c.Eip, f, MAX_PATH); SAY("%d cs=%lX ss=%lX fs=%lX eip in %ls", ok, c.SegCs, c.SegSs, c.SegFs, wcsrchr(f, L'\\') ? wcsrchr(f, L'\\') + 1 : L"nothing"); ResumeThread(pi.hThread); put_row(); }
    if (CASE("Wow64GetThreadSelectorEntry")) { static const DWORD sel[] = { 0, 0x23, 0x2B, 0x33, 0x53, 0x20, 0x10 }; o_[0] = 0; for (n = 0; n < 7; n++) { WOW64_LDT_ENTRY e; BOOL ok; memset(&e, 0, sizeof e); SetLastError(0); ok = Wow64GetThreadSelectorEntry(pi.hThread, sel[n], &e); if (sel[n] == 0x53) { e.BaseLow = 0; e.HighWord.Bytes.BaseMid = e.HighWord.Bytes.BaseHi = 0; } SAY(" %lX: %d/%lu %08lX%08lX%s", sel[n], ok, ok ? 0 : GetLastError(), ((DWORD *)&e)[1], ((DWORD *)&e)[0], sel[n] == 0x53 ? " (base left out)" : ""); } put_row(); }
    if (CASE("modules")) { static HMODULE m[500]; DWORD need, i, f; static const char *const fn[] = { "DEFAULT", "32BIT", "64BIT", "ALL" }; o_[0] = 0; for (f = 0; f < 4; f++) { BOOL ok; int ex = 0; need = 0; SetLastError(0); ok = EnumProcessModulesEx(p, m, sizeof m, &need, f); SAY(" %s=%d/%lu", fn[f], ok, ok ? 0 : GetLastError()); if (!ok) continue; SAY(" [");
            for (i = 0; i < need / sizeof *m && i < 500; i++) { WCHAR w[MAX_PATH] = L"", b2[60] = L""; GetModuleFileNameExW(p, m[i], w, MAX_PATH); GetModuleBaseNameW(p, m[i], b2, 60); if (!_wcsicmp(b2, L"cmd.exe")) ex++; if (!_wcsicmp(b2, L"ntdll.dll") || !_wcsnicmp(b2, L"wow64", 5) || !_wcsicmp(b2, L"cmd.exe")) SAY("%s%ls", i ? "; " : "", w); } SAY("] cmd.exe %d times", ex); } put_row(); }
    for (n = 0; n < 3; n++) if (CASE("Toolhelp.%s", n == 0 ? "SNAPMODULE" : n == 1 ? "SNAPMODULE32" : "both")) { HANDLE t; MODULEENTRY32W e; DWORD f = n == 0 ? 8 : n == 1 ? 0x10 : 0x18; BOOL ok; int c = 0; o_[0] = 0; SetLastError(0); t = CreateToolhelp32Snapshot(f, pi.dwProcessId); SAY("snapshot=%d/%lu", t != INVALID_HANDLE_VALUE, t != INVALID_HANDLE_VALUE ? 0 : GetLastError()); e.dwSize = sizeof e; for (ok = Module32FirstW(t, &e); ok; ok = Module32NextW(t, &e)) if (c++, !_wcsicmp(e.szModule, L"ntdll.dll") || !_wcsnicmp(e.szModule, L"wow64", 5) || !_wcsicmp(e.szModule, L"cmd.exe")) SAY(" %ls", e.szExePath); SAY(" %s", c ? "modules" : "no modules"); put_row(); if (t != INVALID_HANDLE_VALUE) CloseHandle(t); }
#endif
    TerminateProcess(p, 0);
    if (CASE("debug_events")) { DEBUG_EVENT e; DWORD t0 = GetTickCount(); int bp = 0; o_[0] = 0; if (!other_ping(&pi, DEBUG_ONLY_THIS_PROCESS)) { put_row(); return; } while (GetTickCount() - t0 < 6000 && WaitForDebugEvent(&e, 2000)) { DWORD how = DBG_CONTINUE; HANDLE f = NULL; WCHAR w[MAX_PATH] = L"";
            if (e.dwDebugEventCode == EXCEPTION_DEBUG_EVENT) { SAY(" EXC %lX", e.u.Exception.ExceptionRecord.ExceptionCode); bp++; if (bp >= (PTR64 ? 2 : 1)) { ContinueDebugEvent(e.dwProcessId, e.dwThreadId, how); break; } }
            if (e.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT || e.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT) { f = e.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT ? e.u.LoadDll.hFile : e.u.CreateProcessInfo.hFile; if (f) GetFinalPathNameByHandleW(f, w, MAX_PATH, 0); SAY(" | %s hFile %s %ls", e.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT ? "LOAD" : "CREATE", f ? "set" : "NULL", w); if (f) CloseHandle(f); }
            ContinueDebugEvent(e.dwProcessId, e.dwThreadId, how); } TerminateProcess(pi.hProcess, 0); put_row(); }
}
/* ==== back ==== */
static void *volatile bk_; static HANDLE bk_e;
#define HERE do { if (!bk_) bk_ = BACK; } while (0)
static BOOL CALLBACK cb_locale(WCHAR *a, DWORD b, LPARAM c) { (void)a; (void)b; (void)c; HERE; return FALSE; }
static int __cdecl cb_sort(const void *a, const void *b) { HERE; return *(const int *)a - *(const int *)b; }
static void CALLBACK cb_apc(ULONG_PTR a) { (void)a; HERE; }
static void CALLBACK cb_work(PTP_CALLBACK_INSTANCE i, void *c, PTP_WORK w) { (void)i; (void)c; (void)w; HERE; SetEvent(bk_e); }
static void CALLBACK cb_simple(PTP_CALLBACK_INSTANCE i, void *c) { (void)i; (void)c; HERE; SetEvent(bk_e); }
static void CALLBACK cb_timer(PTP_CALLBACK_INSTANCE i, void *c, PTP_TIMER t) { (void)i; (void)c; (void)t; HERE; SetEvent(bk_e); }
static DWORD WINAPI cb_item(void *c) { (void)c; HERE; SetEvent(bk_e); return 0; }
static void WINAPI cb_fls(void *p) { (void)p; HERE; }
static BOOL CALLBACK cb_once(PINIT_ONCE o, void *p, void **c) { (void)o; (void)p; (void)c; HERE; return TRUE; }
static LRESULT CALLBACK cb_wnd(HWND h, UINT m, WPARAM w, LPARAM l) { if (m == WM_APP) { bk_ = NULL; HERE; return 3; } return DefWindowProcW(h, m, w, l); }
static BOOL CALLBACK cb_mon(HMONITOR m, HDC d, RECT *r, LPARAM l) { (void)m; (void)d; (void)r; (void)l; HERE; return TRUE; }
static BOOL CALLBACK cb_win(HWND h, LPARAM l) { (void)h; (void)l; HERE; return FALSE; }
static DWORD WINAPI cb_thread(void *p) { (void)p; HERE; return 0; }
static LONG CALLBACK cb_veh(EXCEPTION_POINTERS *x) { if (x->ExceptionRecord->ExceptionCode != 0xE1440000) return EXCEPTION_CONTINUE_SEARCH; HERE; return EXCEPTION_CONTINUE_EXECUTION; }
static void CALLBACK cb_tproc(HWND h, UINT m, UINT_PTR i, DWORD t) { (void)h; (void)m; (void)i; (void)t; HERE; }
static void grp_back(int arg)
{
    MSG m; HWND w; WNDCLASSW c; int v[3] = { 3, 1, 2 }; DWORD i; void *veh; (void)arg; bk_e = CreateEventW(NULL, 0, 0, NULL); memset(&c, 0, sizeof c); c.lpfnWndProc = cb_wnd; c.lpszClassName = L"q1440bk"; RegisterClassW(&c); w = CreateWindowExW(0, L"q1440bk", L"", WS_POPUP, 0, 0, 9, 9, NULL, NULL, NULL, NULL);
#define B(name, ...) if (CASE("%s", name)) { bk_ = NULL; __VA_ARGS__; o_[0] = 0; SAY("%s", place(bk_)); put_row(); }
    B("EnumSystemLocalesEx", EnumSystemLocalesEx(cb_locale, LOCALE_ALL, 0, NULL)) B("qsort.ucrtbase", ((void (__cdecl *)(void *, size_t, size_t, void *))GET(LoadLibraryW(L"ucrtbase.dll"), "qsort"))(v, 3, 4, (void *)cb_sort)) B("qsort.msvcrt", v[0] = 9; ((void (__cdecl *)(void *, size_t, size_t, void *))GET(LoadLibraryW(L"msvcrt.dll"), "qsort"))(v, 3, 4, (void *)cb_sort)) B("QueueUserAPC", QueueUserAPC(cb_apc, GetCurrentThread(), 0); SleepEx(0, TRUE))
    B("threadpool.work", SubmitThreadpoolWork(CreateThreadpoolWork(cb_work, NULL, NULL)); WaitForSingleObject(bk_e, 2000)) B("threadpool.simple", TrySubmitThreadpoolCallback(cb_simple, NULL, NULL); WaitForSingleObject(bk_e, 2000)) B("threadpool.timer", FILETIME f = { 0 }; SetThreadpoolTimer(CreateThreadpoolTimer(cb_timer, NULL, NULL), &f, 0, 0); WaitForSingleObject(bk_e, 2000)) B("QueueUserWorkItem", QueueUserWorkItem(cb_item, NULL, 0); WaitForSingleObject(bk_e, 2000))
    B("FlsFree", i = FlsAlloc(cb_fls); FlsSetValue(i, &m); FlsFree(i)) B("InitOnceExecuteOnce", INIT_ONCE o = INIT_ONCE_STATIC_INIT; InitOnceExecuteOnce(&o, cb_once, NULL, NULL)) B("window_procedure.SendMessage", SendMessageW(w, WM_APP, 0, 0)) B("window_procedure.DispatchMessage", PostMessageW(w, WM_APP, 0, 0); while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m)) B("window_procedure.CallWindowProc", CallWindowProcW(cb_wnd, w, WM_APP, 0, 0))
    B("EnumDisplayMonitors", EnumDisplayMonitors(NULL, NULL, cb_mon, 0)) B("EnumWindows", EnumWindows(cb_win, 0)) B("SetTimer", SetTimer(NULL, 0, 10, cb_tproc); GetMessageW(&m, NULL, WM_TIMER, WM_TIMER); DispatchMessageW(&m)) B("thread", WaitForSingleObject(CreateThread(NULL, 0, cb_thread, NULL, 0, NULL), 2000)) B("vectored_handler", veh = AddVectoredExceptionHandler(1, cb_veh); RaiseException(0xE1440000, 0, 0, NULL); RemoveVectoredExceptionHandler(veh))
}
/* ==== wait ==== */
static DWORD WINAPI th_wait(void *p) { WaitForSingleObject(p, INFINITE); return 0; }
static DWORD WINAPI th_sleep(void *p) { (void)p; Sleep(INFINITE); return 0; }
static DWORD WINAPI th_msg(void *p) { MSG m; (void)p; GetMessageW(&m, NULL, 0, 0); return 0; }
static DWORD WINAPI th_cs(void *p) { EnterCriticalSection(p); return 0; }
static DWORD WINAPI th_srw(void *p) { AcquireSRWLockExclusive(p); return 0; }
static DWORD WINAPI th_two(void *p) { WaitForMultipleObjects(2, p, FALSE, INFINITE); return 0; }
static DWORD WINAPI th_read(void *p) { char b; DWORD n; ReadFile(p, &b, 1, &n, NULL); return 0; }
static DWORD WINAPI th_spin(void *p) { while (!*(volatile LONG *)p) YieldProcessor(); return 0; }
static DWORD WINAPI th_port(void *p) { DWORD n; ULONG_PTR k; OVERLAPPED *o; GetQueuedCompletionStatus(p, &n, &k, &o, INFINITE); return 0; }
static DWORD WINAPI th_ret(void *p) { (void)p; return 5; }
static DWORD WINAPI th_exit(void *p) { (void)p; ExitThread(6); }
static BYTE *ret_at; static BYTE ret_old; static volatile LONG ret_n;
static LONG CALLBACK ret_veh(EXCEPTION_POINTERS *x)
{
    if (x->ExceptionRecord->ExceptionCode != 0x80000003 || (BYTE *)x->ExceptionRecord->ExceptionAddress != ret_at) return EXCEPTION_CONTINUE_SEARCH;
    ret_n++; *ret_at = ret_old; FlushInstructionCache(GetCurrentProcess(), ret_at, 1);
#ifdef _WIN64
    x->ContextRecord->Rip = (ULONG_PTR)ret_at;
#else
    x->ContextRecord->Eip = (ULONG_PTR)ret_at;
#endif
    return EXCEPTION_CONTINUE_EXECUTION;
}
static BYTE *thread_row(DWORD tid) /* SYSTEM_THREAD_INFORMATION of a thread of this process */
{
    static BYTE *b; ULONG n = 0; BYTE *p; DWORD i, c; const DWORD hd = PTR64 ? 0x100 : 0xB8, sz = PTR64 ? 0x50 : 0x40, ido = PTR64 ? 0x50 : 0x44, cid = PTR64 ? 0x28 : 0x20;
    if (!b) b = VirtualAlloc(NULL, 0x400000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (NT(LONG, "NtQuerySystemInformation", ULONG, void *, ULONG, ULONG *)(5, b, 0x400000, &n)) return NULL;
    for (p = b;; p += *(DWORD *)p) { if (*(ULONG_PTR *)(p + ido) == GetCurrentProcessId()) { c = *(DWORD *)(p + 4); for (i = 0; i < c; i++) if (*(ULONG_PTR *)(p + hd + i * sz + cid + sizeof(void *)) == tid) return p + hd + i * sz; } if (!*(DWORD *)p) return NULL; }
}
static void grp_wait(int arg)
{
    static CRITICAL_SECTION cs; static SRWLOCK sl; static volatile LONG stop_; static HANDLE two[2]; HANDLE ev = CreateEventW(NULL, 1, 0, NULL), rd, wr; int i; (void)arg; InitializeCriticalSection(&cs); EnterCriticalSection(&cs); AcquireSRWLockExclusive(&sl); two[0] = two[1] = ev; CreatePipe(&rd, &wr, NULL, 0);
    { const struct { const char *n; LPTHREAD_START_ROUTINE f; void *p; int suspend; } t[] = { { "WaitForSingleObject", th_wait, ev, 0 }, { "WaitForMultipleObjects", th_two, two, 0 }, { "Sleep", th_sleep, NULL, 0 }, { "GetMessage", th_msg, NULL, 0 }, { "critical_section", th_cs, &cs, 0 }, { "SRW_lock", th_srw, &sl, 0 }, { "ReadFile_of_a_pipe", th_read, rd, 0 }, { "completion_port", th_port, CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0), 0 }, { "created_suspended", th_wait, ev, 2 }, { "suspended_while_waiting", th_wait, ev, 1 }, { "suspended_while_running", th_spin, (void *)&stop_, 1 }, { "suspended_in_Sleep", th_sleep, NULL, 1 }, { "running", th_spin, (void *)&stop_, 0 } };
        for (i = 0; i < 13; i++) if (CASE("%s", t[i].n)) { DWORD id; HANDLE h = CreateThread(NULL, 0, t[i].f, t[i].p, t[i].suspend == 2 ? CREATE_SUSPENDED : 0, &id); BYTE *r; CONTEXT c; DWORD sw = 0; int k; const int o = PTR64 ? 0x40 : 0x30; Sleep(120); if (t[i].suspend == 1) { SuspendThread(h); Sleep(50); } o_[0] = 0; for (k = 0; k < 2; k++) { r = thread_row(id); if (!r) { SAY("not in the list"); break; } if (k) SAY("%s", *(DWORD *)(r + o) == sw ? " switches unchanged" : " switches rise"); else { sw = *(DWORD *)(r + o); SAY("state=%lu reason=%lu switches %s", *(DWORD *)(r + o + 4), *(DWORD *)(r + o + 8), sw == 0 ? "0" : sw < 20 ? "1 to 19" : "20 or more"); Sleep(200); } }
            SuspendThread(h); memset(&c, 0, sizeof c); c.ContextFlags = CONTEXT_FULL; if (GetThreadContext(h, &c)) { ULONG_PTR ip = ctx_ip(&c);
                SAY(" context: cs=%lX ip in %s", (unsigned long)c.SegCs, place((void *)ip)); { HMODULE nt = g_nt; BYTE *w = (BYTE *)ip; (void)nt; if (PTR64 && i != 10 && i != 12 && i != 8) SAY(" bytes before %02X%02X", w[-2], w[-1]); } } stop_ = 1; ResumeThread(h); TerminateThread(h, 0); WaitForSingleObject(h, 1000); CloseHandle(h); stop_ = 0; put_row(); } }
    for (i = 0; i < 2; i++) if (CASE("RtlExitUserThread.%s", i ? "ExitThread" : "thread_function_returns")) { DWORD old, code = 0; void *v = AddVectoredExceptionHandler(1, ret_veh); HANDLE h; o_[0] = 0; ret_at = GET(g_nt, "RtlExitUserThread"); ret_n = 0; ret_old = *ret_at; SAY("VirtualProtect=%d", VirtualProtect(ret_at, 1, PAGE_EXECUTE_READWRITE, &old)); *ret_at = 0xCC; FlushInstructionCache(GetCurrentProcess(), ret_at, 1); h = CreateThread(NULL, 0, i ? th_exit : th_ret, NULL, 0, NULL); SAY(" wait=%lX", WaitForSingleObject(h, 2000)); GetExitCodeThread(h, &code); *ret_at = ret_old; SAY(" run %ld times, exit code=%lX", ret_n, code); RemoveVectoredExceptionHandler(v); put_row(); }
    if (CASE("ended_process.class_88")) { PROCESS_INFORMATION pi; STARTUPINFOW si; WCHAR c[60] = L"cmd.exe /c ping -n 2 127.0.0.1 >nul"; unsigned long long a[3][8]; LONG s; ULONG n = 0; int k; memset(&si, 0, sizeof si); si.cb = sizeof si; memset(a, 0, sizeof a); o_[0] = 0; CreateProcessW(NULL, c, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi); Sleep(200); s = NT(LONG, "NtQueryInformationProcess", HANDLE, int, void *, ULONG, ULONG *)(pi.hProcess, 88, a[0], 56, &n); SAY("alive: %lX length=%lu end %s flags=%lX", s, n, a[0][2] ? "set" : "0", (DWORD)a[0][6]); WaitForSingleObject(pi.hProcess, 5000);
        for (k = 1; k < 3; k++) { if (k == 2) Sleep(300); s = NT(LONG, "NtQueryInformationProcess", HANDLE, int, void *, ULONG, ULONG *)(pi.hProcess, 88, a[k], 56, &n); SAY(" | ended: %lX end %s flags=%lX", s, a[k][2] ? "set" : "0", (DWORD)a[k][6]); }
        { static const char *const fn[] = { "QueryInterruptTime", "QueryUnbiasedTime", "EndInterruptTime", "TimeSinceCreation", "Uptime", "SuspendedTime" }; for (k = 0; k < 6; k++) { unsigned long long d = (a[2][k] - a[1][k]) / 10000; SAY(" %s %s;", fn[k], a[2][k] == a[1][k] ? "unchanged" : d < 250 ? "a little more" : d < 600 ? "about 300 ms more" : "much more"); } SAY(" Uptime %s TimeSinceCreation", a[2][4] == a[2][3] ? "==" : a[2][4] < a[2][3] ? "<" : ">"); } put_row(); }
    for (i = 0; i < 3; i++) if (CASE("CreateTime.%s", i == 0 ? "self" : i == 1 ? "child" : "ended_child")) { PROCESS_INFORMATION pi; STARTUPINFOW si; WCHAR c[60] = L"cmd.exe /c ping -n 5 127.0.0.1 >nul"; union { BYTE b[2000]; ULONG u[500]; unsigned long long q[250]; } t; FILETIME ct, x, y, z; LONG s; ULONG n = 0; HANDLE p = GetCurrentProcess(); DWORD id = GetCurrentProcessId(); unsigned long long g, l = 0; static BYTE *b; BYTE *q; o_[0] = 0; if (i) { memset(&si, 0, sizeof si); si.cb = sizeof si; CreateProcessW(NULL, c, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi); p = pi.hProcess; id = pi.dwProcessId; Sleep(100); } if (i == 2) { TerminateProcess(p, 0); WaitForSingleObject(p, 2000); } GetProcessTimes(p, &ct, &x, &y, &z); g = (unsigned long long)ct.dwHighDateTime << 32 | ct.dwLowDateTime; memset(&t, 0, sizeof t); s = NT(LONG, "NtQueryInformationProcess", HANDLE, int, void *, ULONG, ULONG *)(p, 64, &t, sizeof t, &n); SAY("class 64: %lX HeaderSize=%lu CreateTime %s GetProcessTimes", s, t.u[0], t.q[2] == g ? "==" : "differs from"); if (t.q[2] != g) SAY(" by %lld", (long long)(t.q[2] - g));
        if (!b) b = VirtualAlloc(NULL, 0x400000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE); NT(LONG, "NtQuerySystemInformation", ULONG, void *, ULONG, ULONG *)(5, b, 0x400000, &n); for (q = b;; q += *(DWORD *)q) { if (*(ULONG_PTR *)(q + (PTR64 ? 0x50 : 0x44)) == id) l = *(unsigned long long *)(q + 0x20); if (!*(DWORD *)q) break; } SAY(" class 5: %s", !l ? "not in the list" : l == g ? "==" : "differs"); if (i == 1) TerminateProcess(p, 0); put_row(); }
    if (CASE("QueryWorkingSetEx")) { PSAPI_WORKING_SET_EX_INFORMATION w[5]; BYTE *m = VirtualAlloc(NULL, 0x3000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE); int k; static const char *const wn[] = { "KUSER_SHARED_DATA", "touched private page", "never touched", "ntdll code", "stack" }; m[0] = 1; memset(w, 0, sizeof w); w[0].VirtualAddress = (void *)0x7FFE0000; w[1].VirtualAddress = m; w[2].VirtualAddress = m + 0x2000; w[3].VirtualAddress = GET(g_nt, "NtClose"); w[4].VirtualAddress = &k; o_[0] = 0; SAY("%d", QueryWorkingSetEx(GetCurrentProcess(), w, sizeof w)); for (k = 0; k < 5; k++) { ULONG_PTR f = w[k].VirtualAttributes.Flags; SAY(" | %s: Valid=%lu ShareCount=%lu Win32Protection=%lX Shared=%lu Node=%lu Locked=%lu LargePage=%lu Priority=%lu rest=%lX", wn[k], (unsigned long)(f & 1), (unsigned long)(f >> 1 & 7), (unsigned long)(f >> 4 & 0x7FF), (unsigned long)(f >> 15 & 1), (unsigned long)(f >> 16 & 0x3F), (unsigned long)(f >> 22 & 1), (unsigned long)(f >> 23 & 1), (unsigned long)(f >> 24 & 7), (unsigned long)(f >> 27)); } put_row(); }
    if (CASE("bitmaps_of_the_PEB")) { BYTE *peb =
#ifdef _WIN64
        (BYTE *)__readgsqword(0x60);
#else
        (BYTE *)__readfsdword(0x30);
#endif
        static const struct { const char *n; int o; } f[] = { { "TlsBitmap", PTR64 ? 0x78 : 0x40 }, { "TlsExpansionBitmap", PTR64 ? 0x238 : 0x150 }, { "FlsBitmap", PTR64 ? 0x338 : 0x210 }, { "FastPebLock", PTR64 ? 0x38 : 0x1C }, { "Ldr", PTR64 ? 0x18 : 0xC } }; int k; o_[0] = 0; for (k = 0; k < 5; k++) { void **v = *(void ***)(peb + f[k].o); SAY(" | %s: %s", f[k].n, place(v)); if (v && k < 2) SAY(" size=%lu buffer: %s%s", *(ULONG *)v, place(v[1]), v[1] == (void *)(peb + (PTR64 ? 0x80 : 0x44)) ? " = the field of the PEB" : ""); } SAY(" | PEB: %s", place(peb)); put_row(); }
}
/* ==== rights: the same questions as administrator and as a normal user; lines "key TAB text" ==== */
static FILE *rf;
static void emit(const char *k) { fprintf(rf, "%s\t%s\n", k, o_); fflush(rf); o_[0] = 0; }
static void rights(void)
{
    static const WCHAR *const dir[] = { L"\\Driver", L"\\FileSystem", L"\\KernelObjects", L"\\Device", L"\\Security", L"\\Callback" }; UStr u; OAttr a; HANDLE h; LONG s; int i; char key[100]; static BYTE b[60000];
    for (i = 0; i < 6; i++) { ULONG ctx = 0, n = 0; int c = 0; o_[0] = 0; s = NT(LONG, "NtOpenDirectoryObject", HANDLE *, ULONG, OAttr *)(&h, 1, oattr(&a, &u, dir[i], NULL, 0x40, NULL)); SAY("open for query=%lX", s); if (!s) { s = NT(LONG, "NtQueryDirectoryObject", HANDLE, void *, ULONG, BOOLEAN, BOOLEAN, ULONG *, ULONG *)(h, b, sizeof b, FALSE, TRUE, &ctx, &n); SAY(" list=%lX", s); if (s >= 0) { UStr *e = (UStr *)b; SAY(":"); for (; e->Buffer; e += 2) { if (++c && i != 3 && strlen(o_) < 4500) SAY(" %.*ls", e->Length / 2, e->Buffer); } SAY(" count=%d", c); } CloseHandle(h); } snprintf(key, sizeof key, "directory.%ls", dir[i] + 1); emit(key); }
    for (i = 0; i < 4; i++) { static const ULONG ac[] = { 4, 1, 2, 0x20000 }; static const WCHAR *const sn[] = { L"\\Device\\PhysicalMemory" }; o_[0] = 0; s = NT(LONG, "NtOpenSection", HANDLE *, ULONG, OAttr *)(&h, ac[i], oattr(&a, &u, sn[0], NULL, 0x40, NULL)); SAY("%lX", s); snprintf(key, sizeof key, "NtOpenSection.PhysicalMemory.access_%lX", ac[i]); emit(key); }
    for (i = 0; i < 6; i++) { static const WCHAR *const vn[] = { L"\\\\.\\HarddiskVolume1", L"\\\\.\\HarddiskVolume2", L"\\\\.\\C:", L"\\\\.\\PhysicalDrive0", L"\\\\?\\GLOBALROOT\\Device\\HarddiskVolume1", L"\\\\.\\HarddiskVolume99" }; static const DWORD ac[] = { 0, GENERIC_READ, FILE_READ_ATTRIBUTES }; int k; o_[0] = 0; for (k = 0; k < 3; k++) { SetLastError(0); h = CreateFileW(vn[i], ac[k], 7, NULL, OPEN_EXISTING, 0, NULL); SAY(" access %lX: %s/%lu", ac[k], h == INVALID_HANDLE_VALUE ? "no" : "yes", GetLastError()); if (h != INVALID_HANDLE_VALUE) CloseHandle(h); } snprintf(key, sizeof key, "CreateFile.%ls", vn[i] + 4); emit(key); }
    for (i = 0; i < 4; i++) { static const WCHAR *const sv[] = { L"RpcSs", L"Winmgmt", L"EventLog", L"Spooler" }; static const DWORD ac[] = { SERVICE_QUERY_STATUS, SERVICE_START, SERVICE_STOP, SERVICE_CHANGE_CONFIG, DELETE, SERVICE_ALL_ACCESS }; int k; SC_HANDLE m = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT), x; o_[0] = 0; SAY("manager=%d", m != NULL); for (k = 0; k < 6; k++) { SetLastError(0); x = OpenServiceW(m, sv[i], ac[k]); SAY(" %lX: %s/%lu", ac[k], x ? "yes" : "no", x ? 0 : GetLastError()); if (x) CloseServiceHandle(x); } snprintf(key, sizeof key, "OpenService.%ls", sv[i]); emit(key); }
    for (i = 0; i < 2; i++) { static void *d[2000]; DWORD n = 0, l, z = 0, k; WCHAR w[MAX_PATH] = L""; BOOL ok; int p = privilege("SeDebugPrivilege", !i); o_[0] = 0; ok = EnumDeviceDrivers(d, sizeof d, &n); for (k = 0; k < n / sizeof *d; k++) if (!d[k]) z++; SAY("privilege change=%d EnumDeviceDrivers=%d drivers %s", p, ok, n / sizeof *d > 20 ? "many" : "few"); SAY(" addresses %s", z == n / sizeof *d ? "all 0" : z ? "some 0" : "not 0"); SetLastError(0); l = GetDeviceDriverBaseNameW(NULL, w, MAX_PATH); SAY(" name of NULL=%lu/%lu %ls", l, l ? 0 : GetLastError(), w); SetLastError(0); w[0] = 0; l = GetDeviceDriverBaseNameW(d[0], w, MAX_PATH); SAY(" name of the first=%lu/%lu %ls", l, l ? 0 : GetLastError(), w); emit(i ? "EnumDeviceDrivers.with_SeDebugPrivilege" : "EnumDeviceDrivers.without_SeDebugPrivilege"); }
    { HANDLE t[8]; static const char *const n[] = { "named event", "unnamed event", "file", "process", "thread", "key", "section named", "token" }; HKEY k; int j; WCHAR w[MAX_PATH]; GetModuleFileNameW(NULL, w, MAX_PATH); t[0] = CreateEventW(NULL, 0, 0, L"q1440secname"); t[1] = CreateEventW(NULL, 0, 0, NULL); t[2] = CreateFileW(w, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL); t[3] = OpenProcess(PROCESS_ALL_ACCESS, FALSE, GetCurrentProcessId()); t[4] = OpenThread(THREAD_ALL_ACCESS, FALSE, GetCurrentThreadId()); RegOpenKeyExW(HKEY_CURRENT_USER, L"Software", 0, KEY_READ, &k); t[5] = k; t[6] = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, 4, 0, 4096, L"q1440secmap"); OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &t[7]);
        o_[0] = 0; for (j = 0; j < 8; j++) { ULONG x[14] = { 0 }; s = NT(LONG, "NtQueryObject", HANDLE, ULONG, void *, ULONG, ULONG *)(t[j], 0, x, sizeof x, NULL); SAY(" | %s: %lX NameInfoSize=%s TypeInfoSize=%lu SecurityDescriptorSize=%lu PagedPool=%lu NonPagedPool=%lu CreationTime %s", n[j], s, j == 2 ? (x[9] ? "set" : "0") : "", x[10], x[11], x[4], x[5], x[12] | x[13] ? "set" : "0"); if (j != 2) SAY(" name=%lu", x[9]); } emit("NtQueryObject.class_0"); }
}
static void rows_of(const char *pre, const WCHAR *f) { static char l[7000]; FILE *h = _wfopen(f, L"rb"); while (h && fgets(l, sizeof l, h)) { char *t = strchr(l, '\t'); if (!t) continue; *t++ = 0; t[strcspn(t, "\r\n")] = 0; if (CASE("%s.%s", pre, l)) { o_[0] = 0; SAY("%s", t); put_row(); } } if (h) fclose(h); }
static void grp_rights(int arg)
{
    static const char *const cn[] = { "administrator", "normal_user" }; int i; (void)arg; everyone(g_dir);
    for (i = 0; i < 2; i++) { WCHAR p[MAX_PATH], me[MAX_PATH], c[3 * MAX_PATH]; HANDLE t, r = NULL; TOKEN_MANDATORY_LABEL l; PSID s = NULL, sy = NULL; STARTUPINFOW si; PROCESS_INFORMATION pi; DWORD e = 0, z = 0; BOOL ok; BYTE ub[200], ab[600]; TOKEN_DEFAULT_DACL dd; ACL *a = (ACL *)ab; SID_IDENTIFIER_AUTHORITY nt = { { 0, 0, 0, 0, 0, 5 } };
        GetModuleFileNameW(NULL, me, MAX_PATH); path_in(p, i ? L"sec1.exe" : L"sec0.exe"); CopyFileW(me, p, FALSE); wcscpy(me, p); path_in(p, i ? L"sec1.txt" : L"sec0.txt"); OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &t); memset(&si, 0, sizeof si); si.cb = sizeof si; si.lpDesktop = (WCHAR *)L"winsta0\\default"; _snwprintf(c, 3 * MAX_PATH, L"\"%ls\" sec_ \"%ls\"", me, p);
        if (!i) ok = CreateProcessW(NULL, c, NULL, NULL, FALSE, DETACHED_PROCESS, NULL, g_dir, &si, &pi);
        else { ok = CreateRestrictedToken(t, 4 | DISABLE_MAX_PRIVILEGE, 0, NULL, 0, NULL, 0, NULL, &r); GetTokenInformation(t, TokenUser, ub, sizeof ub, &z); AllocateAndInitializeSid(&nt, 1, 18, 0, 0, 0, 0, 0, 0, 0, &sy); InitializeAcl(a, sizeof ab, ACL_REVISION); AddAccessAllowedAce(a, ACL_REVISION, GENERIC_ALL, ((TOKEN_USER *)ub)->User.Sid); AddAccessAllowedAce(a, ACL_REVISION, GENERIC_ALL, sy); dd.DefaultDacl = a; ok = ok && SetTokenInformation(r, TokenDefaultDacl, &dd, sizeof dd); ConvertStringSidToSidA("S-1-16-8192", &s); l.Label.Sid = s; l.Label.Attributes = SE_GROUP_INTEGRITY; ok = ok && SetTokenInformation(r, TokenIntegrityLevel, &l, sizeof l + GetLengthSid(s)); ok = ok && CreateProcessAsUserW(r, NULL, c, NULL, NULL, FALSE, DETACHED_PROCESS, NULL, g_dir, &si, &pi); }
        e = ok ? 0 : GetLastError(); if (ok) { WaitForSingleObject(pi.hProcess, 9000); GetExitCodeProcess(pi.hProcess, &e); } if (CASE("%s.start", cn[i])) { o_[0] = 0; SAY("started=%d/%lX", ok, e); put_row(); } rows_of(cn[i], p); }
}
/* ==== close ==== */
static LONG CALLBACK cl_veh(EXCEPTION_POINTERS *x) { SAY(" {%08lX}", x->ExceptionRecord->ExceptionCode); return EXCEPTION_CONTINUE_EXECUTION; }
static void grp_close(int arg)
{
    static const struct { const char *n; LONG_PTR v; } v[] = { { "4", 4 }, { "1", 1 }, { "7FFFFFFC", 0x7FFFFFFC }, { "DEADBEEF", (LONG_PTR)(ULONG_PTR)0xDEADBEEFu }, { "FFFFFFFFDEADBEEF", (LONG)0xDEADBEEF }, { "FFF0", 0xFFF0 }, { "closed_before", 0 }, { "protected", 0 } }; int i, f; (void)arg;
    for (f = 0; f < 3; f++) for (i = 0; i < 8; i++) if (CASE("%s.%s", f == 0 ? "NtClose" : f == 1 ? "CloseHandle" : "NtClose_three_times", v[i].n)) { HANDLE h = (HANDLE)v[i].v; DWORD p = 3; int k; if (i > 5) { h = CreateEventW(NULL, 0, 0, NULL); if (i == 6) CloseHandle(h); else SetHandleInformation(h, 2, 2); } o_[0] = 0; SAY("policy=%d", SetProcessMitigationPolicy(ProcessStrictHandleCheckPolicy, &p, 4)); AddVectoredExceptionHandler(1, cl_veh); for (k = 0; k < (f == 2 ? 3 : 1); k++) { DWORD r = f == 1 ? (DWORD)CloseHandle(h) : (DWORD)NT(LONG, "NtClose", HANDLE)(h); SAY(" result=%lX", r); } put_row(); NEXT_PROCESS(); }
}
static const Group groups[] = { { "other", grp_other, 0, 0, 25000 }, { "back", grp_back, 0, 0, 15000 }, { "wait", grp_wait, 0, 0, 25000 }, { "rights", grp_rights, 0, 0, 30000 }, { "close", grp_close, 0, 0, 12000 } };
int main(int argc, char **argv) { (void)grp_env; (void)guarded; (void)sv_run; if (argc == 3 && !strcmp(argv[1], "sec_")) { g_nt = GetModuleHandleW(L"ntdll.dll"); g_k32 = GetModuleHandleW(L"kernel32.dll"); rf = fopen(argv[2], "wb"); if (!rf) return 3; seh_init(); rights(); fclose(rf); return 0; } return frame_main(argc, argv, groups, 5, "q1440secview"); }
