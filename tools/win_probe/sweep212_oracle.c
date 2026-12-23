/*
 * sweep212_oracle.c - suite "q1440rest" (and "q1440time" as sweep214): what is left of question 224 and of the hunt-7 questions.
 *   dpi      a program that is DPI aware by manifest or by API at the largest scale that the display allows
 *   wmchar   WM_CHAR from SendMessageW to an ANSI procedure under a Japanese keyboard layout with code page 1252
 *   tpgroup  CloseThreadpoolCleanupGroupMembers: for which members is the cancel callback called
 *   limited  VirtualQueryEx, GetProcessMitigationPolicy, GetModuleFileNameExW by the access of the process handle
 *   queue    CreateTimerQueueTimer with WT_EXECUTEINTIMERTHREAD: threads and overlaps
 *   periodic a thread pool timer and timeSetEvent whose callback takes longer than the period
 *   settimer the period of SetTimer
 *   absolute an absolute timer against the clock that the program reads; time() against the precise clock; the clock of NTFS
 *   tz       _localtime64, _mktime64 and script dates in Vienna, New York and Tokyo (changes the time zone of the machine)
 *   lang     VerLanguageNameW; Japanese and Chinese font names on an English system
 *   wmi      the property names of seven WMI classes
 * Frame and output: see q1440.h.
 */
#define COBJMACROS
#include "q1440.h"
#include <psapi.h>
#include <mmsystem.h>
#include <time.h>
#include <ole2.h>
#include <oleauto.h>
#include <wbemidl.h>
#ifdef _MSC_VER
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "psapi.lib")
#pragma comment(lib, "winmm.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "advapi32.lib")
#endif
#define SAY(...) snprintf(o + strlen(o), sizeof o - strlen(o), __VA_ARGS__)
static int throwaway(void) { char v[8] = ""; if (GetEnvironmentVariableA("GITHUB_ACTIONS", v, 8) && !strcmp(v, "true")) return 1; return GetEnvironmentVariableA("Q1440_THROWAWAY", v, 8) && !strcmp(v, "1"); }
static LONGLONG qpc_us(void) { LARGE_INTEGER c, f; QueryPerformanceCounter(&c); QueryPerformanceFrequency(&f); return (LONGLONG)((double)c.QuadPart * 1e6 / (double)f.QuadPart); }

/* ==== 224, a manifest at more than 100 % ==== */
typedef struct { DISPLAYCONFIG_DEVICE_INFO_HEADER h; int lo, cur, hi; } DpiGet;       /* the display settings page uses these two requests */
typedef struct { DISPLAYCONFIG_DEVICE_INFO_HEADER h; int rel; } DpiSet;
static int dpi_path(DISPLAYCONFIG_PATH_INFO *p) { static DISPLAYCONFIG_PATH_INFO a[16]; static DISPLAYCONFIG_MODE_INFO m[32]; UINT32 n = 16, k = 32; if (QueryDisplayConfig(QDC_ONLY_ACTIVE_PATHS, &n, a, &k, m, NULL) || !n) return 0; *p = a[0]; return 1; }
static int dpi_range(DpiGet *g) { DISPLAYCONFIG_PATH_INFO p; if (!dpi_path(&p)) return 0; memset(g, 0, sizeof *g); g->h.type = (DISPLAYCONFIG_DEVICE_INFO_TYPE)-3; g->h.size = sizeof *g; g->h.adapterId = p.sourceInfo.adapterId; g->h.id = p.sourceInfo.id; return DisplayConfigGetDeviceInfo(&g->h) == 0; }
static LONG dpi_set(int rel) { DISPLAYCONFIG_PATH_INFO p; DpiSet s; if (!dpi_path(&p)) return -1; memset(&s, 0, sizeof s); s.h.type = (DISPLAYCONFIG_DEVICE_INFO_TYPE)-4; s.h.size = sizeof s; s.h.adapterId = p.sourceInfo.adapterId; s.h.id = p.sourceInfo.id; s.rel = rel; return DisplayConfigSetDeviceInfo(&s.h); }
static BOOL CALLBACK one_mon(HMONITOR m, HDC d, RECT *r, LPARAM p) { (void)m; (void)d; *(RECT *)p = *r; return FALSE; }
static const char *const an[] = { "none", "manifest.dpiAware_true", "manifest.dpiAware_true-pm", "manifest.dpiAware_per_monitor", "manifest.dpiAwareness_PerMonitor", "manifest.dpiAwareness_PerMonitorV2", "manifest.dpiAwareness_unaware", "api.SYSTEM_AWARE", "api.PER_MONITOR_AWARE", "api.PER_MONITOR_AWARE_V2", "api.UNAWARE" };
static int dpi_child(int k)          /* the exit code is not used; the text goes to the standard output */
{
    PF(BOOL, (WINAPI *setc))(HANDLE) = GET(GetModuleHandleW(L"user32.dll"), "SetProcessDpiAwarenessContext"); PF(HANDLE, (WINAPI *getc_))(void) = GET(GetModuleHandleW(L"user32.dll"), "GetThreadDpiAwarenessContext"); PF(int, (WINAPI *aw))(HANDLE) = GET(GetModuleHandleW(L"user32.dll"), "GetAwarenessFromDpiAwarenessContext"); PF(UINT, (WINAPI *sys))(void) = GET(GetModuleHandleW(L"user32.dll"), "GetDpiForSystem"); PF(UINT, (WINAPI *win))(HWND) = GET(GetModuleHandleW(L"user32.dll"), "GetDpiForWindow"); PF(BOOL, (WINAPI *eq))(HANDLE, HANDLE) = GET(GetModuleHandleW(L"user32.dll"), "AreDpiAwarenessContextsEqual");
    char o[900] = ""; HDC d; RECT r = { 0, 0, 0, 0 }, c = { 0, 0, 0, 0 }; DEVMODEW dm; HWND h; DWORD n; if (k >= 7 && setc) SAY("set=%d ", setc((HANDLE)(LONG_PTR)(k == 7 ? -2 : k == 8 ? -3 : k == 9 ? -4 : -1)));
    if (getc_) SAY("awareness=%d%s ", aw(getc_()), eq(getc_(), (HANDLE)(LONG_PTR)-4) ? "_V2" : "");
    SAY("SM_CXSCREEN=%dx%d ", GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN)); EnumDisplayMonitors(NULL, NULL, one_mon, (LPARAM)&r); SAY("monitor=%ldx%ld ", r.right - r.left, r.bottom - r.top);
    memset(&dm, 0, sizeof dm); dm.dmSize = sizeof dm; EnumDisplaySettingsW(NULL, ENUM_CURRENT_SETTINGS, &dm); SAY("mode=%lux%lu ", dm.dmPelsWidth, dm.dmPelsHeight); d = GetDC(NULL); SAY("HORZRES=%d DESKTOPHORZRES=%d LOGPIXELSX=%d ", GetDeviceCaps(d, HORZRES), GetDeviceCaps(d, 118), GetDeviceCaps(d, LOGPIXELSX)); ReleaseDC(NULL, d);
    h = CreateWindowExW(0, L"STATIC", L"", WS_POPUP, 0, 0, 640, 480, NULL, NULL, NULL, NULL); GetClientRect(h, &c); if (sys) SAY("GetDpiForSystem=%u GetDpiForWindow=%u client_of_640x480=%ldx%ld", sys(), win(h), c.right, c.bottom);
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), o, (DWORD)strlen(o), &n, NULL); return 0;
}
static void grp_dpi(int arg)
{
    static const char *const el[] = { NULL, "<dpiAware xmlns=\"http://schemas.microsoft.com/SMI/2005/WindowsSettings\">true</dpiAware>", "<dpiAware xmlns=\"http://schemas.microsoft.com/SMI/2005/WindowsSettings\">true/pm</dpiAware>", "<dpiAware xmlns=\"http://schemas.microsoft.com/SMI/2005/WindowsSettings\">per monitor</dpiAware>", "<dpiAwareness xmlns=\"http://schemas.microsoft.com/SMI/2016/WindowsSettings\">PerMonitor</dpiAwareness>", "<dpiAwareness xmlns=\"http://schemas.microsoft.com/SMI/2016/WindowsSettings\">PerMonitorV2</dpiAwareness>", "<dpiAwareness xmlns=\"http://schemas.microsoft.com/SMI/2016/WindowsSettings\">unaware</dpiAwareness>" };
    static DpiGet g; int pass, k, have; DEVMODEW dm, best, old; DWORD i; (void)arg;
    memset(&old, 0, sizeof old); old.dmSize = sizeof old; EnumDisplaySettingsW(NULL, ENUM_CURRENT_SETTINGS, &old); best = old; memset(&dm, 0, sizeof dm); dm.dmSize = sizeof dm; for (i = 0; EnumDisplaySettingsW(NULL, i, &dm); i++) if (dm.dmPelsWidth * dm.dmPelsHeight > best.dmPelsWidth * best.dmPelsHeight && dm.dmBitsPerPel == 32) best = dm;
    have = dpi_range(&g); INFO("display", "modes=%lu largest=%lux%lu now=%lux%lu scale_steps=%s%d..%d now_%d", i, best.dmPelsWidth, best.dmPelsHeight, old.dmPelsWidth, old.dmPelsHeight, have ? "" : "unknown_", g.lo, g.hi, g.cur);
    if (!throwaway()) return;
    for (pass = 0; pass < 2; pass++) for (k = 0; k < 11; k++) if (CASE("%s.%s", pass ? "largest_scale" : "as_it_is", an[k])) {
        WCHAR exe[MAX_PATH], mf[MAX_PATH + 12], c[MAX_PATH + 40]; char m[700], out[900] = "", o[1200] = ""; HANDLE h, rd, wr; DWORD n = 0; SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE }; STARTUPINFOW si; PROCESS_INFORMATION pi; LONG rs = 0, rm = 0;
        _snwprintf(c, 30, L"dpi%d_%d.exe", pass, k); path_in(exe, c); { WCHAR own[MAX_PATH]; GetModuleFileNameW(NULL, own, MAX_PATH); CopyFileW(own, exe, FALSE); } _snwprintf(mf, MAX_PATH + 12, L"%ls.manifest", exe);
        if (k < 7 && el[k]) { snprintf(m, sizeof m, "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\"><application xmlns=\"urn:schemas-microsoft-com:asm.v3\"><windowsSettings>%s</windowsSettings></application></assembly>", el[k]); h = CreateFileW(mf, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); WriteFile(h, m, (DWORD)strlen(m), &n, NULL); CloseHandle(h); }
        if (pass) { rm = ChangeDisplaySettingsW(&best, 0); Sleep(300); have = dpi_range(&g); rs = have ? dpi_set(g.hi) : -1; Sleep(500); }
        CreatePipe(&rd, &wr, &sa, 0); SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0); memset(&si, 0, sizeof si); si.cb = sizeof si; si.dwFlags = STARTF_USESTDHANDLES; si.hStdOutput = wr; _snwprintf(c, MAX_PATH + 40, L"\"%ls\" dpichild %d", exe, k);
        CALL(CreateProcessW(NULL, c, NULL, NULL, TRUE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)); CloseHandle(wr); if (g_ret) { ReadFile(rd, out, sizeof out - 1, &n, NULL); if (WaitForSingleObject(pi.hProcess, 4000)) TerminateProcess(pi.hProcess, 1); CloseHandle(pi.hProcess); } CloseHandle(rd);
        if (pass) { SAY("mode_change=%ld scale_change=%ld step=%d ", rm, rs, g.hi); if (have) dpi_set(0 > g.lo ? 0 : g.lo); ChangeDisplaySettingsW(NULL, 0); } SAY("%s", out); ROW("%s", o); DeleteFileW(exe); DeleteFileW(mf);
    }
}
/* ==== 224, WM_CHAR ==== */
static char w_got[200];
static LRESULT CALLBACK w_proc(HWND h, UINT m, WPARAM a, LPARAM b) { if (m == WM_CHAR) sprintf(w_got + strlen(w_got), "%llX ", (unsigned long long)a); return DefWindowProcA(h, m, a, b); }
static void grp_wmchar(int arg)
{
    static const WCHAR ch[] = { 0x20AC, 0x3042, 0xE9, 0x41, 0xFF71 }; static const WCHAR *const ln[] = { NULL, L"00000411", L"00000409" }; int l, i, way; WNDCLASSA c; HWND h; (void)arg; memset(&c, 0, sizeof c); c.lpfnWndProc = w_proc; c.hInstance = GetModuleHandleA(NULL); c.lpszClassName = "q1440wc"; RegisterClassA(&c); h = CreateWindowExA(0, "q1440wc", "", WS_OVERLAPPED, 0, 0, 10, 10, NULL, NULL, c.hInstance, NULL);
    for (l = 0; l < 3; l++) { HKL k = ln[l] ? LoadKeyboardLayoutW(ln[l], KLF_ACTIVATE | KLF_NOTELLSHELL) : NULL; if (k) ActivateKeyboardLayout(k, 0); for (way = 0; way < 2; way++) for (i = 0; i < 5; i++) if (CASE("%s.%s.U+%04X", l == 0 ? "layout_as_it_is" : l == 1 ? "layout_0411" : "layout_0409", way ? "PostMessageW_and_DispatchMessageA" : "SendMessageW", ch[i])) { w_got[0] = 0; if (way) { MSG m; PostMessageW(h, WM_CHAR, ch[i], 1); while (PeekMessageA(&m, h, 0, 0, PM_REMOVE)) DispatchMessageA(&m); g_ret = 0; g_exc = 0; g_err = SEED; } else CALL(SendMessageW(h, WM_CHAR, ch[i], 1)); ROW("procedure_got=%s GetACP=%u layout=%04X", w_got[0] ? w_got : "nothing ", GetACP(), LOWORD(GetKeyboardLayout(0))); } }
}

/* ==== hunt7-logic 1 ==== */
static volatile LONG t_ran, t_cancel; static void *volatile t_obj; static HANDLE t_go;
static void CALLBACK cb_cancel(void *obj, void *ctx) { (void)ctx; t_obj = obj; InterlockedIncrement(&t_cancel); }
static void CALLBACK cb_block(PTP_CALLBACK_INSTANCE i, void *c) { (void)i; (void)c; WaitForSingleObject(t_go, 3000); }
static void CALLBACK cb_simple(PTP_CALLBACK_INSTANCE i, void *c) { (void)i; (void)c; InterlockedIncrement(&t_ran); }
static void CALLBACK cb_work(PTP_CALLBACK_INSTANCE i, void *c, PTP_WORK w) { (void)i; (void)c; (void)w; InterlockedIncrement(&t_ran); }
static void CALLBACK cb_timer(PTP_CALLBACK_INSTANCE i, void *c, PTP_TIMER w) { (void)i; (void)c; (void)w; InterlockedIncrement(&t_ran); }
static void CALLBACK cb_wait(PTP_CALLBACK_INSTANCE i, void *c, PTP_WAIT w, TP_WAIT_RESULT r) { (void)i; (void)c; (void)w; (void)r; InterlockedIncrement(&t_ran); }
static void CALLBACK cb_io(PTP_CALLBACK_INSTANCE i, void *c, void *ov, ULONG e, ULONG_PTR n, PTP_IO io) { (void)i; (void)c; (void)ov; (void)e; (void)n; (void)io; InterlockedIncrement(&t_ran); }
static DWORD WINAPI let_go(void *p) { Sleep((DWORD)(ULONG_PTR)p); SetEvent(t_go); return 0; }
static void grp_tpgroup(int arg)
{
    static const char *const kn[] = { "work", "wait", "timer", "io", "TrySubmitThreadpoolCallback" }, *const sn[] = { "never_used", "callback_ran", "waiting_for_its_event_or_time", "queued_behind_another" }; int k, s, c; (void)arg;
    for (k = 0; k < 5; k++) for (s = 0; s < 4; s++) for (c = 0; c < 2; c++) {
        TP_CALLBACK_ENVIRON env, own; PTP_POOL pool; PTP_CLEANUP_GROUP g; void *ob = NULL; HANDLE ev, rd = NULL, wr = NULL, t; FILETIME due; LARGE_INTEGER li; OVERLAPPED ov; char b[8]; DWORD n; int ran; WCHAR pn[60];
        if ((k == 4 && (s == 0 || s == 2)) || (k == 0 && s == 2)) continue;
        if (!CASE("%s.%s.fCancelPendingCallbacks_%s", kn[k], sn[s], c ? "TRUE" : "FALSE")) continue;
        t_ran = t_cancel = 0; t_obj = NULL; t_go = CreateEventW(NULL, TRUE, FALSE, NULL); ev = CreateEventW(NULL, TRUE, FALSE, NULL); pool = CreateThreadpool(NULL); SetThreadpoolThreadMaximum(pool, 1); SetThreadpoolThreadMinimum(pool, 1); g = CreateThreadpoolCleanupGroup(); InitializeThreadpoolEnvironment(&env); SetThreadpoolCallbackPool(&env, pool); InitializeThreadpoolEnvironment(&own); SetThreadpoolCallbackPool(&own, pool); SetThreadpoolCallbackCleanupGroup(&env, g, cb_cancel);
        if (s == 3) { TrySubmitThreadpoolCallback(cb_block, NULL, &own); Sleep(30); }
        memset(&ov, 0, sizeof ov);
        if (k == 0) { ob = CreateThreadpoolWork(cb_work, NULL, &env); if (s) SubmitThreadpoolWork(ob); }
        else if (k == 1) { ob = CreateThreadpoolWait(cb_wait, NULL, &env); if (s) SetThreadpoolWait(ob, ev, NULL); if (s == 1 || s == 3) SetEvent(ev); }
        else if (k == 2) { ob = CreateThreadpoolTimer(cb_timer, NULL, &env); li.QuadPart = s == 2 ? -600000000LL : -10000LL; due.dwLowDateTime = li.LowPart; due.dwHighDateTime = (DWORD)li.HighPart; if (s) SetThreadpoolTimer(ob, &due, 0, 0); }
        else if (k == 3) { _snwprintf(pn, 60, L"\\\\.\\pipe\\q1440tp_%lu_%d", GetCurrentProcessId(), s * 2 + c); rd = CreateNamedPipeW(pn, PIPE_ACCESS_INBOUND | FILE_FLAG_OVERLAPPED, 0, 1, 100, 100, 0, NULL); wr = CreateFileW(pn, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL); ob = CreateThreadpoolIo(rd, (PTP_WIN32_IO_CALLBACK)cb_io, NULL, &env); if (s && ob) { StartThreadpoolIo(ob); ReadFile(rd, b, 4, NULL, &ov); if (s == 1 || s == 3) WriteFile(wr, "abcd", 4, &n, NULL); } }
        else TrySubmitThreadpoolCallback(cb_simple, NULL, &env);
        Sleep(s == 1 ? 80 : 40); ran = t_ran; if (k == 3 && s == 2) { CancelIoEx(rd, NULL); }
        t = CreateThread(NULL, 0, let_go, (void *)(ULONG_PTR)150, 0, NULL); CALL((CloseThreadpoolCleanupGroupMembers(g, c, (void *)0x77), 0)); { DWORD e = g_err, x = g_exc; WaitForSingleObject(t, 2000); CloseHandle(t); Sleep(20); g_ret = t_cancel; g_err = e; g_exc = x; }
        ROW("cancel_calls=%ld object=%s callbacks_before=%d callbacks_after=%ld", t_cancel, !t_cancel ? "-" : !t_obj ? "NULL" : t_obj == ob ? "the_member" : "another", ran, t_ran - ran); NEXT_PROCESS();
    }
}
/* ==== hunt7-logic 2 ==== */
static void grp_limited(int arg)
{
    static const struct { const char *n; DWORD a; } ac[] = { { "QUERY_LIMITED", 0x1000 }, { "QUERY_INFORMATION", 0x400 }, { "VM_READ", 0x10 }, { "QUERY_LIMITED-VM_READ", 0x1010 }, { "QUERY_INFORMATION-VM_READ", 0x410 }, { "SYNCHRONIZE", 0x100000 } }; static const char *const fn[] = { "VirtualQueryEx", "GetProcessMitigationPolicy.ASLR", "GetProcessMitigationPolicy.DEP", "GetModuleFileNameExW.NULL_module", "GetModuleBaseNameW.NULL_module", "GetProcessImageFileNameW", "QueryFullProcessImageNameW", "GetProcessMemoryInfo", "GetProcessHandleCount", "EnumProcessModules", "GetProcessId", "GetExitCodeProcess", "GetPriorityClass", "ReadProcessMemory" }; int f, a; STARTUPINFOW si; PROCESS_INFORMATION pi; WCHAR c[] = L"cmd.exe /c ping -n 30 127.0.0.1"; (void)arg;
    memset(&si, 0, sizeof si); si.cb = sizeof si; if (!CreateProcessW(NULL, c, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) { INFO("process", "missing"); return; } Sleep(200);
    for (f = 0; f < 14; f++) for (a = 0; a < 6; a++) if (CASE("%s.%s", fn[f], ac[a].n)) {
        HANDLE h = OpenProcess(ac[a].a, FALSE, pi.dwProcessId); MEMORY_BASIC_INFORMATION mi; PF(BOOL, (WINAPI *mp))(HANDLE, int, void *, SIZE_T) = GET(g_k32, "GetProcessMitigationPolicy"); DWORD v[4]; WCHAR w[MAX_PATH]; DWORD n = MAX_PATH; PROCESS_MEMORY_COUNTERS pm; HMODULE m[4]; BYTE b[4]; if (!h) { g_ret = 0; g_err = GetLastError(); g_exc = 0; ROW("OpenProcess_failed"); continue; }
        switch (f) { case 0: CALL(VirtualQueryEx(h, (void *)(ULONG_PTR)0x7FFE0000, &mi, sizeof mi)); g_ret = g_ret != 0; break; case 1: case 2: CALL(mp(h, f == 1 ? 1 : 0, v, f == 1 ? 4 : 8)); break; case 3: CALL(GetModuleFileNameExW(h, NULL, w, MAX_PATH)); g_ret = g_ret != 0; break; case 4: CALL(GetModuleBaseNameW(h, NULL, w, MAX_PATH)); g_ret = g_ret != 0; break; case 5: CALL(GetProcessImageFileNameW(h, w, MAX_PATH)); g_ret = g_ret != 0; break; case 6: CALL(QueryFullProcessImageNameW(h, 0, w, &n)); break;
        case 7: CALL(GetProcessMemoryInfo(h, &pm, sizeof pm)); break; case 8: CALL(GetProcessHandleCount(h, &n)); break; case 9: CALL(EnumProcessModules(h, m, sizeof m, &n)); break; case 10: CALL(GetProcessId(h)); g_ret = g_ret != 0; break; case 11: CALL(GetExitCodeProcess(h, &n)); break; case 12: CALL(GetPriorityClass(h)); break; default: CALL(ReadProcessMemory(h, (void *)(ULONG_PTR)0x7FFE0000, b, 4, NULL)); }
        ROW("-"); CloseHandle(h);
    }
    TerminateProcess(pi.hProcess, 0); CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
}
/* ==== hunt7-time 2, 11, 12, 7 ==== */
static volatile LONG q_in, q_over, q_n; static DWORD q_tid[8]; static volatile LONG q_nt; static DWORD q_ms; static LONGLONG q_at[400];
static void busy_call(void) { DWORD id = GetCurrentThreadId(); LONG i, n = InterlockedIncrement(&q_n); if (n <= 400) q_at[n - 1] = qpc_us(); if (InterlockedIncrement(&q_in) > 1) InterlockedIncrement(&q_over); for (i = 0; i < q_nt && i < 8 && q_tid[i] != id; i++) { } if (i == q_nt && i < 8) q_tid[InterlockedIncrement(&q_nt) - 1] = id; Sleep(q_ms); InterlockedDecrement(&q_in); }
static void CALLBACK cb_queue(void *p, BOOLEAN t) { (void)p; (void)t; busy_call(); }
static void CALLBACK cb_pool(PTP_CALLBACK_INSTANCE i, void *c, PTP_TIMER t) { (void)i; (void)c; (void)t; busy_call(); }
static void CALLBACK cb_mm(UINT id, UINT m, DWORD_PTR u, DWORD_PTR a, DWORD_PTR b) { static volatile LONG first; (void)id; (void)m; (void)u; (void)a; (void)b; q_ms = InterlockedExchange(&first, 1) ? 0 : q_ms; busy_call(); }
static void q_zero(DWORD ms) { q_in = q_over = q_n = q_nt = 0; q_ms = ms; memset(q_at, 0, sizeof q_at); }
static void grp_queue(int arg)
{
    static const struct { const char *n; ULONG fl; int queues; } c[] = { { "EXECUTEINTIMERTHREAD.two_timers_in_one_queue", WT_EXECUTEINTIMERTHREAD, 1 }, { "EXECUTEINTIMERTHREAD.two_queues", WT_EXECUTEINTIMERTHREAD, 2 }, { "EXECUTEDEFAULT.two_timers_in_one_queue", WT_EXECUTEDEFAULT, 1 }, { "EXECUTELONGFUNCTION.two_timers_in_one_queue", WT_EXECUTELONGFUNCTION, 1 } }; int i; (void)arg;
    for (i = 0; i < 4; i++) if (CASE("%s", c[i].n)) { HANDLE q[2], t[2]; LONG n; q[0] = CreateTimerQueue(); q[1] = c[i].queues == 2 ? CreateTimerQueue() : q[0]; q_zero(40); CreateTimerQueueTimer(&t[0], q[0], cb_queue, NULL, 10, 20, c[i].fl); CreateTimerQueueTimer(&t[1], q[1], cb_queue, NULL, 10, 20, c[i].fl); Sleep(600); DeleteTimerQueueEx(q[0], INVALID_HANDLE_VALUE); if (q[1] != q[0]) DeleteTimerQueueEx(q[1], INVALID_HANDLE_VALUE); n = q_n; Sleep(100); g_ret = q_nt; g_err = SEED; g_exc = 0; ROW("threads=%s overlaps=%s calls_in_600_ms=%s after_the_end=%ld", q_nt == 1 ? "1" : q_nt == 2 ? "2" : "more", q_over ? "yes" : "no", n <= 16 ? "up_to_16" : n <= 32 ? "17_to_32" : "more_than_32", q_n - n); }
}
static void grp_periodic(int arg)
{
    int i; (void)arg;
    if (CASE("SetThreadpoolTimer.period_10.callback_300_ms.one_thread")) { PTP_POOL p = CreateThreadpool(NULL); TP_CALLBACK_ENVIRON e; PTP_TIMER t; LARGE_INTEGER li; FILETIME d; LONG n, m; SetThreadpoolThreadMaximum(p, 1); SetThreadpoolThreadMinimum(p, 1); InitializeThreadpoolEnvironment(&e); SetThreadpoolCallbackPool(&e, p); q_zero(300); t = CreateThreadpoolTimer(cb_pool, NULL, &e); li.QuadPart = -10000; d.dwLowDateTime = li.LowPart; d.dwHighDateTime = (DWORD)li.HighPart; SetThreadpoolTimer(t, &d, 10, 0); Sleep(200); q_ms = 0; Sleep(230); n = q_n; SetThreadpoolTimer(t, NULL, 0, 0); m = q_n; Sleep(300); g_ret = 0; g_err = SEED; g_exc = 0; ROW("calls_in_430_ms=%ld calls_after_the_stop=%ld", n, q_n - m); NEXT_PROCESS(); }
    if (CASE("SetThreadpoolTimer.period_10.callback_300_ms.one_thread.stopped_inside")) { PTP_POOL p = CreateThreadpool(NULL); TP_CALLBACK_ENVIRON e; PTP_TIMER t; LARGE_INTEGER li; FILETIME d; LONG m; SetThreadpoolThreadMaximum(p, 1); SetThreadpoolThreadMinimum(p, 1); InitializeThreadpoolEnvironment(&e); SetThreadpoolCallbackPool(&e, p); q_zero(300); t = CreateThreadpoolTimer(cb_pool, NULL, &e); li.QuadPart = -10000; d.dwLowDateTime = li.LowPart; d.dwHighDateTime = (DWORD)li.HighPart; SetThreadpoolTimer(t, &d, 10, 0); Sleep(200); q_ms = 0; SetThreadpoolTimer(t, NULL, 0, 0); m = q_n; Sleep(400); g_ret = 0; g_err = SEED; g_exc = 0; ROW("calls_before=%ld calls_after_the_stop=%ld", m, q_n - m); NEXT_PROCESS(); }
    for (i = 0; i < 2; i++) if (CASE("timeSetEvent.period_%d.first_callback_40_ms", i ? 10 : 5)) { UINT id; LONG n, k, near_ = 0; q_zero(40); timeBeginPeriod(1); id = timeSetEvent(i ? 10 : 5, 0, cb_mm, 0, TIME_PERIODIC | TIME_KILL_SYNCHRONOUS); Sleep(200); timeKillEvent(id); timeEndPeriod(1); n = q_n > 400 ? 400 : q_n; for (k = 1; k < n; k++) if (q_at[k] - q_at[0] < 43000) near_++; g_ret = 0; g_err = SEED; g_exc = 0; ROW("calls_in_200_ms=%ld calls_within_3_ms_after_the_long_one=%ld threads=%ld overlaps=%s", n, near_, q_nt, q_over ? "yes" : "no"); NEXT_PROCESS(); }
}
static void grp_settimer(int arg)
{
    static const UINT per[] = { 1, 10, 16, 33, 100 }; int i, w, b; (void)arg;
    for (b = 0; b < 2; b++) for (w = 0; w < 2; w++) for (i = 0; i < 5; i++) if (CASE("SetTimer_%u.%s.%s", per[i], w ? "5_ms_of_work_per_tick" : "idle", b ? "timeBeginPeriod_1" : "default_resolution")) {
        LONGLONG at[60] = { 0 }, t0; int n = 0, want = per[i] > 50 ? 6 : 24; UINT_PTR id; MSG m; LONGLONG gap = 0, after = 0; if (b) timeBeginPeriod(1); t0 = qpc_us(); id = SetTimer(NULL, 0, per[i], NULL);
        while (n < want && GetMessageW(&m, NULL, 0, 0)) if (m.message == WM_TIMER) { at[n++] = qpc_us(); if (w) Sleep(5); }
        Sleep(100 + per[i] * 2); gap = qpc_us(); while (after < 2 && GetMessageW(&m, NULL, 0, 0)) if (m.message == WM_TIMER) { if (after == 0) at[50] = qpc_us(); else at[51] = qpc_us(); after++; } KillTimer(NULL, id); if (b) timeEndPeriod(1);
        g_ret = 0; g_err = SEED; g_exc = 0; ROW("first=%.1f_ms mean=%.2f_ms after_a_pause: first=%.1f_ms second=%.1f_ms", (double)(at[0] - t0) / 1000, (double)(at[n - 1] - at[0]) / 1000 / (n - 1), (double)(at[50] - gap) / 1000, (double)(at[51] - at[50]) / 1000);
    }
}
/* ==== hunt7-time 1, 3, 9 ==== */
static LONGLONG ft_of(const FILETIME *f) { return (LONGLONG)((ULONGLONG)f->dwHighDateTime << 32 | f->dwLowDateTime); }
static LONGLONG coarse(void) { FILETIME f; GetSystemTimeAsFileTime(&f); return ft_of(&f); }
static LONGLONG precise(void) { FILETIME f; PF(void, (WINAPI *g))(FILETIME *) = GET(g_k32, "GetSystemTimePreciseAsFileTime"); g(&f); return ft_of(&f); }
static HANDLE a_ev; static void CALLBACK cb_abs(PTP_CALLBACK_INSTANCE i, void *c, PTP_TIMER t) { (void)i; (void)t; *(LONGLONG *)c = coarse(); SetEvent(a_ev); }
static void grp_absolute(int arg)
{
    int i; (void)arg;
    if (CASE("SetWaitableTimer.absolute_3_ms.60_times")) { HANDLE t = CreateWaitableTimerW(NULL, FALSE, NULL); int early = 0, pearly = 0; LONGLONG worst = 0; for (i = 0; i < 60; i++) { LARGE_INTEGER d; LONGLONG n, p; d.QuadPart = coarse() + 30000; SetWaitableTimer(t, &d, 0, NULL, NULL, FALSE); WaitForSingleObject(t, 1000); p = precise(); n = coarse(); if (n < d.QuadPart) { early++; if (d.QuadPart - n > worst) worst = d.QuadPart - n; } if (p < d.QuadPart) pearly++; } g_ret = early; g_err = SEED; g_exc = 0; ROW("GetSystemTimeAsFileTime_before_the_due_time=%d precise_before_it=%d", early, pearly); }
    if (CASE("SetThreadpoolTimer.absolute_3_ms.60_times")) { PTP_TIMER t; LONGLONG seen = 0; int early = 0; a_ev = CreateEventW(NULL, FALSE, FALSE, NULL); t = CreateThreadpoolTimer(cb_abs, &seen, NULL); for (i = 0; i < 60; i++) { LONGLONG d = coarse() + 30000; FILETIME f; f.dwLowDateTime = (DWORD)d; f.dwHighDateTime = (DWORD)(d >> 32); SetThreadpoolTimer(t, &f, 0, 0); WaitForSingleObject(a_ev, 1000); if (seen < d) early++; } g_ret = early; g_err = SEED; g_exc = 0; ROW("GetSystemTimeAsFileTime_before_the_due_time=%d", early); }
    if (CASE("Sleep_3.QueryInterruptTime.60_times")) { PF(void, (WINAPI *qi))(ULONGLONG *) = GET(LoadLibraryW(L"kernelbase.dll"), "QueryInterruptTime"); int shorter = 0; if (!qi) SKIPROW("no_export"); else { for (i = 0; i < 60; i++) { ULONGLONG a, b; qi(&a); Sleep(3); qi(&b); if (b - a < 30000) shorter++; } g_ret = shorter; g_err = SEED; g_exc = 0; ROW("less_than_3_ms=%d", shorter); } }
    if (CASE("NTFS_times.100_files")) { int older = 0, polder = 0, wolder = 0, newer = 0, onc = 0; for (i = 0; i < 100; i++) { WCHAR p[MAX_PATH], n[20]; LONGLONG c0, p0, p1, cr, wr; HANDLE h; DWORD k; FILETIME a, b; _snwprintf(n, 20, L"nt%d", i); path_in(p, n); c0 = coarse(); p0 = precise(); h = CreateFileW(p, GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL); WriteFile(h, "x", 1, &k, NULL); CloseHandle(h); p1 = precise(); h = CreateFileW(p, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL); GetFileTime(h, &a, NULL, &b); CloseHandle(h); DeleteFileW(p); cr = ft_of(&a); wr = ft_of(&b); older += cr < c0; polder += cr < p0; wolder += wr < p0; newer += cr > p1 || wr > p1; onc += cr == c0; Sleep(i % 3); } g_ret = older; g_err = SEED; g_exc = 0; ROW("created_before_GetSystemTimeAsFileTime=%d created_before_the_precise_time=%s written_before_the_precise_time=%s later_than_the_precise_time_behind=%d created_equal_to_GetSystemTimeAsFileTime=%s", older, polder ? "some" : "0", wolder ? "some" : "0", newer, onc > 50 ? "most" : onc ? "some" : "0"); }
    { HMODULE u = LoadLibraryW(L"ucrtbase.dll"), v = LoadLibraryW(L"msvcrt.dll"); PF(__int64, (__cdecl *f[2]))(void *); static const char *const fn[] = { "ucrtbase._time64", "msvcrt._time64" }; f[0] = GET(u, "_time64"); f[1] = GET(v, "_time64");
      for (i = 0; i < 2; i++) if (CASE("%s.behind_the_precise_clock.3_seconds", fn[i])) { int sec, late = 0; LONGLONG most = 0; if (!f[i]) { SKIPROW("no_export"); continue; } for (sec = 0; sec < 3; sec++) { LONGLONG n = precise(), next = (n / 10000000 + 1) * 10000000; int seen = 0; if (next - n > 200000) Sleep((DWORD)((next - n) / 10000 - 15)); while ((n = precise()) < next + 200000) { __int64 s = f[i](NULL); if (n >= next && s < n / 10000000 - 11644473600LL) { seen = 1; if (n - next > most) most = n - next; } } late += seen; } g_ret = late; g_err = SEED; g_exc = 0; ROW("boundaries_with_the_old_second=%d of 3 longest=%s", late, !late ? "-" : most > 100000 ? "over_10_ms" : most > 10000 ? "1_to_10_ms" : "below_1_ms"); } }
}
/* ==== hunt7-time 8, 10 ==== */
static void tz_to(const WCHAR *key, DYNAMIC_TIME_ZONE_INFORMATION *old) { DYNAMIC_TIME_ZONE_INFORMATION d; DWORD i; HANDLE t; TOKEN_PRIVILEGES p; OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &t); p.PrivilegeCount = 1; LookupPrivilegeValueW(NULL, L"SeTimeZonePrivilege", &p.Privileges[0].Luid); p.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED; AdjustTokenPrivileges(t, FALSE, &p, 0, NULL, NULL); CloseHandle(t); if (!key) { SetDynamicTimeZoneInformation(old); return; } for (i = 0; !EnumDynamicTimeZoneInformation(i, &d); i++) if (!wcscmp(d.TimeZoneKeyName, key)) { SetDynamicTimeZoneInformation(&d); return; } }
static void grp_tz(int arg)
{
    static const WCHAR *const zn[] = { L"W. Europe Standard Time", L"Eastern Standard Time", L"Tokyo Standard Time" }; static const char *const zt[] = { "Vienna", "New_York", "Tokyo" }; static const struct { const char *n; int y, mo, d, h, mi; } tm_[] = { { "2026-10-25_0230", 2026, 10, 25, 2, 30 }, { "2026-11-01_0130", 2026, 11, 1, 1, 30 }, { "2026-03-29_0230", 2026, 3, 29, 2, 30 }, { "2026-03-08_0230", 2026, 3, 8, 2, 30 }, { "2026-07-01_1200", 2026, 7, 1, 12, 0 }, { "2026-01-15_1200", 2026, 1, 15, 12, 0 }, { "1975-07-01_1200", 1975, 7, 1, 12, 0 }, { "2045-07-01_1200", 2045, 7, 1, 12, 0 } };
    static const char *const cn[] = { "ucrtbase", "msvcrt" }; int z, c, i, d; DYNAMIC_TIME_ZONE_INFORMATION old, now; (void)arg; if (!throwaway()) { INFO("tz", "not_on_a_throw_away_machine"); return; } GetDynamicTimeZoneInformation(&old);
    for (z = 0; z < 3; z++) {
        tz_to(zn[z], &old); GetDynamicTimeZoneInformation(&now); INFO(zt[z], "is_set=%d", !wcscmp(now.TimeZoneKeyName, zn[z]));
        for (c = 0; c < 2; c++) {
            HMODULE m = LoadLibraryW(c ? L"msvcrt.dll" : L"ucrtbase.dll"); PF(__int64, (__cdecl *mk))(struct tm *) = GET(m, "_mktime64"); PF(struct tm *, (__cdecl *lt))(const __int64 *) = GET(m, "_localtime64"); PF(void, (__cdecl *ts))(void) = GET(m, "_tzset"); if (ts) ts();
            for (i = 0; i < 8; i++) for (d = -1; d < 2; d++) if (CASE("%s.%s._mktime64.%s.isdst_%s", zt[z], cn[c], tm_[i].n, d < 0 ? "-1" : d ? "1" : "0")) { struct tm t; __int64 r = -2; memset(&t, 0, sizeof t); t.tm_year = tm_[i].y - 1900; t.tm_mon = tm_[i].mo - 1; t.tm_mday = tm_[i].d; t.tm_hour = tm_[i].h; t.tm_min = tm_[i].mi; t.tm_isdst = d; CALL((r = mk(&t))); g_err = SEED; ROW("UTC_offset_used=%+.1f_h then=%02d:%02d isdst=%d", (double)((LONGLONG)(tm_[i].h * 3600 + tm_[i].mi * 60) - (r % 86400 + 86400) % 86400) / 3600, t.tm_hour, t.tm_min, t.tm_isdst); }
            for (i = 0; i < 4; i++) if (CASE("%s.%s._localtime64.%s_12_UTC", zt[z], cn[c], i == 0 ? "1975-07-01" : i == 1 ? "2026-07-01" : i == 2 ? "2045-07-01" : "1995-10-10")) { static const __int64 at[] = { 173448000LL, 1782907200LL, 2382523200LL, 813326400LL }; struct tm *t = NULL; PCALL(t = lt(&at[i])); g_ret = t ? t->tm_hour : -1; g_err = SEED; ROW("isdst=%d", t ? t->tm_isdst : -9); }
        }
        for (i = 0; i < 8; i++) if (CASE("%s.TzSpecificLocalTimeToSystemTime.%s", zt[z], tm_[i].n)) { SYSTEMTIME l, u; memset(&l, 0, sizeof l); l.wYear = (WORD)tm_[i].y; l.wMonth = (WORD)tm_[i].mo; l.wDay = (WORD)tm_[i].d; l.wHour = (WORD)tm_[i].h; l.wMinute = (WORD)tm_[i].mi; memset(&u, 0, sizeof u); CALL(TzSpecificLocalTimeToSystemTime(NULL, &l, &u)); ROW("UTC=%04u-%02u-%02u_%02u:%02u", u.wYear, u.wMonth, u.wDay, u.wHour, u.wMinute); }
        if (CASE("%s.JScript_Date", zt[z])) { WCHAR js[MAX_PATH], cl[MAX_PATH + 60]; static const char src[] = "var s='';function f(y,m,d,h,n){var t=new Date(y,m-1,d,h,n);s+=y+'-'+m+'-'+d+'_'+h+':'+n+'='+(-t.getTimezoneOffset()/60)+'h_'+t.getHours()+' ';}f(1975,7,1,12,0);f(1995,10,10,12,0);f(2026,7,1,12,0);f(2026,1,15,12,0);f(2045,7,1,12,0);f(2026,10,25,2,30);f(2026,11,1,1,30);f(2026,3,29,2,30);f(2026,3,8,2,30);WScript.StdOut.Write(s);"; HANDLE h, rd, wr; DWORD n = 0; SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE }; STARTUPINFOW si; PROCESS_INFORMATION pi; char out[900] = ""; path_in(js, L"d.js"); h = CreateFileW(js, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); WriteFile(h, src, (DWORD)strlen(src), &n, NULL); CloseHandle(h); CreatePipe(&rd, &wr, &sa, 0); SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0); memset(&si, 0, sizeof si); si.cb = sizeof si; si.dwFlags = STARTF_USESTDHANDLES; si.hStdOutput = si.hStdError = wr; _snwprintf(cl, MAX_PATH + 60, L"cscript.exe //nologo \"%ls\"", js); CALL(CreateProcessW(NULL, cl, NULL, NULL, TRUE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)); CloseHandle(wr); n = 0; if (g_ret) { ReadFile(rd, out, sizeof out - 1, &n, NULL); if (WaitForSingleObject(pi.hProcess, 6000)) TerminateProcess(pi.hProcess, 1); } CloseHandle(rd); for (i = 0; out[i]; i++) if (out[i] < 32) out[i] = ' '; ROW("%s", out); }
    }
    tz_to(NULL, &old);
}
/* ==== hunt7-duplicates 5, 7 ==== */
static int CALLBACK f_seen(const LOGFONTW *l, const TEXTMETRICW *t, DWORD ty, LPARAM p) { (void)t; (void)ty; if (!*(WCHAR *)p) wcsncpy((WCHAR *)p, l->lfFaceName, 31); return 1; }
static const char *u16(const WCHAR *w) { static char t[4][200]; static int k; char *r = t[k++ & 3]; int i; r[0] = 0; for (i = 0; w[i] && i < 30; i++) sprintf(r + strlen(r), w[i] > 31 && w[i] < 127 ? "%c" : "{%04X}", w[i]); return r; }
static void grp_lang(int arg)
{
    static const WORD id[] = { 0x0400, 0x040A, 0x0C0A, 0x0425, 0x081A, 0x0009, 0x0000, 0x0409, 0x0800, 0x0C00, 0x7FFF, 0x0007, 0x0C1A, 0x7C1A }; HMODULE v = LoadLibraryW(L"version.dll"); PF(DWORD, (WINAPI *vl))(DWORD, WCHAR *, DWORD) = GET(v, "VerLanguageNameW"); int i; (void)arg;
    static const struct { const char *n; const WCHAR *w, *e; } ft[] = { { "MS_Gothic", L"\xFF2D\xFF33 \x30B4\x30B7\x30C3\x30AF", L"MS Gothic" }, { "MS_PGothic", L"\xFF2D\xFF33 \xFF30\x30B4\x30B7\x30C3\x30AF", L"MS PGothic" }, { "MS_Mincho", L"\xFF2D\xFF33 \x660E\x671D", L"MS Mincho" }, { "SimSun", L"\x5B8B\x4F53", L"SimSun" }, { "Microsoft_YaHei", L"\x5FAE\x8F6F\x96C5\x9ED1", L"Microsoft YaHei" }, { "Malgun_Gothic", L"\xB9D1\xC740 \xACE0\xB515", L"Malgun Gothic" }, { "Microsoft_JhengHei", L"\x5FAE\x8EDF\x6B63\x9ED1\x9AD4", L"Microsoft JhengHei" }, { "Meiryo", L"\x30E1\x30A4\x30EA\x30AA", L"Meiryo" }, { "none", L"q1440 none", L"q1440 none" } };
    for (i = 0; vl && i < 14; i++) if (CASE("VerLanguageNameW.%04X", id[i])) { WCHAR w[100] = L"-"; CALL(vl(id[i], w, 100)); ROW("%s", u16(w)); }
    for (i = 0; i < 9; i++) { int j; for (j = 0; j < 2; j++) if (CASE("CreateFontW.%s.%s", ft[i].n, j ? "English_name" : "own_name")) { const WCHAR *nm = j ? ft[i].e : ft[i].w; HDC d = CreateCompatibleDC(NULL); HFONT f = CreateFontW(-32, 0, 0, 0, 400, 0, 0, 0, DEFAULT_CHARSET, 0, 0, 0, 0, nm); WCHAR w[64] = L"", en[32] = L""; int a = 0, b = 0; LOGFONTW lf; SelectObject(d, f); CALL(GetTextFaceW(d, 64, w)); GetCharWidth32W(d, 'W', 'W', &a); GetCharWidth32W(d, 'i', 'i', &b); memset(&lf, 0, sizeof lf); lf.lfCharSet = DEFAULT_CHARSET; wcsncpy(lf.lfFaceName, nm, 31); EnumFontFamiliesExW(d, &lf, f_seen, (LPARAM)en, 0); g_err = SEED; ROW("GetTextFaceW=%s W=%d i=%d EnumFontFamiliesExW=%s", u16(w), a, b, en[0] ? u16(en) : "nothing"); DeleteDC(d); DeleteObject(f); } }
    { static const GUID ifac = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48 } }; HMODULE dw = LoadLibraryW(L"dwrite.dll"); PF(HRESULT, (WINAPI *mk))(int, const GUID *, void **) = dw ? GET(dw, "DWriteCreateFactory") : NULL; void *fa = NULL, *co = NULL;
      if (mk && mk(0, &ifac, &fa) == 0) { ((HRESULT(WINAPI *)(void *, void **, BOOL))(*(void ***)fa)[3])(fa, &co, FALSE); } if (co) for (i = 0; i < 9; i++) { int j; for (j = 0; j < 2; j++) if (CASE("IDWriteFontCollection.FindFamilyName.%s.%s", ft[i].n, j ? "English_name" : "own_name")) { UINT32 ix = 77; BOOL ex = 77; CALL(((HRESULT(WINAPI *)(void *, const WCHAR *, UINT32 *, BOOL *))(*(void ***)co)[5])(co, j ? ft[i].e : ft[i].w, &ix, &ex)); g_err = SEED; ROWST("exists=%d index=%s", ex, ix == UINT_MAX ? "FFFFFFFF" : "a_number"); } } }
}
/* ==== hunt7-logic 3 ==== */
static void grp_wmi(int arg)
{
    static const WCHAR *const cl[] = { L"Win32_VideoController", L"Win32_PhysicalMemory", L"Win32_BaseBoard", L"Win32_OperatingSystem", L"Win32_Processor", L"Win32_DiskDrive", L"Win32_ComputerSystem" }; static const GUID c_loc = { 0x4590f811, 0x1d3a, 0x11d0, { 0x89, 0x1f, 0, 0xaa, 0, 0x4b, 0x2e, 0x24 } }, i_loc = { 0xdc12a687, 0x737f, 0x11cf, { 0x88, 0x4d, 0, 0xaa, 0, 0x4b, 0x2e, 0x24 } }; IWbemLocator *l = NULL; IWbemServices *s = NULL; HRESULT hr; BSTR ns = SysAllocString(L"ROOT\\CIMV2"); int i; (void)arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED); CoInitializeSecurity(NULL, -1, NULL, NULL, 0, 3, NULL, 0, NULL); hr = CoCreateInstance(&c_loc, NULL, CLSCTX_INPROC_SERVER, &i_loc, (void **)&l); if (SUCCEEDED(hr)) hr = l->lpVtbl->ConnectServer(l, ns, NULL, NULL, NULL, 0, NULL, NULL, &s); if (FAILED(hr)) { INFO("connect", "%08lX", (unsigned long)hr); return; }
    for (i = 0; i < 7; i++) { IWbemClassObject *o = NULL; BSTR c = SysAllocString(cl[i]); int part; hr = s->lpVtbl->GetObject(s, c, 0, NULL, &o, NULL);
        for (part = 0; part < 6; part++) if (CASE("%ls.properties_%d", cl[i], part)) { char t[1400] = ""; BSTR n = NULL; CIMTYPE ty; int k = 0; if (FAILED(hr)) { g_ret = hr; g_exc = 0; g_err = SEED; ROWST("no_class"); continue; } o->lpVtbl->BeginEnumeration(o, 0x40 /* WBEM_FLAG_NONSYSTEM_ONLY */); while (o->lpVtbl->Next(o, 0, &n, NULL, &ty, NULL) == 0) { if (k / 14 == part) snprintf(t + strlen(t), sizeof t - strlen(t), "%s:%lX ", u16(n), (unsigned long)ty); k++; SysFreeString(n); } o->lpVtbl->EndEnumeration(o); g_ret = k; g_exc = 0; g_err = SEED; ROW("%s", t[0] ? t : "-"); } }
}

#ifdef HALF
static const Group groups[] = { { "queue", grp_queue, 0, 0, 6000 }, { "periodic", grp_periodic, 0, 0, 6000 }, { "tz", grp_tz, 0, 0, 30000 }, { "absolute", grp_absolute, 0, 0, 14000 }, { "settimer", grp_settimer, 0, 0, 20000 } };
#define SUITE "q1440time"
#else
static const Group groups[] = { { "rest_env", grp_env, 0, 0, 5000 }, { "dpi", grp_dpi, 0, 0, 25000 }, { "wmchar", grp_wmchar, 0, 0, 5000 }, { "limited", grp_limited, 0, 0, 8000 }, { "tpgroup", grp_tpgroup, 0, 0, 15000 }, { "lang", grp_lang, 0, 0, 8000 }, { "wmi", grp_wmi, 0, 0, 12000 } };
#define SUITE "q1440rest"
#endif
int main(int argc, char **argv) { (void)guarded; (void)grp_env; (void)grp_dpi; (void)grp_wmchar; (void)grp_limited; (void)grp_tpgroup; (void)grp_lang; (void)grp_wmi; (void)grp_queue; (void)grp_periodic; (void)grp_tz; (void)grp_absolute; (void)grp_settimer; if (argc == 3 && !strcmp(argv[1], "dpichild")) return dpi_child(atoi(argv[2])); return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, SUITE); }
